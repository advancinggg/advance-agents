//! Fd-relative `O_NOFOLLOW` leaf filesystem helpers (`CONTRACT-261`).
//!
//! Hardens `cap-fs` agent operations (`read`, `write`, `delete`, `mkdir`, `list`) against
//! post-resolve symlink / TOCTOU escapes when concurrent `Environment::OsSandbox` processes share
//! write access to an Agent workspace (`<agent_ws>`).
//!
//! Every operation walks from the Agent's territory root fd component-by-component using
//! `rustix::fs::openat` with `OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC` and executes
//! the leaf syscall (`openat(O_NOFOLLOW)`, `renameat`, `unlinkat`, `mkdirat`, `Dir::read_from`)
//! directly against the verified parent directory fd — zero path-following syscalls after resolve.

use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use rustix::fs::{
    fstat, fsync, mkdirat, openat, renameat, statat, unlinkat, AtFlags, Dir, FileType, Mode,
    OFlags, StatExt, CWD,
};
use rustix::io::Errno;

use crate::atomic::MAX_WRITE_BYTES;
use crate::entry::Entry;
use crate::error::{sanitize_io_error, FsError};
use crate::host_fn::list_over_limit_msg;
use crate::resolver::is_workspace_hidden_name;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

fn dir_open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn file_read_open_flags() -> OFlags {
    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK
}

fn file_tmp_create_flags() -> OFlags {
    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

fn is_symlink_errno(e: Errno) -> bool {
    e == Errno::LOOP || e == Errno::MLINK
}

fn errno_to_io(e: Errno) -> std::io::Error {
    std::io::Error::from_raw_os_error(e.raw_os_error())
}

fn map_errno(e: Errno) -> FsError {
    if e == Errno::NOENT || is_symlink_errno(e) {
        FsError::NotFound("path not found".to_owned())
    } else {
        let io_err = errno_to_io(e);
        FsError::IoError(sanitize_io_error(&io_err))
    }
}

/// Walk from `territory_root` (if `dir_path` lies under it) to `dir_path` one directory component
/// at a time using `openat(..., O_DIRECTORY | O_NOFOLLOW)`.
pub fn open_dir_chain_nofollow(
    territory_root: Option<&Path>,
    dir_path: &Path,
    missing_as_parent_io_err: bool,
    symlink_as_permission_denied: bool,
) -> Result<OwnedFd, FsError> {
    let symlink_err = || {
        if symlink_as_permission_denied {
            FsError::PermissionDenied("mkdir refuses symlink component".to_owned())
        } else {
            FsError::NotFound("path not found".to_owned())
        }
    };
    let missing_err = || {
        if missing_as_parent_io_err {
            FsError::IoError(
                "parent directory does not exist (auto-creation deferred to slice B)".to_owned(),
            )
        } else {
            FsError::NotFound("path not found".to_owned())
        }
    };

    if let Some(root) = territory_root {
        if let Ok(rel) = dir_path.strip_prefix(root) {
            let mut cur_fd = match openat(CWD, root, dir_open_flags(), Mode::empty()) {
                Ok(fd) => fd,
                Err(e) if is_symlink_errno(e) => return Err(symlink_err()),
                Err(e) if e == Errno::NOTDIR => {
                    if let Ok(st) = statat(CWD, root, AtFlags::SYMLINK_NOFOLLOW) {
                        if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                            return Err(symlink_err());
                        }
                    }
                    return Err(FsError::IoError("parent is not a directory".to_owned()));
                }
                Err(e) if e == Errno::NOENT => return Err(missing_err()),
                Err(e) => return Err(map_errno(e)),
            };

            for comp in rel.components() {
                match comp {
                    Component::CurDir => {}
                    Component::Normal(seg) => {
                        let next_fd = match openat(&cur_fd, seg, dir_open_flags(), Mode::empty()) {
                            Ok(fd) => fd,
                            Err(e) if is_symlink_errno(e) => return Err(symlink_err()),
                            Err(e) if e == Errno::NOTDIR => {
                                if let Ok(st) = statat(&cur_fd, seg, AtFlags::SYMLINK_NOFOLLOW) {
                                    if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                                        return Err(symlink_err());
                                    }
                                }
                                return Err(FsError::IoError(
                                    "parent is not a directory".to_owned(),
                                ));
                            }
                            Err(e) if e == Errno::NOENT => return Err(missing_err()),
                            Err(e) => return Err(map_errno(e)),
                        };
                        cur_fd = next_fd;
                    }
                    _ => {
                        return Err(FsError::InvalidPath(
                            "non-normal path component in territory walk".to_owned(),
                        ));
                    }
                }
            }
            return Ok(cur_fd);
        }
    }

    match openat(CWD, dir_path, dir_open_flags(), Mode::empty()) {
        Ok(fd) => Ok(fd),
        Err(e) if is_symlink_errno(e) => Err(symlink_err()),
        Err(e) if e == Errno::NOTDIR => {
            if let Ok(st) = statat(CWD, dir_path, AtFlags::SYMLINK_NOFOLLOW) {
                if FileType::from_raw_mode(st.st_mode) == FileType::Symlink {
                    return Err(symlink_err());
                }
            }
            Err(FsError::IoError("parent is not a directory".to_owned()))
        }
        Err(e) if e == Errno::NOENT => Err(missing_err()),
        Err(e) => Err(map_errno(e)),
    }
}

/// Open a regular file for reading using `O_NOFOLLOW` + fd-relative parent directory walk,
/// returning `(std::fs::File, file_size_bytes)`. Refuses symlinks, directories, and special files.
pub fn open_file_read_nofollow(
    territory_root: Option<&Path>,
    physical: &Path,
) -> Result<(std::fs::File, u64), FsError> {
    if territory_root.is_some_and(|r| r == physical) {
        return Err(FsError::IoError("is a directory".to_owned()));
    }
    let parent = physical
        .parent()
        .ok_or_else(|| FsError::IoError("no parent component in path".to_owned()))?;
    let leaf = physical
        .file_name()
        .ok_or_else(|| FsError::IoError("no file name in path".to_owned()))?;

    let parent_fd = open_dir_chain_nofollow(territory_root, parent, false, false)?;
    let file_fd = match openat(&parent_fd, leaf, file_read_open_flags(), Mode::empty()) {
        Ok(fd) => fd,
        Err(e) if is_symlink_errno(e) => {
            return Err(FsError::NotFound("path not found".to_owned()));
        }
        Err(e) if e == Errno::ISDIR => {
            return Err(FsError::IoError("is a directory".to_owned()));
        }
        Err(e) => return Err(map_errno(e)),
    };

    let st = fstat(&file_fd).map_err(map_errno)?;
    let ft = FileType::from_raw_mode(st.st_mode);
    if ft == FileType::Directory {
        return Err(FsError::IoError("is a directory".to_owned()));
    }
    if ft == FileType::Symlink {
        return Err(FsError::NotFound("path not found".to_owned()));
    }
    if ft != FileType::RegularFile {
        return Err(FsError::IoError("not a regular file".to_owned()));
    }
    let size = (st.st_size.max(0)) as u64;
    Ok((std::fs::File::from(file_fd), size))
}

/// Read up to `max_bytes` from a regular file using `open_file_read_nofollow`.
pub fn read_bytes_nofollow(
    territory_root: Option<&Path>,
    physical: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, FsError> {
    let (file, size) = open_file_read_nofollow(territory_root, physical)?;
    if size > max_bytes as u64 {
        return Err(FsError::IoError(format!(
            "file size {size} exceeds MAX_READ_BYTES ({max_bytes})"
        )));
    }
    let mut limited = file.take((max_bytes as u64) + 1);
    let mut buf = Vec::with_capacity(size.min(max_bytes as u64) as usize);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| FsError::IoError(sanitize_io_error(&e)))?;
    if buf.len() > max_bytes {
        return Err(FsError::IoError(format!(
            "file grew past MAX_READ_BYTES ({max_bytes}) during read"
        )));
    }
    Ok(buf)
}

/// Atomically write `data` to `path` using fd-relative `openat(O_NOFOLLOW | O_EXCL)` + `renameat`
/// on the verified parent directory fd. Refuses both intermediate directory symlinks and leaf
/// target symlinks.
pub fn atomic_write_nofollow(
    territory_root: Option<&Path>,
    path: &Path,
    data: &[u8],
) -> Result<(), FsError> {
    if data.len() > MAX_WRITE_BYTES {
        return Err(FsError::IoError(format!(
            "payload exceeds MAX_WRITE_BYTES ({MAX_WRITE_BYTES} bytes)"
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| FsError::IoError("no parent component in target path".to_owned()))?;
    let leaf = path
        .file_name()
        .ok_or_else(|| FsError::IoError("no file name in target path".to_owned()))?;

    let parent_fd = open_dir_chain_nofollow(territory_root, parent, true, false)?;

    // Refuse if target leaf already exists as a symlink or directory.
    match statat(&parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            let ft = FileType::from_raw_mode(st.st_mode);
            if ft == FileType::Symlink {
                return Err(FsError::NotFound("path not found".to_owned()));
            }
            if ft == FileType::Directory {
                return Err(FsError::IoError("target is a directory".to_owned()));
            }
        }
        Err(e) if e == Errno::NOENT => {}
        Err(e) => return Err(map_errno(e)),
    }

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_name = format!(".capfs.tmp.{pid}.{seq}");

    let tmp_fd = openat(
        &parent_fd,
        tmp_name.as_str(),
        file_tmp_create_flags(),
        Mode::from_raw_mode(0o644),
    )
    .map_err(map_errno)?;

    let write_res = (|| -> Result<(), FsError> {
        let mut f = std::fs::File::from(tmp_fd);
        f.write_all(data)
            .map_err(|e| FsError::IoError(sanitize_io_error(&e)))?;
        f.flush()
            .map_err(|e| FsError::IoError(sanitize_io_error(&e)))?;
        f.sync_all()
            .map_err(|e| FsError::IoError(sanitize_io_error(&e)))?;
        drop(f);

        // Re-verify target leaf was not concurrently replaced with a symlink during data write!
        if let Ok(st) = statat(&parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            let ft = FileType::from_raw_mode(st.st_mode);
            if ft == FileType::Symlink {
                return Err(FsError::NotFound("path not found".to_owned()));
            }
            if ft == FileType::Directory {
                return Err(FsError::IoError("target is a directory".to_owned()));
            }
        }

        renameat(&parent_fd, tmp_name.as_str(), &parent_fd, leaf).map_err(map_errno)?;
        let _ = fsync(&parent_fd);
        Ok(())
    })();

    if write_res.is_err() {
        let _ = unlinkat(&parent_fd, tmp_name.as_str(), AtFlags::empty());
    }
    write_res
}

/// Delete a regular file relative to an `O_NOFOLLOW`-walked parent directory fd, refusing symlinks.
pub fn unlink_file_nofollow(territory_root: Option<&Path>, path: &Path) -> Result<(), FsError> {
    let parent = path
        .parent()
        .ok_or_else(|| FsError::IoError("no parent dir for delete".to_owned()))?;
    let leaf = path
        .file_name()
        .ok_or_else(|| FsError::IoError("no file name for delete".to_owned()))?;

    let parent_fd = open_dir_chain_nofollow(territory_root, parent, false, false)?;
    match statat(&parent_fd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => {
            let ft = FileType::from_raw_mode(st.st_mode);
            if ft == FileType::Symlink {
                return Err(FsError::NotFound("path not found".to_owned()));
            }
            if ft == FileType::Directory {
                return Err(FsError::IoError("is a directory".to_owned()));
            }
        }
        Err(e) => return Err(map_errno(e)),
    }
    unlinkat(&parent_fd, leaf, AtFlags::empty()).map_err(map_errno)
}

/// Create a single directory level relative to an `O_NOFOLLOW`-walked parent directory fd,
/// refusing symlinks (`PermissionDenied` per `FsMkdirHandler` contract).
pub fn mkdir_ensure_dir_nofollow(
    territory_root: Option<&Path>,
    physical: &Path,
) -> Result<(), FsError> {
    let parent = physical
        .parent()
        .ok_or_else(|| FsError::InvalidPath("mkdir path has no parent".to_owned()))?;
    let leaf = physical
        .file_name()
        .ok_or_else(|| FsError::InvalidPath("mkdir path has no directory name".to_owned()))?;

    let parent_fd = open_dir_chain_nofollow(territory_root, parent, false, true)?;
    let check_existing = |pfd: &OwnedFd| -> Result<bool, FsError> {
        match statat(pfd, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                let ft = FileType::from_raw_mode(st.st_mode);
                if ft == FileType::Symlink {
                    Err(FsError::PermissionDenied(
                        "mkdir refuses symlink component".to_owned(),
                    ))
                } else if ft == FileType::Directory {
                    Ok(true)
                } else {
                    Err(FsError::InvalidPath(
                        "mkdir target exists and is not a directory".to_owned(),
                    ))
                }
            }
            Err(e) if e == Errno::NOENT => Ok(false),
            Err(e) => Err(map_errno(e)),
        }
    };

    if check_existing(&parent_fd)? {
        return Ok(());
    }
    match mkdirat(&parent_fd, leaf, Mode::from_raw_mode(0o755)) {
        Ok(()) => Ok(()),
        Err(e) if e == Errno::EXIST => {
            check_existing(&parent_fd)?;
            Ok(())
        }
        Err(e) => Err(map_errno(e)),
    }
}

/// List directory entries directly from an `O_DIRECTORY | O_NOFOLLOW`-walked fd, skipping symlinks
/// and hidden names without ever following a swapped directory symlink.
pub fn list_dir_nofollow(
    territory_root: Option<&Path>,
    dir_path: &Path,
    target_is_agent_dir: bool,
    max_entries: usize,
) -> Result<Vec<Entry>, FsError> {
    let dir_fd = open_dir_chain_nofollow(territory_root, dir_path, false, false)?;
    let mut dir = Dir::read_from(&dir_fd).map_err(map_errno)?;
    let mut entries = Vec::new();

    for item in &mut dir {
        let de = item.map_err(map_errno)?;
        let raw_bytes = de.file_name().to_bytes();
        if raw_bytes == b"." || raw_bytes == b".." {
            continue;
        }
        let Ok(name_str) = std::str::from_utf8(raw_bytes) else {
            continue;
        };
        if !name_str.is_ascii() {
            continue;
        }
        if is_workspace_hidden_name(name_str) {
            continue;
        }
        if target_is_agent_dir && name_str.starts_with('_') {
            continue;
        }
        if entries.len() >= max_entries {
            return Err(FsError::IoError(list_over_limit_msg(max_entries)));
        }

        let Ok(st) = statat(&dir_fd, de.file_name(), AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        let ft = FileType::from_raw_mode(st.st_mode);
        if ft == FileType::Symlink {
            continue;
        }

        let is_dir = ft == FileType::Directory;
        let is_file = ft == FileType::RegularFile;
        let size = if is_file {
            (st.st_size.max(0)) as u64
        } else {
            0
        };
        let mtime = if st.mtime() >= 0 {
            let secs = st.mtime() as u64;
            let nanos = i128::from(st.st_mtime_nsec).clamp(0, 999_999_999) as u32;
            UNIX_EPOCH.checked_add(Duration::new(secs, nanos))
        } else {
            None
        };
        entries.push(Entry::from_stat_parts(
            name_str.to_owned(),
            is_dir,
            is_file,
            size,
            mtime,
        ));
    }

    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

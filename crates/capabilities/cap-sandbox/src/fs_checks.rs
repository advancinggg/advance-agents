//! CONTRACT-251 — Filesystem safety invariants: Along-home disjointness by `(dev, ino)` & markers,
//! multi-hardlink (`nlink > 1`) vault scan (`M1`, `O21`), and foreign mount check (`M18`).

use std::fs;
use std::path::{Path, PathBuf};

/// Directory/file markers that make Along recognize a folder as a home (`D2`).
pub const HOME_MARKERS: &[&str] = &[
    ".advance",
    ".runtime",
    ".agent",
    ".advance/runtime-config.yaml",
];

/// Folders inside the user's real home that may never be approved as a read-only toolchain or
/// input root (`D4`).
pub const FORBIDDEN_REAL_HOME_SUBDIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gh",
    ".docker",
    ".kube",
    "Library/Keychains",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardlinkHit {
    pub path: PathBuf,
    pub nlink: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum FsCheckError {
    #[error("invalid_root_overlaps_home: {label} ({candidate}) overlaps Along home or carries home markers")]
    OverlapsHome { label: String, candidate: PathBuf },
    #[error("forbidden_credential_root: {label} ({candidate}) exposes real-home or sensitive credential directory")]
    ForbiddenCredentialRoot { label: String, candidate: PathBuf },
    #[error("home_hardlink_detected: Along home {home} contains {count} multi-linked file(s), first: {first}")]
    HomeHardlinkDetected {
        home: PathBuf,
        count: usize,
        first: PathBuf,
    },
    #[error("foreign_mount_in_read_root: mount {mount_point} lies inside readable root {root}")]
    ForeignMountInReadRoot { mount_point: PathBuf, root: PathBuf },
    #[error("io_error ({label}): {source}")]
    Io {
        label: String,
        #[source]
        source: std::io::Error,
    },
}

/// True if `dir` carries any of Along's home markers (`.advance`, `.runtime`, `.agent`,
/// `.advance/runtime-config.yaml`).
pub fn is_along_home_dir(dir: &Path) -> bool {
    HOME_MARKERS
        .iter()
        .any(|m| fs::symlink_metadata(dir.join(m)).is_ok())
}

#[cfg(unix)]
fn dev_ino(path: &Path) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::metadata(path)?;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn dev_ino(path: &Path) -> std::io::Result<(u64, u64)> {
    let _ = fs::metadata(path)?;
    Ok((0, 0))
}

fn ancestor_chain_ids(path: &Path) -> Vec<(PathBuf, (u64, u64))> {
    let Ok(canon) = path.canonicalize() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur: Option<&Path> = Some(canon.as_path());
    while let Some(p) = cur {
        if let Ok(id) = dev_ino(p) {
            out.push((p.to_path_buf(), id));
        }
        if p == Path::new("/") {
            break;
        }
        cur = p.parent();
    }
    out
}

/// Check that `candidate` (contractor root, toolchain root, or external input path) neither equals,
/// contains, nor lies inside any registered `along_homes` (compared by `(dev, ino)`), does not
/// carry Along home markers (itself or one level down / recursive bounded walk), and is not the
/// user's real home as a whole or a sensitive credential directory (`D2 rule 5`, `D4`).
pub fn validate_root_disjoint_from_homes(
    label: &str,
    candidate: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
) -> Result<PathBuf, FsCheckError> {
    let canon = candidate
        .canonicalize()
        .map_err(|source| FsCheckError::Io {
            label: format!("{label} {}", candidate.display()),
            source,
        })?;
    let cand_id = dev_ino(&canon).map_err(|source| FsCheckError::Io {
        label: format!("{label} stat {}", canon.display()),
        source,
    })?;
    let cand_ancestors = ancestor_chain_ids(&canon);

    if is_along_home_dir(&canon) || contains_home_marker_bounded(&canon, 3) {
        return Err(FsCheckError::OverlapsHome {
            label: label.to_owned(),
            candidate: canon,
        });
    }

    // Never allow `/` or `/Users` or the user's real home as a whole (`D4`).
    if canon == Path::new("/") || canon == Path::new("/Users") {
        return Err(FsCheckError::ForbiddenCredentialRoot {
            label: label.to_owned(),
            candidate: canon,
        });
    }

    if let Some(uh) = real_user_home.and_then(|p| p.canonicalize().ok()) {
        if let Ok(uh_id) = dev_ino(&uh) {
            if cand_id == uh_id {
                return Err(FsCheckError::ForbiddenCredentialRoot {
                    label: label.to_owned(),
                    candidate: canon,
                });
            }
        }
        for sub in FORBIDDEN_REAL_HOME_SUBDIRS {
            let forbidden = uh.join(sub);
            if let Ok(f_canon) = forbidden.canonicalize() {
                if canon.starts_with(&f_canon) || f_canon.starts_with(&canon) {
                    return Err(FsCheckError::ForbiddenCredentialRoot {
                        label: label.to_owned(),
                        candidate: canon,
                    });
                }
            } else if canon.starts_with(&forbidden) {
                return Err(FsCheckError::ForbiddenCredentialRoot {
                    label: label.to_owned(),
                    candidate: canon,
                });
            }
        }
    }

    for home in along_homes {
        let Ok(h_canon) = home.canonicalize() else {
            continue;
        };
        let Ok(h_id) = dev_ino(&h_canon) else {
            continue;
        };
        // Candidate == home or candidate is inside home:
        if cand_ancestors.iter().any(|(_, id)| *id == h_id) {
            return Err(FsCheckError::OverlapsHome {
                label: label.to_owned(),
                candidate: canon,
            });
        }
        // Home is inside candidate:
        let home_ancestors = ancestor_chain_ids(&h_canon);
        if home_ancestors.iter().any(|(_, id)| *id == cand_id) {
            return Err(FsCheckError::OverlapsHome {
                label: label.to_owned(),
                candidate: canon,
            });
        }
    }

    Ok(canon)
}

fn contains_home_marker_bounded(dir: &Path, depth: usize) -> bool {
    if is_along_home_dir(dir) {
        return true;
    }
    if depth == 0 {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.take(256).flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() && !ft.is_symlink() && contains_home_marker_bounded(&entry.path(), depth - 1)
        {
            return true;
        }
    }
    false
}

/// Walk registered `along_homes` without following symlinks and reject if any regular file has
/// `nlink > 1` (`D2 rule 5`, `M1`, `O21` — a hard link placed in a readable folder outside the
/// home would otherwise bypass path-based Seatbelt denies).
pub fn scan_homes_for_multi_hardlinks(along_homes: &[PathBuf]) -> Result<(), FsCheckError> {
    for home in along_homes {
        if !home.exists() {
            continue;
        }
        let mut hits = Vec::new();
        walk_hardlinks(home, &mut hits, 0)?;
        if let Some(first) = hits.first() {
            return Err(FsCheckError::HomeHardlinkDetected {
                home: home.clone(),
                count: hits.len(),
                first: first.path.clone(),
            });
        }
    }
    Ok(())
}

fn walk_hardlinks(
    dir: &Path,
    hits: &mut Vec<HardlinkHit>,
    depth: usize,
) -> Result<(), FsCheckError> {
    if depth > 64 {
        return Ok(());
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(FsCheckError::Io {
                label: format!("read_dir {}", dir.display()),
                source,
            })
        }
    };
    for entry in rd {
        let entry = entry.map_err(|source| FsCheckError::Io {
            label: format!("dirent {}", dir.display()),
            source,
        })?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(FsCheckError::Io {
                    label: format!("lstat {}", path.display()),
                    source,
                })
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            walk_hardlinks(&path, hits, depth + 1)?;
        } else if ft.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    hits.push(HardlinkHit {
                        path,
                        nlink: meta.nlink(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Refuse to start if any non-system filesystem is mounted strictly inside one of `read_roots`
/// (`D2 rule 5`, `M18` — prevents a disk image or bind/pass-through mount from exposing a home at
/// an allowed path).
pub fn check_mounts_under_roots(read_roots: &[PathBuf]) -> Result<(), FsCheckError> {
    #[cfg(target_os = "macos")]
    {
        let mounts = list_macos_mount_points();
        let canonical_roots: Vec<PathBuf> = read_roots
            .iter()
            .filter_map(|r| r.canonicalize().ok())
            .collect();
        for mp in mounts {
            if mp == Path::new("/") || mp.starts_with("/System/Volumes") || mp == Path::new("/dev")
            {
                continue;
            }
            for root in &canonical_roots {
                if mp != *root && mp.starts_with(root) {
                    return Err(FsCheckError::ForeignMountInReadRoot {
                        mount_point: mp,
                        root: root.clone(),
                    });
                }
            }
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let mounts = list_linux_mount_points();
        let canonical_roots: Vec<PathBuf> = read_roots
            .iter()
            .filter_map(|r| r.canonicalize().ok())
            .collect();
        for mp in mounts {
            if mp == Path::new("/")
                || mp.starts_with("/proc")
                || mp.starts_with("/sys")
                || mp.starts_with("/dev")
            {
                continue;
            }
            for root in &canonical_roots {
                if mp != *root && mp.starts_with(root) {
                    return Err(FsCheckError::ForeignMountInReadRoot {
                        mount_point: mp,
                        root: root.clone(),
                    });
                }
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = read_roots;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn list_linux_mount_points() -> Vec<PathBuf> {
    let Ok(raw) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let _mount_id = cols.next()?;
            let _parent_id = cols.next()?;
            let _major_minor = cols.next()?;
            let _root = cols.next()?;
            let mount_point = cols.next()?;
            Some(PathBuf::from(mount_point.replace("\\040", " ")))
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn list_macos_mount_points() -> Vec<PathBuf> {
    use std::ffi::CStr;
    // SAFETY: `getmntinfo` populates a libc-managed static buffer pointer for the current thread.
    unsafe {
        let mut mntbuf: *mut libc::statfs = std::ptr::null_mut();
        let count = libc::getmntinfo(&mut mntbuf, libc::MNT_NOWAIT);
        if count <= 0 || mntbuf.is_null() {
            return Vec::new();
        }
        let slice = std::slice::from_raw_parts(mntbuf, count as usize);
        slice
            .iter()
            .filter_map(|st| {
                let cstr = CStr::from_ptr(st.f_mntonname.as_ptr());
                cstr.to_str().ok().map(PathBuf::from)
            })
            .collect()
    }
}

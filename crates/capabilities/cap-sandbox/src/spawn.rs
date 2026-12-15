//! CONTRACT-251 — Clean-FD (`POSIX_SPAWN_CLOEXEC_DEFAULT`), disclaimed
//! (`responsibility_spawnattrs_setdisclaim`) `posix_spawn` wrapper for macOS Seatbelt trees and
//! the daemon launcher (`D2 rules 11–14`, `D3`).

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;

use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};

use crate::profile::GeneratedProfile;
use crate::SandboxError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdioMode {
    Null,
    Piped,
}

pub struct SpawnedPipes {
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
}

pub struct SpawnedChild {
    pub pid: i32,
    pub pipes: SpawnedPipes,
    /// Keeps temporary `.sb` profile file alive until child finishes or is dropped.
    pub profile_temp: Option<tempfile::NamedTempFile>,
}

impl SpawnedChild {
    /// Wait synchronously for child exit status (`WEXITSTATUS` or `128 + signal`).
    pub fn wait_blocking(&self) -> std::io::Result<i32> {
        #[cfg(unix)]
        {
            let mut status: libc::c_int = 0;
            loop {
                // SAFETY: `waitpid` on a valid pid writes `status`.
                let r = unsafe { libc::waitpid(self.pid, &mut status, 0) };
                if r < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                if libc::WIFEXITED(status) {
                    return Ok(libc::WEXITSTATUS(status));
                }
                if libc::WIFSIGNALED(status) {
                    return Ok(128 + libc::WTERMSIG(status));
                }
                return Ok(1);
            }
        }
        #[cfg(not(unix))]
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unix required",
            ))
        }
    }
}

/// Spawn `program` inside `profile` via `/usr/bin/sandbox-exec` with clean FDs, new session
/// (no controlling terminal), explicit environment allowlist, `cwd`, and TCC responsibility
/// disclaimed (`CONTRACT-251`).
pub fn spawn_sandboxed(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    program: &Path,
    args: &[String],
    env_map: &BTreeMap<String, String>,
    cwd: &Path,
    stdin_mode: StdioMode,
    stdout_mode: StdioMode,
    stderr_mode: StdioMode,
) -> Result<SpawnedChild, SandboxError> {
    policy.check(SpawnSite::Contractor)?;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            profile,
            program,
            args,
            env_map,
            cwd,
            stdin_mode,
            stdout_mode,
            stderr_mode,
        );
        Err(SandboxError::UnsupportedPlatform)
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        let mut tmp = tempfile::Builder::new()
            .prefix("along-sb-")
            .suffix(".sb")
            .tempfile()?;
        tmp.write_all(profile.sbpl.as_bytes())?;
        tmp.flush()?;

        let sandbox_exec = PathBuf::from("/usr/bin/sandbox-exec");
        let mut full_args: Vec<String> =
            Vec::with_capacity(4 + profile.params.len() * 2 + args.len());
        full_args.push("-f".into());
        full_args.push(
            tmp.path()
                .to_str()
                .ok_or_else(|| SandboxError::InvalidParameter("temp profile UTF-8".into()))?
                .to_owned(),
        );
        for (k, v) in &profile.params {
            full_args.push("-D".into());
            full_args.push(format!("{k}={v}"));
        }
        full_args.push("--".into());
        full_args.push(
            program
                .to_str()
                .ok_or_else(|| SandboxError::InvalidParameter("program path UTF-8".into()))?
                .to_owned(),
        );
        full_args.extend(args.iter().cloned());

        let canonical_cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
        let mut child = macos::spawn_contractor_tree(
            policy,
            &sandbox_exec,
            &full_args,
            env_map,
            Some(&canonical_cwd),
            stdin_mode,
            stdout_mode,
            stderr_mode,
        )?;
        child.profile_temp = Some(tmp);
        Ok(child)
    }
}

/// Spawn an Agent-owned `Environment::OsSandbox` program inside `profile` (`SandboxKind::AgentProgram`)
/// via `/usr/bin/sandbox-exec` under `SpawnSite::OsSandboxProgram` (`CONTRACT-261`).
pub fn spawn_program_sandboxed(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    program: &Path,
    args: &[String],
    env_map: &BTreeMap<String, String>,
    cwd: &Path,
    stdin_mode: StdioMode,
    stdout_mode: StdioMode,
    stderr_mode: StdioMode,
) -> Result<SpawnedChild, SandboxError> {
    policy.check(SpawnSite::OsSandboxProgram)?;
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            profile,
            program,
            args,
            env_map,
            cwd,
            stdin_mode,
            stdout_mode,
            stderr_mode,
        );
        Err(SandboxError::UnsupportedPlatform)
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        let mut tmp = tempfile::Builder::new()
            .prefix("along-prog-sb-")
            .suffix(".sb")
            .tempfile()?;
        tmp.write_all(profile.sbpl.as_bytes())?;
        tmp.flush()?;

        let sandbox_exec = PathBuf::from("/usr/bin/sandbox-exec");
        let mut full_args: Vec<String> =
            Vec::with_capacity(4 + profile.params.len() * 2 + args.len());
        full_args.push("-f".into());
        full_args.push(
            tmp.path()
                .to_str()
                .ok_or_else(|| SandboxError::InvalidParameter("temp profile UTF-8".into()))?
                .to_owned(),
        );
        for (k, v) in &profile.params {
            full_args.push("-D".into());
            full_args.push(format!("{k}={v}"));
        }
        full_args.push("--".into());
        full_args.push(
            program
                .to_str()
                .ok_or_else(|| SandboxError::InvalidParameter("program path UTF-8".into()))?
                .to_owned(),
        );
        full_args.extend(args.iter().cloned());

        let canonical_cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
        let mut child = macos::spawn_agent_program_tree(
            policy,
            &sandbox_exec,
            &full_args,
            env_map,
            Some(&canonical_cwd),
            stdin_mode,
            stdout_mode,
            stderr_mode,
        )?;
        child.profile_temp = Some(tmp);
        Ok(child)
    }
}

/// Send `SIGTERM` (or `SIGKILL`) to the spawned child's process group (`-pid` and `pid`).
pub fn signal_spawned_process_group(pid: i32, sig: i32) {
    #[cfg(unix)]
    if pid > 0 {
        // SAFETY: `kill` on a positive pid / negative process-group id has no memory unsafety.
        unsafe {
            let _ = libc::kill(-pid, sig);
            let _ = libc::kill(pid, sig);
        }
    }
    #[cfg(not(unix))]
    let _ = (pid, sig);
}

/// Non-blocking check of whether `pid` has exited (`WNOHANG`), returning `Some(exit_code)` when
/// reaped or `None` if still running.
pub fn try_wait_nonblocking(pid: i32) -> std::io::Result<Option<i32>> {
    #[cfg(unix)]
    {
        let mut status: libc::c_int = 0;
        // SAFETY: `waitpid` with `WNOHANG` writes `status` without blocking.
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == 0 {
            return Ok(None);
        }
        if r < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ECHILD) {
                return Ok(Some(0));
            }
            return Err(err);
        }
        if libc::WIFEXITED(status) {
            return Ok(Some(libc::WEXITSTATUS(status)));
        }
        if libc::WIFSIGNALED(status) {
            return Ok(Some(128 + libc::WTERMSIG(status)));
        }
        Ok(Some(1))
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unix required",
        ))
    }
}

/// Spawn a detached daemon helper (`SpawnSite::DaemonLauncher`) with `/dev/null` stdio, new
/// process group, and TCC responsibility disclaimed on macOS (`D3 G2`).
pub fn spawn_disclaimed_null_stdio(
    policy: ProcessPolicy,
    program: &Path,
    args: &[String],
    env_map: &BTreeMap<String, String>,
) -> Result<i32, SandboxError> {
    #[cfg(target_os = "macos")]
    {
        macos::spawn_daemon_launcher(policy, program, args, env_map)
    }
    #[cfg(not(target_os = "macos"))]
    {
        policy.admit(SpawnSite::DaemonLauncher)?;
        let mut cmd = std::process::Command::new(program);
        cmd.args(args)
            .env_clear()
            .envs(env_map)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let child = cmd
            .spawn()
            .map_err(|e| SandboxError::SpawnFailed(e.to_string()))?;
        Ok(child.id() as i32)
    }
}

/// Spawn an unsandboxed host watchdog (`keeper`) under `SpawnSite::Contractor` with disclaimed
/// TCC responsibility and piped stdin.
pub fn spawn_unsandboxed_contractor_helper(
    policy: ProcessPolicy,
    program: &Path,
    args: &[String],
    env_map: &BTreeMap<String, String>,
    cwd: Option<&Path>,
    stdin_mode: StdioMode,
    stdout_mode: StdioMode,
    stderr_mode: StdioMode,
) -> Result<SpawnedChild, SandboxError> {
    #[cfg(target_os = "macos")]
    {
        macos::spawn_contractor_tree(
            policy,
            program,
            args,
            env_map,
            cwd,
            stdin_mode,
            stdout_mode,
            stderr_mode,
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            policy,
            program,
            args,
            env_map,
            cwd,
            stdin_mode,
            stdout_mode,
            stderr_mode,
        );
        Err(SandboxError::UnsupportedPlatform)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::collections::BTreeMap;
    use std::ffi::CString;
    use std::fs::File;
    use std::os::fd::{FromRawFd, RawFd};
    use std::path::Path;

    use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};

    use super::{SpawnedChild, SpawnedPipes, StdioMode};
    use crate::SandboxError;

    // `<sys/spawn.h>` Darwin flags & opaque pointer types (`posix_spawnattr_t` and
    // `posix_spawn_file_actions_t` are `void *` in Darwin's `<sys/spawn.h>`). Aliased via
    // `#[link_name]` so only actual `libc::posix_spawn` process creations match the spawn-site
    // scanner's substring needle.
    type SpawnAttr = *mut libc::c_void;
    type SpawnActions = *mut libc::c_void;

    const DARWIN_SPAWN_SETPGROUP: libc::c_short = 0x0002;
    const DARWIN_SPAWN_SETSID: libc::c_short = 0x0400;
    const DARWIN_SPAWN_CLOEXEC_DEFAULT: libc::c_short = 0x4000;

    extern "C" {
        #[link_name = "responsibility_spawnattrs_setdisclaim"]
        fn sa_setdisclaim(attrs: *mut SpawnAttr, disclaim: libc::c_int) -> libc::c_int;
        #[link_name = "posix_spawnattr_init"]
        fn sa_init(attrs: *mut SpawnAttr) -> libc::c_int;
        #[link_name = "posix_spawnattr_destroy"]
        fn sa_destroy(attrs: *mut SpawnAttr) -> libc::c_int;
        #[link_name = "posix_spawnattr_setflags"]
        fn sa_setflags(attrs: *mut SpawnAttr, flags: libc::c_short) -> libc::c_int;
        #[link_name = "posix_spawnattr_setpgroup"]
        fn sa_setpgroup(attrs: *mut SpawnAttr, pgroup: libc::pid_t) -> libc::c_int;
        #[link_name = "posix_spawn_file_actions_init"]
        fn fa_init(acts: *mut SpawnActions) -> libc::c_int;
        #[link_name = "posix_spawn_file_actions_destroy"]
        fn fa_destroy(acts: *mut SpawnActions) -> libc::c_int;
        #[link_name = "posix_spawn_file_actions_adddup2"]
        fn fa_adddup2(
            acts: *mut SpawnActions,
            fildes: libc::c_int,
            newfildes: libc::c_int,
        ) -> libc::c_int;
        #[link_name = "posix_spawn_file_actions_addchdir_np"]
        fn fa_addchdir_np(acts: *mut SpawnActions, path: *const libc::c_char) -> libc::c_int;
    }

    fn make_pipe_cloexec() -> Result<(RawFd, RawFd), SandboxError> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `pipe` writes two valid file descriptors on `0`.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        unsafe {
            let _ = libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            let _ = libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok((fds[0], fds[1]))
    }

    fn open_dev_null(flags: libc::c_int) -> Result<RawFd, SandboxError> {
        let c = CString::new("/dev/null").expect("cstr");
        // SAFETY: `/dev/null` static CString.
        let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(SandboxError::Io(std::io::Error::last_os_error()));
        }
        Ok(fd)
    }

    struct FdGuard(Option<RawFd>);
    impl FdGuard {
        fn close_now(&mut self) {
            if let Some(fd) = self.0.take() {
                unsafe {
                    let _ = libc::close(fd);
                }
            }
        }
        fn into_file(mut self) -> File {
            let fd = self.0.take().expect("fd present");
            // SAFETY: sole owner of valid open fd.
            unsafe { File::from_raw_fd(fd) }
        }
    }
    impl Drop for FdGuard {
        fn drop(&mut self) {
            self.close_now();
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_contractor_tree(
        policy: ProcessPolicy,
        program: &Path,
        args: &[String],
        env_map: &BTreeMap<String, String>,
        cwd: Option<&Path>,
        stdin_mode: StdioMode,
        stdout_mode: StdioMode,
        stderr_mode: StdioMode,
    ) -> Result<SpawnedChild, SandboxError> {
        policy.admit(SpawnSite::Contractor)?;

        let prog_str = program
            .to_str()
            .ok_or_else(|| SandboxError::InvalidParameter("program UTF-8".into()))?;
        let prog_c = CString::new(prog_str)
            .map_err(|_| SandboxError::InvalidParameter("program NUL".into()))?;

        let mut argv_c: Vec<CString> = Vec::with_capacity(1 + args.len());
        argv_c.push(prog_c.clone());
        for a in args {
            argv_c.push(
                CString::new(a.as_str())
                    .map_err(|_| SandboxError::InvalidParameter("arg NUL".into()))?,
            );
        }
        let mut argv_ptrs: Vec<*mut libc::c_char> =
            argv_c.iter().map(|s| s.as_ptr().cast_mut()).collect();
        argv_ptrs.push(std::ptr::null_mut());

        let mut env_c: Vec<CString> = Vec::with_capacity(env_map.len());
        for (k, v) in env_map {
            env_c.push(
                CString::new(format!("{k}={v}"))
                    .map_err(|_| SandboxError::InvalidParameter("env NUL".into()))?,
            );
        }
        let mut env_ptrs: Vec<*mut libc::c_char> =
            env_c.iter().map(|s| s.as_ptr().cast_mut()).collect();
        env_ptrs.push(std::ptr::null_mut());

        let cwd_c = match cwd {
            Some(p) => Some(
                CString::new(
                    p.to_str()
                        .ok_or_else(|| SandboxError::InvalidParameter("cwd UTF-8".into()))?,
                )
                .map_err(|_| SandboxError::InvalidParameter("cwd NUL".into()))?,
            ),
            None => None,
        };

        let (child_in, mut parent_in) = match stdin_mode {
            StdioMode::Null => (FdGuard(Some(open_dev_null(libc::O_RDONLY)?)), None),
            StdioMode::Piped => {
                let (r, w) = make_pipe_cloexec()?;
                (FdGuard(Some(r)), Some(FdGuard(Some(w))))
            }
        };
        let (mut parent_out, child_out) = match stdout_mode {
            StdioMode::Null => (None, FdGuard(Some(open_dev_null(libc::O_WRONLY)?))),
            StdioMode::Piped => {
                let (r, w) = make_pipe_cloexec()?;
                (Some(FdGuard(Some(r))), FdGuard(Some(w)))
            }
        };
        let (mut parent_err, child_err) = match stderr_mode {
            StdioMode::Null => (None, FdGuard(Some(open_dev_null(libc::O_WRONLY)?))),
            StdioMode::Piped => {
                let (r, w) = make_pipe_cloexec()?;
                (Some(FdGuard(Some(r))), FdGuard(Some(w)))
            }
        };

        let mut child_in = child_in;
        let mut child_out = child_out;
        let mut child_err = child_err;

        // SAFETY: Darwin posix_spawn attribute and file-action lifecycle with explicit destroy on
        // every exit path.
        let pid = unsafe {
            let mut attr: SpawnAttr = std::ptr::null_mut();
            let mut acts: SpawnActions = std::ptr::null_mut();
            if sa_init(&mut attr) != 0 {
                return Err(SandboxError::SpawnFailed("spawnattr_init".into()));
            }
            if fa_init(&mut acts) != 0 {
                let _ = sa_destroy(&mut attr);
                return Err(SandboxError::SpawnFailed("file_actions_init".into()));
            }

            let setup_res = (|| -> Result<libc::pid_t, SandboxError> {
                let flags = DARWIN_SPAWN_CLOEXEC_DEFAULT | DARWIN_SPAWN_SETSID;
                if sa_setflags(&mut attr, flags) != 0 {
                    return Err(SandboxError::SpawnFailed("spawnattr_setflags".into()));
                }
                if sa_setdisclaim(&mut attr, 1) != 0 {
                    return Err(SandboxError::SpawnFailed(
                        "responsibility_spawnattrs_setdisclaim".into(),
                    ));
                }
                if fa_adddup2(&mut acts, child_in.0.expect("in"), libc::STDIN_FILENO) != 0
                    || fa_adddup2(&mut acts, child_out.0.expect("out"), libc::STDOUT_FILENO) != 0
                    || fa_adddup2(&mut acts, child_err.0.expect("err"), libc::STDERR_FILENO) != 0
                {
                    return Err(SandboxError::SpawnFailed("file_actions_adddup2".into()));
                }
                if let Some(ref c) = cwd_c {
                    if fa_addchdir_np(&mut acts, c.as_ptr()) != 0 {
                        return Err(SandboxError::SpawnFailed("addchdir_np".into()));
                    }
                }
                let mut pid: libc::pid_t = 0;
                let rc = libc::posix_spawn(
                    &mut pid,
                    prog_c.as_ptr(),
                    (&acts as *const SpawnActions).cast(),
                    (&attr as *const SpawnAttr).cast(),
                    argv_ptrs.as_mut_ptr(),
                    env_ptrs.as_mut_ptr(),
                );
                if rc != 0 {
                    return Err(SandboxError::SpawnFailed(format!(
                        "posix_spawn {}: {}",
                        prog_str,
                        std::io::Error::from_raw_os_error(rc)
                    )));
                }
                Ok(pid)
            })();

            let _ = fa_destroy(&mut acts);
            let _ = sa_destroy(&mut attr);
            setup_res?
        };

        child_in.close_now();
        child_out.close_now();
        child_err.close_now();

        Ok(SpawnedChild {
            pid,
            pipes: SpawnedPipes {
                stdin: parent_in.take().map(FdGuard::into_file),
                stdout: parent_out.take().map(FdGuard::into_file),
                stderr: parent_err.take().map(FdGuard::into_file),
            },
            profile_temp: None,
        })
    }

    pub fn spawn_daemon_launcher(
        policy: ProcessPolicy,
        program: &Path,
        args: &[String],
        env_map: &BTreeMap<String, String>,
    ) -> Result<i32, SandboxError> {
        policy.admit(SpawnSite::DaemonLauncher)?;

        let prog_str = program
            .to_str()
            .ok_or_else(|| SandboxError::InvalidParameter("program UTF-8".into()))?;
        let prog_c = CString::new(prog_str)
            .map_err(|_| SandboxError::InvalidParameter("program NUL".into()))?;

        let mut argv_c: Vec<CString> = Vec::with_capacity(1 + args.len());
        argv_c.push(prog_c.clone());
        for a in args {
            argv_c.push(
                CString::new(a.as_str())
                    .map_err(|_| SandboxError::InvalidParameter("arg NUL".into()))?,
            );
        }
        let mut argv_ptrs: Vec<*mut libc::c_char> =
            argv_c.iter().map(|s| s.as_ptr().cast_mut()).collect();
        argv_ptrs.push(std::ptr::null_mut());

        let mut env_c: Vec<CString> = Vec::with_capacity(env_map.len());
        for (k, v) in env_map {
            env_c.push(
                CString::new(format!("{k}={v}"))
                    .map_err(|_| SandboxError::InvalidParameter("env NUL".into()))?,
            );
        }
        let mut env_ptrs: Vec<*mut libc::c_char> =
            env_c.iter().map(|s| s.as_ptr().cast_mut()).collect();
        env_ptrs.push(std::ptr::null_mut());

        let mut dev_null_r = FdGuard(Some(open_dev_null(libc::O_RDONLY)?));
        let mut dev_null_w = FdGuard(Some(open_dev_null(libc::O_WRONLY)?));

        // SAFETY: Same attribute/file-action discipline as `spawn_contractor_tree`.
        let pid = unsafe {
            let mut attr: SpawnAttr = std::ptr::null_mut();
            let mut acts: SpawnActions = std::ptr::null_mut();
            if sa_init(&mut attr) != 0 {
                return Err(SandboxError::SpawnFailed("spawnattr_init".into()));
            }
            if fa_init(&mut acts) != 0 {
                let _ = sa_destroy(&mut attr);
                return Err(SandboxError::SpawnFailed("file_actions_init".into()));
            }
            let res = (|| -> Result<libc::pid_t, SandboxError> {
                let flags = DARWIN_SPAWN_CLOEXEC_DEFAULT | DARWIN_SPAWN_SETPGROUP;
                if sa_setflags(&mut attr, flags) != 0 || sa_setpgroup(&mut attr, 0) != 0 {
                    return Err(SandboxError::SpawnFailed("spawnattr_setpgroup".into()));
                }
                if sa_setdisclaim(&mut attr, 1) != 0 {
                    return Err(SandboxError::SpawnFailed(
                        "responsibility_spawnattrs_setdisclaim".into(),
                    ));
                }
                let rfd = dev_null_r.0.expect("null r");
                let wfd = dev_null_w.0.expect("null w");
                if fa_adddup2(&mut acts, rfd, libc::STDIN_FILENO) != 0
                    || fa_adddup2(&mut acts, wfd, libc::STDOUT_FILENO) != 0
                    || fa_adddup2(&mut acts, wfd, libc::STDERR_FILENO) != 0
                {
                    return Err(SandboxError::SpawnFailed("adddup2".into()));
                }
                let mut pid: libc::pid_t = 0;
                let rc = libc::posix_spawn(
                    &mut pid,
                    prog_c.as_ptr(),
                    (&acts as *const SpawnActions).cast(),
                    (&attr as *const SpawnAttr).cast(),
                    argv_ptrs.as_mut_ptr(),
                    env_ptrs.as_mut_ptr(),
                );
                if rc != 0 {
                    return Err(SandboxError::SpawnFailed(format!(
                        "posix_spawn {}: {}",
                        prog_str,
                        std::io::Error::from_raw_os_error(rc)
                    )));
                }
                Ok(pid)
            })();
            let _ = fa_destroy(&mut acts);
            let _ = sa_destroy(&mut attr);
            res?
        };

        dev_null_r.close_now();
        dev_null_w.close_now();
        Ok(pid)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn spawn_agent_program_tree(
        policy: ProcessPolicy,
        program: &Path,
        args: &[String],
        env_map: &BTreeMap<String, String>,
        cwd: Option<&Path>,
        stdin_mode: StdioMode,
        stdout_mode: StdioMode,
        stderr_mode: StdioMode,
    ) -> Result<SpawnedChild, SandboxError> {
        policy.admit(SpawnSite::OsSandboxProgram)?;

        let prog_str = program
            .to_str()
            .ok_or_else(|| SandboxError::InvalidParameter("program UTF-8".into()))?;
        let prog_c = CString::new(prog_str)
            .map_err(|_| SandboxError::InvalidParameter("program NUL".into()))?;

        let mut argv_c: Vec<CString> = Vec::with_capacity(1 + args.len());
        argv_c.push(prog_c.clone());
        for a in args {
            argv_c.push(
                CString::new(a.as_str())
                    .map_err(|_| SandboxError::InvalidParameter("arg NUL".into()))?,
            );
        }
        let mut argv_ptrs: Vec<*mut libc::c_char> =
            argv_c.iter().map(|s| s.as_ptr().cast_mut()).collect();
        argv_ptrs.push(std::ptr::null_mut());

        let mut env_c: Vec<CString> = Vec::with_capacity(env_map.len());
        for (k, v) in env_map {
            env_c.push(
                CString::new(format!("{k}={v}"))
                    .map_err(|_| SandboxError::InvalidParameter("env NUL".into()))?,
            );
        }
        let mut env_ptrs: Vec<*mut libc::c_char> =
            env_c.iter().map(|s| s.as_ptr().cast_mut()).collect();
        env_ptrs.push(std::ptr::null_mut());

        let cwd_c = match cwd {
            Some(p) => Some(
                CString::new(
                    p.to_str()
                        .ok_or_else(|| SandboxError::InvalidParameter("cwd UTF-8".into()))?,
                )
                .map_err(|_| SandboxError::InvalidParameter("cwd NUL".into()))?,
            ),
            None => None,
        };

        let (child_in, mut parent_in) = match stdin_mode {
            StdioMode::Null => (FdGuard(Some(open_dev_null(libc::O_RDONLY)?)), None),
            StdioMode::Piped => {
                let (r, w) = make_pipe_cloexec()?;
                (FdGuard(Some(r)), Some(FdGuard(Some(w))))
            }
        };
        let (mut parent_out, child_out) = match stdout_mode {
            StdioMode::Null => (None, FdGuard(Some(open_dev_null(libc::O_WRONLY)?))),
            StdioMode::Piped => {
                let (r, w) = make_pipe_cloexec()?;
                (Some(FdGuard(Some(r))), FdGuard(Some(w)))
            }
        };
        let (mut parent_err, child_err) = match stderr_mode {
            StdioMode::Null => (None, FdGuard(Some(open_dev_null(libc::O_WRONLY)?))),
            StdioMode::Piped => {
                let (r, w) = make_pipe_cloexec()?;
                (Some(FdGuard(Some(r))), FdGuard(Some(w)))
            }
        };

        let mut child_in = child_in;
        let mut child_out = child_out;
        let mut child_err = child_err;

        // SAFETY: Darwin posix_spawn attribute and file-action lifecycle with explicit destroy.
        let pid = unsafe {
            let mut attr: SpawnAttr = std::ptr::null_mut();
            let mut acts: SpawnActions = std::ptr::null_mut();
            if sa_init(&mut attr) != 0 {
                return Err(SandboxError::SpawnFailed("spawnattr_init".into()));
            }
            if fa_init(&mut acts) != 0 {
                let _ = sa_destroy(&mut attr);
                return Err(SandboxError::SpawnFailed("file_actions_init".into()));
            }

            let setup_res = (|| -> Result<libc::pid_t, SandboxError> {
                let flags = DARWIN_SPAWN_CLOEXEC_DEFAULT | DARWIN_SPAWN_SETSID;
                if sa_setflags(&mut attr, flags) != 0 {
                    return Err(SandboxError::SpawnFailed("spawnattr_setflags".into()));
                }
                if sa_setdisclaim(&mut attr, 1) != 0 {
                    return Err(SandboxError::SpawnFailed(
                        "responsibility_spawnattrs_setdisclaim".into(),
                    ));
                }
                if fa_adddup2(&mut acts, child_in.0.expect("in"), libc::STDIN_FILENO) != 0
                    || fa_adddup2(&mut acts, child_out.0.expect("out"), libc::STDOUT_FILENO) != 0
                    || fa_adddup2(&mut acts, child_err.0.expect("err"), libc::STDERR_FILENO) != 0
                {
                    return Err(SandboxError::SpawnFailed("file_actions_adddup2".into()));
                }
                if let Some(ref c) = cwd_c {
                    if fa_addchdir_np(&mut acts, c.as_ptr()) != 0 {
                        return Err(SandboxError::SpawnFailed("addchdir_np".into()));
                    }
                }
                let mut pid: libc::pid_t = 0;
                let rc = libc::posix_spawn(
                    &mut pid,
                    prog_c.as_ptr(),
                    (&acts as *const SpawnActions).cast(),
                    (&attr as *const SpawnAttr).cast(),
                    argv_ptrs.as_mut_ptr(),
                    env_ptrs.as_mut_ptr(),
                );
                if rc != 0 {
                    return Err(SandboxError::SpawnFailed(format!(
                        "posix_spawn {}: {}",
                        prog_str,
                        std::io::Error::from_raw_os_error(rc)
                    )));
                }
                Ok(pid)
            })();

            let _ = fa_destroy(&mut acts);
            let _ = sa_destroy(&mut attr);
            setup_res?
        };

        child_in.close_now();
        child_out.close_now();
        child_err.close_now();

        Ok(SpawnedChild {
            pid,
            pipes: SpawnedPipes {
                stdin: parent_in.take().map(FdGuard::into_file),
                stdout: parent_out.take().map(FdGuard::into_file),
                stderr: parent_err.take().map(FdGuard::into_file),
            },
            profile_temp: None,
        })
    }
}

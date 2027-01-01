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
        #[cfg(target_os = "windows")]
        {
            windows::wait_pid_blocking(self.pid as u32)
        }
        #[cfg(not(any(unix, target_os = "windows")))]
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unix or windows required",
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
    #[cfg(target_os = "linux")]
    {
        linux::spawn_sandboxed_linux(
            SpawnSite::Contractor,
            policy,
            profile,
            program,
            args,
            env_map,
            cwd,
            stdin_mode,
            stdout_mode,
            stderr_mode,
        )
    }
    #[cfg(target_os = "windows")]
    {
        windows::spawn_sandboxed_windows(
            SpawnSite::Contractor,
            policy,
            profile,
            program,
            args,
            env_map,
            cwd,
            stdin_mode,
            stdout_mode,
            stderr_mode,
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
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
    #[cfg(target_os = "linux")]
    {
        linux::spawn_sandboxed_linux(
            SpawnSite::OsSandboxProgram,
            policy,
            profile,
            program,
            args,
            env_map,
            cwd,
            stdin_mode,
            stdout_mode,
            stderr_mode,
        )
    }
    #[cfg(target_os = "windows")]
    {
        windows::spawn_sandboxed_windows(
            SpawnSite::OsSandboxProgram,
            policy,
            profile,
            program,
            args,
            env_map,
            cwd,
            stdin_mode,
            stdout_mode,
            stderr_mode,
        )
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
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
    #[cfg(target_os = "windows")]
    if pid > 0 {
        let _ = sig;
        crate::mark::terminate_windows_pid(pid as u32);
    }
    #[cfg(not(any(unix, target_os = "windows")))]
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
    #[cfg(target_os = "windows")]
    {
        windows::try_wait_pid_nonblocking(pid as u32)
    }
    #[cfg(not(any(unix, target_os = "windows")))]
    {
        let _ = pid;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "unix or windows required",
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
    #[cfg(target_os = "linux")]
    {
        linux::spawn_unsandboxed_helper(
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
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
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

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::BTreeMap;
    use std::ffi::CString;
    use std::fs::File;
    use std::os::fd::{FromRawFd, IntoRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};

    use super::{SpawnedChild, SpawnedPipes, StdioMode};
    use crate::fs_checks::validate_root_disjoint_from_homes;
    use crate::mark::ALONG_SANDBOX_MARK_ENV;
    use crate::profile::{GeneratedProfile, SandboxKind};
    use crate::SandboxError;

    // Linux Landlock LSM syscall numbers (`x86_64` and `aarch64` share 444/445/446).
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    const LL_FS_EXECUTE: u64 = 1 << 0;
    const LL_FS_WRITE_FILE: u64 = 1 << 1;
    const LL_FS_READ_FILE: u64 = 1 << 2;
    const LL_FS_READ_DIR: u64 = 1 << 3;
    const LL_FS_REMOVE_DIR: u64 = 1 << 4;
    const LL_FS_REMOVE_FILE: u64 = 1 << 5;
    const LL_FS_MAKE_CHAR: u64 = 1 << 6;
    const LL_FS_MAKE_DIR: u64 = 1 << 7;
    const LL_FS_MAKE_REG: u64 = 1 << 8;
    const LL_FS_MAKE_SOCK: u64 = 1 << 9;
    const LL_FS_MAKE_FIFO: u64 = 1 << 10;
    const LL_FS_MAKE_BLOCK: u64 = 1 << 11;
    const LL_FS_MAKE_SYM: u64 = 1 << 12;
    const LL_FS_REFER: u64 = 1 << 13;
    const LL_FS_TRUNCATE: u64 = 1 << 14;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    fn collect_linux_paths(
        profile: &GeneratedProfile,
    ) -> Result<(Vec<PathBuf>, Vec<PathBuf>), SandboxError> {
        let mut ro: Vec<PathBuf> = [
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/ssl",
            "/etc/pki",
            "/etc/ca-certificates",
            "/etc/alternatives",
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/localtime",
            "/usr/share/zoneinfo",
            "/proc",
            "/dev/null",
            "/dev/zero",
            "/dev/random",
            "/dev/urandom",
            "/dev/fd",
        ]
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect();
        let mut rw: Vec<PathBuf> = ["/dev/null", "/dev/zero"]
            .into_iter()
            .map(PathBuf::from)
            .filter(|p| p.exists())
            .collect();

        match &profile.kind {
            SandboxKind::Job {
                workspace,
                job_home,
                read_only_roots,
                sign_in_files,
                ..
            } => {
                validate_root_disjoint_from_homes(
                    "workspace",
                    workspace,
                    &profile.along_homes,
                    None,
                )?;
                validate_root_disjoint_from_homes(
                    "job_home",
                    job_home,
                    &profile.along_homes,
                    None,
                )?;
                rw.push(workspace.clone());
                rw.push(job_home.clone());
                for r in read_only_roots {
                    validate_root_disjoint_from_homes(
                        "read_only_root",
                        r,
                        &profile.along_homes,
                        None,
                    )?;
                    ro.push(r.clone());
                }
                for sf in sign_in_files {
                    validate_root_disjoint_from_homes(
                        "sign_in_file",
                        sf,
                        &profile.along_homes,
                        None,
                    )?;
                    ro.push(sf.clone());
                }
            }
            SandboxKind::VendorSignIn {
                sign_in_dir,
                work_dir,
                read_only_roots,
                ..
            } => {
                validate_root_disjoint_from_homes(
                    "sign_in_dir",
                    sign_in_dir,
                    &profile.along_homes,
                    None,
                )?;
                validate_root_disjoint_from_homes(
                    "work_dir",
                    work_dir,
                    &profile.along_homes,
                    None,
                )?;
                rw.push(sign_in_dir.clone());
                rw.push(work_dir.clone());
                for r in read_only_roots {
                    validate_root_disjoint_from_homes(
                        "read_only_root",
                        r,
                        &profile.along_homes,
                        None,
                    )?;
                    ro.push(r.clone());
                }
            }
            SandboxKind::BrokerFileWorker {
                job_dir,
                staging_dir,
                input_sources,
            } => {
                rw.push(job_dir.clone());
                rw.push(staging_dir.clone());
                ro.extend(input_sources.iter().cloned());
            }
            SandboxKind::BrokerChannelOnly { scratch_dir }
            | SandboxKind::BrokerProxy { scratch_dir, .. } => {
                rw.push(scratch_dir.clone());
            }
            SandboxKind::AgentProgram {
                workspace,
                output_dir,
                read_only_roots,
                ..
            } => {
                rw.push(workspace.clone());
                if let Some(out) = output_dir {
                    rw.push(out.clone());
                }
                ro.extend(read_only_roots.iter().cloned());
            }
        }
        Ok((ro, rw))
    }

    unsafe fn apply_landlock_if_available(ro_cstrs: &[CString], rw_cstrs: &[CString]) {
        let abi = libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        );
        if abi < 1 {
            return;
        }
        let mut handled = LL_FS_EXECUTE
            | LL_FS_WRITE_FILE
            | LL_FS_READ_FILE
            | LL_FS_READ_DIR
            | LL_FS_REMOVE_DIR
            | LL_FS_REMOVE_FILE
            | LL_FS_MAKE_CHAR
            | LL_FS_MAKE_DIR
            | LL_FS_MAKE_REG
            | LL_FS_MAKE_SOCK
            | LL_FS_MAKE_FIFO
            | LL_FS_MAKE_BLOCK
            | LL_FS_MAKE_SYM;
        if abi >= 2 {
            handled |= LL_FS_REFER;
        }
        if abi >= 3 {
            handled |= LL_FS_TRUNCATE;
        }

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled,
        };
        let ruleset_fd = libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        ) as RawFd;
        if ruleset_fd < 0 {
            return;
        }

        let ro_access = (LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR) & handled;
        let rw_access = handled;

        let add_path = |cpath: &CString, access: u64| {
            let fd = libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
            if fd < 0 {
                return;
            }
            let mut st: libc::stat = std::mem::zeroed();
            let mut eff = access;
            if libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                eff &= LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE;
            }
            if eff != 0 {
                let pb = LandlockPathBeneathAttr {
                    allowed_access: eff,
                    parent_fd: fd,
                };
                let _ = libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &pb as *const LandlockPathBeneathAttr,
                    0u32,
                );
            }
            let _ = libc::close(fd);
        };

        for p in ro_cstrs {
            add_path(p, ro_access);
        }
        for p in rw_cstrs {
            add_path(p, rw_access);
        }
        let _ = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32);
        let _ = libc::close(ruleset_fd);
    }

    fn stdio_for(mode: StdioMode) -> Stdio {
        match mode {
            StdioMode::Null => Stdio::null(),
            StdioMode::Piped => Stdio::piped(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_sandboxed_linux(
        site: SpawnSite,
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
        policy.admit(site)?;
        let (ro_paths, rw_paths) = collect_linux_paths(profile)?;
        let ro_cstrs: Vec<CString> = ro_paths
            .into_iter()
            .filter_map(|p| CString::new(p.as_os_str().as_bytes()).ok())
            .collect();
        let rw_cstrs: Vec<CString> = rw_paths
            .into_iter()
            .filter_map(|p| CString::new(p.as_os_str().as_bytes()).ok())
            .collect();

        let mut clean_env = env_map.clone();
        clean_env.insert(
            ALONG_SANDBOX_MARK_ENV.to_owned(),
            profile.mark.allow_name.clone(),
        );

        let canonical_cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(&canonical_cwd)
            .env_clear()
            .envs(&clean_env)
            .stdin(stdio_for(stdin_mode))
            .stdout(stdio_for(stdout_mode))
            .stderr(stdio_for(stderr_mode));

        unsafe {
            cmd.pre_exec(move || {
                let _ = libc::setsid();
                for fd in 3..512 {
                    let _ = libc::close(fd);
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                apply_landlock_if_available(&ro_cstrs, &rw_cstrs);
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| SandboxError::SpawnFailed(e.to_string()))?;
        let pid = child.id() as i32;
        let pipes = SpawnedPipes {
            stdin: child
                .stdin
                .take()
                .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) }),
            stdout: child
                .stdout
                .take()
                .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) }),
            stderr: child
                .stderr
                .take()
                .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) }),
        };
        std::mem::forget(child);
        Ok(SpawnedChild {
            pid,
            pipes,
            profile_temp: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_unsandboxed_helper(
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
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .envs(env_map)
            .stdin(stdio_for(stdin_mode))
            .stdout(stdio_for(stdout_mode))
            .stderr(stdio_for(stderr_mode));
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| SandboxError::SpawnFailed(e.to_string()))?;
        let pid = child.id() as i32;
        let pipes = SpawnedPipes {
            stdin: child
                .stdin
                .take()
                .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) }),
            stdout: child
                .stdout
                .take()
                .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) }),
            stderr: child
                .stderr
                .take()
                .map(|s| unsafe { File::from_raw_fd(s.into_raw_fd()) }),
        };
        std::mem::forget(child);
        Ok(SpawnedChild {
            pid,
            pipes,
            profile_temp: None,
        })
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::os::windows::io::{FromRawHandle, IntoRawHandle};
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};

    use super::{SpawnedChild, SpawnedPipes, StdioMode};
    use crate::fs_checks::validate_root_disjoint_from_homes;
    use crate::mark::{register_windows_job_object, ALONG_SANDBOX_MARK_ENV};
    use crate::profile::{GeneratedProfile, SandboxKind};
    use crate::SandboxError;

    type Handle = *mut core::ffi::c_void;

    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: u32 = 0x0000_0400;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const INFINITE: u32 = 0xFFFF_FFFF;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    extern "system" {
        fn CreateJobObjectW(attrs: *mut core::ffi::c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            h_job: Handle,
            info_class: i32,
            info: *const core::ffi::c_void,
            info_len: u32,
        ) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
        fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> i32;
        fn WaitForSingleObject(h_handle: Handle, milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: Handle, exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    fn stdio_for(mode: StdioMode) -> Stdio {
        match mode {
            StdioMode::Null => Stdio::null(),
            StdioMode::Piped => Stdio::piped(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_sandboxed_windows(
        site: SpawnSite,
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
        policy.admit(site)?;
        let isolated_home = match &profile.kind {
            SandboxKind::Job {
                workspace,
                job_home,
                ..
            } => {
                validate_root_disjoint_from_homes(
                    "workspace",
                    workspace,
                    &profile.along_homes,
                    None,
                )?;
                validate_root_disjoint_from_homes(
                    "job_home",
                    job_home,
                    &profile.along_homes,
                    None,
                )?;
                job_home.clone()
            }
            SandboxKind::VendorSignIn {
                sign_in_dir,
                work_dir,
                ..
            } => {
                validate_root_disjoint_from_homes(
                    "sign_in_dir",
                    sign_in_dir,
                    &profile.along_homes,
                    None,
                )?;
                validate_root_disjoint_from_homes(
                    "work_dir",
                    work_dir,
                    &profile.along_homes,
                    None,
                )?;
                sign_in_dir.clone()
            }
            SandboxKind::BrokerFileWorker { staging_dir, .. } => staging_dir.clone(),
            SandboxKind::BrokerChannelOnly { scratch_dir }
            | SandboxKind::BrokerProxy { scratch_dir, .. } => scratch_dir.clone(),
            SandboxKind::AgentProgram { workspace, .. } => workspace.clone(),
        };

        let mut clean_env = env_map.clone();
        let home_str = isolated_home.to_string_lossy().into_owned();
        let tmp_str = isolated_home.join("tmp").to_string_lossy().into_owned();
        let _ = std::fs::create_dir_all(&tmp_str);
        clean_env.insert("USERPROFILE".into(), home_str.clone());
        clean_env.insert("HOME".into(), home_str.clone());
        clean_env.insert(
            "APPDATA".into(),
            isolated_home
                .join("AppData\\Roaming")
                .to_string_lossy()
                .into_owned(),
        );
        clean_env.insert(
            "LOCALAPPDATA".into(),
            isolated_home
                .join("AppData\\Local")
                .to_string_lossy()
                .into_owned(),
        );
        clean_env.insert("TEMP".into(), tmp_str.clone());
        clean_env.insert("TMP".into(), tmp_str);
        clean_env.insert(
            ALONG_SANDBOX_MARK_ENV.to_owned(),
            profile.mark.allow_name.clone(),
        );

        let job = unsafe { CreateJobObjectW(core::ptr::null_mut(), core::ptr::null()) };
        if job.is_null() {
            return Err(SandboxError::SpawnFailed(
                "CreateJobObjectW failed".to_owned(),
            ));
        }
        let mut ext = JobObjectExtendedLimitInformation::default();
        ext.basic_limit_information.limit_flags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        let set_ok = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&ext as *const JobObjectExtendedLimitInformation).cast(),
                core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if set_ok == 0 {
            unsafe {
                let _ = CloseHandle(job);
            }
            return Err(SandboxError::SpawnFailed(
                "SetInformationJobObject failed".to_owned(),
            ));
        }

        let mut cmd = Command::new(program);
        cmd.args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(&clean_env)
            .creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW)
            .stdin(stdio_for(stdin_mode))
            .stdout(stdio_for(stdout_mode))
            .stderr(stdio_for(stderr_mode));

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                unsafe {
                    let _ = CloseHandle(job);
                }
                return Err(SandboxError::SpawnFailed(e.to_string()));
            }
        };
        let pid = child.id();
        let h_proc = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if !h_proc.is_null() {
            unsafe {
                let _ = AssignProcessToJobObject(job, h_proc);
                let _ = CloseHandle(h_proc);
            }
        }
        register_windows_job_object(&profile.mark.allow_name, pid, job as usize);

        let pipes = SpawnedPipes {
            stdin: child
                .stdin
                .take()
                .map(|s| unsafe { File::from_raw_handle(s.into_raw_handle()) }),
            stdout: child
                .stdout
                .take()
                .map(|s| unsafe { File::from_raw_handle(s.into_raw_handle()) }),
            stderr: child
                .stderr
                .take()
                .map(|s| unsafe { File::from_raw_handle(s.into_raw_handle()) }),
        };
        std::mem::forget(child);
        Ok(SpawnedChild {
            pid: pid as i32,
            pipes,
            profile_temp: None,
        })
    }

    pub(super) fn wait_pid_blocking(pid: u32) -> std::io::Result<i32> {
        let h = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if h.is_null() {
            return Ok(0);
        }
        unsafe {
            let _ = WaitForSingleObject(h, INFINITE);
            let mut code = 0u32;
            let _ = GetExitCodeProcess(h, &mut code);
            let _ = CloseHandle(h);
            Ok(code as i32)
        }
    }

    pub(super) fn try_wait_pid_nonblocking(pid: u32) -> std::io::Result<Option<i32>> {
        let h = unsafe {
            OpenProcess(
                PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if h.is_null() {
            return Ok(Some(0));
        }
        unsafe {
            let res = WaitForSingleObject(h, 0);
            if res == WAIT_TIMEOUT {
                let _ = CloseHandle(h);
                return Ok(None);
            }
            if res == WAIT_OBJECT_0 {
                let mut code = 0u32;
                let _ = GetExitCodeProcess(h, &mut code);
                let _ = CloseHandle(h);
                return Ok(Some(code as i32));
            }
            let _ = CloseHandle(h);
            Ok(Some(1))
        }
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

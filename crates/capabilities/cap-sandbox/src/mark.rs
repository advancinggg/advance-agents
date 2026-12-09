//! CONTRACT-251 — Four-part sandbox mark enumeration and unique-PID kill (`D10`, `M17`).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Unique Mach-lookup pair stamped onto one sandboxed process tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxMark {
    pub id: String,
    pub allow_name: String,
    pub control_name: String,
}

impl SandboxMark {
    pub fn new_random() -> Self {
        Self::from_id(&Uuid::new_v4().simple().to_string())
    }

    pub fn from_id(id: &str) -> Self {
        let clean: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(64)
            .collect();
        let suffix = if clean.is_empty() {
            Uuid::new_v4().simple().to_string()
        } else {
            clean
        };
        Self {
            allow_name: format!("com.along.contractor.job.{suffix}"),
            control_name: format!("com.along.contractor.ctrl.{suffix}"),
            id: suffix,
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::time::{Duration, Instant};

    use super::SandboxMark;

    const SANDBOX_FILTER_NONE: libc::c_int = 0;
    const SANDBOX_FILTER_GLOBAL_NAME: libc::c_int = 2;
    const SANDBOX_CHECK_NO_REPORT: libc::c_int = 0x4000_0000;
    const PROC_PIDTBSDINFO: libc::c_int = 3;

    extern "C" {
        fn sandbox_check(
            pid: libc::pid_t,
            operation: *const libc::c_char,
            filter_type: libc::c_int,
            ...
        ) -> libc::c_int;
        fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    /// Mirrors `<sys/proc_info.h>` `struct proc_bsdinfo` (136 bytes on macOS arm64/x86_64).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ProcBsdInfo {
        pbi_flags: u32,
        pbi_status: u32,
        pbi_xstatus: u32,
        pbi_pid: u32,
        pbi_ppid: u32,
        pbi_uid: libc::uid_t,
        pbi_gid: libc::gid_t,
        pbi_ruid: libc::uid_t,
        pbi_rgid: libc::gid_t,
        pbi_svuid: libc::uid_t,
        pbi_svgid: libc::gid_t,
        rfu_1: u32,
        pbi_comm: [libc::c_char; 16],
        pbi_name: [libc::c_char; 32],
        pbi_nfiles: u32,
        pbi_pgid: u32,
        pbi_pjobc: u32,
        e_tdev: u32,
        e_tpgid: u32,
        pbi_nice: i32,
        pbi_start_tvsec: u64,
        pbi_start_tvusec: u64,
    }

    fn read_bsd_info(pid: libc::pid_t) -> Option<ProcBsdInfo> {
        if pid <= 0 {
            return None;
        }
        let mut info = std::mem::MaybeUninit::<ProcBsdInfo>::zeroed();
        let expected = std::mem::size_of::<ProcBsdInfo>() as libc::c_int;
        // SAFETY: `info` is sized exactly for `PROC_PIDTBSDINFO` and checked by return size.
        let got = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast::<libc::c_void>(),
                expected,
            )
        };
        if got == expected {
            // SAFETY: kernel filled all `expected` bytes.
            Some(unsafe { info.assume_init() })
        } else {
            None
        }
    }

    fn process_identity(info: &ProcBsdInfo) -> (u64, u64, libc::uid_t) {
        (info.pbi_start_tvsec, info.pbi_start_tvusec, info.pbi_uid)
    }

    /// Four-part test (`D10`, `M17`):
    /// 1. Owned by current UID;
    /// 2. Kernel reports process as sandboxed (`sandbox_check(pid, NULL, 0) == 1`);
    /// 3. Sandbox allows `mark.allow_name`;
    /// 4. Sandbox refuses `mark.control_name` (excludes unsandboxed or allow-all processes).
    fn matches_mark(
        pid: libc::pid_t,
        my_uid: libc::uid_t,
        op: &CString,
        allow_c: &CString,
        ctrl_c: &CString,
    ) -> Option<(u64, u64, libc::uid_t)> {
        let info = read_bsd_info(pid)?;
        if info.pbi_uid != my_uid {
            return None;
        }
        let filter = SANDBOX_FILTER_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT;
        // SAFETY: CStrings are NUL-terminated and live for the duration of each call.
        unsafe {
            let sb = sandbox_check(pid, std::ptr::null(), SANDBOX_FILTER_NONE);
            if sb != 1 {
                return None;
            }
            let m = sandbox_check(pid, op.as_ptr(), filter, allow_c.as_ptr());
            if m != 0 {
                return None;
            }
            let c = sandbox_check(pid, op.as_ptr(), filter, ctrl_c.as_ptr());
            if c == 0 {
                return None;
            }
        }
        Some(process_identity(&info))
    }

    pub fn list_marked(mark: &SandboxMark) -> Vec<libc::pid_t> {
        let Ok(op) = CString::new("mach-lookup") else {
            return Vec::new();
        };
        let (Ok(allow_c), Ok(ctrl_c)) = (
            CString::new(mark.allow_name.as_str()),
            CString::new(mark.control_name.as_str()),
        ) else {
            return Vec::new();
        };
        // SAFETY: `getuid` is always safe; `proc_listallpids` with NULL queries count.
        let my_uid = unsafe { libc::getuid() };
        let est = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
        let cap = (est.max(64) as usize) + 256;
        let mut pids = vec![0 as libc::pid_t; cap];
        let bytes = (cap * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
        // SAFETY: `pids` holds `bytes` writable bytes.
        let count_or_bytes = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if count_or_bytes <= 0 {
            return Vec::new();
        }
        // Note: on Darwin `proc_listallpids` returns the number of PIDs written!
        let n = (count_or_bytes as usize).min(cap);
        let mut out = Vec::new();
        for &pid in &pids[..n] {
            if pid > 0 && matches_mark(pid, my_uid, &op, &allow_c, &ctrl_c).is_some() {
                out.push(pid);
            }
        }
        out
    }

    pub fn kill_marked(mark: &SandboxMark, grace: Duration) -> usize {
        let Ok(op) = CString::new("mach-lookup") else {
            return 0;
        };
        let (Ok(allow_c), Ok(ctrl_c)) = (
            CString::new(mark.allow_name.as_str()),
            CString::new(mark.control_name.as_str()),
        ) else {
            return 0;
        };
        // SAFETY: `getuid` has no preconditions.
        let my_uid = unsafe { libc::getuid() };
        let mut signalled = 0usize;

        let sweep_once = |sig: libc::c_int, signalled: &mut usize| -> usize {
            let est = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
            let cap = (est.max(64) as usize) + 256;
            let mut pids = vec![0 as libc::pid_t; cap];
            let bytes = (cap * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
            let got = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
            if got <= 0 {
                return 0;
            }
            let n = (got as usize).min(cap);
            let mut found = 0usize;
            for &pid in &pids[..n] {
                if pid <= 0 {
                    continue;
                }
                if let Some(id_before) = matches_mark(pid, my_uid, &op, &allow_c, &ctrl_c) {
                    found += 1;
                    // Re-verify process start timestamp right before signaling to guard PID wrap.
                    if let Some(info_after) = read_bsd_info(pid) {
                        if process_identity(&info_after) == id_before {
                            unsafe {
                                let _ = libc::kill(pid, sig);
                            }
                            *signalled += 1;
                        }
                    }
                }
            }
            found
        };

        if sweep_once(libc::SIGTERM, &mut signalled) == 0 {
            return 0;
        }
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if list_marked(mark).is_empty() {
                return signalled;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // Force-kill survivors until the kernel names none (bounded to 15 passes).
        for _ in 0..15 {
            if sweep_once(libc::SIGKILL, &mut signalled) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        signalled
    }
}

/// Return all currently live PIDs carrying `mark` (`CONTRACT-251`).
pub fn list_marked_pids(mark: &SandboxMark) -> Vec<i32> {
    #[cfg(target_os = "macos")]
    {
        imp::list_marked(mark)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = mark;
        Vec::new()
    }
}

/// Count currently live processes carrying `mark`.
pub fn count_marked_processes(mark: &SandboxMark) -> usize {
    list_marked_pids(mark).len()
}

/// Terminate every process carrying `mark` (`SIGTERM`, `grace`, then repeated `SIGKILL`).
pub fn kill_marked_tree(mark: &SandboxMark, grace: std::time::Duration) -> usize {
    #[cfg(target_os = "macos")]
    {
        imp::kill_marked(mark, grace)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (mark, grace);
        0
    }
}

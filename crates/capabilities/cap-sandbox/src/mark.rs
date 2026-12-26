//! CONTRACT-251 — Four-part sandbox mark enumeration and unique-PID kill (`D10`, `M17`).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Environment mark injected into Linux and Windows sandboxed process trees (`CONTRACT-251`).
pub const ALONG_SANDBOX_MARK_ENV: &str = "ALONG_SANDBOX_MARK";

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
    #[cfg(target_os = "linux")]
    {
        linux_imp::list_marked(mark)
    }
    #[cfg(target_os = "windows")]
    {
        windows_imp::list_marked(mark)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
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
    #[cfg(target_os = "linux")]
    {
        linux_imp::kill_marked(mark, grace)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = grace;
        windows_imp::kill_marked(mark)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (mark, grace);
        0
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn register_windows_job_object(allow_name: &str, pid: u32, job_handle: usize) {
    windows_imp::register_job(allow_name, pid, job_handle);
}

#[cfg(target_os = "windows")]
pub(crate) fn terminate_windows_pid(pid: u32) {
    windows_imp::terminate_by_pid(pid);
}

#[cfg(target_os = "linux")]
mod linux_imp {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::time::{Duration, Instant};

    use super::{SandboxMark, ALONG_SANDBOX_MARK_ENV};

    pub(super) fn list_marked(mark: &SandboxMark) -> Vec<i32> {
        let needle = format!("{ALONG_SANDBOX_MARK_ENV}={}", mark.allow_name);
        let needle_bytes = needle.as_bytes();
        let my_pid = unsafe { libc::getpid() };
        let my_uid = unsafe { libc::geteuid() };
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            let Ok(pid) = s.parse::<i32>() else { continue };
            if pid <= 1 || pid == my_pid {
                continue;
            }
            let proc_dir = entry.path();
            let Ok(meta) = fs::metadata(&proc_dir) else {
                continue;
            };
            if meta.uid() != my_uid {
                continue;
            }
            let Ok(env_bytes) = fs::read(proc_dir.join("environ")) else {
                continue;
            };
            if env_bytes.split(|b| *b == 0).any(|kv| kv == needle_bytes) {
                out.push(pid);
            }
        }
        out.sort_unstable();
        out
    }

    pub(super) fn kill_marked(mark: &SandboxMark, grace: Duration) -> usize {
        let mut signalled = 0usize;
        let sweep_once = |sig: libc::c_int, count: &mut usize| -> usize {
            let pids = list_marked(mark);
            for pid in &pids {
                unsafe {
                    let _ = libc::kill(-*pid, sig);
                    if libc::kill(*pid, sig) == 0 {
                        *count += 1;
                    }
                }
            }
            pids.len()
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
        for _ in 0..15 {
            if sweep_once(libc::SIGKILL, &mut signalled) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        signalled
    }
}

#[cfg(target_os = "windows")]
mod windows_imp {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, OnceLock};

    use super::SandboxMark;

    type Handle = *mut core::ffi::c_void;

    #[repr(C)]
    struct JobObjectBasicProcessIdList {
        number_of_assigned_processes: u32,
        number_of_process_ids_in_list: u32,
        process_id_list: [usize; 64],
    }

    const JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS: i32 = 3;

    extern "system" {
        fn QueryInformationJobObject(
            h_job: Handle,
            info_class: i32,
            info: *mut core::ffi::c_void,
            info_len: u32,
            return_len: *mut u32,
        ) -> i32;
        fn TerminateJobObject(h_job: Handle, exit_code: u32) -> i32;
        fn CloseHandle(h_obj: Handle) -> i32;
    }

    struct WinJobRegistry {
        by_mark: BTreeMap<String, usize>,
        by_pid: BTreeMap<u32, String>,
    }

    fn registry() -> &'static Mutex<WinJobRegistry> {
        static REG: OnceLock<Mutex<WinJobRegistry>> = OnceLock::new();
        REG.get_or_init(|| {
            Mutex::new(WinJobRegistry {
                by_mark: BTreeMap::new(),
                by_pid: BTreeMap::new(),
            })
        })
    }

    pub(super) fn register_job(allow_name: &str, pid: u32, job_handle: usize) {
        let mut g = registry().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = g.by_mark.insert(allow_name.to_owned(), job_handle) {
            if prev != 0 && prev != job_handle {
                unsafe {
                    let _ = CloseHandle(prev as Handle);
                }
            }
        }
        g.by_pid.insert(pid, allow_name.to_owned());
    }

    pub(super) fn list_marked(mark: &SandboxMark) -> Vec<i32> {
        let handle_val = {
            let g = registry().lock().unwrap_or_else(|e| e.into_inner());
            g.by_mark.get(&mark.allow_name).copied().unwrap_or(0)
        };
        if handle_val == 0 {
            return Vec::new();
        }
        let mut list = JobObjectBasicProcessIdList {
            number_of_assigned_processes: 0,
            number_of_process_ids_in_list: 0,
            process_id_list: [0; 64],
        };
        let mut ret_len = 0u32;
        let ok = unsafe {
            QueryInformationJobObject(
                handle_val as Handle,
                JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS,
                (&mut list as *mut JobObjectBasicProcessIdList).cast(),
                core::mem::size_of::<JobObjectBasicProcessIdList>() as u32,
                &mut ret_len,
            )
        };
        if ok == 0 {
            return Vec::new();
        }
        let count = (list.number_of_process_ids_in_list as usize).min(64);
        let mut out: Vec<i32> = list.process_id_list[..count]
            .iter()
            .filter_map(|p| (*p > 0).then_some(*p as i32))
            .collect();
        out.sort_unstable();
        if out.is_empty() {
            let mut g = registry().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h) = g.by_mark.remove(&mark.allow_name) {
                unsafe {
                    let _ = CloseHandle(h as Handle);
                }
            }
            g.by_pid.retain(|_, v| v != &mark.allow_name);
        }
        out
    }

    pub(super) fn kill_marked(mark: &SandboxMark) -> usize {
        let pids = list_marked(mark);
        let handle_val = {
            let mut g = registry().lock().unwrap_or_else(|e| e.into_inner());
            g.by_pid.retain(|_, v| v != &mark.allow_name);
            g.by_mark.remove(&mark.allow_name).unwrap_or(0)
        };
        if handle_val == 0 {
            return 0;
        }
        unsafe {
            let _ = TerminateJobObject(handle_val as Handle, 137);
            let _ = CloseHandle(handle_val as Handle);
        }
        pids.len().max(1)
    }

    pub(super) fn terminate_by_pid(pid: u32) {
        let mark_opt = {
            let g = registry().lock().unwrap_or_else(|e| e.into_inner());
            g.by_pid.get(&pid).cloned()
        };
        if let Some(allow_name) = mark_opt {
            let suffix = allow_name
                .strip_prefix("com.along.contractor.job.")
                .unwrap_or(&allow_name);
            let _ = kill_marked(&SandboxMark::from_id(suffix));
        }
    }
}

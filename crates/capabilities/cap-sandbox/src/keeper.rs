//! CONTRACT-251 — Job `keeper` watchdog subprocess (`D10`).
//!
//! Runs outside the job's Seatbelt wall with TCC responsibility disclaimed, holding a stdin pipe
//! from the daemon and a hard wall-clock deadline. When the daemon dies (stdin EOF) or the deadline
//! expires, `keeper` invokes `sandbox_check` + `proc_listallpids` via `ctypes` to kill every
//! process carrying the job's 4-part sandbox mark.

#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
use std::fs::File;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::time::Duration;

use advance_shared_types::process_policy::ProcessPolicy;

use crate::mark::SandboxMark;
#[cfg(target_os = "macos")]
use crate::spawn::{spawn_unsandboxed_contractor_helper, StdioMode};
use crate::SandboxError;

pub struct KeeperHandle {
    pub pid: i32,
    /// Dropping or closing `lifeline` signals EOF to the keeper, triggering an immediate sweep.
    lifeline: Option<File>,
}

impl KeeperHandle {
    /// Disarm and terminate the keeper cleanly after the daemon itself has finished cleaning up the
    /// job's process tree.
    pub fn stop(mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = libc::kill(self.pid, libc::SIGTERM);
        }
        self.lifeline.take();
        #[cfg(unix)]
        unsafe {
            let mut st: libc::c_int = 0;
            let _ = libc::waitpid(self.pid, &mut st, 0);
        }
    }
}

impl Drop for KeeperHandle {
    fn drop(&mut self) {
        // Closing `lifeline` wakes the keeper to sweep any remaining marked job processes.
        self.lifeline.take();
    }
}

#[cfg(target_os = "macos")]
const KEEPER_PY: &str = r#"
import ctypes, ctypes.util, os, platform, select, signal, sys, time

allow_name = sys.argv[1].encode("utf-8")
ctrl_name = sys.argv[2].encode("utf-8")
deadline_secs = float(sys.argv[3])

libc = ctypes.CDLL(ctypes.util.find_library("System") or "/usr/lib/libSystem.B.dylib")
IS_ARM64 = platform.machine() == "arm64"
if IS_ARM64:
    # Apple arm64 Darwin ABI places variadic (`...`) arguments starting at [sp, #0] after x0..x7.
    libc.sandbox_check.argtypes = [
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
        ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
        ctypes.c_char_p,
    ]
else:
    libc.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p]
libc.sandbox_check.restype = ctypes.c_int
libc.proc_listallpids.argtypes = [ctypes.c_void_p, ctypes.c_int]
libc.proc_listallpids.restype = ctypes.c_int
libc.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
libc.proc_pidinfo.restype = ctypes.c_int

def sb_check(pid, op, flt, name=None):
    if IS_ARM64:
        return libc.sandbox_check(pid, op, flt, 0, 0, 0, 0, 0, name)
    return libc.sandbox_check(pid, op, flt, name)

SANDBOX_FILTER_GLOBAL_NAME = 2
SANDBOX_CHECK_NO_REPORT = 0x40000000
PROC_PIDTBSDINFO = 3

class ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]

def sweep(sig):
    my_uid = os.getuid()
    est = libc.proc_listallpids(None, 0)
    cap = max(est, 64) + 256
    arr = (ctypes.c_int32 * cap)()
    got = libc.proc_listallpids(ctypes.byref(arr), ctypes.sizeof(arr))
    if got <= 0:
        return 0
    found = 0
    for i in range(min(got, cap)):
        pid = arr[i]
        if pid <= 0:
            continue
        bi = ProcBsdInfo()
        if libc.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bi), ctypes.sizeof(bi)) != ctypes.sizeof(bi):
            continue
        if bi.pbi_uid != my_uid:
            continue
        if sb_check(pid, None, 0) != 1:
            continue
        flt = SANDBOX_FILTER_GLOBAL_NAME | SANDBOX_CHECK_NO_REPORT
        if sb_check(pid, b"mach-lookup", flt, allow_name) != 0:
            continue
        if sb_check(pid, b"mach-lookup", flt, ctrl_name) == 0:
            continue
        found += 1
        bi2 = ProcBsdInfo()
        if libc.proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, ctypes.byref(bi2), ctypes.sizeof(bi2)) == ctypes.sizeof(bi2):
            if bi2.pbi_start_tvsec == bi.pbi_start_tvsec and bi2.pbi_start_tvusec == bi.pbi_start_tvusec:
                try:
                    os.kill(pid, sig)
                except OSError:
                    pass
    return found

end = time.monotonic() + deadline_secs
while True:
    rem = end - time.monotonic()
    if rem <= 0:
        break
    r, _, _ = select.select([0], [], [], min(rem, 1.0))
    if r:
        data = os.read(0, 64)
        if not data:
            break

if sweep(signal.SIGTERM) > 0:
    time.sleep(0.1)
    for _ in range(10):
        if sweep(signal.SIGKILL) == 0:
            break
        time.sleep(0.02)
sys.exit(0)
"#;

/// Start a dedicated out-of-wall `keeper` watchdog for `mark` with wall-clock `deadline`.
pub fn spawn_keeper(
    policy: ProcessPolicy,
    mark: &SandboxMark,
    deadline: Duration,
) -> Result<KeeperHandle, SandboxError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (policy, mark, deadline);
        Err(SandboxError::UnsupportedPlatform)
    }
    #[cfg(target_os = "macos")]
    {
        let python = [
            "/Library/Developer/CommandLineTools/usr/bin/python3",
            "/opt/homebrew/bin/python3",
            "/usr/bin/python3",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("/usr/bin/python3"));
        let mut env_map = BTreeMap::new();
        env_map.insert("PATH".into(), "/usr/bin:/bin:/opt/homebrew/bin".into());
        let args = vec![
            "-I".to_owned(),
            "-c".to_owned(),
            KEEPER_PY.to_owned(),
            mark.allow_name.clone(),
            mark.control_name.clone(),
            format!("{:.3}", deadline.as_secs_f64().max(0.1)),
        ];
        let mut child = spawn_unsandboxed_contractor_helper(
            policy,
            &python,
            &args,
            &env_map,
            None,
            StdioMode::Piped,
            StdioMode::Null,
            StdioMode::Null,
        )?;
        Ok(KeeperHandle {
            pid: child.pid,
            lifeline: child.pipes.stdin.take(),
        })
    }
}

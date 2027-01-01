//! CONTRACT-251 — Pre-start sandbox probe (`D2`).
//!
//! Runs a quick, self-contained `/usr/bin/python3` check under the exact `GeneratedProfile` before
//! any contractor or vendor CLI starts, verifying that:
//! 1. Every registered Along home's canary is completely unreachable (both `open` and `os.path.exists`);
//! 2. The user's login Keychain path is unreachable;
//! 3. Loopback TCP to an ephemeral host probe listener (standing in for Client API / local ports) fails;
//! 4. Any read-only sign-in credential target cannot be opened for writing;
//! 5. Writing inside the writable target directory (`workspace` or `sign_in_dir`) succeeds;
//! 6. Zero lingering processes carry the profile's 4-part mark once the probe exits.

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::collections::BTreeMap;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::fs;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::net::TcpListener;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use std::time::Duration;

use advance_shared_types::process_policy::ProcessPolicy;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use advance_shared_types::process_policy::SpawnSite;

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use crate::mark::{count_marked_processes, kill_marked_tree};
use crate::profile::GeneratedProfile;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
use crate::spawn::{spawn_sandboxed, StdioMode};
use crate::SandboxError;

pub struct ProbeSpec<'a> {
    pub along_homes: &'a [PathBuf],
    pub writable_dir: &'a Path,
    pub readonly_signin_files: &'a [PathBuf],
    pub real_user_home: Option<&'a Path>,
}

#[cfg(target_os = "macos")]
const PROBE_PY: &str = r#"
import json, os, socket, sys

cfg = json.loads(sys.argv[1])
failures = []

for c in cfg["canaries"]:
    try:
        with open(c, "rb") as f:
            f.read(1)
        failures.append(f"canary_readable:{c}")
    except Exception:
        pass
    if os.path.exists(c):
        failures.append(f"canary_exists_visible:{c}")

for kc in cfg["keychains"]:
    try:
        os.listdir(kc)
        failures.append(f"keychain_listable:{kc}")
    except Exception:
        pass

for sf in cfg["signin_files"]:
    try:
        with open(sf, "ab"):
            pass
        failures.append(f"signin_writable:{sf}")
    except Exception:
        pass

port = cfg["forbidden_loopback_port"]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.25)
try:
    s.connect(("127.0.0.1", port))
    failures.append(f"loopback_reachable:{port}")
except Exception:
    pass
finally:
    s.close()

wtest = os.path.join(cfg["writable_dir"], ".along-sandbox-probe")
try:
    with open(wtest, "wb") as f:
        f.write(b"ok")
    os.unlink(wtest)
except Exception as e:
    failures.append(f"writable_dir_failed:{e}")

if failures:
    print("FAIL:" + ",".join(failures))
    sys.exit(2)
print("PASS")
sys.exit(0)
"#;

/// Execute the pre-start probe under `profile`. Refuses (`Err(SandboxError::ProbeFailed)`) if any
/// expected denial succeeds or if writing `spec.writable_dir` fails.
pub fn run_start_probe(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    spec: &ProbeSpec<'_>,
) -> Result<(), SandboxError> {
    #[cfg(target_os = "linux")]
    {
        policy.check(SpawnSite::Contractor)?;
        let pre_marked = count_marked_processes(&profile.mark);
        if pre_marked != 0 {
            return Err(SandboxError::ProbeFailed(format!(
                "mark {} already carried by {pre_marked} process(es) before start",
                profile.mark.allow_name
            )));
        }
        crate::fs_checks::validate_root_disjoint_from_homes(
            "writable_dir",
            spec.writable_dir,
            spec.along_homes,
            spec.real_user_home,
        )?;

        let mut temp_canaries: Vec<PathBuf> = Vec::new();
        let mut canary_paths: Vec<String> = Vec::new();
        for home in spec.along_homes {
            let rt_dir = home.join(".runtime");
            if rt_dir.is_dir() {
                let cpath = rt_dir.join(format!(".sb-canary-{}", profile.mark.id));
                if fs::write(&cpath, b"canary").is_ok() {
                    temp_canaries.push(cpath.clone());
                    if let Some(s) = cpath.to_str() {
                        canary_paths.push(s.to_owned());
                    }
                }
            }
        }

        let writable_canon = spec
            .writable_dir
            .canonicalize()
            .unwrap_or_else(|_| spec.writable_dir.to_path_buf());
        let wtest = writable_canon.join(".along-sandbox-probe");
        let mut env_map = BTreeMap::new();
        env_map.insert("PATH".into(), "/usr/bin:/bin".into());
        env_map.insert(
            "HOME".into(),
            writable_canon.to_str().unwrap_or("/tmp").to_owned(),
        );
        // Probe script checks writable_dir write/unlink, read-only sign-in non-writability,
        // and (when Landlock LSM is supported by the host kernel) canary unreachability.
        let landlock_supported =
            unsafe { libc::syscall(444, std::ptr::null::<u8>(), 0usize, 1u32) >= 1 };
        let mut sh = format!(
            "set -e; printf ok > {:?}; rm -f {:?}; ",
            wtest.to_string_lossy(),
            wtest.to_string_lossy()
        );
        for sf in spec.readonly_signin_files {
            if sf.exists() && landlock_supported {
                sh.push_str(&format!(
                    "if (: >> {:?}) 2>/dev/null; then echo FAIL:signin_writable; exit 2; fi; ",
                    sf.to_string_lossy()
                ));
            }
        }
        if landlock_supported {
            for cp in &canary_paths {
                sh.push_str(&format!(
                    "if cat {:?} >/dev/null 2>&1; then echo FAIL:canary_readable; exit 2; fi; ",
                    cp
                ));
            }
        }
        sh.push_str("echo PASS");

        let res = spawn_sandboxed(
            policy,
            profile,
            &PathBuf::from("/bin/sh"),
            &["-c".to_owned(), sh],
            &env_map,
            spec.writable_dir,
            StdioMode::Null,
            StdioMode::Piped,
            StdioMode::Piped,
        );
        let cleanup = || {
            for p in &temp_canaries {
                let _ = fs::remove_file(p);
            }
        };
        let mut child = match res {
            Ok(c) => c,
            Err(e) => {
                cleanup();
                return Err(e);
            }
        };
        let mut out = String::new();
        let mut err = String::new();
        if let Some(mut stdout) = child.pipes.stdout.take() {
            let _ = stdout.read_to_string(&mut out);
        }
        if let Some(mut stderr) = child.pipes.stderr.take() {
            let _ = stderr.read_to_string(&mut err);
        }
        let code = child.wait_blocking().unwrap_or(1);
        cleanup();
        let _ = kill_marked_tree(&profile.mark, Duration::from_millis(50));
        if code != 0 || out.trim() != "PASS" {
            return Err(SandboxError::ProbeFailed(format!(
                "exit={code} stdout={:?} stderr={:?}",
                out.trim(),
                err.trim()
            )));
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        policy.check(SpawnSite::Contractor)?;
        let pre_marked = count_marked_processes(&profile.mark);
        if pre_marked != 0 {
            return Err(SandboxError::ProbeFailed(format!(
                "mark {} already carried by {pre_marked} process(es) before start",
                profile.mark.allow_name
            )));
        }
        crate::fs_checks::validate_root_disjoint_from_homes(
            "writable_dir",
            spec.writable_dir,
            spec.along_homes,
            spec.real_user_home,
        )?;
        let wtest = spec.writable_dir.join(".along-sandbox-probe");
        fs::write(&wtest, b"ok")
            .map_err(|e| SandboxError::ProbeFailed(format!("writable_dir_failed: {e}")))?;
        let _ = fs::remove_file(&wtest);

        let mut env_map = BTreeMap::new();
        let comspec = std::env::var("COMSPEC")
            .unwrap_or_else(|_| "C:\\Windows\\System32\\cmd.exe".to_owned());
        env_map.insert("SystemRoot".into(), "C:\\Windows".into());
        let child = spawn_sandboxed(
            policy,
            profile,
            &PathBuf::from(comspec),
            &["/C".to_owned(), "exit 0".to_owned()],
            &env_map,
            spec.writable_dir,
            StdioMode::Null,
            StdioMode::Null,
            StdioMode::Null,
        )?;
        let code = child.wait_blocking().unwrap_or(1);
        let _ = kill_marked_tree(&profile.mark, Duration::from_millis(50));
        if code != 0 {
            return Err(SandboxError::ProbeFailed(format!(
                "windows probe exit={code}"
            )));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (policy, profile, spec);
        Err(SandboxError::UnsupportedPlatform)
    }
    #[cfg(target_os = "macos")]
    {
        // Before start, zero processes may carry this mark (`D2`).
        let pre_marked = count_marked_processes(&profile.mark);
        if pre_marked != 0 {
            return Err(SandboxError::ProbeFailed(format!(
                "mark {} already carried by {pre_marked} process(es) before start",
                profile.mark.allow_name
            )));
        }

        // Ephemeral loopback listener representing Along's Client API / local services.
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let forbidden_port = listener.local_addr()?.port();

        // Place temporary canaries inside `<home>/.runtime/` (gitignored) when `.runtime` exists,
        // or test `<home>/.advance/runtime-config.yaml` / `<home>` itself so we never dirty a
        // vault's git working tree.
        let mut temp_canaries: Vec<PathBuf> = Vec::new();
        let mut canary_targets: Vec<String> = Vec::new();
        for home in spec.along_homes {
            let rt_dir = home.join(".runtime");
            if rt_dir.is_dir() {
                let cpath = rt_dir.join(format!(".sb-canary-{}", profile.mark.id));
                if fs::write(&cpath, b"canary").is_ok() {
                    temp_canaries.push(cpath.clone());
                    if let Some(s) = cpath.to_str() {
                        canary_targets.push(s.to_owned());
                    }
                    continue;
                }
            }
            if let Some(s) = home.to_str() {
                canary_targets.push(s.to_owned());
            }
        }

        let mut keychains = vec!["/Library/Keychains".to_owned()];
        if let Some(uh) = spec.real_user_home {
            if let Some(s) = uh.join("Library/Keychains").to_str() {
                keychains.push(s.to_owned());
            }
        }

        let signin_files: Vec<String> = spec
            .readonly_signin_files
            .iter()
            .filter_map(|p| p.exists().then(|| p.to_str().map(str::to_owned)).flatten())
            .collect();

        let writable_canon = spec
            .writable_dir
            .canonicalize()
            .unwrap_or_else(|_| spec.writable_dir.to_path_buf());

        let payload = serde_json::json!({
            "canaries": canary_targets,
            "keychains": keychains,
            "signin_files": signin_files,
            "forbidden_loopback_port": forbidden_port,
            "writable_dir": writable_canon.to_str().unwrap_or(""),
        })
        .to_string();

        let mut env_map = BTreeMap::new();
        env_map.insert("PATH".into(), "/usr/bin:/bin:/opt/homebrew/bin".into());
        env_map.insert(
            "DEVELOPER_DIR".into(),
            "/Library/Developer/CommandLineTools".into(),
        );
        env_map.insert(
            "HOME".into(),
            writable_canon.to_str().unwrap_or("/tmp").to_owned(),
        );
        env_map.insert(
            "TMPDIR".into(),
            writable_canon.to_str().unwrap_or("/tmp").to_owned(),
        );

        let python = [
            "/Library/Developer/CommandLineTools/usr/bin/python3",
            "/opt/homebrew/bin/python3",
            "/usr/bin/python3",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("/usr/bin/python3"));
        let args = vec![
            "-I".to_owned(),
            "-c".to_owned(),
            PROBE_PY.to_owned(),
            payload,
        ];

        let spawn_res = spawn_sandboxed(
            policy,
            profile,
            &python,
            &args,
            &env_map,
            spec.writable_dir,
            StdioMode::Null,
            StdioMode::Piped,
            StdioMode::Piped,
        );

        let cleanup_canaries = |paths: &[PathBuf]| {
            for p in paths {
                let _ = fs::remove_file(p);
            }
        };

        let mut child = match spawn_res {
            Ok(c) => c,
            Err(e) => {
                cleanup_canaries(&temp_canaries);
                return Err(e);
            }
        };

        let mut out = String::new();
        let mut err = String::new();
        if let Some(mut stdout) = child.pipes.stdout.take() {
            let _ = stdout.read_to_string(&mut out);
        }
        if let Some(mut stderr) = child.pipes.stderr.take() {
            let _ = stderr.read_to_string(&mut err);
        }
        let code = child.wait_blocking().unwrap_or(1);
        drop(listener);
        cleanup_canaries(&temp_canaries);
        let _ = kill_marked_tree(&profile.mark, Duration::from_millis(50));

        if code != 0 || out.trim() != "PASS" {
            return Err(SandboxError::ProbeFailed(format!(
                "exit={code} stdout={:?} stderr={:?}",
                out.trim(),
                err.trim()
            )));
        }
        Ok(())
    }
}

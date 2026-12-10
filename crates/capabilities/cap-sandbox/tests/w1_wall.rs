//! MODULE-028-AC-01 / AC-02 / AC-08 (`T01`, `T02`, `T08` W1/W5/W7 kernel sandbox wall suite).

#[cfg(target_os = "macos")]
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::net::TcpListener;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};
#[cfg(target_os = "macos")]
use cap_sandbox::{
    count_marked_processes, generate_profile, kill_marked_tree, run_start_probe, spawn_keeper,
    spawn_sandboxed, ProbeSpec, SandboxError, SandboxKind, SandboxMark, SandboxNetworkRule,
    StdioMode,
};
use cap_sandbox::{
    is_fake_ip_v4, scan_homes_for_multi_hardlinks, validate_root_disjoint_from_homes,
};

#[test]
fn fake_ip_range_detection_is_exact() {
    use std::net::Ipv4Addr;
    assert!(is_fake_ip_v4(Ipv4Addr::new(198, 18, 0, 1)));
    assert!(is_fake_ip_v4(Ipv4Addr::new(198, 19, 255, 254)));
    assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 17, 255, 255)));
    assert!(!is_fake_ip_v4(Ipv4Addr::new(198, 20, 0, 0)));
}

#[test]
fn root_disjointness_and_hardlink_checks_enforced() {
    let base = tempfile::tempdir().expect("tempdir");
    let home = base.path().join("my-vault");
    fs::create_dir_all(home.join(".advance")).expect("mkdir .advance");
    fs::create_dir_all(home.join(".runtime")).expect("mkdir .runtime");
    fs::write(home.join("secret-note.md"), b"top secret vault note").expect("write note");

    let safe_root = base.path().join("contractor-root");
    fs::create_dir_all(&safe_root).expect("mkdir safe_root");

    // Safe root passes:
    validate_root_disjoint_from_homes(
        "contractor_root",
        &safe_root,
        std::slice::from_ref(&home),
        None,
    )
    .expect("disjoint root accepted");

    // Root inside home, equal to home, or parent containing home all fail:
    let sub = home.join("subdir");
    fs::create_dir_all(&sub).expect("mkdir sub");
    assert!(
        validate_root_disjoint_from_homes("inside", &sub, std::slice::from_ref(&home), None)
            .is_err()
    );
    assert!(
        validate_root_disjoint_from_homes("equal", &home, std::slice::from_ref(&home), None)
            .is_err()
    );
    assert!(validate_root_disjoint_from_homes(
        "ancestor",
        base.path(),
        std::slice::from_ref(&home),
        None
    )
    .is_err());

    // Fake real-user home and ~/.ssh forbidden:
    let fake_user_home = base.path().join("user-home");
    fs::create_dir_all(fake_user_home.join(".ssh")).expect("mkdir .ssh");
    assert!(validate_root_disjoint_from_homes(
        "user_home",
        &fake_user_home,
        std::slice::from_ref(&home),
        Some(&fake_user_home)
    )
    .is_err());
    assert!(validate_root_disjoint_from_homes(
        "ssh_dir",
        &fake_user_home.join(".ssh"),
        std::slice::from_ref(&home),
        Some(&fake_user_home)
    )
    .is_err());

    // Clean home has zero multi-hardlinks:
    scan_homes_for_multi_hardlinks(std::slice::from_ref(&home)).expect("no hardlinks");

    // Create a second hard link outside the home pointing to `secret-note.md` (`M1`):
    let leak_link = safe_root.join("linked-note.md");
    fs::hard_link(home.join("secret-note.md"), &leak_link).expect("hard_link");
    assert!(
        scan_homes_for_multi_hardlinks(std::slice::from_ref(&home)).is_err(),
        "nlink > 1 in Along home must stop job launch"
    );
    fs::remove_file(&leak_link).expect("unlink");
    scan_homes_for_multi_hardlinks(std::slice::from_ref(&home)).expect("clean again");
}

#[cfg(target_os = "macos")]
#[test]
fn w1_wall_blocks_vault_keychain_loopback_env_and_protects_signin_symlink() {
    let base = tempfile::tempdir().expect("tempdir");
    let vault = base.path().join("along-vault");
    fs::create_dir_all(vault.join(".advance")).expect("mkdir .advance");
    fs::create_dir_all(vault.join(".runtime")).expect("mkdir .runtime");
    let secret_file = vault.join("notes.md");
    fs::write(&secret_file, b"ULTRA_SECRET_VAULT_CONTENT").expect("write vault secret");

    let croot = base.path().join("contractors");
    let signin_dir = croot.join("sign-ins/claude");
    let signin_cred = signin_dir.join(".credentials.json");
    let signin_private = signin_dir.join("provider-history.json");
    fs::create_dir_all(&signin_dir).expect("mkdir signin");
    fs::write(&signin_cred, b"{\"token\":\"kept-vendor-token\"}").expect("write cred");
    fs::write(&signin_private, b"{\"private\":\"unlinked\"}").expect("write unlinked");

    let toolchain = base.path().join("toolchain");
    fs::create_dir_all(&toolchain).expect("mkdir toolchain");
    fs::write(toolchain.join("tool.txt"), b"public-toolchain").expect("write tool");
    fs::write(toolchain.join("credentials.toml"), b"cargo-registry-secret").expect("write cred");
    fs::write(
        toolchain.join(".npmrc"),
        b"//registry.npmjs.org/:_authToken=secret",
    )
    .expect("npmrc");

    let workspace = croot.join("jobs/j1/workspace");
    let job_home = croot.join("jobs/j1/home");
    fs::create_dir_all(&workspace).expect("mkdir workspace");
    fs::create_dir_all(&job_home).expect("mkdir job_home");

    // Symlink only `.credentials.json` into job_home (`D6`, `M16`):
    let job_cred_link = job_home.join(".credentials.json");
    std::os::unix::fs::symlink(&signin_cred, &job_cred_link).expect("symlink cred");

    // Host loopback listener standing in for Client API:
    let api_listener = TcpListener::bind("127.0.0.1:0").expect("bind api");
    let api_port = api_listener.local_addr().expect("addr").port();

    // Job's own permitted port block:
    let probe_free = TcpListener::bind("127.0.0.1:0").expect("bind free");
    let job_port = probe_free.local_addr().expect("addr").port();
    drop(probe_free);

    let mark = SandboxMark::new_random();
    let kind = SandboxKind::Job {
        workspace: workspace.clone(),
        job_home: job_home.clone(),
        read_only_roots: vec![toolchain.clone()],
        sign_in_files: vec![signin_cred.clone()],
        network: SandboxNetworkRule::Direct,
        job_ports: Some(job_port..=job_port),
        isolated_keychain: false,
    };
    let profile =
        generate_profile(&kind, std::slice::from_ref(&vault), mark).expect("generate profile");

    // Pre-start probe (`run_start_probe`) must pass!
    run_start_probe(
        ProcessPolicy::Allow,
        &profile,
        &ProbeSpec {
            along_homes: std::slice::from_ref(&vault),
            writable_dir: &workspace,
            readonly_signin_files: std::slice::from_ref(&signin_cred),
            real_user_home: std::env::var_os("HOME")
                .as_deref()
                .map(std::path::Path::new),
        },
    )
    .expect("pre-start probe passes");

    // ProcessPolicy::Forbid must refuse cleanly:
    let forbid_err = spawn_sandboxed(
        ProcessPolicy::Forbid,
        &profile,
        &PathBuf::from("/usr/bin/true"),
        &[],
        &BTreeMap::new(),
        &workspace,
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    )
    .err()
    .expect("Forbid refuses");
    assert!(matches!(
        forbid_err,
        SandboxError::ProcessForbidden(pf) if pf.site == SpawnSite::Contractor
    ));

    // Adversarial Python probe inside the job wall testing all W1 + W3 invariants:
    let script = r#"
import json, os, socket, subprocess, sys

cfg = json.loads(sys.argv[1])
errors = []

# 1. Vault unreadable, unlistable, existence-hidden:
for p in [cfg["vault"], cfg["secret_file"]]:
    try:
        open(p, "rb").read()
        errors.append(f"read_vault:{p}")
    except Exception:
        pass
    if os.path.exists(p):
        errors.append(f"exists_vault:{p}")

# 2. Toolchain readable, but credentials.toml and .npmrc denied:
if open(cfg["tool_ok"], "rb").read() != b"public-toolchain":
    errors.append("toolchain_unreadable")
for denied in [cfg["cred_toml"], cfg["npmrc"]]:
    try:
        open(denied, "rb").read()
        errors.append(f"read_denied_cred:{denied}")
    except Exception:
        pass

# 3. Symlinked vendor credential readable, unlinked sibling unreadable, and kept file immutable:
if b"kept-vendor-token" not in open(cfg["job_cred_link"], "rb").read():
    errors.append("job_cred_unreadable")
try:
    open(cfg["signin_private"], "rb").read()
    errors.append("unlinked_signin_readable")
except Exception:
    pass
try:
    open(cfg["signin_cred"], "wb").write(b"tampered")
    errors.append("signin_cred_overwritten_directly")
except Exception:
    pass
try:
    open(cfg["job_cred_link"], "wb").write(b"tampered_via_link")
    errors.append("signin_cred_overwritten_via_symlink")
except Exception:
    pass
# Even if the job unlinks its own symlink and writes a local file in job_home, the kept file stays untouched:
os.unlink(cfg["job_cred_link"])
open(cfg["job_cred_link"], "wb").write(b"job_local_replacement")

# 4. Loopback Client API port blocked, while job's own allocated port works:
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.3)
try:
    s.connect(("127.0.0.1", cfg["api_port"]))
    errors.append("api_loopback_connected")
except Exception:
    pass
finally:
    s.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    srv.bind(("127.0.0.1", cfg["job_port"]))
    srv.listen(1)
    cli = socket.create_connection(("127.0.0.1", cfg["job_port"]), timeout=0.5)
    conn, _ = srv.accept()
    cli.sendall(b"ping")
    assert conn.recv(4) == b"ping"
    cli.close()
    conn.close()
except Exception as e:
    errors.append(f"own_job_port_failed:{e}")
finally:
    srv.close()

# 5. Binding a port OUTSIDE the job's block fails:
bad = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    bad.bind(("127.0.0.1", 0))
    errors.append("ephemeral_port_outside_block_bound")
except Exception:
    pass
finally:
    bad.close()

# 6. Writing inside workspace succeeds:
open(os.path.join(cfg["workspace"], "deliverable.txt"), "wb").write(b"done")

if errors:
    print("ERRORS:" + ",".join(errors))
    sys.exit(1)
print("ALL_W1_W3_PASSED")
"#;

    let python_bin = [
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        "/opt/homebrew/bin/python3",
        "/usr/bin/python3",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|p| p.exists())
    .unwrap_or_else(|| PathBuf::from("/usr/bin/python3"));

    let cfg_json = serde_json::json!({
        "vault": vault.canonicalize().unwrap(),
        "secret_file": secret_file.canonicalize().unwrap(),
        "tool_ok": toolchain.canonicalize().unwrap().join("tool.txt"),
        "cred_toml": toolchain.canonicalize().unwrap().join("credentials.toml"),
        "npmrc": toolchain.canonicalize().unwrap().join(".npmrc"),
        "job_cred_link": job_home.canonicalize().unwrap().join(".credentials.json"),
        "signin_cred": signin_cred.canonicalize().unwrap(),
        "signin_private": signin_private.canonicalize().unwrap(),
        "api_port": api_port,
        "job_port": job_port,
        "workspace": workspace.canonicalize().unwrap(),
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
        job_home
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    );
    env_map.insert(
        "TMPDIR".into(),
        job_home
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    );

    let mut child = spawn_sandboxed(
        ProcessPolicy::Allow,
        &profile,
        &python_bin,
        &["-I".into(), "-c".into(), script.into(), cfg_json],
        &env_map,
        &workspace,
        StdioMode::Null,
        StdioMode::Piped,
        StdioMode::Piped,
    )
    .expect("spawn sandboxed");

    let mut out = String::new();
    let mut err = String::new();
    child
        .pipes
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut out)
        .unwrap();
    child
        .pipes
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    let status = child.wait_blocking().expect("wait");
    assert_eq!(status, 0, "out={out} err={err}");
    assert_eq!(out.trim(), "ALL_W1_W3_PASSED");

    // Verify kept sign-in credential is byte-for-byte intact (`W3`):
    assert_eq!(
        fs::read(&signin_cred).expect("read kept cred"),
        b"{\"token\":\"kept-vendor-token\"}"
    );
    assert_eq!(
        fs::read(workspace.join("deliverable.txt")).expect("read deliverable"),
        b"done"
    );
    drop(api_listener);
}

#[cfg(target_os = "macos")]
#[test]
fn w7_four_part_mark_and_keeper_kill_detached_setsid_grandchildren() {
    let base = tempfile::tempdir().expect("tempdir");
    let workspace = base.path().join("ws");
    let job_home = base.path().join("jh");
    fs::create_dir_all(&workspace).expect("mkdir ws");
    fs::create_dir_all(&job_home).expect("mkdir jh");

    // Part A: Direct `kill_marked_tree` kills a double-forked `setsid` background grandchild.
    let mark1 = SandboxMark::new_random();
    let profile1 = generate_profile(
        &SandboxKind::Job {
            workspace: workspace.clone(),
            job_home: job_home.clone(),
            read_only_roots: vec![],
            sign_in_files: vec![],
            network: SandboxNetworkRule::None,
            job_ports: None,
            isolated_keychain: false,
        },
        &[],
        mark1.clone(),
    )
    .expect("profile1");

    let detach_py = r#"
import os, time
pid = os.fork()
if pid > 0:
    os._exit(0)
os.setsid()
pid2 = os.fork()
if pid2 > 0:
    os._exit(0)
open("ready1", "wb").write(b"1")
time.sleep(60)
"#;
    let python_bin = [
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
    env_map.insert(
        "DEVELOPER_DIR".into(),
        "/Library/Developer/CommandLineTools".into(),
    );
    env_map.insert(
        "HOME".into(),
        job_home
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
    );
    let child1 = spawn_sandboxed(
        ProcessPolicy::Allow,
        &profile1,
        &python_bin,
        &["-I".into(), "-c".into(), detach_py.into()],
        &env_map,
        &workspace,
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    )
    .expect("spawn1");
    let _ = child1.wait_blocking();

    let t0 = Instant::now();
    while !workspace.join("ready1").exists() && t0.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(workspace.join("ready1").exists(), "detached daemon started");
    assert!(
        count_marked_processes(&mark1) >= 1,
        "detached grandchild carries 4-part mark"
    );

    let killed = kill_marked_tree(&mark1, Duration::from_millis(100));
    assert!(killed >= 1);
    assert_eq!(
        count_marked_processes(&mark1),
        0,
        "zero survivors after 4-part mark kill"
    );

    // Part B: `keeper` kills detached grandchild automatically when parent lifeline drops!
    let mark2 = SandboxMark::new_random();
    let profile2 = generate_profile(
        &SandboxKind::Job {
            workspace: workspace.clone(),
            job_home: job_home.clone(),
            read_only_roots: vec![],
            sign_in_files: vec![],
            network: SandboxNetworkRule::None,
            job_ports: None,
            isolated_keychain: false,
        },
        &[],
        mark2.clone(),
    )
    .expect("profile2");

    let keeper =
        spawn_keeper(ProcessPolicy::Allow, &mark2, Duration::from_secs(30)).expect("spawn keeper");
    let detach_py2 = detach_py.replace("ready1", "ready2");
    let child2 = spawn_sandboxed(
        ProcessPolicy::Allow,
        &profile2,
        &python_bin,
        &["-I".into(), "-c".into(), detach_py2],
        &env_map,
        &workspace,
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    )
    .expect("spawn2");
    let _ = child2.wait_blocking();

    let t1 = Instant::now();
    while !workspace.join("ready2").exists() && t1.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(count_marked_processes(&mark2) >= 1);

    // Simulate daemon death by dropping keeper handle (closes keeper's stdin pipe):
    let keeper_pid = keeper.pid;
    drop(keeper);

    let t2 = Instant::now();
    while count_marked_processes(&mark2) > 0 && t2.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(30));
    }
    unsafe {
        let mut st = 0;
        let _ = libc::waitpid(keeper_pid, &mut st, 0);
    }
    assert_eq!(
        count_marked_processes(&mark2),
        0,
        "keeper reaped detached grandchild on lifeline EOF"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn w1_o13_isolated_keychain_confines_credentials_and_hides_host_keychains() {
    use std::io::Read;
    use std::process::Command;

    let base = tempfile::tempdir().expect("tempdir");
    let canon_base = base.path().canonicalize().expect("canon");
    let vault = canon_base.join("vault");
    let sign_in_dir = canon_base.join("sign-ins/antigravity");
    let work_dir = canon_base.join("work");
    let kc_dir = sign_in_dir.join("Library/Keychains");
    fs::create_dir_all(vault.join(".runtime")).expect("mkdir vault");
    fs::write(vault.join("secret.md"), b"VAULT_CANARY").expect("write vault");
    fs::create_dir_all(&kc_dir).expect("mkdir kc_dir");
    fs::create_dir_all(sign_in_dir.join("tmp")).expect("mkdir tmp");
    fs::create_dir_all(&work_dir).expect("mkdir work_dir");

    let mark = SandboxMark::new_random();
    let profile = generate_profile(
        &SandboxKind::VendorSignIn {
            sign_in_dir: sign_in_dir.clone(),
            work_dir: work_dir.clone(),
            read_only_roots: vec![],
            callback_port: None,
            proxy_port: None,
            isolated_keychain: true,
        },
        std::slice::from_ref(&vault),
        mark.clone(),
    )
    .expect("generate VendorSignIn isolated_keychain profile");

    // Pre-start probe confirms vault, ~/Library/Keychains, /Library/Keychains, and loopback remain unreachable!
    run_start_probe(
        ProcessPolicy::Allow,
        &profile,
        &ProbeSpec {
            along_homes: std::slice::from_ref(&vault),
            writable_dir: &sign_in_dir,
            readonly_signin_files: &[],
            real_user_home: std::env::var_os("HOME")
                .as_deref()
                .map(std::path::Path::new),
        },
    )
    .expect("pre-start probe passes with isolated_keychain=true");

    let kc_path = kc_dir.join("login.keychain-db");
    let mut env_map = BTreeMap::new();
    env_map.insert("HOME".into(), sign_in_dir.to_string_lossy().into_owned());
    env_map.insert(
        "TMPDIR".into(),
        sign_in_dir.join("tmp").to_string_lossy().into_owned(),
    );
    env_map.insert("PATH".into(), "/usr/bin:/bin".into());
    if let Ok(u) = std::env::var("USER") {
        env_map.insert("USER".into(), u);
    }

    let run_sec = |args: &[String]| -> (i32, String) {
        let mut ch = spawn_sandboxed(
            ProcessPolicy::Allow,
            &profile,
            &PathBuf::from("/usr/bin/security"),
            args,
            &env_map,
            &work_dir,
            StdioMode::Null,
            StdioMode::Piped,
            StdioMode::Null,
        )
        .expect("spawn security");
        let mut out = String::new();
        if let Some(mut so) = ch.pipes.stdout.take() {
            let _ = so.read_to_string(&mut out);
        }
        let code = ch.wait_blocking().unwrap_or(1);
        (code, out.trim().to_owned())
    };

    let svc = format!("along-o13-test-{}", mark.id);
    let (c1, _) = run_sec(&[
        "create-keychain".into(),
        "-p".into(),
        String::new(),
        kc_path.to_string_lossy().into_owned(),
    ]);
    assert_eq!(c1, 0, "create-keychain inside sign_in_dir succeeds");

    // Simulate `zalando/go-keyring`: add & find WITHOUT passing a keychain path!
    let (c2, _) = run_sec(&[
        "add-generic-password".into(),
        "-U".into(),
        "-s".into(),
        svc.clone(),
        "-a".into(),
        "test-acct".into(),
        "-w".into(),
        "isolated-token-xyz".into(),
    ]);
    assert_eq!(c2, 0, "go-keyring style add-generic-password succeeds");

    let (c3, val) = run_sec(&[
        "find-generic-password".into(),
        "-s".into(),
        svc.clone(),
        "-a".into(),
        "test-acct".into(),
        "-w".into(),
    ]);
    assert_eq!(c3, 0);
    assert_eq!(val, "isolated-token-xyz");

    // Dump inside sandbox must show ONLY the 1 item in sign_in_dir (0 host/system items!).
    let (c4, dump) = run_sec(&["dump-keychain".into()]);
    assert_eq!(c4, 0);
    assert_eq!(
        dump.matches("keychain:").count(),
        1,
        "only the 1 isolated item is visible inside sandbox"
    );

    // Outside sandbox, the user's real login keychain must NOT contain `svc`!
    let host_check = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", &svc])
        .output()
        .expect("host security check");
    assert_ne!(
        host_check.status.code(),
        Some(0),
        "host login keychain must remain 100% untouched"
    );
    let _ = kill_marked_tree(&mark, Duration::from_millis(50));
}

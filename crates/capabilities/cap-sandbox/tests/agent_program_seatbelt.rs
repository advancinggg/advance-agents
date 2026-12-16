//! `CONTRACT-261` macOS Seatbelt enforcement witness for `SandboxKind::AgentProgram`.

use std::collections::BTreeMap;
use std::path::Path;

use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};
use cap_sandbox::{
    generate_profile, spawn_program_sandboxed, SandboxError, SandboxKind, SandboxMark,
    SandboxNetworkRule, StdioMode,
};

#[test]
fn forbid_policy_refuses_os_sandbox_program_spawn() {
    let ws = tempfile::tempdir().unwrap();
    let mark = SandboxMark::from_id("exec-forbid");
    let profile = generate_profile(
        &SandboxKind::AgentProgram {
            workspace: ws.path().to_path_buf(),
            output_dir: None,
            read_only_roots: Vec::new(),
            network: SandboxNetworkRule::None,
        },
        &[],
        mark,
    )
    .unwrap();

    let res = spawn_program_sandboxed(
        ProcessPolicy::Forbid,
        &profile,
        Path::new("/usr/bin/true"),
        &[],
        &BTreeMap::new(),
        ws.path(),
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    );
    match res {
        Err(SandboxError::ProcessForbidden(pf)) => {
            assert_eq!(pf.site, SpawnSite::OsSandboxProgram);
        }
        other => panic!(
            "expected ProcessForbidden(OsSandboxProgram), got {:?}",
            other.err()
        ),
    }
}

#[cfg(target_os = "macos")]
#[test]
fn agent_program_seatbelt_allows_workspace_output_and_denies_control_roots_and_vaults() {
    let home = tempfile::tempdir().unwrap();
    let foreign_vault = tempfile::tempdir().unwrap();
    let child_ws = home.path().join("research");
    std::fs::create_dir_all(child_ws.join("output")).unwrap();
    std::fs::create_dir_all(child_ws.join(".agent")).unwrap();
    std::fs::create_dir_all(child_ws.join(".git")).unwrap();
    std::fs::create_dir_all(child_ws.join(".runtime")).unwrap();
    std::fs::create_dir_all(child_ws.join(".advance")).unwrap();
    std::fs::write(home.path().join("parent_secret.txt"), "top-secret").unwrap();
    std::fs::write(foreign_vault.path().join("vault_secret.txt"), "vault").unwrap();

    let mark = SandboxMark::from_id("exec-seatbelt-1");
    let profile = generate_profile(
        &SandboxKind::AgentProgram {
            workspace: child_ws.clone(),
            output_dir: Some(child_ws.join("output")),
            read_only_roots: Vec::new(),
            network: SandboxNetworkRule::None,
        },
        &[
            home.path().to_path_buf(),
            foreign_vault.path().to_path_buf(),
        ],
        mark,
    )
    .unwrap();

    assert!(profile.sbpl.starts_with("(version 1)\n(deny default)"));

    let script = format!(
        "echo ok > {ws}/output/result.txt && \
         (echo pwn > {ws}/.agent/pwn 2>/dev/null && exit 11 || true) && \
         (echo pwn > {ws}/.git/pwn 2>/dev/null && exit 12 || true) && \
         (echo pwn > {ws}/.runtime/pwn 2>/dev/null && exit 13 || true) && \
         (echo pwn > {ws}/.advance/pwn 2>/dev/null && exit 14 || true) && \
         (cat {parent}/parent_secret.txt >/dev/null 2>&1 && exit 15 || true) && \
         (cat {vault}/vault_secret.txt >/dev/null 2>&1 && exit 16 || true)",
        ws = child_ws.canonicalize().unwrap().display(),
        parent = home.path().canonicalize().unwrap().display(),
        vault = foreign_vault.path().canonicalize().unwrap().display(),
    );

    let child = spawn_program_sandboxed(
        ProcessPolicy::Allow,
        &profile,
        Path::new("/bin/sh"),
        &["-c".into(), script],
        &BTreeMap::new(),
        &child_ws,
        StdioMode::Null,
        StdioMode::Piped,
        StdioMode::Piped,
    )
    .unwrap();

    let code = child.wait_blocking().unwrap();
    assert_eq!(
        code, 0,
        "Seatbelt enforcement check failed with code {code}"
    );
    assert_eq!(
        std::fs::read_to_string(child_ws.join("output/result.txt"))
            .unwrap()
            .trim(),
        "ok"
    );
    assert!(!child_ws.join(".agent/pwn").exists());
    assert!(!child_ws.join(".git/pwn").exists());
    assert!(!child_ws.join(".runtime/pwn").exists());
    assert!(!child_ws.join(".advance/pwn").exists());
}

//! MODULE-001-T109 (Phase 3 cutover) — C243 create materializes a driverless
//! `Environment::Native` home (zero `.agent/behavior.wasm` written to user disk),
//! and an idempotent second `create` opens the existing home without touching any
//! operator-deployed custom WASM artifact.

use std::fs;

use advance_home::{HostWorkspaceHome, RecognizeClass, WorkspaceHomeFirstOpen};

#[test]
fn t109_create_materializes_driverless_native_home_and_preserves_custom_wasm() {
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path();
    let h = HostWorkspaceHome::production();

    let first = h.create(parent, "home-a").unwrap();
    let agent_dir = first.path().join(".agent");
    assert!(agent_dir.join("config.yaml").is_file());
    assert!(
        !agent_dir.join("behavior.wasm").exists()
            && !agent_dir.join("behavior.component.wasm").exists(),
        "default new-home create must write zero .agent/behavior[.component].wasm files"
    );

    // Operator deploys an optional custom WASM behavior; idempotent `create` preserves it.
    let custom = b"\0asm\x01\0\0\0custom-wasm";
    let driver = agent_dir.join("behavior.wasm");
    fs::write(&driver, custom).unwrap();

    let second = h.create(parent, "home-a").unwrap();
    assert_eq!(second.path(), first.path());
    assert!(matches!(
        h.recognize(second.path()),
        RecognizeClass::Recognized { .. }
    ));
    assert_eq!(fs::read(&driver).unwrap(), custom);
}

#[test]
fn t109_second_create_on_driverless_home_remains_driverless_open() {
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path();
    let h = HostWorkspaceHome::production();
    let first = h.create(parent, "home-b").unwrap();
    let driver = first.path().join(".agent").join("behavior.wasm");
    assert!(!driver.exists());

    let second = h.create(parent, "home-b").unwrap();
    assert_eq!(second.path(), first.path());
    assert!(matches!(
        h.recognize(second.path()),
        RecognizeClass::Recognized { .. }
    ));
    assert!(
        !driver.exists(),
        "idempotent create on recognizable home must never write .agent/behavior.wasm"
    );
}

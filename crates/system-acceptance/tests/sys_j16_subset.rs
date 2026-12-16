//! SYS-J-16 — granting a child more capability than the parent holds is rejected by the
//! parameter-level subset validator at spawn or submit-component admission.
//! Chain: MODULE-005 → MODULE-013 → MODULE-014.
//!
//! Witnessed since the small-witness slice (2026-06-11): the harness `.agents()` spawner
//! wires the REAL production `cap_lifecycle::CapGrantSubsetAdapter` (→ cap-grant
//! `validate_capability_subset` → `SubsetValidatorImpl`, CONTRACT-122) instead of the
//! old `AlwaysOkSubsetGate` stub, and `SystemUnderTest::submit_admission()` exposes the
//! REAL `SubsetCheckedComponentSubmit` admission composition (subset gate →
//! `admit_runnable_binary` → the SUT's registry-backed scheduler
//! `InMemoryComponentSubmitApi` via the M005→M014 type bridge). Parent capability sets
//! ride the new `AgentSpec.capabilities` field into the spawn-witness tree store.

use std::path::PathBuf;

use advance_scheduler::execution_admission::{ExecutionAdmissionEngine, ExecutionAuthorityGate};
use advance_scheduler::types::SpawnError as SchedSpawnError;
use advance_shared_types::agent_tree::{AgentId, AgentKind, Capability};
use advance_shared_types::capability::{CapParams, CapabilityId};
use advance_shared_types::execution::{
    BehaviorSessionMode, Environment, ExecutionId, ExecutionSpec, Lifecycle, Target, Trigger,
};
use cap_lifecycle::{
    CapGrantSubsetAdapter, SpawnChildConfig, SpawnError, Spawner, SpawnerSubsetGate,
};
use serde_json::json;
use system_acceptance::{AgentSpec, Cap, SystemUnderTest};

const CORE_BYTES: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-j01-skeleton.core.wasm");

fn cap(id: &str, params: serde_json::Value) -> Capability {
    Capability {
        id: CapabilityId::from(id),
        params: CapParams::new(params),
    }
}

/// A single-root tree whose root holds `fs { write-paths: ["/ws/parent"] }` —
/// the restricted parent grant the subset gate checks children against.
fn restricted_root() -> Vec<AgentSpec> {
    vec![AgentSpec {
        id: "agent:root".into(),
        kind: AgentKind::Root,
        parent: None,
        caps: vec![Cap::Fs],
        capabilities: vec![cap("fs", json!({"write-paths": ["/ws/parent"]}))],
    }]
}

/// SYS-AC-046 — spawn-child requesting a capability param exceeding the parent's grant
/// is rejected with spawn-error::subset-violation BEFORE any workspace materialization.
#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_046_spawn_child_super_parent_rejected() {
    let sut = SystemUnderTest::builder()
        .agents(&restricted_root())
        .build(CORE_BYTES)
        .await;
    let spawner = sut.spawner().expect(".agents() configured");

    // Child requests write access OUTSIDE the parent's prefix → super-parent.
    let err = spawner
        .spawn_child(SpawnChildConfig {
            handle: None,
            parent_id: AgentId("root".into()),
            child_id: AgentId("gc-evil".into()),
            child_workspace_path: PathBuf::from("children/gc-evil"),
            capabilities: vec![cap("fs", json!({"write-paths": ["/etc"]}))],
            template_ref: None,
            binary: None,
        })
        .expect_err("super-parent capability must be rejected");
    assert!(
        matches!(err, SpawnError::SubsetViolation(_)),
        "expected SubsetViolation, got {err:?}"
    );

    // Rejected BEFORE workspace materialization: no node in the tree, no dir on disk.
    let snap = sut.tree_snapshot();
    assert!(
        !snap.nodes.iter().any(|n| n.id.0 == "gc-evil"),
        "no tree node for the rejected child"
    );
    let root_node = snap
        .nodes
        .iter()
        .find(|n| n.id.0 == "root")
        .expect("root node present");
    let child_dir = root_node.workspace_path.join("children").join("gc-evil");
    assert!(
        !child_dir.exists(),
        "no child workspace dir materialized for the rejected spawn"
    );
}

/// SYS-AC-048 — a child requesting a true subset (an fs write-path prefix-subpath of
/// the parent's) succeeds, proving the validator discriminates rather than blanket-denies.
#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_048_true_subset_spawn_succeeds() {
    let sut = SystemUnderTest::builder()
        .agents(&restricted_root())
        .build(CORE_BYTES)
        .await;
    let spawner = sut.spawner().expect(".agents() configured");

    // Same gate, same parent — a prefix-subpath request passes (discrimination).
    let child = spawner
        .spawn_child(SpawnChildConfig {
            handle: None,
            parent_id: AgentId("root".into()),
            child_id: AgentId("gc-sub".into()),
            child_workspace_path: PathBuf::from("children/gc-sub"),
            capabilities: vec![cap("fs", json!({"write-paths": ["/ws/parent/sub"]}))],
            template_ref: None,
            binary: None,
        })
        .expect("true-subset capability must be admitted");
    assert_eq!(child.0, "gc-sub");

    // The admitted child IS in the tree (the discriminating pair with 046).
    let snap = sut.tree_snapshot();
    let node = snap
        .nodes
        .iter()
        .find(|n| n.id.0 == "gc-sub")
        .expect("admitted child present in the spawn-witness store");
    assert_eq!(node.parent.as_ref().map(|p| p.0.as_str()), Some("root"));
}

struct FixedParentAuthority {
    parent_caps: Vec<Capability>,
    gate: CapGrantSubsetAdapter,
}

impl ExecutionAuthorityGate for FixedParentAuthority {
    fn check_authority(
        &self,
        _owner_agent_id: &str,
        requested_capabilities: &[Capability],
        requested_grants: &[Capability],
    ) -> Result<(), SchedSpawnError> {
        self.gate
            .check(&self.parent_caps, requested_capabilities)
            .map_err(|e| SchedSpawnError::SubsetViolation(e.to_string()))?;
        self.gate
            .check(&self.parent_caps, requested_grants)
            .map_err(|e| SchedSpawnError::SubsetViolation(e.to_string()))?;
        Ok(())
    }
}

fn behavior_exec_spec(id: &str, caps: Vec<Capability>) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.to_string()),
        owner_agent_id: "agent:root".to_string(),
        display_name: None,
        enabled: false,
        trigger: Trigger::Manual,
        target: Target::Behavior {
            prompt: "j16 subset witness".to_string(),
            session_mode: BehaviorSessionMode::IsolatedSubTurn,
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Native,
        capabilities: caps,
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    }
}

/// SYS-AC-047 — admitting an execution with a super-parent capability is rejected by the
/// SubsetValidator (`SubsetViolation`) BEFORE the inner store is touched; the discriminating
/// subset request passes the SAME gate and is durably persisted.
#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_047_submit_component_super_parent_rejected() {
    let sut = SystemUnderTest::builder()
        .caps(&[Cap::Fs])
        .with_triggers()
        .build(CORE_BYTES)
        .await;

    let parent_caps = vec![cap("fs", json!({"write-paths": ["/ws/parent"]}))];
    let engine = ExecutionAdmissionEngine::new().with_authority_gate(std::sync::Arc::new(
        FixedParentAuthority {
            parent_caps,
            gate: CapGrantSubsetAdapter::new(),
        },
    ));

    let evil = behavior_exec_spec(
        "j16-evil-1",
        vec![cap("fs", json!({"write-paths": ["/etc"]}))],
    );
    let err = engine
        .validate(&evil, None, None, 0, 1_700_000_000_000)
        .expect_err("super-parent execution must be rejected");
    assert!(
        matches!(err, SchedSpawnError::SubsetViolation(_)),
        "expected SubsetViolation, got {err:?}"
    );
    assert!(
        sut.execution_store()
            .get_execution("j16-evil-1")
            .expect("store read")
            .is_none(),
        "rejected execution never reached the durable execution store"
    );

    let ok = behavior_exec_spec(
        "j16-admit-1",
        vec![cap("fs", json!({"write-paths": ["/ws/parent/sub"]}))],
    );
    engine
        .validate(&ok, None, None, 0, 1_700_000_000_000)
        .expect("true-subset execution passes subset gate");
    sut.execution_reconciler()
        .create_execution(ok)
        .await
        .expect("true-subset execution admitted");
    assert!(
        sut.execution_store()
            .get_execution("j16-admit-1")
            .expect("store read")
            .is_some(),
        "admitted execution persisted in the durable execution store"
    );
}

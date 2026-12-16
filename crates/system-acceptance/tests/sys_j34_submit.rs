//! SYS-J-34 execution admission journey witnesses (SYS-AC-108, 109, 110, 111, 225).

use advance_scheduler::types::SpawnError;
use advance_shared_types::agent_tree::Capability;
use advance_shared_types::capability::{CapParams, CapabilityId};
use advance_shared_types::execution::{
    BehaviorSessionMode, Environment, EventSource, EventTrigger, ExecutionId, ExecutionSpec,
    Lifecycle, MisfirePolicy, ProgramEntrypoint, RestartPolicy, Target, TimeTrigger, Trigger,
    TriggerCardinality,
};
use cap_grant::data::GrantTtl;

use system_acceptance::{GrantMode, SystemUnderTest};

#[path = "d_grant/mod.rs"]
mod d_grant;
use d_grant::seed_grant;

const J01_SKELETON: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-j01-skeleton.core.wasm");

fn caps(ids: &[&str]) -> Vec<Capability> {
    ids.iter()
        .map(|id| Capability {
            id: CapabilityId::from(*id),
            params: CapParams::empty(),
        })
        .collect()
}

fn behavior_spec(
    id: &str,
    owner: &str,
    trigger: Trigger,
    capabilities: Vec<Capability>,
) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.into()),
        owner_agent_id: owner.into(),
        display_name: None,
        enabled: false,
        trigger,
        target: Target::Behavior {
            prompt: "scheduled turn".into(),
            session_mode: BehaviorSessionMode::IsolatedSubTurn,
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Native,
        capabilities,
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    }
}

async fn triggers_sut() -> SystemUnderTest {
    SystemUnderTest::builder()
        .with_triggers()
        .build(J01_SKELETON)
        .await
}

async fn gated_sut() -> SystemUnderTest {
    SystemUnderTest::builder()
        .grant(GrantMode::Real)
        .with_triggers()
        .with_submit_subset_gate()
        .build(J01_SKELETON)
        .await
}

#[tokio::test]
async fn sys_ac_108_valid_submit_admitted_and_persisted() {
    let sut = triggers_sut().await;
    let rec = sut.execution_reconciler();

    let row = rec
        .create_execution(behavior_spec(
            "comp-108",
            "agent:root",
            Trigger::Time(TimeTrigger::Cron {
                expr: "0 9 * * *".into(),
                timezone: "UTC".into(),
                misfire: MisfirePolicy::CatchUpOnce,
                jitter_ratio: None,
            }),
            vec![],
        ))
        .await
        .expect("valid cron execution admitted");
    assert_eq!(row.spec.id.as_str(), "comp-108");

    let listed = rec.list_executions(None).unwrap();
    assert!(listed.iter().any(|r| r.spec.id.as_str() == "comp-108"));
    assert!(sut
        .execution_store()
        .get_execution("comp-108")
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn sys_ac_111_daemon_trigger_event_and_lifecycle_cap_rejected() {
    let sut = triggers_sut().await;
    let rec = sut.execution_reconciler();

    // Persistent service + continuous event trigger -> InvalidConfig.
    let persistent_event = ExecutionSpec {
        id: ExecutionId("d-te".into()),
        owner_agent_id: "agent:root".into(),
        display_name: None,
        enabled: false,
        trigger: Trigger::Event(EventTrigger {
            cardinality: TriggerCardinality::Continuous,
            source: EventSource::EventBus {
                event_type: "grant.issued".into(),
                filter: None,
                debounce_ms: None,
                include_agent_commits: false,
                allow_self_trigger: false,
            },
        }),
        target: Target::Program {
            entrypoint: ProgramEntrypoint::NativeService {
                service_id: "harness.service".into(),
                config: serde_json::json!({}),
            },
            output_dir: None,
        },
        lifecycle: Lifecycle::Persistent {
            restart_policy: RestartPolicy::OnFailure,
            backoff: None,
            shutdown_grace_ms: 2_000,
        },
        environment: Environment::Native,
        capabilities: vec![],
        requested_grants: vec![],
        sensitive_params: vec![],
        limits: None,
        owner_device_id: None,
    };
    let err = rec.create_execution(persistent_event).await.unwrap_err();
    assert!(matches!(err, SpawnError::InvalidConfig(_)), "got {err:?}");

    // Program + lifecycle.spawn-child cap -> CapabilityDenied.
    let program_lc = ExecutionSpec {
        id: ExecutionId("d-lc".into()),
        owner_agent_id: "agent:root".into(),
        display_name: None,
        enabled: false,
        trigger: Trigger::Manual,
        target: Target::Program {
            entrypoint: ProgramEntrypoint::Callable {
                name: "harness__noop".into(),
                args: serde_json::json!({}),
            },
            output_dir: None,
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Native,
        capabilities: caps(&["lifecycle.spawn-child"]),
        requested_grants: vec![],
        sensitive_params: vec![],
        limits: None,
        owner_device_id: None,
    };
    let err2 = rec.create_execution(program_lc).await.unwrap_err();
    assert!(
        matches!(err2, SpawnError::CapabilityDenied(_)),
        "got {err2:?}"
    );

    let persisted = rec.list_executions(None).unwrap();
    assert!(!persisted
        .iter()
        .any(|r| r.spec.id.as_str() == "d-te" || r.spec.id.as_str() == "d-lc"));
}

#[tokio::test]
async fn sys_ac_110_overgrant_submit_rejected_nothing_registered() {
    let sut = gated_sut().await;
    let rec = sut.execution_reconciler();
    let grants = sut.grant_store().expect("GrantMode::Real");

    seed_grant(
        grants,
        "g-110-fs",
        "agent:limited",
        "fs",
        vec![],
        GrantTtl::Persistent,
        None,
    );

    let err = rec
        .create_execution(behavior_spec(
            "comp-110-over",
            "agent:limited",
            Trigger::Manual,
            caps(&["fs", "http"]),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SpawnError::SubsetViolation(_)), "got {err:?}");
    assert!(sut
        .execution_store()
        .get_execution("comp-110-over")
        .unwrap()
        .is_none());

    rec.create_execution(behavior_spec(
        "comp-110-ok",
        "agent:limited",
        Trigger::Manual,
        caps(&["fs"]),
    ))
    .await
    .expect("within-grant execution admitted");
    assert!(sut
        .execution_store()
        .get_execution("comp-110-ok")
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn sys_ac_110_grantee_duality_and_active_filter() {
    let sut = gated_sut().await;
    let rec = sut.execution_reconciler();
    let grants = sut.grant_store().expect("GrantMode::Real");

    seed_grant(
        grants,
        "g-110-bare",
        "dual",
        "fs",
        vec![],
        GrantTtl::Persistent,
        None,
    );
    rec.create_execution(behavior_spec(
        "comp-110-dual",
        "agent:dual",
        Trigger::Manual,
        caps(&["fs"]),
    ))
    .await
    .expect("bare-keyed grant authorizes canonical agent:-prefixed owner");

    seed_grant(
        grants,
        "g-110-http",
        "dual",
        "http",
        vec![],
        GrantTtl::Persistent,
        None,
    );
    grants.revoke_by_grantee("dual").expect("revoke");
    let err = rec
        .create_execution(behavior_spec(
            "comp-110-revoked",
            "agent:dual",
            Trigger::Manual,
            caps(&["http"]),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SpawnError::SubsetViolation(_)), "got {err:?}");
    assert!(sut
        .execution_store()
        .get_execution("comp-110-revoked")
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn sys_ac_109_admitted_component_durable_independent_of_submitter() {
    let sut = triggers_sut().await;
    let rec = sut.execution_reconciler();

    rec.create_execution(behavior_spec(
        "comp-109",
        "agent:ephemeral",
        Trigger::Manual,
        vec![],
    ))
    .await
    .expect("admitted");

    let row = sut
        .execution_store()
        .get_execution("comp-109")
        .unwrap()
        .expect("durable row");
    assert_eq!(row.spec.owner_agent_id, "agent:ephemeral");
}

#[tokio::test]
async fn sys_ac_225_over_quota_reject_no_registration() {
    let sut = triggers_sut().await;
    let rec = sut.execution_reconciler();

    for i in 0..20 {
        rec.create_execution(behavior_spec(
            &format!("a-{i}"),
            "agent:quota-a",
            Trigger::Manual,
            vec![],
        ))
        .await
        .unwrap_or_else(|e| panic!("execution #{i} within 20-quota failed: {e:?}"));
    }

    let err = rec
        .create_execution(behavior_spec(
            "a-20",
            "agent:quota-a",
            Trigger::Manual,
            vec![],
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SpawnError::ResourceLimit(_)), "got {err:?}");

    let a_rows = rec.list_executions(Some("agent:quota-a")).unwrap();
    assert_eq!(a_rows.len(), 20);
    assert!(!a_rows.iter().any(|r| r.spec.id.as_str() == "a-20"));

    rec.create_execution(behavior_spec(
        "b-0",
        "agent:quota-b",
        Trigger::Manual,
        vec![],
    ))
    .await
    .expect("fresh owner has its own 20-execution quota");
    assert!(sut
        .execution_store()
        .get_execution("b-0")
        .unwrap()
        .is_some());
}

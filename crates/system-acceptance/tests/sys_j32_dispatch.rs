//! SYS-J-32 trigger-dispatch journey witnesses (SYS-AC-101, 102, 103, 104).

use std::time::Duration;

use advance_scheduler::trigger_bus::CycleRejection;
use advance_scheduler::types::{SpawnError, SubscriptionId, TriggerSubscription};
use advance_scheduler::TriggerBusDispatch;
use advance_shared_types::event::Event;
use advance_shared_types::execution::{
    BehaviorSessionMode, Environment, EventSource, EventTrigger, ExecutionId, ExecutionSpec,
    Lifecycle, ProgramEntrypoint, Target, Trigger, TriggerCardinality,
};
use serde_json::json;

use system_acceptance::{SystemUnderTest, AGENT_ID};

const J01_SKELETON: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-j01-skeleton.core.wasm");

fn sub(event_type: &str) -> TriggerSubscription {
    TriggerSubscription {
        event_type: event_type.into(),
        filter: None,
        debounce_ms: None,
    }
}

fn evt(event_type: &str, payload: serde_json::Value) -> Event {
    Event::observability(event_type, "sys-j32", payload, None)
}

fn event_trigger(event_type: &str) -> Trigger {
    Trigger::Event(EventTrigger {
        cardinality: TriggerCardinality::Continuous,
        source: EventSource::EventBus {
            event_type: event_type.into(),
            filter: None,
            debounce_ms: None,
            include_agent_commits: false,
            allow_self_trigger: false,
        },
    })
}

async fn triggers_sut() -> SystemUnderTest {
    SystemUnderTest::builder()
        .with_triggers()
        .build(J01_SKELETON)
        .await
}

#[tokio::test]
async fn sys_ac_101_whitelisted_event_dispatched_with_populated_context() {
    let sut = triggers_sut().await;
    let bus = sut.trigger_bus();
    let sub_id = bus.subscribe(sub("grant.issued"));
    assert_ne!(sub_id, SubscriptionId::REJECTED);

    bus.dispatch(evt(
        "grant.issued",
        json!({ "trigger_chain_id": "chain-101", "chain_depth": 0 }),
    ));

    let drained = bus.drain_for_subscription(sub_id);
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].subscription_id, sub_id);
    assert_eq!(drained[0].chain_id.0, "chain-101");
    assert_eq!(drained[0].next_depth, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_101_dispatch_runs_real_guest_with_populated_context() {
    let sut = triggers_sut().await;
    let bus = sut.trigger_bus().clone();

    let spec = ExecutionSpec {
        id: ExecutionId("w-101".into()),
        owner_agent_id: AGENT_ID.into(),
        display_name: None,
        enabled: true,
        trigger: event_trigger("git.commit"),
        target: Target::Program {
            entrypoint: ProgramEntrypoint::Callable {
                name: "harness__noop".into(),
                args: json!({}),
            },
            output_dir: Some("out-101".into()),
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Native,
        capabilities: Vec::new(),
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    };
    sut.execution_reconciler()
        .create_execution(spec)
        .await
        .expect("admit event-triggered execution");

    let finished_for_id = |e: &Event| {
        e.event_type == "execution.finished"
            && e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("w-101")
    };
    for i in 0..400u32 {
        if sut.events().iter().any(finished_for_id) {
            break;
        }
        bus.dispatch(evt(
            "git.commit",
            json!({ "trigger_chain_id": format!("chain-101-e2e-{i}"), "chain_depth": 2 }),
        ));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(sut.events().iter().any(finished_for_id));

    let events = sut.events();
    let started_pos = events
        .iter()
        .position(|e| {
            e.event_type == "execution.started"
                && e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("w-101")
        })
        .expect("execution.started for w-101 captured");
    let finished_pos = events.iter().position(finished_for_id).expect("finished");
    assert!(started_pos < finished_pos);

    let echoed_bytes = std::fs::read(sut.workspace_root().join("out-101/result.bin"))
        .expect("execution wrote {output_dir}/result.bin");
    let echoed: serde_json::Value = serde_json::from_slice(&echoed_bytes).expect("json output");
    assert!(echoed["chain_id"]
        .as_str()
        .unwrap_or("")
        .starts_with("chain-101-e2e-"));
    assert_eq!(echoed["chain_depth"].as_u64(), Some(3));
}

#[tokio::test]
async fn sys_ac_102_visited_set_prevents_reentry() {
    let sut = triggers_sut().await;
    let bus = sut.trigger_bus();
    let sub_id = bus.subscribe(sub("git.commit"));

    bus.dispatch(evt(
        "git.commit",
        json!({ "trigger_chain_id": "chain-A", "chain_depth": 0 }),
    ));
    bus.dispatch(evt(
        "git.commit",
        json!({ "trigger_chain_id": "chain-A", "chain_depth": 0 }),
    ));

    assert_eq!(bus.rejection_counts().already_visited, 1);
    let drained = bus.drain_for_subscription(sub_id);
    assert_eq!(drained.len(), 1);
    assert!(bus
        .cycle_rejected_log()
        .iter()
        .any(|r| matches!(r, CycleRejection::AlreadyVisited { .. })));
}

#[tokio::test]
async fn sys_ac_103_max_chain_depth_rejected_without_dispatch() {
    let sut = triggers_sut().await;
    let bus = sut.trigger_bus();
    let _sub_id = bus.subscribe(sub("git.commit"));

    bus.dispatch(evt(
        "git.commit",
        json!({ "trigger_chain_id": "deep-chain", "chain_depth": 10 }),
    ));

    assert_eq!(bus.pending_total(), 0);
    assert!(bus
        .cycle_rejected_log()
        .iter()
        .any(|r| matches!(r, CycleRejection::MaxDepthExceeded { depth: 11, .. })));
}

#[tokio::test]
async fn trigger_bus_subscription_non_whitelisted_rejected_at_admission() {
    let sut = triggers_sut().await;
    let bus = sut.trigger_bus();

    assert_eq!(bus.subscribe(sub("fs.write")), SubscriptionId::REJECTED);

    bus.dispatch(evt("fs.write", json!({})));
    assert_eq!(bus.pending_total(), 0);
    assert!(bus
        .cycle_rejected_log()
        .iter()
        .any(|r| matches!(r, CycleRejection::EventTypeNotWhitelisted { .. })));
}

fn event_exec_spec(id: &str, trigger: Trigger) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.into()),
        owner_agent_id: AGENT_ID.into(),
        display_name: None,
        enabled: false,
        trigger,
        target: Target::Behavior {
            prompt: "event check".into(),
            session_mode: BehaviorSessionMode::IsolatedSubTurn,
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Native,
        capabilities: Vec::new(),
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    }
}

#[tokio::test]
async fn sys_ac_104_non_whitelisted_trigger_event_rejected_at_submit_admission() {
    let sut = triggers_sut().await;
    let rec = sut.execution_reconciler();

    let err = rec
        .create_execution(event_exec_spec("w-104", event_trigger("fs.write")))
        .await
        .unwrap_err();
    assert!(matches!(err, SpawnError::InvalidConfig(_)), "got {err:?}");

    let err2 = rec
        .create_execution(event_exec_spec(
            "w-104-anyof",
            Trigger::AnyOf {
                triggers: vec![event_trigger("git.commit"), event_trigger("fs.write")],
            },
        ))
        .await
        .unwrap_err();
    assert!(matches!(err2, SpawnError::InvalidConfig(_)), "got {err2:?}");

    let persisted = rec.list_executions(None).unwrap();
    assert!(!persisted
        .iter()
        .any(|r| r.spec.id.as_str().starts_with("w-104")));

    rec.create_execution(event_exec_spec("w-104-ok", event_trigger("git.commit")))
        .await
        .expect("whitelisted trigger-event execution admits");
}

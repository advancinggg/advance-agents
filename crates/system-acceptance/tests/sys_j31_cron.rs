//! SYS-J-31 scheduled execution journey witnesses (SYS-AC-098, 099, 100).

use std::time::Duration;

use advance_shared_types::execution::{
    BehaviorSessionMode, Environment, ExecutionId, ExecutionSpec, Lifecycle, MisfirePolicy, Target,
    TimeTrigger, Trigger,
};
use system_acceptance::{SystemUnderTest, AGENT_ID};

const J01_SKELETON: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-j01-skeleton.core.wasm");

fn interval_behavior_spec(id: &str, every_ms: u64) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.to_owned()),
        owner_agent_id: AGENT_ID.to_owned(),
        display_name: None,
        enabled: true,
        trigger: Trigger::Time(TimeTrigger::Interval {
            every_ms,
            misfire: MisfirePolicy::Skip,
            jitter_ratio: None,
        }),
        target: Target::Behavior {
            prompt: "scheduled tick".to_owned(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_099_cron_fire_emits_trigger_fired_cron() {
    let sut = SystemUnderTest::builder()
        .with_triggers()
        .build(J01_SKELETON)
        .await;

    sut.execution_reconciler()
        .create_execution(interval_behavior_spec("cron-099", 100))
        .await
        .expect("admit scheduled execution");

    for _ in 0..400 {
        if sut.events().iter().any(|e| {
            e.event_type == "execution.started"
                && e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("cron-099")
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let ev = sut.assert_event("execution.started", |e| {
        e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("cron-099")
    });
    assert_eq!(ev.agent_id, AGENT_ID);
    assert_eq!(
        ev.payload.get("owner_agent_id").and_then(|v| v.as_str()),
        Some(AGENT_ID)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_098_cron_tick_runs_real_guest_started_then_finished() {
    let sut = SystemUnderTest::builder()
        .with_triggers()
        .build(J01_SKELETON)
        .await;

    sut.execution_reconciler()
        .create_execution(interval_behavior_spec("cron-098", 100))
        .await
        .expect("admit scheduled execution");

    let finished_for_id = |e: &advance_shared_types::event::Event| {
        e.event_type == "execution.finished"
            && e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("cron-098")
    };
    for _ in 0..400 {
        if sut.events().iter().any(finished_for_id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let events = sut.events();
    let started_pos = events
        .iter()
        .position(|e| {
            e.event_type == "execution.started"
                && e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("cron-098")
        })
        .expect("execution.started for cron-098 captured");
    let finished_pos = events
        .iter()
        .position(finished_for_id)
        .expect("execution.finished for cron-098 captured");
    assert!(
        started_pos < finished_pos,
        "execution.started (pos {started_pos}) precedes execution.finished (pos {finished_pos})"
    );
    let fin = &events[finished_pos];
    assert!(fin.payload.get("duration_ms").is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_100_cron_jitter_deterministic_distinct_bounded() {
    let sut = SystemUnderTest::builder()
        .with_triggers()
        .build(J01_SKELETON)
        .await;

    let period_ms = 300_000u64;
    let a = sut.cron_jitter("cron-a", "", period_ms);
    let b = sut.cron_jitter("cron-b", "", period_ms);

    assert_eq!(a, sut.cron_jitter("cron-a", "", period_ms));
    assert_ne!(a, b);
    let ratio_bound = Duration::from_millis(((period_ms as f64) * 0.1) as u64);
    assert!(a < ratio_bound && b < ratio_bound);
    let ceiling = Duration::from_millis(900_000);
    assert!(a < ceiling && b < ceiling);
}

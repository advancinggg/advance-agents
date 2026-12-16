//! SYS-J-35 restart catch-up journey witnesses (SYS-AC-112, 113, 114).

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use advance_scheduler::execution_admission::ExecutionAdmissionEngine;
use advance_scheduler::execution_reconciler::{
    BehaviorExecutionDispatcher, ExecutionFireContext, ExecutionReconciler,
    OneShotProgramDispatcher, PersistentProgramSupervisor, SingleWorkspaceLookup,
};
use advance_scheduler::execution_store::ExecutionStateStore;
use advance_scheduler::hook::HookError;
use advance_scheduler::TriggerBusDispatchImpl;
use advance_shared_types::execution::{
    BehaviorSessionMode, Environment, ExecutionId, ExecutionRuntimeStatus, ExecutionSpec,
    Lifecycle, MisfirePolicy, ProgramEntrypoint, Target, TimeTrigger, Trigger,
};
use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

const NOW: i64 = 10_000_000;

#[derive(Default)]
struct MaxObservingDispatcher {
    in_flight: AtomicUsize,
    max_observed: AtomicUsize,
    dispatched: AtomicUsize,
    sleep_ms: u64,
}

#[async_trait]
impl BehaviorExecutionDispatcher for MaxObservingDispatcher {
    async fn dispatch_behavior(
        &self,
        _spec: &ExecutionSpec,
        _prompt: &str,
        _session_mode: BehaviorSessionMode,
        _fire_ctx: &ExecutionFireContext,
        _cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_observed.fetch_max(cur, Ordering::SeqCst);
        if self.sleep_ms > 0 {
            tokio::time::sleep(Duration::from_millis(self.sleep_ms)).await;
        }
        self.dispatched.fetch_add(1, Ordering::SeqCst);
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        Ok(serde_json::json!({"ok": true}))
    }
}

#[async_trait]
impl OneShotProgramDispatcher for MaxObservingDispatcher {
    async fn dispatch_oneshot_program(
        &self,
        _spec: &ExecutionSpec,
        _entrypoint: &ProgramEntrypoint,
        _agent_workspace: &Path,
        _fire_ctx: &ExecutionFireContext,
        _cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        Ok(serde_json::Value::Null)
    }
}

#[async_trait]
impl PersistentProgramSupervisor for MaxObservingDispatcher {
    async fn run_persistent_program(
        &self,
        _spec: &ExecutionSpec,
        _entrypoint: &ProgramEntrypoint,
        _agent_workspace: &Path,
        _shutdown_grace_ms: u64,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        cancel.cancelled().await;
        Ok(())
    }
}

fn oneshot_spec(id: &str, unix_ms: i64) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.into()),
        owner_agent_id: "agent:root".into(),
        display_name: None,
        enabled: true,
        trigger: Trigger::Time(TimeTrigger::At {
            unix_ms,
            misfire: MisfirePolicy::CatchUpOnce,
        }),
        target: Target::Behavior {
            prompt: "catchup".into(),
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

fn interval_spec(id: &str, every_ms: u64) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.into()),
        owner_agent_id: "agent:root".into(),
        display_name: None,
        enabled: true,
        trigger: Trigger::Time(TimeTrigger::Interval {
            every_ms,
            misfire: MisfirePolicy::CatchUpOnce,
            jitter_ratio: None,
        }),
        target: Target::Behavior {
            prompt: "recurring catchup".into(),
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

fn build_reconciler(
    home: &Path,
    store: Arc<ExecutionStateStore>,
    disp: Arc<MaxObservingDispatcher>,
) -> (Arc<ExecutionReconciler>, CancellationToken) {
    let cancel = CancellationToken::new();
    let rec = Arc::new(ExecutionReconciler::new(
        Arc::new(ExecutionAdmissionEngine::new()),
        store,
        Arc::new(SingleWorkspaceLookup {
            owner_agent_id: "agent:root".into(),
            workspace_path: home.to_path_buf(),
        }),
        Arc::new(TriggerBusDispatchImpl::new()),
        Arc::clone(&disp) as Arc<dyn BehaviorExecutionDispatcher>,
        Arc::clone(&disp) as Arc<dyn OneShotProgramDispatcher>,
        disp as Arc<dyn PersistentProgramSupervisor>,
        cancel.clone(),
    ));
    (rec, cancel)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_112_oneshot_catchup_fires_once_and_clears() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(ExecutionStateStore::open_for_home(tmp.path()).unwrap());
    let spec = oneshot_spec("os-112", NOW - 1_000);
    store
        .upsert_execution(
            &spec,
            ExecutionRuntimeStatus::Armed,
            None,
            Some(NOW - 1_000),
            NOW - 5_000,
            false,
        )
        .expect("seed overdue oneshot");

    let d1 = Arc::new(MaxObservingDispatcher::default());
    let (rec1, cancel1) = build_reconciler(tmp.path(), Arc::clone(&store), Arc::clone(&d1));
    let count1 = rec1.run_misfire_catchup_pass(NOW).await;
    assert_eq!(count1, 1);
    assert_eq!(d1.dispatched.load(Ordering::SeqCst), 1);

    let row = store
        .get_execution("os-112")
        .expect("get")
        .expect("present");
    assert_eq!(row.expected_next_fire_at_ms, None);
    assert_eq!(row.runtime_status, ExecutionRuntimeStatus::Completed);

    let count2 = rec1.run_misfire_catchup_pass(NOW).await;
    assert_eq!(count2, 0);
    assert_eq!(d1.dispatched.load(Ordering::SeqCst), 1);
    cancel1.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_113_recurring_catchup_fires_once_and_reschedules() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(ExecutionStateStore::open_for_home(tmp.path()).unwrap());
    let spec = interval_spec("rec-113", 5_000);
    store
        .upsert_execution(
            &spec,
            ExecutionRuntimeStatus::Armed,
            None,
            Some(NOW - 25_000),
            NOW - 30_000,
            false,
        )
        .expect("seed overdue recurring");

    let d = Arc::new(MaxObservingDispatcher::default());
    let (rec, cancel) = build_reconciler(tmp.path(), Arc::clone(&store), Arc::clone(&d));
    let count = rec.run_misfire_catchup_pass(NOW).await;
    assert_eq!(count, 1);
    assert_eq!(d.dispatched.load(Ordering::SeqCst), 1);

    let row = store
        .get_execution("rec-113")
        .expect("get")
        .expect("present");
    assert_eq!(row.expected_next_fire_at_ms, Some(NOW + 5_000));
    cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sys_ac_114_concurrent_catchup_bounded_by_3() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(ExecutionStateStore::open_for_home(tmp.path()).unwrap());
    for i in 0..10 {
        let id = format!("c{i}");
        let spec = oneshot_spec(&id, NOW - 1_000);
        store
            .upsert_execution(
                &spec,
                ExecutionRuntimeStatus::Armed,
                None,
                Some(NOW - 1_000),
                NOW - 5_000,
                false,
            )
            .expect("insert");
    }

    let mock = Arc::new(MaxObservingDispatcher {
        sleep_ms: 30,
        ..Default::default()
    });
    let (rec, cancel) = build_reconciler(tmp.path(), Arc::clone(&store), Arc::clone(&mock));
    let count = rec.run_misfire_catchup_pass(NOW).await;
    assert_eq!(count, 10);
    assert_eq!(mock.dispatched.load(Ordering::SeqCst), 10);
    let peak = mock.max_observed.load(Ordering::SeqCst);
    assert!(
        peak <= 3,
        "concurrency bounded by semaphore=3; observed peak {peak}"
    );
    assert!(peak >= 2, "cap stressed (peak >= 2); observed {peak}");
    cancel.cancel();
}

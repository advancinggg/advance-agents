//! Integration tests for 4-axis Agent-owned `ExecutionSpec` admission, reconciliation,
//! `ExecutionBreakerGate` (`"behavior" | "program:oneshot" | "program:persistent"`),
//! and `ExecutionStateStore` persistence.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use advance_scheduler::hook::{ExecutionBreakerGate, HookError};
use advance_scheduler::{
    AgentWorkspaceLookup, BehaviorExecutionDispatcher, BehaviorSessionMode, Environment,
    EventSource, EventTrigger, ExecutionAdmissionEngine, ExecutionFireContext, ExecutionId,
    ExecutionReconciler, ExecutionRuntimeStatus, ExecutionSpec, ExecutionStateStore, Lifecycle,
    OneShotProgramDispatcher, PersistentProgramSupervisor, ProgramEntrypoint, RestartPolicy,
    SpawnError, StaticNativeCatalog, SubmitSubsetGate, SubsetGateAuthorityAdapter, Target,
    TimeTrigger, Trigger, TriggerBusDispatchImpl, TriggerCardinality,
};
use advance_shared_types::agent_tree::Capability;
use advance_shared_types::capability::{CapParams, CapabilityId};
use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

struct AllowSubsetGate {
    allowed: Vec<String>,
}

impl SubmitSubsetGate for AllowSubsetGate {
    fn check(&self, _submitter: &str, requested: &[Capability]) -> Result<(), SpawnError> {
        for cap in requested {
            if !self.allowed.iter().any(|a| a == cap.id.as_ref()) {
                return Err(SpawnError::SubsetViolation(format!(
                    "capability {} not granted",
                    cap.id.as_ref()
                )));
            }
        }
        Ok(())
    }
}

fn make_engine() -> ExecutionAdmissionEngine {
    let mut catalog = StaticNativeCatalog::default();
    catalog.callables.insert("fs__read".into());
    catalog.services.insert("sync_indexer".into());
    let subset: Arc<dyn SubmitSubsetGate> = Arc::new(AllowSubsetGate {
        allowed: vec!["fs".into(), "http".into()],
    });
    ExecutionAdmissionEngine::new()
        .with_authority_gate(Arc::new(SubsetGateAuthorityAdapter::new(subset)))
        .with_native_catalog(Arc::new(catalog))
        .with_max_executions_per_agent(4)
}

fn base_oneshot_program(id: &str) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.into()),
        owner_agent_id: "agent-alpha".into(),
        display_name: Some(id.into()),
        enabled: true,
        trigger: Trigger::Manual,
        target: Target::Program {
            entrypoint: ProgramEntrypoint::Callable {
                name: "fs__read".into(),
                args: serde_json::json!({"path": "notes.md"}),
            },
            output_dir: None,
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: Some(2_000),
            retry: None,
        },
        environment: Environment::Native,
        capabilities: vec![Capability {
            id: CapabilityId::new("fs"),
            params: CapParams::empty(),
        }],
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    }
}

#[test]
fn admission_enforces_program_forbidden_controller_caps_subset_quota_and_cron_tz() {
    let engine = make_engine();

    // 1. Valid 5-field cron with IANA timezone passes admission.
    let mut cron_spec = base_oneshot_program("daily-digest");
    cron_spec.trigger = Trigger::Time(TimeTrigger::Cron {
        expr: "30 9 * * 1-5".into(),
        timezone: "America/Los_Angeles".into(),
        misfire: Default::default(),
        jitter_ratio: Some(0.1),
    });
    let now_ms = 1_750_000_000_000;
    assert!(engine.validate(&cron_spec, None, None, 0, now_ms).is_ok());

    // 2. Controller capabilities are forbidden on Target::Program workers.
    for forbidden in [
        "lifecycle.spawn-child",
        "lifecycle.spawn-sub",
        "lifecycle.submit-decomposition",
    ] {
        let mut bad = base_oneshot_program("bad-worker");
        bad.capabilities = vec![Capability {
            id: CapabilityId::new(forbidden),
            params: CapParams::empty(),
        }];
        let err = engine.validate(&bad, None, None, 0, now_ms).unwrap_err();
        assert!(matches!(err, SpawnError::CapabilityDenied(_)));
    }

    // 3. Capability outside owner Agent's active grants fails SubsetViolation.
    let mut ungranted = base_oneshot_program("ungranted");
    ungranted.capabilities = vec![Capability {
        id: CapabilityId::new("secrets"),
        params: CapParams::empty(),
    }];
    assert!(matches!(
        engine.validate(&ungranted, None, None, 0, now_ms),
        Err(SpawnError::SubsetViolation(_))
    ));

    // 4. Per-agent quota enforced at max_executions_per_agent (4).
    let ok_spec = base_oneshot_program("over-quota");
    assert!(matches!(
        engine.validate(&ok_spec, None, None, 4, now_ms),
        Err(SpawnError::ResourceLimit(_))
    ));

    // 5. FileWatch traversal outside workspace rejected.
    let mut traversal = base_oneshot_program("watch-escape");
    traversal.trigger = Trigger::Event(EventTrigger {
        cardinality: TriggerCardinality::Continuous,
        source: EventSource::FileWatch {
            paths: vec!["../outside".into()],
            glob: None,
            debounce_ms: 500,
        },
    });
    assert!(matches!(
        engine.validate(&traversal, None, None, 0, now_ms),
        Err(SpawnError::InvalidConfig(_))
    ));
}

struct TempWorkspace(PathBuf);
impl AgentWorkspaceLookup for TempWorkspace {
    fn resolve_agent_workspace(&self, agent_id: &str) -> Option<(String, PathBuf)> {
        Some((agent_id.to_owned(), self.0.clone()))
    }
    fn list_agent_workspaces(&self) -> Vec<(String, PathBuf)> {
        vec![("agent-alpha".into(), self.0.clone())]
    }
}

struct CountingBehaviorDispatcher(AtomicUsize);
#[async_trait]
impl BehaviorExecutionDispatcher for CountingBehaviorDispatcher {
    async fn dispatch_behavior(
        &self,
        _spec: &ExecutionSpec,
        _prompt: &str,
        _session_mode: BehaviorSessionMode,
        _ctx: &ExecutionFireContext,
        _cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"ok": true}))
    }
}

struct CountingProgramDispatcher(AtomicUsize);
#[async_trait]
impl OneShotProgramDispatcher for CountingProgramDispatcher {
    async fn dispatch_oneshot_program(
        &self,
        _spec: &ExecutionSpec,
        _entrypoint: &ProgramEntrypoint,
        _workspace_root: &Path,
        _ctx: &ExecutionFireContext,
        _cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"ran": true}))
    }
}

struct NoopPersistentSupervisor;
#[async_trait]
impl PersistentProgramSupervisor for NoopPersistentSupervisor {
    async fn run_persistent_program(
        &self,
        _spec: &ExecutionSpec,
        _entrypoint: &ProgramEntrypoint,
        _workspace_root: &Path,
        _shutdown_grace_ms: u64,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        cancel.cancelled().await;
        Ok(())
    }
}

struct ToggleExecutionBreaker {
    blocked_kind: Mutex<Option<String>>,
}

impl ExecutionBreakerGate for ToggleExecutionBreaker {
    fn is_open_execution_kind(&self, kind: &str) -> Option<String> {
        let guard = self.blocked_kind.lock().unwrap();
        if guard.as_deref() == Some(kind) {
            Some("operator_open".into())
        } else {
            None
        }
    }
}

#[tokio::test]
async fn execution_breaker_gate_blocks_open_execution_kind_independently() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path().join("agent-alpha");
    std::fs::create_dir_all(ws.join(".agent")).unwrap();
    let store = Arc::new(ExecutionStateStore::open_for_home(tmp.path()).unwrap());
    let admission = Arc::new(make_engine());
    let behavior_disp = Arc::new(CountingBehaviorDispatcher(AtomicUsize::new(0)));
    let program_disp = Arc::new(CountingProgramDispatcher(AtomicUsize::new(0)));
    let gate = Arc::new(ToggleExecutionBreaker {
        blocked_kind: Mutex::new(Some("program:oneshot".into())),
    });
    let cancel = CancellationToken::new();

    let reconciler = Arc::new(
        ExecutionReconciler::new(
            admission,
            Arc::clone(&store),
            Arc::new(TempWorkspace(ws)),
            Arc::new(TriggerBusDispatchImpl::new()),
            behavior_disp.clone(),
            program_disp.clone(),
            Arc::new(NoopPersistentSupervisor),
            cancel.clone(),
        )
        .with_execution_breaker_gate(gate.clone()),
    );

    let prog_spec = base_oneshot_program("prog-1");
    assert_eq!(prog_spec.breaker_execution_kind(), "program:oneshot");
    reconciler.create_execution(prog_spec).await.unwrap();

    let mut beh_spec = base_oneshot_program("beh-1");
    beh_spec.target = Target::Behavior {
        prompt: "Summarize updates".into(),
        session_mode: BehaviorSessionMode::IsolatedSubTurn,
    };
    beh_spec.capabilities.clear();
    assert_eq!(beh_spec.breaker_execution_kind(), "behavior");
    reconciler.create_execution(beh_spec).await.unwrap();

    // Trigger both manually while `program:oneshot` breaker is OPEN.
    reconciler
        .control_execution("prog-1", advance_scheduler::ExecutionControlAction::RunNow)
        .await
        .unwrap();
    reconciler
        .control_execution("beh-1", advance_scheduler::ExecutionControlAction::RunNow)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        program_disp.0.load(Ordering::SeqCst),
        0,
        "program:oneshot must be blocked while its execution-kind breaker is open"
    );
    assert_eq!(
        behavior_disp.0.load(Ordering::SeqCst),
        1,
        "behavior execution must proceed independently when only program:oneshot is open"
    );
    let prog_row = store.get_execution("prog-1").unwrap().unwrap();
    assert_eq!(prog_row.runtime_status, ExecutionRuntimeStatus::Degraded);
    assert!(prog_row
        .last_error
        .as_deref()
        .unwrap_or_default()
        .contains("execution-kind breaker"));

    // Close the breaker and re-run `prog-1`: now it executes cleanly!
    *gate.blocked_kind.lock().unwrap() = None;
    reconciler
        .control_execution("prog-1", advance_scheduler::ExecutionControlAction::RunNow)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(program_disp.0.load(Ordering::SeqCst), 1);
    cancel.cancel();
    let _ = RestartPolicy::OnFailure;
}

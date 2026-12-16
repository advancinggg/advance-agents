//! Orthogonal Agent-Owned `ExecutionReconciler` (`CONTRACT-260` / `CONTRACT-261`).
//!
//! Coordinates live execution lifecycle across all 4 axes (`Trigger × Target × Lifecycle × Environment`):
//! - Per-execution child [`CancellationToken`] (`exec_cancel`) + per-firing [`CancellationToken`]
//!   (`current_fire_cancel`) for real dynamic arm, pause, resume, run-now, stop, restart, update,
//!   and delete.
//! - Agent termination cascade (`terminate_all_for_agent`) immediately cancelling & disarming every
//!   execution owned by a terminated Child or Sub Agent.
//! - Wall-clock sleep-jump detector (`> 5s` jump triggers `reconcile_misfires` via SQLite
//!   `BEGIN IMMEDIATE` CAS).
//! - 3-layer `EventBus -> TriggerBus` self-trigger cycle guard:
//!     (a) exclude internal runtime-churn topics + `[turn]`/`[checkpoint]` `git.commit`s by default,
//!     (b) drop self-originated `origin_execution_id == spec.id` unless explicitly opted in,
//!     (c) `trigger_chain_depth <= 4` circuit breaker tripping execution to `Paused(CircuitTripped)`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use advance_shared_types::event::Event;
use advance_shared_types::execution::{
    BehaviorSessionMode, EventSource, ExecutionControlAction, ExecutionFireRecord, ExecutionId,
    ExecutionPauseReason, ExecutionRuntimeStatus, ExecutionSpec, Lifecycle, ProgramEntrypoint,
    RestartBackoffConfig, RestartPolicy, Target, TimeTrigger, Trigger, TriggerCardinality,
    TriggerFilter,
};
use advance_shared_types::traits::EventBusEmit;
use async_trait::async_trait;
use chrono::Utc;
use serde_json::json;
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio_util::sync::CancellationToken;

use crate::contracts::{SchedulerExtension, TriggerBusDispatch};
use crate::cron::compute_jitter;
use crate::execution_admission::{compute_next_fire_ms, ExecutionAdmissionEngine};
use crate::execution_cron::ParsedCron;
use crate::execution_store::{
    read_agent_executions_yaml, write_agent_executions_yaml, AgentExecutionCounts,
    ExecutionRuntimeRow, ExecutionStateStore, ExecutionStoreError, MisfireDecision,
};
use crate::hook::{ExecutionBreakerGate, HookError};
use crate::notify_file_watch::NotifyFileWatchSource;
use crate::output::write_result_to_dir;
use crate::trigger_bus::{DispatchedEntry, TriggerBusDispatchImpl};
use crate::trigger_source::TriggerFireEvent;
use crate::types::{
    now_unix_ms, ComponentEvent, RunResult, RunStatus, SchedulerTick, SpawnError, SubscriptionId,
    TriggerFilter as LegacyTriggerFilter, TriggerSubscription,
};

/// Wall-clock jump threshold (`> 5_000 ms`) triggering immediate `reconcile_misfires`.
pub const WALL_CLOCK_SLEEP_JUMP_THRESHOLD_MS: i64 = 5_000;

/// Maximum causal trigger chain depth before tripping `Paused(CircuitTripped)`.
pub const EXECUTION_MAX_TRIGGER_CHAIN_DEPTH: u32 = 4;

/// Default hourly firing ceiling for `Target::Behavior` when `ExecutionLimits.max_fires_per_hour`
/// is unspecified.
pub const DEFAULT_BEHAVIOR_MAX_FIRES_PER_HOUR: u32 = 120;

/// Causal metadata passed into `Target::Behavior` or `Target::Program` invocations.
#[derive(Clone, Debug)]
pub struct ExecutionFireContext {
    pub execution_id: ExecutionId,
    pub owner_agent_id: String,
    pub slot_key: String,
    pub trigger_kind: String,
    pub trigger_chain_id: String,
    pub chain_depth: u32,
    pub trigger_payload: serde_json::Value,
}

/// Port resolving an owning Agent's workspace directory and optional aliases (handle <-> UUID).
pub trait AgentWorkspaceLookup: Send + Sync {
    /// Return `(canonical_owner_id, workspace_path)` for `agent_id_or_handle`, if the Agent exists.
    fn resolve_agent_workspace(&self, agent_id_or_handle: &str) -> Option<(String, PathBuf)>;

    /// Return all known `(canonical_owner_id, workspace_path)` territories in the Home.
    fn list_agent_workspaces(&self) -> Vec<(String, PathBuf)>;
}

/// Static / single-root workspace lookup useful for unit tests and single-agent setups.
pub struct SingleWorkspaceLookup {
    pub owner_agent_id: String,
    pub workspace_path: PathBuf,
}

impl AgentWorkspaceLookup for SingleWorkspaceLookup {
    fn resolve_agent_workspace(&self, agent_id_or_handle: &str) -> Option<(String, PathBuf)> {
        if agent_id_or_handle == self.owner_agent_id || agent_id_or_handle == "root" {
            Some((self.owner_agent_id.clone(), self.workspace_path.clone()))
        } else {
            None
        }
    }

    fn list_agent_workspaces(&self) -> Vec<(String, PathBuf)> {
        vec![(self.owner_agent_id.clone(), self.workspace_path.clone())]
    }
}

/// Port dispatching `Target::Behavior` turns (`Main` mailbox wake vs `IsolatedSubTurn`).
#[async_trait]
pub trait BehaviorExecutionDispatcher: Send + Sync {
    async fn dispatch_behavior(
        &self,
        spec: &ExecutionSpec,
        prompt: &str,
        session_mode: BehaviorSessionMode,
        fire_ctx: &ExecutionFireContext,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError>;
}

/// Port dispatching `Target::Program` (`Lifecycle::OneShot`) across `Native | Wasm | OsSandbox`.
#[async_trait]
pub trait OneShotProgramDispatcher: Send + Sync {
    async fn dispatch_oneshot_program(
        &self,
        spec: &ExecutionSpec,
        entrypoint: &ProgramEntrypoint,
        agent_workspace: &Path,
        fire_ctx: &ExecutionFireContext,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError>;
}

/// Port supervising `Target::Program` (`Lifecycle::Persistent`) across `Native | Wasm | OsSandbox`.
#[async_trait]
pub trait PersistentProgramSupervisor: Send + Sync {
    async fn run_persistent_program(
        &self,
        spec: &ExecutionSpec,
        entrypoint: &ProgramEntrypoint,
        agent_workspace: &Path,
        shutdown_grace_ms: u64,
        cancel: CancellationToken,
    ) -> Result<(), HookError>;
}

/// Dynamic route registration port implemented by the multiplexed `WebhookRouter`.
pub trait WebhookRouteRegistrar: Send + Sync {
    fn register_webhook(
        &self,
        execution_id: &ExecutionId,
        owner_agent_id: &str,
        custom_path: Option<&str>,
        secret_ref: &str,
        tx: mpsc::Sender<TriggerFireEvent>,
    ) -> Result<Vec<String>, String>;

    fn unregister_webhook(&self, execution_id: &ExecutionId);
}

/// Hook notifying C218/C219 `RegistrySensitiveParamsSource` whenever an Agent's union of
/// `ExecutionSpec.sensitive_params` changes.
pub trait SensitiveParamsUpdateSink: Send + Sync {
    fn update_agent_sensitive_params(&self, owner_agent_id: &str, union_names: Vec<String>);
}

struct NoopEventBus;
impl EventBusEmit for NoopEventBus {
    fn emit(&self, _event: Event) {}
}

struct ActiveExecutionHandle {
    owner_agent_id: String,
    spec_digest: [u8; 32],
    exec_cancel: CancellationToken,
    current_fire_cancel: Arc<std::sync::Mutex<Option<CancellationToken>>>,
    join: tokio::task::JoinHandle<()>,
}

/// Live reconciler and supervisor for all Agent-owned [`ExecutionSpec`]s in a Home.
pub struct ExecutionReconciler {
    admission: Arc<ExecutionAdmissionEngine>,
    store: Arc<ExecutionStateStore>,
    workspaces: Arc<dyn AgentWorkspaceLookup>,
    trigger_bus: Arc<TriggerBusDispatchImpl>,
    file_watch: Arc<NotifyFileWatchSource>,
    event_bus: Arc<dyn EventBusEmit>,
    behavior_dispatcher: Arc<dyn BehaviorExecutionDispatcher>,
    program_dispatcher: Arc<dyn OneShotProgramDispatcher>,
    persistent_supervisor: Arc<dyn PersistentProgramSupervisor>,
    webhook_registrar: Option<Arc<dyn WebhookRouteRegistrar>>,
    sensitive_params_sink: Option<Arc<dyn SensitiveParamsUpdateSink>>,
    breaker_gate: Option<Arc<dyn ExecutionBreakerGate>>,
    mailbox_tx: broadcast::Sender<(String, Option<String>)>,
    root_cancel: CancellationToken,
    runtime_handle: Option<tokio::runtime::Handle>,
    active: Mutex<HashMap<ExecutionId, ActiveExecutionHandle>>,
    last_tick_wall_ms: AtomicI64,
}

impl ExecutionReconciler {
    pub fn new(
        admission: Arc<ExecutionAdmissionEngine>,
        store: Arc<ExecutionStateStore>,
        workspaces: Arc<dyn AgentWorkspaceLookup>,
        trigger_bus: Arc<TriggerBusDispatchImpl>,
        behavior_dispatcher: Arc<dyn BehaviorExecutionDispatcher>,
        program_dispatcher: Arc<dyn OneShotProgramDispatcher>,
        persistent_supervisor: Arc<dyn PersistentProgramSupervisor>,
        root_cancel: CancellationToken,
    ) -> Self {
        let (mailbox_tx, _) = broadcast::channel(256);
        Self {
            admission,
            store,
            workspaces,
            trigger_bus,
            file_watch: Arc::new(NotifyFileWatchSource::new()),
            event_bus: Arc::new(NoopEventBus),
            behavior_dispatcher,
            program_dispatcher,
            persistent_supervisor,
            webhook_registrar: None,
            sensitive_params_sink: None,
            breaker_gate: None,
            mailbox_tx,
            root_cancel,
            runtime_handle: tokio::runtime::Handle::try_current().ok(),
            active: Mutex::new(HashMap::new()),
            last_tick_wall_ms: AtomicI64::new(now_unix_ms()),
        }
    }

    pub fn with_event_bus(mut self, bus: Arc<dyn EventBusEmit>) -> Self {
        self.event_bus = bus;
        self
    }

    pub fn with_webhook_registrar(mut self, reg: Arc<dyn WebhookRouteRegistrar>) -> Self {
        self.webhook_registrar = Some(reg);
        self
    }

    pub fn with_sensitive_params_sink(mut self, sink: Arc<dyn SensitiveParamsUpdateSink>) -> Self {
        self.sensitive_params_sink = Some(sink);
        self
    }

    pub fn with_execution_breaker_gate(mut self, gate: Arc<dyn ExecutionBreakerGate>) -> Self {
        self.breaker_gate = Some(gate);
        self
    }

    pub fn with_runtime_handle(mut self, handle: tokio::runtime::Handle) -> Self {
        self.runtime_handle = Some(handle);
        self
    }

    fn spawn_task<F>(&self, fut: F) -> tokio::task::JoinHandle<F::Output>
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        match &self.runtime_handle {
            Some(h) => h.spawn(fut),
            None => tokio::spawn(fut),
        }
    }

    pub fn store(&self) -> &Arc<ExecutionStateStore> {
        &self.store
    }

    pub fn admission(&self) -> &Arc<ExecutionAdmissionEngine> {
        &self.admission
    }

    pub fn trigger_bus(&self) -> &Arc<TriggerBusDispatchImpl> {
        &self.trigger_bus
    }

    /// Notify any `EventSource::MailboxMessage` listeners that a message arrived for `agent_id`.
    pub fn notify_mailbox_message(&self, agent_id: &str, from: Option<&str>) {
        let _ = self
            .mailbox_tx
            .send((agent_id.to_owned(), from.map(str::to_owned)));
    }

    /// Reconcile declarative `<agent_ws>/.agent/executions.yaml` files across all known Agent
    /// territories at boot, run `reconcile_misfires`, and arm all active executions (including
    /// firing `Trigger::Startup` once).
    pub async fn reconcile_boot(self: &Arc<Self>) -> Result<(), SpawnError> {
        let now_ms = now_unix_ms();
        self.last_tick_wall_ms.store(now_ms, Ordering::SeqCst);

        let territories = self.workspaces.list_agent_workspaces();
        for (canonical_agent_id, ws_path) in territories {
            let doc = match read_agent_executions_yaml(&ws_path) {
                Ok(d) => d,
                Err(e) => {
                    return Err(SpawnError::InvalidConfig(format!(
                        "load {}: {e}",
                        ws_path.join(".agent/executions.yaml").display()
                    )));
                }
            };
            if doc.executions.is_empty() {
                continue;
            }
            let ws_owner_device = doc.owner_device_id.as_deref();
            for mut spec in doc.executions {
                spec.owner_agent_id = canonical_agent_id.clone();
                if self
                    .admission
                    .check_device_fence(&spec, ws_owner_device)
                    .is_err()
                {
                    let _ = self.store.upsert_execution(
                        &spec,
                        ExecutionRuntimeStatus::Paused,
                        Some(ExecutionPauseReason::DeviceFenced),
                        None,
                        now_ms,
                        false,
                    );
                    continue;
                }
                let existing = self
                    .store
                    .get_execution(spec.id.as_str())
                    .map_err(store_err_to_spawn)?;
                let count = self
                    .store
                    .list_for_agent(&canonical_agent_id)
                    .map_err(store_err_to_spawn)?
                    .into_iter()
                    .filter(|r| r.spec.id != spec.id)
                    .count();
                let validated_next = self.admission.validate(
                    &spec,
                    Some(&ws_path),
                    ws_owner_device,
                    count,
                    now_ms,
                )?;
                let (status, pause_reason, next_fire) = if !spec.enabled {
                    (
                        ExecutionRuntimeStatus::Paused,
                        Some(ExecutionPauseReason::Disabled),
                        None,
                    )
                } else if let Some(prev) = existing {
                    if prev.runtime_status == ExecutionRuntimeStatus::Paused {
                        (ExecutionRuntimeStatus::Paused, prev.pause_reason, None)
                    } else {
                        // Preserve overdue `expected_next_fire_at_ms` across restart so
                        // `reconcile_misfires` below sees missed downtime slots!
                        let nf = prev.expected_next_fire_at_ms.or(validated_next);
                        (ExecutionRuntimeStatus::Armed, None, nf)
                    }
                } else {
                    (ExecutionRuntimeStatus::Armed, None, validated_next)
                };
                self.store
                    .upsert_execution(&spec, status, pause_reason, next_fire, now_ms, false)
                    .map_err(store_err_to_spawn)?;
            }
            self.refresh_sensitive_params_for(&canonical_agent_id);
        }

        // Run boot misfire reconciliation before arming live timers.
        self.run_misfire_catchup_pass(now_ms).await;

        // Arm all currently `Armed` rows (firing `Trigger::Startup` on boot!).
        let rows = self.store.list_all().map_err(store_err_to_spawn)?;
        for row in rows {
            if row.spec.enabled && row.runtime_status == ExecutionRuntimeStatus::Armed {
                self.spawn_handle_for(row.spec, true).await;
            }
        }
        Ok(())
    }

    /// Create and arm a new Agent-owned [`ExecutionSpec`], persisting atomically to
    /// `<agent_ws>/.agent/executions.yaml` and `<home>/.runtime/executions.db`.
    pub async fn create_execution(
        self: &Arc<Self>,
        mut spec: ExecutionSpec,
    ) -> Result<ExecutionRuntimeRow, SpawnError> {
        let (canonical_owner, ws_path) = self
            .workspaces
            .resolve_agent_workspace(&spec.owner_agent_id)
            .ok_or_else(|| {
                SpawnError::InvalidConfig(format!(
                    "unknown owner_agent_id {:?}",
                    spec.owner_agent_id
                ))
            })?;
        spec.owner_agent_id = canonical_owner.clone();

        if self
            .store
            .get_execution(spec.id.as_str())
            .map_err(store_err_to_spawn)?
            .is_some()
        {
            return Err(SpawnError::AlreadyExists(format!(
                "execution {:?} already exists",
                spec.id.0
            )));
        }

        let mut yaml_doc = read_agent_executions_yaml(&ws_path).map_err(store_err_to_spawn)?;
        let current_count = self
            .store
            .list_for_agent(&canonical_owner)
            .map_err(store_err_to_spawn)?
            .len();
        let now_ms = now_unix_ms();
        let next_fire = self.admission.validate(
            &spec,
            Some(&ws_path),
            yaml_doc.owner_device_id.as_deref(),
            current_count,
            now_ms,
        )?;

        let (initial_status, pause_reason) = if spec.enabled {
            (ExecutionRuntimeStatus::Armed, None)
        } else {
            (
                ExecutionRuntimeStatus::Paused,
                Some(ExecutionPauseReason::Disabled),
            )
        };

        let row = self
            .store
            .upsert_execution(&spec, initial_status, pause_reason, next_fire, now_ms, true)
            .map_err(store_err_to_spawn)?;

        yaml_doc.executions.retain(|e| e.id != spec.id);
        yaml_doc.executions.push(spec.clone());
        if let Err(e) = write_agent_executions_yaml(&ws_path, &yaml_doc) {
            let _ = self.store.delete_execution(spec.id.as_str());
            return Err(store_err_to_spawn(e));
        }

        self.refresh_sensitive_params_for(&canonical_owner);
        self.emit_lifecycle_event("execution.created", &spec, initial_status, None, None);

        if spec.enabled {
            self.spawn_handle_for(spec, false).await;
        }

        self.store
            .get_execution(row.spec.id.as_str())
            .map_err(store_err_to_spawn)?
            .ok_or_else(|| SpawnError::InvalidConfig("created execution vanished".into()))
    }

    /// Update an existing [`ExecutionSpec`], re-validating admission gates, writing
    /// `<agent_ws>/.agent/executions.yaml`, cancelling the old handle, and hot-arming the new one.
    pub async fn update_execution(
        self: &Arc<Self>,
        mut updated: ExecutionSpec,
    ) -> Result<ExecutionRuntimeRow, SpawnError> {
        let existing = self
            .store
            .get_execution(updated.id.as_str())
            .map_err(store_err_to_spawn)?
            .ok_or_else(|| {
                SpawnError::InvalidConfig(format!("execution {:?} not found", updated.id.0))
            })?;

        // Owner is immutable across updates.
        updated.owner_agent_id = existing.spec.owner_agent_id.clone();
        let (_, ws_path) = self
            .workspaces
            .resolve_agent_workspace(&updated.owner_agent_id)
            .ok_or_else(|| {
                SpawnError::InvalidConfig(format!(
                    "workspace missing for {:?}",
                    updated.owner_agent_id
                ))
            })?;

        let mut yaml_doc = read_agent_executions_yaml(&ws_path).map_err(store_err_to_spawn)?;
        let sibling_count = self
            .store
            .list_for_agent(&updated.owner_agent_id)
            .map_err(store_err_to_spawn)?
            .into_iter()
            .filter(|r| r.spec.id != updated.id)
            .count();

        let now_ms = now_unix_ms();
        let next_fire = self.admission.validate(
            &updated,
            Some(&ws_path),
            yaml_doc.owner_device_id.as_deref(),
            sibling_count,
            now_ms,
        )?;

        self.cancel_and_remove_handle(&updated.id).await;

        let (status, pause_reason) = if updated.enabled {
            (ExecutionRuntimeStatus::Armed, None)
        } else {
            (
                ExecutionRuntimeStatus::Paused,
                Some(ExecutionPauseReason::Disabled),
            )
        };

        self.store
            .upsert_execution(&updated, status, pause_reason, next_fire, now_ms, false)
            .map_err(store_err_to_spawn)?;

        yaml_doc.executions.retain(|e| e.id != updated.id);
        yaml_doc.executions.push(updated.clone());
        write_agent_executions_yaml(&ws_path, &yaml_doc).map_err(store_err_to_spawn)?;

        self.refresh_sensitive_params_for(&updated.owner_agent_id);
        self.emit_lifecycle_event("execution.updated", &updated, status, None, None);

        if updated.enabled {
            self.spawn_handle_for(updated.clone(), false).await;
        }

        self.store
            .get_execution(updated.id.as_str())
            .map_err(store_err_to_spawn)?
            .ok_or_else(|| SpawnError::InvalidConfig("updated execution missing".into()))
    }

    /// Execute a dynamic control action (`pause | resume | run_now | stop | restart`).
    pub async fn control_execution(
        self: &Arc<Self>,
        execution_id: &str,
        action: ExecutionControlAction,
    ) -> Result<ExecutionRuntimeRow, SpawnError> {
        let row = self
            .store
            .get_execution(execution_id)
            .map_err(store_err_to_spawn)?
            .ok_or_else(|| {
                SpawnError::InvalidConfig(format!("execution {execution_id:?} not found"))
            })?;
        let now_ms = now_unix_ms();

        match action {
            ExecutionControlAction::Pause => {
                self.cancel_and_remove_handle(&row.spec.id).await;
                let updated = self
                    .store
                    .update_status(
                        execution_id,
                        ExecutionRuntimeStatus::Paused,
                        Some(ExecutionPauseReason::Operator),
                        Some(None),
                        None,
                        now_ms,
                    )
                    .map_err(store_err_to_spawn)?;
                self.emit_lifecycle_event(
                    "execution.paused",
                    &updated.spec,
                    ExecutionRuntimeStatus::Paused,
                    Some("operator"),
                    None,
                );
                Ok(updated)
            }
            ExecutionControlAction::Resume => {
                let mut spec = row.spec.clone();
                if !spec.enabled {
                    spec.enabled = true;
                    if let Some((_, ws_path)) = self
                        .workspaces
                        .resolve_agent_workspace(&spec.owner_agent_id)
                    {
                        if let Ok(mut doc) = read_agent_executions_yaml(&ws_path) {
                            doc.executions.retain(|e| e.id != spec.id);
                            doc.executions.push(spec.clone());
                            let _ = write_agent_executions_yaml(&ws_path, &doc);
                        }
                    }
                }
                self.cancel_and_remove_handle(&spec.id).await;
                let next_fire = compute_next_fire_ms(&spec.trigger, now_ms);
                let updated = self
                    .store
                    .upsert_execution(
                        &spec,
                        ExecutionRuntimeStatus::Armed,
                        None,
                        next_fire,
                        now_ms,
                        false,
                    )
                    .map_err(store_err_to_spawn)?;
                self.emit_lifecycle_event(
                    "execution.resumed",
                    &spec,
                    ExecutionRuntimeStatus::Armed,
                    None,
                    None,
                );
                self.spawn_handle_for(spec, true).await;
                Ok(self
                    .store
                    .get_execution(execution_id)
                    .map_err(store_err_to_spawn)?
                    .unwrap_or(updated))
            }
            ExecutionControlAction::RunNow => {
                if row.spec.is_persistent() {
                    // For persistent services, `RunNow` starts it if not already running.
                    let is_active = self.active.lock().await.contains_key(&row.spec.id);
                    if !is_active {
                        self.store
                            .update_status(
                                execution_id,
                                ExecutionRuntimeStatus::Running,
                                None,
                                Some(None),
                                None,
                                now_ms,
                            )
                            .map_err(store_err_to_spawn)?;
                        self.spawn_persistent_immediately(row.spec.clone()).await;
                    }
                } else {
                    // Spawn an immediate asynchronous one-shot firing under a fresh child token.
                    let rec = Arc::clone(self);
                    let spec = row.spec.clone();
                    let slot_key = format!("manual:{now_ms}:{}", uuid::Uuid::new_v4().simple());
                    let fire_ctx = ExecutionFireContext {
                        execution_id: spec.id.clone(),
                        owner_agent_id: spec.owner_agent_id.clone(),
                        slot_key: slot_key.clone(),
                        trigger_kind: "manual".into(),
                        trigger_chain_id: format!("manual-{}", uuid::Uuid::new_v4().simple()),
                        chain_depth: 0,
                        trigger_payload: json!({"manual": true}),
                    };
                    let _ = self.store.claim_fire_slot_cas(
                        spec.id.as_str(),
                        &slot_key,
                        &spec.owner_agent_id,
                        "manual",
                        now_ms,
                        now_ms,
                        None,
                    );
                    let fire_cancel = self.root_cancel.child_token();
                    {
                        let guard = self.active.lock().await;
                        if let Some(h) = guard.get(&spec.id) {
                            *h.current_fire_cancel
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = Some(fire_cancel.clone());
                        }
                    }
                    self.spawn_task(async move {
                        rec.execute_oneshot_fire(&spec, fire_ctx, false, fire_cancel)
                            .await;
                    });
                }
                self.store
                    .get_execution(execution_id)
                    .map_err(store_err_to_spawn)?
                    .ok_or_else(|| SpawnError::InvalidConfig("execution missing".into()))
            }
            ExecutionControlAction::Stop => {
                if row.spec.is_persistent() {
                    self.cancel_and_remove_handle(&row.spec.id).await;
                    let updated = self
                        .store
                        .update_status(
                            execution_id,
                            ExecutionRuntimeStatus::Paused,
                            Some(ExecutionPauseReason::Operator),
                            Some(None),
                            None,
                            now_ms,
                        )
                        .map_err(store_err_to_spawn)?;
                    self.emit_lifecycle_event(
                        "execution.paused",
                        &updated.spec,
                        ExecutionRuntimeStatus::Paused,
                        Some("stopped"),
                        None,
                    );
                    Ok(updated)
                } else {
                    // Cancel ONLY the in-flight firing while keeping recurring trigger armed!
                    let guard = self.active.lock().await;
                    if let Some(h) = guard.get(&row.spec.id) {
                        if let Some(tok) = h
                            .current_fire_cancel
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .take()
                        {
                            tok.cancel();
                        }
                    }
                    drop(guard);
                    let next_status = if row.runtime_status == ExecutionRuntimeStatus::Running {
                        ExecutionRuntimeStatus::Armed
                    } else {
                        row.runtime_status
                    };
                    self.store
                        .update_status(
                            execution_id,
                            next_status,
                            row.pause_reason,
                            None,
                            None,
                            now_ms,
                        )
                        .map_err(store_err_to_spawn)
                }
            }
            ExecutionControlAction::Restart => {
                self.cancel_and_remove_handle(&row.spec.id).await;
                let next_fire = compute_next_fire_ms(&row.spec.trigger, now_ms);
                self.store
                    .update_status(
                        execution_id,
                        ExecutionRuntimeStatus::Armed,
                        None,
                        Some(next_fire),
                        Some(None),
                        now_ms,
                    )
                    .map_err(store_err_to_spawn)?;
                if row.spec.is_persistent() {
                    self.spawn_persistent_immediately(row.spec.clone()).await;
                } else {
                    self.spawn_handle_for(row.spec.clone(), true).await;
                }
                self.store
                    .get_execution(execution_id)
                    .map_err(store_err_to_spawn)?
                    .ok_or_else(|| SpawnError::InvalidConfig("execution missing".into()))
            }
        }
    }

    /// Delete an execution: cancels its active handle, unregisters any webhook, removes from
    /// `<agent_ws>/.agent/executions.yaml` and `<home>/.runtime/executions.db`.
    pub async fn delete_execution(&self, execution_id: &str) -> Result<bool, SpawnError> {
        let existing = self
            .store
            .get_execution(execution_id)
            .map_err(store_err_to_spawn)?;
        let Some(row) = existing else {
            return Ok(false);
        };

        self.cancel_and_remove_handle(&row.spec.id).await;
        let deleted = self
            .store
            .delete_execution(execution_id)
            .map_err(store_err_to_spawn)?;

        if let Some((_, ws_path)) = self
            .workspaces
            .resolve_agent_workspace(&row.spec.owner_agent_id)
        {
            if let Ok(mut doc) = read_agent_executions_yaml(&ws_path) {
                doc.executions.retain(|e| e.id != row.spec.id);
                let _ = write_agent_executions_yaml(&ws_path, &doc);
            }
        }

        self.refresh_sensitive_params_for(&row.spec.owner_agent_id);
        self.emit_lifecycle_event(
            "execution.deleted",
            &row.spec,
            ExecutionRuntimeStatus::Completed,
            None,
            None,
        );
        Ok(deleted)
    }

    /// Cancel, disarm, and delete all executions owned by `owner_agent_id` (`ExecutionTerminateCascade`).
    pub async fn terminate_all_for_agent(&self, owner_agent_id: &str) -> usize {
        let handles_to_cancel: Vec<(ExecutionId, ActiveExecutionHandle)> = {
            let mut active = self.active.lock().await;
            let ids: Vec<ExecutionId> = active
                .iter()
                .filter(|(_, h)| h.owner_agent_id == owner_agent_id)
                .map(|(id, _)| id.clone())
                .collect();
            ids.into_iter()
                .filter_map(|id| active.remove(&id).map(|h| (id, h)))
                .collect()
        };

        for (id, h) in handles_to_cancel {
            if let Some(ref wh) = self.webhook_registrar {
                wh.unregister_webhook(&id);
            }
            h.exec_cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), h.join).await;
        }

        let deleted_ids = self
            .store
            .delete_all_for_agent(owner_agent_id)
            .unwrap_or_default();
        for id in &deleted_ids {
            if let Some(ref wh) = self.webhook_registrar {
                wh.unregister_webhook(id);
            }
        }
        self.refresh_sensitive_params_for(owner_agent_id);
        deleted_ids.len()
    }

    /// Synchronous cascade entry point safe to call from sync `cap-lifecycle` terminate seams.
    pub fn terminate_all_for_agent_blocking_or_spawn(self: &Arc<Self>, owner_agent_id: &str) {
        // Immediately delete from SQLite store and cancel any active tokens without blocking async workers.
        if let Ok(mut active) = self.active.try_lock() {
            let ids: Vec<ExecutionId> = active
                .iter()
                .filter(|(_, h)| h.owner_agent_id == owner_agent_id)
                .map(|(id, _)| id.clone())
                .collect();
            for id in ids {
                if let Some(ref wh) = self.webhook_registrar {
                    wh.unregister_webhook(&id);
                }
                if let Some(h) = active.remove(&id) {
                    h.exec_cancel.cancel();
                    h.join.abort();
                }
            }
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let rec = Arc::clone(self);
            let agent = owner_agent_id.to_owned();
            handle.spawn(async move {
                rec.terminate_all_for_agent(&agent).await;
            });
            return;
        }
        let deleted = self
            .store
            .delete_all_for_agent(owner_agent_id)
            .unwrap_or_default();
        for id in &deleted {
            if let Some(ref wh) = self.webhook_registrar {
                wh.unregister_webhook(id);
            }
        }
        self.refresh_sensitive_params_for(owner_agent_id);
    }

    pub fn get_execution(
        &self,
        execution_id: &str,
    ) -> Result<Option<ExecutionRuntimeRow>, SpawnError> {
        self.store
            .get_execution(execution_id)
            .map_err(store_err_to_spawn)
    }

    pub fn list_executions(
        &self,
        owner_agent_id: Option<&str>,
    ) -> Result<Vec<ExecutionRuntimeRow>, SpawnError> {
        match owner_agent_id {
            Some(agent) => self.store.list_for_agent(agent).map_err(store_err_to_spawn),
            None => self.store.list_all().map_err(store_err_to_spawn),
        }
    }

    pub fn list_fire_records(
        &self,
        execution_id: &str,
        limit: usize,
    ) -> Result<Vec<ExecutionFireRecord>, SpawnError> {
        self.store
            .list_fire_records(execution_id, limit)
            .map_err(store_err_to_spawn)
    }

    pub fn counts_for_agent_keys(&self, keys: &[&str]) -> AgentExecutionCounts {
        self.store.counts_for_agent_keys(keys).unwrap_or_default()
    }

    /// Wall-clock sleep-jump check (`> 5s` over expected elapsed window): triggers
    /// `reconcile_misfires` and dispatches claimed catchup items. Returns `true` if a jump was
    /// detected.
    pub async fn check_wall_clock_jump(
        self: &Arc<Self>,
        now_ms: i64,
        expected_interval_ms: i64,
    ) -> bool {
        let prev = self.last_tick_wall_ms.swap(now_ms, Ordering::SeqCst);
        let delta = now_ms.saturating_sub(prev);
        if delta.saturating_sub(expected_interval_ms.max(0)) > WALL_CLOCK_SLEEP_JUMP_THRESHOLD_MS {
            self.run_misfire_catchup_pass(now_ms).await;
            true
        } else {
            false
        }
    }

    /// Explicitly run `reconcile_misfires(now_ms)` and dispatch all claimed catchup items with
    /// bounded concurrency (`<= 3`).
    pub async fn run_misfire_catchup_pass(self: &Arc<Self>, now_ms: i64) -> usize {
        let decisions = match self.store.reconcile_misfires(now_ms) {
            Ok(d) => d,
            Err(_) => return 0,
        };
        let sem = Arc::new(tokio::sync::Semaphore::new(3));
        let mut join_set = tokio::task::JoinSet::new();
        let mut dispatched = 0usize;

        for decision in decisions {
            match decision {
                MisfireDecision::Skipped {
                    spec,
                    slot_key,
                    scheduled_at_ms,
                    ..
                } => {
                    self.emit_lifecycle_event(
                        "execution.misfired",
                        &spec,
                        ExecutionRuntimeStatus::Armed,
                        Some("skipped_misfire_window"),
                        Some(json!({
                            "slot_key": slot_key,
                            "scheduled_at_ms": scheduled_at_ms,
                        })),
                    );
                }
                MisfireDecision::CatchUp {
                    spec,
                    slot_key,
                    scheduled_at_ms,
                    next_fire_at_ms,
                } => {
                    dispatched += 1;
                    let rec = Arc::clone(self);
                    let permit_pool = Arc::clone(&sem);
                    let cancel = self.root_cancel.child_token();
                    let is_terminal_oneshot_time = next_fire_at_ms.is_none();
                    join_set.spawn(async move {
                        let _permit = permit_pool.acquire().await;
                        if spec.is_persistent() {
                            rec.spawn_persistent_immediately(spec).await;
                        } else {
                            let fire_ctx = ExecutionFireContext {
                                execution_id: spec.id.clone(),
                                owner_agent_id: spec.owner_agent_id.clone(),
                                slot_key,
                                trigger_kind: "catchup".into(),
                                trigger_chain_id: format!(
                                    "catchup-{}",
                                    uuid::Uuid::new_v4().simple()
                                ),
                                chain_depth: 0,
                                trigger_payload: json!({
                                    "catchup": true,
                                    "scheduled_at_ms": scheduled_at_ms,
                                }),
                            };
                            rec.execute_oneshot_fire(
                                &spec,
                                fire_ctx,
                                is_terminal_oneshot_time,
                                cancel,
                            )
                            .await;
                        }
                    });
                }
            }
        }

        while join_set.join_next().await.is_some() {}
        dispatched
    }

    pub async fn active_spec_digest(&self, id: &ExecutionId) -> Option<[u8; 32]> {
        self.active.lock().await.get(id).map(|h| h.spec_digest)
    }

    pub async fn shutdown(&self) {
        self.root_cancel.cancel();
        let handles: Vec<(ExecutionId, ActiveExecutionHandle)> = {
            let mut active = self.active.lock().await;
            active.drain().collect()
        };
        for (id, h) in handles {
            if let Some(ref wh) = self.webhook_registrar {
                wh.unregister_webhook(&id);
            }
            h.exec_cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), h.join).await;
        }
    }

    async fn cancel_and_remove_handle(&self, id: &ExecutionId) {
        let removed = self.active.lock().await.remove(id);
        if let Some(ref wh) = self.webhook_registrar {
            wh.unregister_webhook(id);
        }
        if let Some(h) = removed {
            h.exec_cancel.cancel();
            if tokio::time::timeout(Duration::from_secs(3), h.join)
                .await
                .is_err()
            {
                // Bounded grace expired.
            }
        }
    }

    async fn spawn_persistent_immediately(self: &Arc<Self>, spec: ExecutionSpec) {
        self.cancel_and_remove_handle(&spec.id).await;
        let exec_cancel = self.root_cancel.child_token();
        let current_fire_cancel = Arc::new(std::sync::Mutex::new(Some(exec_cancel.clone())));
        let rec = Arc::clone(self);
        let spec_clone = spec.clone();
        let cancel_clone = exec_cancel.clone();
        let join = self.spawn_task(async move {
            rec.run_persistent_loop(spec_clone, cancel_clone).await;
        });
        self.active.lock().await.insert(
            spec.id.clone(),
            ActiveExecutionHandle {
                owner_agent_id: spec.owner_agent_id.clone(),
                spec_digest: spec.spec_digest(),
                exec_cancel,
                current_fire_cancel,
                join,
            },
        );
    }

    async fn spawn_handle_for(self: &Arc<Self>, spec: ExecutionSpec, is_boot_or_resume: bool) {
        self.cancel_and_remove_handle(&spec.id).await;

        let exec_cancel = self.root_cancel.child_token();
        let current_fire_cancel: Arc<std::sync::Mutex<Option<CancellationToken>>> =
            Arc::new(std::sync::Mutex::new(None));

        let rec = Arc::clone(self);
        let spec_clone = spec.clone();
        let cancel_clone = exec_cancel.clone();
        let fire_slot = Arc::clone(&current_fire_cancel);

        let join = self.spawn_task(async move {
            rec.drive_execution(spec_clone, is_boot_or_resume, fire_slot, cancel_clone)
                .await;
        });

        self.active.lock().await.insert(
            spec.id.clone(),
            ActiveExecutionHandle {
                owner_agent_id: spec.owner_agent_id.clone(),
                spec_digest: spec.spec_digest(),
                exec_cancel,
                current_fire_cancel,
                join,
            },
        );
    }

    async fn drive_execution(
        self: Arc<Self>,
        spec: ExecutionSpec,
        is_boot_or_resume: bool,
        current_fire_cancel: Arc<std::sync::Mutex<Option<CancellationToken>>>,
        exec_cancel: CancellationToken,
    ) {
        match &spec.trigger {
            Trigger::Manual => {
                // Remains armed waiting for explicit `RunNow` until paused/deleted.
                exec_cancel.cancelled().await;
            }
            Trigger::Immediate => {
                if spec.is_persistent() {
                    self.run_persistent_loop(spec, exec_cancel).await;
                } else {
                    let now_ms = now_unix_ms();
                    let slot_key = format!("immediate:{now_ms}");
                    let claimed = self
                        .store
                        .claim_fire_slot_cas(
                            spec.id.as_str(),
                            &slot_key,
                            &spec.owner_agent_id,
                            "immediate",
                            now_ms,
                            now_ms,
                            None,
                        )
                        .unwrap_or(false);
                    if claimed {
                        let fire_cancel = exec_cancel.child_token();
                        *current_fire_cancel
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(fire_cancel.clone());
                        let fire_ctx = ExecutionFireContext {
                            execution_id: spec.id.clone(),
                            owner_agent_id: spec.owner_agent_id.clone(),
                            slot_key,
                            trigger_kind: "immediate".into(),
                            trigger_chain_id: format!("imm-{}", uuid::Uuid::new_v4().simple()),
                            chain_depth: 0,
                            trigger_payload: json!({}),
                        };
                        self.execute_oneshot_fire(&spec, fire_ctx, true, fire_cancel)
                            .await;
                    }
                }
            }
            Trigger::Startup => {
                if spec.is_persistent() {
                    self.run_persistent_loop(spec, exec_cancel).await;
                    return;
                }
                if !is_boot_or_resume {
                    exec_cancel.cancelled().await;
                    return;
                }
                {
                    let now_ms = now_unix_ms();
                    let slot_key = format!("startup:{now_ms}");
                    let claimed = self
                        .store
                        .claim_fire_slot_cas(
                            spec.id.as_str(),
                            &slot_key,
                            &spec.owner_agent_id,
                            "startup",
                            now_ms,
                            now_ms,
                            None,
                        )
                        .unwrap_or(false);
                    if claimed {
                        let fire_cancel = exec_cancel.child_token();
                        *current_fire_cancel
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(fire_cancel.clone());
                        let fire_ctx = ExecutionFireContext {
                            execution_id: spec.id.clone(),
                            owner_agent_id: spec.owner_agent_id.clone(),
                            slot_key,
                            trigger_kind: "startup".into(),
                            trigger_chain_id: format!("boot-{}", uuid::Uuid::new_v4().simple()),
                            chain_depth: 0,
                            trigger_payload: json!({}),
                        };
                        self.execute_oneshot_fire(&spec, fire_ctx, true, fire_cancel)
                            .await;
                    }
                }
            }
            Trigger::Time(_) | Trigger::Event(_) | Trigger::AnyOf { .. } => {
                let (tx, mut rx) = mpsc::channel::<InternalTriggerSignal>(64);
                let fanin_cancel = exec_cancel.child_token();
                self.spawn_trigger_sources(&spec, &spec.trigger, tx, fanin_cancel.clone());

                let mut last_fire_ms: Option<i64> = None;

                loop {
                    let sig = tokio::select! {
                        biased;
                        _ = exec_cancel.cancelled() => break,
                        maybe_sig = rx.recv() => match maybe_sig {
                            Some(s) => s,
                            None => break,
                        }
                    };

                    if sig.circuit_trip_reason.is_some() {
                        fanin_cancel.cancel();
                        self.trip_circuit_breaker(
                            &spec,
                            sig.circuit_trip_reason
                                .as_deref()
                                .unwrap_or("trigger_chain_depth_exceeded"),
                        );
                        break;
                    }

                    let now_ms = now_unix_ms();

                    // Layer 3 rate & cooldown guardrails.
                    if let Some(ref limits) = spec.limits {
                        if let Some(cooldown_ms) = limits.min_cooldown_ms {
                            if let Some(prev) = last_fire_ms {
                                if now_ms.saturating_sub(prev) < cooldown_ms as i64 {
                                    continue;
                                }
                            }
                        }
                    }
                    let max_per_hour = spec
                        .limits
                        .as_ref()
                        .and_then(|l| l.max_fires_per_hour)
                        .or_else(|| {
                            matches!(spec.target, Target::Behavior { .. })
                                .then_some(DEFAULT_BEHAVIOR_MAX_FIRES_PER_HOUR)
                        });
                    if let Some(cap) = max_per_hour {
                        let recent = self
                            .store
                            .count_fires_since(spec.id.as_str(), now_ms.saturating_sub(3_600_000))
                            .unwrap_or(0);
                        if recent >= cap {
                            fanin_cancel.cancel();
                            self.trip_circuit_breaker(&spec, "max_fires_per_hour_exceeded");
                            break;
                        }
                    }

                    let claimed = self
                        .store
                        .claim_fire_slot_cas(
                            spec.id.as_str(),
                            &sig.slot_key,
                            &spec.owner_agent_id,
                            &sig.trigger_kind,
                            sig.scheduled_at_ms,
                            now_ms,
                            sig.cas_next_fire,
                        )
                        .unwrap_or(false);
                    if !claimed {
                        continue;
                    }

                    last_fire_ms = Some(now_ms);

                    if spec.is_persistent() {
                        fanin_cancel.cancel();
                        self.run_persistent_loop(spec, exec_cancel).await;
                        break;
                    } else {
                        let fire_cancel = exec_cancel.child_token();
                        *current_fire_cancel
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(fire_cancel.clone());
                        let fire_ctx = ExecutionFireContext {
                            execution_id: spec.id.clone(),
                            owner_agent_id: spec.owner_agent_id.clone(),
                            slot_key: sig.slot_key,
                            trigger_kind: sig.trigger_kind,
                            trigger_chain_id: sig.trigger_chain_id,
                            chain_depth: sig.chain_depth,
                            trigger_payload: sig.payload,
                        };
                        self.execute_oneshot_fire(
                            &spec,
                            fire_ctx,
                            sig.complete_after_fire,
                            fire_cancel,
                        )
                        .await;
                        if sig.complete_after_fire {
                            fanin_cancel.cancel();
                            break;
                        }
                    }
                }
            }
        }
    }

    fn spawn_trigger_sources(
        self: &Arc<Self>,
        spec: &ExecutionSpec,
        trigger: &Trigger,
        tx: mpsc::Sender<InternalTriggerSignal>,
        cancel: CancellationToken,
    ) {
        match trigger {
            Trigger::Immediate | Trigger::Manual | Trigger::Startup => {}
            Trigger::AnyOf { triggers } => {
                for child in triggers {
                    self.spawn_trigger_sources(spec, child, tx.clone(), cancel.child_token());
                }
            }
            Trigger::Time(tt) => {
                let tt = tt.clone();
                let spec_id = spec.id.clone();
                let store = Arc::clone(&self.store);
                tokio::spawn(async move {
                    run_time_trigger_source(spec_id, tt, store, tx, cancel).await;
                });
            }
            Trigger::Event(ev) => {
                let cardinality = ev.cardinality;
                let complete_after_fire = cardinality == TriggerCardinality::Once;
                match &ev.source {
                    EventSource::FileWatch {
                        paths,
                        glob,
                        debounce_ms,
                    } => {
                        let Some((_, ws_path)) = self
                            .workspaces
                            .resolve_agent_workspace(&spec.owner_agent_id)
                        else {
                            return;
                        };
                        let fw = Arc::clone(&self.file_watch);
                        let paths = paths.clone();
                        let glob = glob.clone();
                        let debounce_ms = *debounce_ms;
                        tokio::spawn(async move {
                            let (fw_tx, mut fw_rx) = mpsc::channel::<TriggerFireEvent>(32);
                            let fw_cancel = cancel.child_token();
                            let fw_task = tokio::spawn(async move {
                                let _ = fw
                                    .run_for_workspace(
                                        ws_path,
                                        paths,
                                        glob,
                                        debounce_ms,
                                        fw_tx,
                                        fw_cancel,
                                    )
                                    .await;
                            });
                            loop {
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => break,
                                    maybe_ev = fw_rx.recv() => {
                                        let Some(ev) = maybe_ev else { break; };
                                        let now_ms = now_unix_ms();
                                        let payload = ev
                                            .trigger_context
                                            .as_ref()
                                            .and_then(|c| serde_json::from_slice(&c.payload).ok())
                                            .unwrap_or_else(|| json!({}));
                                        let sig = InternalTriggerSignal {
                                            slot_key: format!("file_watch:{now_ms}:{}", uuid::Uuid::new_v4().simple()),
                                            trigger_kind: "event:file_watch".into(),
                                            scheduled_at_ms: now_ms,
                                            cas_next_fire: None,
                                            trigger_chain_id: format!("fw-{}", uuid::Uuid::new_v4().simple()),
                                            chain_depth: 0,
                                            payload,
                                            complete_after_fire,
                                            circuit_trip_reason: None,
                                        };
                                        if tx.send(sig).await.is_err() || complete_after_fire {
                                            break;
                                        }
                                    }
                                }
                            }
                            fw_task.abort();
                        });
                    }
                    EventSource::EventBus {
                        event_type,
                        filter,
                        debounce_ms,
                        include_agent_commits,
                        allow_self_trigger,
                    } => {
                        let bus = Arc::clone(&self.trigger_bus);
                        let spec_id = spec.id.clone();
                        let event_type = event_type.clone();
                        let filter = filter.clone();
                        let debounce_ms = *debounce_ms;
                        let include_agent_commits = *include_agent_commits;
                        let allow_self_trigger = *allow_self_trigger;

                        let sub_id = bus.subscribe(TriggerSubscription {
                            event_type: event_type.clone(),
                            filter: filter.as_ref().map(to_legacy_filter),
                            debounce_ms,
                        });
                        if sub_id == SubscriptionId::REJECTED {
                            return;
                        }

                        tokio::spawn(async move {
                            struct UnsubGuard(Arc<TriggerBusDispatchImpl>, SubscriptionId);
                            impl Drop for UnsubGuard {
                                fn drop(&mut self) {
                                    self.0.unsubscribe(self.1);
                                }
                            }
                            let _guard = UnsubGuard(Arc::clone(&bus), sub_id);

                            loop {
                                let entries = bus.drain_for_subscription(sub_id);
                                for entry in entries {
                                    // 3-Layer Self-Trigger Cycle Guard:
                                    // (a) Agent commit churn filter unless explicitly opted in.
                                    if entry.event.event_type == "git.commit"
                                        && !include_agent_commits
                                    {
                                        let ctype = entry
                                            .event
                                            .payload
                                            .get("commit_type")
                                            .and_then(|v| v.as_str());
                                        if matches!(ctype, Some("turn" | "checkpoint")) {
                                            continue;
                                        }
                                    }
                                    // (b) Self-originated execution causal stamp suppression.
                                    if !allow_self_trigger && is_self_originated(&entry, &spec_id) {
                                        continue;
                                    }
                                    // Optional typed filter match.
                                    if let Some(ref f) = filter {
                                        if !matches_trigger_filter(f, &entry.event) {
                                            continue;
                                        }
                                    }
                                    // (c) `trigger_chain_depth <= 4` circuit breaker!
                                    if entry.next_depth > EXECUTION_MAX_TRIGGER_CHAIN_DEPTH {
                                        let _ = tx
                                            .send(InternalTriggerSignal {
                                                slot_key: String::new(),
                                                trigger_kind: "event:event_bus".into(),
                                                scheduled_at_ms: now_unix_ms(),
                                                cas_next_fire: None,
                                                trigger_chain_id: entry.chain_id.0.clone(),
                                                chain_depth: entry.next_depth,
                                                payload: json!({}),
                                                complete_after_fire: false,
                                                circuit_trip_reason: Some(format!(
                                                    "trigger_chain_depth {} exceeded limit {}",
                                                    entry.next_depth,
                                                    EXECUTION_MAX_TRIGGER_CHAIN_DEPTH
                                                )),
                                            })
                                            .await;
                                        return;
                                    }

                                    if let Some(d_ms) = debounce_ms.filter(|d| *d > 0) {
                                        tokio::select! {
                                            _ = cancel.cancelled() => return,
                                            _ = tokio::time::sleep(Duration::from_millis(u64::from(d_ms))) => {}
                                        }
                                        // Drain any burst that arrived during the debounce window.
                                        let _ = bus.drain_for_subscription(sub_id);
                                    }

                                    let now_ms = now_unix_ms();
                                    let sig = InternalTriggerSignal {
                                        slot_key: format!(
                                            "event_bus:{}:{sub_id:?}",
                                            entry.event.id
                                        ),
                                        trigger_kind: "event:event_bus".into(),
                                        scheduled_at_ms: now_ms,
                                        cas_next_fire: None,
                                        trigger_chain_id: entry.chain_id.0.clone(),
                                        chain_depth: entry.next_depth,
                                        payload: entry.event.payload.clone(),
                                        complete_after_fire,
                                        circuit_trip_reason: None,
                                    };
                                    if tx.send(sig).await.is_err() || complete_after_fire {
                                        return;
                                    }
                                }

                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => return,
                                    () = bus.notified() => {}
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                                }
                            }
                        });
                    }
                    EventSource::Webhook {
                        path,
                        secret_ref,
                        debounce_ms,
                    } => {
                        let Some(ref registrar) = self.webhook_registrar else {
                            return;
                        };
                        let Some(secret_ref_str) = secret_ref.as_deref() else {
                            return;
                        };
                        let (wh_tx, mut wh_rx) = mpsc::channel::<TriggerFireEvent>(32);
                        if registrar
                            .register_webhook(
                                &spec.id,
                                &spec.owner_agent_id,
                                path.as_deref(),
                                secret_ref_str,
                                wh_tx,
                            )
                            .is_err()
                        {
                            return;
                        }
                        let reg_cleanup = Arc::clone(registrar);
                        let exec_id = spec.id.clone();
                        let debounce_ms = *debounce_ms;
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => break,
                                    maybe_ev = wh_rx.recv() => {
                                        let Some(ev) = maybe_ev else { break; };
                                        if let Some(d_ms) = debounce_ms.filter(|d| *d > 0) {
                                            tokio::select! {
                                                _ = cancel.cancelled() => break,
                                                _ = tokio::time::sleep(Duration::from_millis(u64::from(d_ms))) => {}
                                            }
                                            while wh_rx.try_recv().is_ok() {}
                                        }
                                        let now_ms = now_unix_ms();
                                        let payload_bytes = ev
                                            .trigger_context
                                            .as_ref()
                                            .map(|c| c.payload.clone())
                                            .unwrap_or_default();
                                        let payload = serde_json::from_slice(&payload_bytes)
                                            .unwrap_or_else(|_| json!({
                                                "raw_utf8": String::from_utf8_lossy(&payload_bytes),
                                            }));
                                        let sig = InternalTriggerSignal {
                                            slot_key: format!("webhook:{now_ms}:{}", uuid::Uuid::new_v4().simple()),
                                            trigger_kind: "event:webhook".into(),
                                            scheduled_at_ms: now_ms,
                                            cas_next_fire: None,
                                            trigger_chain_id: format!("wh-{}", uuid::Uuid::new_v4().simple()),
                                            chain_depth: 0,
                                            payload,
                                            complete_after_fire,
                                            circuit_trip_reason: None,
                                        };
                                        if tx.send(sig).await.is_err() || complete_after_fire {
                                            break;
                                        }
                                    }
                                }
                            }
                            reg_cleanup.unregister_webhook(&exec_id);
                        });
                    }
                    EventSource::MailboxMessage { filter_from } => {
                        let mut mb_rx = self.mailbox_tx.subscribe();
                        let owner = spec.owner_agent_id.clone();
                        let filter_from = filter_from.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    biased;
                                    _ = cancel.cancelled() => break,
                                    res = mb_rx.recv() => {
                                        let Ok((target_agent, sender)) = res else { continue; };
                                        if target_agent != owner && target_agent != format!("agent:{owner}") {
                                            continue;
                                        }
                                        if let Some(ref wanted) = filter_from {
                                            if sender.as_deref() != Some(wanted.as_str()) {
                                                continue;
                                            }
                                        }
                                        let now_ms = now_unix_ms();
                                        let sig = InternalTriggerSignal {
                                            slot_key: format!("mailbox:{now_ms}:{}", uuid::Uuid::new_v4().simple()),
                                            trigger_kind: "event:mailbox_message".into(),
                                            scheduled_at_ms: now_ms,
                                            cas_next_fire: None,
                                            trigger_chain_id: format!("mb-{}", uuid::Uuid::new_v4().simple()),
                                            chain_depth: 0,
                                            payload: json!({ "from": sender }),
                                            complete_after_fire,
                                            circuit_trip_reason: None,
                                        };
                                        if tx.send(sig).await.is_err() || complete_after_fire {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        }
    }

    fn trip_circuit_breaker(&self, spec: &ExecutionSpec, reason: &str) {
        let now_ms = now_unix_ms();
        let _ = self.store.update_status(
            spec.id.as_str(),
            ExecutionRuntimeStatus::Paused,
            Some(ExecutionPauseReason::CircuitTripped),
            Some(None),
            Some(Some(reason)),
            now_ms,
        );
        self.emit_lifecycle_event(
            "execution.paused",
            spec,
            ExecutionRuntimeStatus::Paused,
            Some("circuit_tripped"),
            Some(json!({ "reason": reason })),
        );
    }

    async fn execute_oneshot_fire(
        &self,
        spec: &ExecutionSpec,
        fire_ctx: ExecutionFireContext,
        mark_completed_on_finish: bool,
        fire_cancel: CancellationToken,
    ) {
        let start_ms = now_unix_ms();
        let _ = self.store.update_status(
            spec.id.as_str(),
            ExecutionRuntimeStatus::Running,
            None,
            None,
            None,
            start_ms,
        );
        self.emit_lifecycle_event(
            "execution.started",
            spec,
            ExecutionRuntimeStatus::Running,
            None,
            Some(json!({
                "slot_key": fire_ctx.slot_key,
                "origin_execution_id": spec.id.as_str(),
                "trigger_chain_id": fire_ctx.trigger_chain_id,
                "chain_depth": fire_ctx.chain_depth,
            })),
        );

        let (timeout_ms, retry_cfg) = match &spec.lifecycle {
            Lifecycle::OneShot { timeout_ms, retry } => (*timeout_ms, *retry),
            Lifecycle::Persistent { .. } => (None, None),
        };

        let max_attempts = retry_cfg
            .map(|r| r.max_retries.saturating_add(1))
            .unwrap_or(1);
        let mut attempt = 0u32;
        let final_res = loop {
            attempt += 1;
            let attempt_res = self
                .run_single_oneshot_attempt(spec, &fire_ctx, timeout_ms, fire_cancel.clone())
                .await;
            match attempt_res {
                Ok(val) => break Ok(val),
                Err(HookError::Cancelled) => break Err(HookError::Cancelled),
                Err(err) => {
                    if attempt >= max_attempts || fire_cancel.is_cancelled() {
                        break Err(err);
                    }
                    if let Some(backoff) = retry_cfg {
                        let delay = compute_backoff_delay_ms(&backoff, attempt);
                        tokio::select! {
                            _ = fire_cancel.cancelled() => break Err(HookError::Cancelled),
                            _ = tokio::time::sleep(Duration::from_millis(delay)) => {}
                        }
                    }
                }
            }
        };

        let end_ms = now_unix_ms();
        let duration_ms = end_ms.saturating_sub(start_ms).max(0) as u64;

        // Preserve any external Pause/Delete transition that raced during execution.
        let still_active = self
            .store
            .get_execution(spec.id.as_str())
            .ok()
            .flatten()
            .is_some_and(|r| r.runtime_status != ExecutionRuntimeStatus::Paused);

        match final_res {
            Ok(output_val) => {
                if let Target::Program {
                    output_dir: Some(ref rel_dir),
                    ..
                } = spec.target
                {
                    if let Some((_, ws_path)) = self
                        .workspaces
                        .resolve_agent_workspace(&spec.owner_agent_id)
                    {
                        let target_dir = ws_path.join(rel_dir);
                        let bytes = serde_json::to_vec_pretty(&output_val).unwrap_or_default();
                        let run_res = RunResult {
                            status: RunStatus::Completed,
                            output: Some(bytes),
                        };
                        let _ = write_result_to_dir(&target_dir, &run_res).await;
                    }
                }
                let next_status = if !still_active {
                    None
                } else if mark_completed_on_finish {
                    Some(ExecutionRuntimeStatus::Completed)
                } else {
                    Some(ExecutionRuntimeStatus::Armed)
                };
                let _ = self.store.finish_fire_slot(
                    spec.id.as_str(),
                    &fire_ctx.slot_key,
                    "completed",
                    next_status,
                    duration_ms,
                    None,
                    end_ms,
                );
                self.emit_lifecycle_event(
                    "execution.finished",
                    spec,
                    next_status.unwrap_or(ExecutionRuntimeStatus::Completed),
                    None,
                    Some(json!({
                        "slot_key": fire_ctx.slot_key,
                        "duration_ms": duration_ms,
                        "origin_execution_id": spec.id.as_str(),
                        "trigger_chain_id": fire_ctx.trigger_chain_id,
                        "chain_depth": fire_ctx.chain_depth,
                    })),
                );
            }
            Err(HookError::Cancelled) => {
                let next_status = if !still_active {
                    None
                } else if mark_completed_on_finish {
                    Some(ExecutionRuntimeStatus::Paused)
                } else {
                    Some(ExecutionRuntimeStatus::Armed)
                };
                let _ = self.store.finish_fire_slot(
                    spec.id.as_str(),
                    &fire_ctx.slot_key,
                    "cancelled",
                    next_status,
                    duration_ms,
                    Some("cancelled"),
                    end_ms,
                );
            }
            Err(err) => {
                let msg = err.to_string();
                let next_status = if !still_active {
                    None
                } else if mark_completed_on_finish {
                    Some(ExecutionRuntimeStatus::Failed)
                } else {
                    Some(ExecutionRuntimeStatus::Degraded)
                };
                let _ = self.store.finish_fire_slot(
                    spec.id.as_str(),
                    &fire_ctx.slot_key,
                    "failed",
                    next_status,
                    duration_ms,
                    Some(&msg),
                    end_ms,
                );
                self.emit_lifecycle_event(
                    "execution.error",
                    spec,
                    next_status.unwrap_or(ExecutionRuntimeStatus::Failed),
                    Some(&msg),
                    Some(json!({
                        "slot_key": fire_ctx.slot_key,
                        "duration_ms": duration_ms,
                        "origin_execution_id": spec.id.as_str(),
                        "trigger_chain_id": fire_ctx.trigger_chain_id,
                        "chain_depth": fire_ctx.chain_depth,
                    })),
                );
            }
        }
    }

    fn check_breaker_gate(&self, spec: &ExecutionSpec) -> Result<(), HookError> {
        if let Some(ref gate) = self.breaker_gate {
            let kind = spec.breaker_execution_kind();
            if let Some(reason) = gate.is_open_execution_kind(kind) {
                return Err(HookError::Failure(format!(
                    "execution {:?} ({kind}) dispatch blocked by execution-kind breaker: {reason}",
                    spec.id.as_str()
                )));
            }
            if let Some(reason) = gate.is_open_agent(&spec.owner_agent_id) {
                return Err(HookError::Failure(format!(
                    "execution {:?} dispatch blocked by agent breaker for {:?}: {reason}",
                    spec.id.as_str(),
                    spec.owner_agent_id
                )));
            }
        }
        Ok(())
    }

    async fn run_single_oneshot_attempt(
        &self,
        spec: &ExecutionSpec,
        fire_ctx: &ExecutionFireContext,
        timeout_ms: Option<u64>,
        cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        self.check_breaker_gate(spec)?;
        let fut = async {
            match &spec.target {
                Target::Behavior {
                    prompt,
                    session_mode,
                } => {
                    self.behavior_dispatcher
                        .dispatch_behavior(spec, prompt, *session_mode, fire_ctx, cancel.clone())
                        .await
                }
                Target::Program { entrypoint, .. } => {
                    let (_, ws_path) = self
                        .workspaces
                        .resolve_agent_workspace(&spec.owner_agent_id)
                        .ok_or_else(|| {
                            HookError::Failure(format!(
                                "workspace not found for {:?}",
                                spec.owner_agent_id
                            ))
                        })?;
                    self.program_dispatcher
                        .dispatch_oneshot_program(
                            spec,
                            entrypoint,
                            &ws_path,
                            fire_ctx,
                            cancel.clone(),
                        )
                        .await
                }
            }
        };

        if let Some(ms) = timeout_ms.filter(|m| *m > 0) {
            match tokio::time::timeout(Duration::from_millis(ms), fut).await {
                Ok(res) => res,
                Err(_) => {
                    cancel.cancel();
                    Err(HookError::Failure(format!(
                        "execution timed out after {ms}ms"
                    )))
                }
            }
        } else {
            fut.await
        }
    }

    async fn run_persistent_loop(&self, spec: ExecutionSpec, exec_cancel: CancellationToken) {
        let (restart_policy, backoff_cfg, shutdown_grace_ms) = match &spec.lifecycle {
            Lifecycle::Persistent {
                restart_policy,
                backoff,
                shutdown_grace_ms,
            } => (*restart_policy, *backoff, *shutdown_grace_ms),
            Lifecycle::OneShot { .. } => return,
        };
        let Target::Program { ref entrypoint, .. } = spec.target else {
            return;
        };
        let Some((_, ws_path)) = self
            .workspaces
            .resolve_agent_workspace(&spec.owner_agent_id)
        else {
            return;
        };

        let mut consecutive_restarts = 0u32;
        loop {
            if exec_cancel.is_cancelled() {
                break;
            }
            if let Err(err) = self.check_breaker_gate(&spec) {
                let msg = err.to_string();
                let now_ms = now_unix_ms();
                let _ = self.store.update_status(
                    spec.id.as_str(),
                    ExecutionRuntimeStatus::Degraded,
                    None,
                    Some(None),
                    Some(Some(&msg)),
                    now_ms,
                );
                self.emit_lifecycle_event(
                    "execution.error",
                    &spec,
                    ExecutionRuntimeStatus::Degraded,
                    Some(&msg),
                    None,
                );
                break;
            }
            let start_ms = now_unix_ms();
            let _ = self.store.update_status(
                spec.id.as_str(),
                ExecutionRuntimeStatus::Running,
                None,
                Some(None),
                None,
                start_ms,
            );
            self.emit_lifecycle_event(
                "execution.started",
                &spec,
                ExecutionRuntimeStatus::Running,
                None,
                None,
            );

            let res = self
                .persistent_supervisor
                .run_persistent_program(
                    &spec,
                    entrypoint,
                    &ws_path,
                    shutdown_grace_ms,
                    exec_cancel.clone(),
                )
                .await;

            if exec_cancel.is_cancelled() {
                break;
            }

            let now_ms = now_unix_ms();
            match res {
                Ok(()) => {
                    self.emit_lifecycle_event(
                        "execution.finished",
                        &spec,
                        ExecutionRuntimeStatus::Completed,
                        None,
                        None,
                    );
                    if restart_policy == RestartPolicy::Always {
                        consecutive_restarts = consecutive_restarts.saturating_add(1);
                    } else {
                        let _ = self.store.update_status(
                            spec.id.as_str(),
                            ExecutionRuntimeStatus::Completed,
                            None,
                            Some(None),
                            Some(None),
                            now_ms,
                        );
                        break;
                    }
                }
                Err(HookError::Cancelled) => break,
                Err(err) => {
                    let msg = err.to_string();
                    self.emit_lifecycle_event(
                        "execution.error",
                        &spec,
                        ExecutionRuntimeStatus::Degraded,
                        Some(&msg),
                        None,
                    );
                    if restart_policy == RestartPolicy::Never {
                        let _ = self.store.update_status(
                            spec.id.as_str(),
                            ExecutionRuntimeStatus::Failed,
                            None,
                            Some(None),
                            Some(Some(&msg)),
                            now_ms,
                        );
                        break;
                    }
                    consecutive_restarts = consecutive_restarts.saturating_add(1);
                    if let Some(cfg) = backoff_cfg {
                        if cfg.max_retries > 0 && consecutive_restarts > cfg.max_retries {
                            let _ = self.store.update_status(
                                spec.id.as_str(),
                                ExecutionRuntimeStatus::Failed,
                                None,
                                Some(None),
                                Some(Some(&msg)),
                                now_ms,
                            );
                            break;
                        }
                    }
                    let _ = self.store.update_status(
                        spec.id.as_str(),
                        ExecutionRuntimeStatus::Degraded,
                        None,
                        Some(None),
                        Some(Some(&msg)),
                        now_ms,
                    );
                }
            }

            let delay_ms = backoff_cfg
                .map(|cfg| compute_backoff_delay_ms(&cfg, consecutive_restarts))
                .unwrap_or(500);
            tokio::select! {
                _ = exec_cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            }
        }
    }

    fn refresh_sensitive_params_for(&self, owner_agent_id: &str) {
        let Some(ref sink) = self.sensitive_params_sink else {
            return;
        };
        if let Ok(map) = self.store.sensitive_params_by_owner() {
            let names: Vec<String> = map
                .get(owner_agent_id)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            sink.update_agent_sensitive_params(owner_agent_id, names);
        }
    }

    fn emit_lifecycle_event(
        &self,
        event_type: &str,
        spec: &ExecutionSpec,
        status: ExecutionRuntimeStatus,
        reason: Option<&str>,
        extra: Option<serde_json::Value>,
    ) {
        let mut payload = json!({
            "execution_id": spec.id.as_str(),
            "owner_agent_id": spec.owner_agent_id,
            "target_kind": spec.target.kind_label(),
            "lifecycle": spec.lifecycle.kind_label(),
            "environment": spec.environment.as_str(),
            "status": status.as_str(),
        });
        if let Some(r) = reason {
            payload["reason"] = json!(r);
        }
        if let Some(serde_json::Value::Object(extra_map)) = extra {
            if let serde_json::Value::Object(ref mut base_map) = payload {
                for (k, v) in extra_map {
                    base_map.insert(k, v);
                }
            }
        }
        let mut ev = Event::observability(event_type, spec.owner_agent_id.clone(), payload, None);
        ev.execution_id = Some(spec.id.0.clone());
        ev.timestamp = Utc::now();
        self.event_bus.emit(ev);
    }
}

/// Bridges `run_scheduler_tick_loop` onto [`ExecutionReconciler::check_wall_clock_jump`] so laptop
/// lid-close sleep jumps (`> 5s`) automatically run `reconcile_misfires`.
pub struct ExecutionSleepJumpExtension {
    reconciler: Arc<ExecutionReconciler>,
    expected_tick_ms: i64,
}

impl ExecutionSleepJumpExtension {
    pub fn new(reconciler: Arc<ExecutionReconciler>, expected_tick_ms: i64) -> Self {
        Self {
            reconciler,
            expected_tick_ms,
        }
    }
}

#[async_trait]
impl SchedulerExtension for ExecutionSleepJumpExtension {
    fn name(&self) -> &str {
        "execution-sleep-jump"
    }

    async fn on_tick(&self, tick: SchedulerTick) {
        self.reconciler
            .check_wall_clock_jump(tick.now_ms as i64, self.expected_tick_ms)
            .await;
    }

    async fn on_component_event(&self, _event: ComponentEvent) {}
}

/// Implements [`advance_shared_types::execution::ExecutionTerminatePort`] for an
/// `Arc<ExecutionReconciler>` so `cap-lifecycle`'s `ExecutionTerminateCascade` can cancel and
/// disarm all owned executions when a Child or Sub Agent terminates.
pub struct ExecutionReconcilerCascadeHandle {
    reconciler: Arc<ExecutionReconciler>,
}

impl ExecutionReconcilerCascadeHandle {
    pub fn new(reconciler: Arc<ExecutionReconciler>) -> Self {
        Self { reconciler }
    }
}

impl advance_shared_types::execution::ExecutionTerminatePort for ExecutionReconcilerCascadeHandle {
    fn terminate_executions_for_agent(&self, owner_agent_id: &str) {
        self.reconciler
            .terminate_all_for_agent_blocking_or_spawn(owner_agent_id);
    }
}

struct InternalTriggerSignal {
    slot_key: String,
    trigger_kind: String,
    scheduled_at_ms: i64,
    cas_next_fire: Option<(Option<i64>, Option<i64>)>,
    trigger_chain_id: String,
    chain_depth: u32,
    payload: serde_json::Value,
    complete_after_fire: bool,
    circuit_trip_reason: Option<String>,
}

async fn run_time_trigger_source(
    exec_id: ExecutionId,
    tt: TimeTrigger,
    store: Arc<ExecutionStateStore>,
    tx: mpsc::Sender<InternalTriggerSignal>,
    cancel: CancellationToken,
) {
    match tt {
        TimeTrigger::At { unix_ms, .. } => {
            let now_ms = now_unix_ms();
            let wait_ms = unix_ms.saturating_sub(now_ms).max(0) as u64;
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
            }
            let _ = tx
                .send(InternalTriggerSignal {
                    slot_key: format!("slot:{unix_ms}"),
                    trigger_kind: "time:at".into(),
                    scheduled_at_ms: unix_ms,
                    cas_next_fire: Some((Some(unix_ms), None)),
                    trigger_chain_id: format!("at-{}", uuid::Uuid::new_v4().simple()),
                    chain_depth: 0,
                    payload: json!({ "scheduled_at_ms": unix_ms }),
                    complete_after_fire: true,
                    circuit_trip_reason: None,
                })
                .await;
        }
        TimeTrigger::Delay { delay_ms } => {
            let scheduled = now_unix_ms().saturating_add(delay_ms as i64);
            let _ = store.update_status(
                exec_id.as_str(),
                ExecutionRuntimeStatus::Armed,
                None,
                Some(Some(scheduled)),
                None,
                now_unix_ms(),
            );
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
            }
            let _ = tx
                .send(InternalTriggerSignal {
                    slot_key: format!("delay:{scheduled}"),
                    trigger_kind: "time:delay".into(),
                    scheduled_at_ms: scheduled,
                    cas_next_fire: None,
                    trigger_chain_id: format!("delay-{}", uuid::Uuid::new_v4().simple()),
                    chain_depth: 0,
                    payload: json!({ "delay_ms": delay_ms }),
                    complete_after_fire: true,
                    circuit_trip_reason: None,
                })
                .await;
        }
        TimeTrigger::Interval {
            every_ms,
            jitter_ratio,
            ..
        } => {
            let mut tick_idx = 0u64;
            let mut next_slot = store
                .get_execution(exec_id.as_str())
                .ok()
                .flatten()
                .and_then(|r| r.expected_next_fire_at_ms)
                .unwrap_or_else(|| now_unix_ms().saturating_add(every_ms as i64));
            loop {
                tick_idx = tick_idx.wrapping_add(1);
                let jitter_ms = jitter_ratio
                    .map(|r| {
                        compute_jitter(
                            exec_id.as_str(),
                            &tick_idx.to_string(),
                            every_ms,
                            f64::from(r),
                        )
                        .as_millis() as i64
                    })
                    .unwrap_or(0);
                let target_ms = next_slot.saturating_add(jitter_ms);
                let wait_ms = target_ms.saturating_sub(now_unix_ms()).max(0) as u64;
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(wait_ms)) => {}
                }
                let scheduled = next_slot;
                let following = now_unix_ms().max(scheduled).saturating_add(every_ms as i64);
                next_slot = following;
                let sig = InternalTriggerSignal {
                    slot_key: format!("slot:{scheduled}"),
                    trigger_kind: "time:interval".into(),
                    scheduled_at_ms: scheduled,
                    cas_next_fire: Some((Some(scheduled), Some(following))),
                    trigger_chain_id: format!("int-{}", uuid::Uuid::new_v4().simple()),
                    chain_depth: 0,
                    payload: json!({ "scheduled_at_ms": scheduled }),
                    complete_after_fire: false,
                    circuit_trip_reason: None,
                };
                if tx.send(sig).await.is_err() {
                    return;
                }
            }
        }
        TimeTrigger::Cron {
            expr,
            timezone,
            jitter_ratio,
            ..
        } => {
            let Ok(parsed) = ParsedCron::parse(&expr, &timezone) else {
                return;
            };
            let mut tick_idx = 0u64;
            let mut next_slot = match store
                .get_execution(exec_id.as_str())
                .ok()
                .flatten()
                .and_then(|r| r.expected_next_fire_at_ms)
                .or_else(|| parsed.next_fire_after_ms(now_unix_ms()))
            {
                Some(s) => s,
                None => return,
            };
            loop {
                tick_idx = tick_idx.wrapping_add(1);
                let jitter_ms = jitter_ratio
                    .map(|r| {
                        compute_jitter(
                            exec_id.as_str(),
                            &tick_idx.to_string(),
                            60_000,
                            f64::from(r),
                        )
                        .as_millis() as i64
                    })
                    .unwrap_or(0);
                let target_ms = next_slot.saturating_add(jitter_ms);
                // Sleep in bounded 1s chunks so wall-clock jumps wake promptly without waiting hours
                // on monotonic `Instant`.
                loop {
                    let rem = target_ms.saturating_sub(now_unix_ms());
                    if rem <= 0 {
                        break;
                    }
                    let chunk = (rem as u64).min(1_000);
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_millis(chunk)) => {}
                    }
                }
                let scheduled = next_slot;
                let following = parsed.next_fire_after_ms(now_unix_ms().max(scheduled));
                let sig = InternalTriggerSignal {
                    slot_key: format!("slot:{scheduled}"),
                    trigger_kind: "time:cron".into(),
                    scheduled_at_ms: scheduled,
                    cas_next_fire: Some((Some(scheduled), following)),
                    trigger_chain_id: format!("cron-{}", uuid::Uuid::new_v4().simple()),
                    chain_depth: 0,
                    payload: json!({ "scheduled_at_ms": scheduled, "timezone": timezone }),
                    complete_after_fire: following.is_none(),
                    circuit_trip_reason: None,
                };
                if tx.send(sig).await.is_err() {
                    return;
                }
                match following {
                    Some(f) => next_slot = f,
                    None => return,
                }
            }
        }
    }
}

fn is_self_originated(entry: &DispatchedEntry, spec_id: &ExecutionId) -> bool {
    if entry.event.execution_id.as_deref() == Some(spec_id.as_str()) {
        return true;
    }
    if entry
        .event
        .payload
        .get("origin_execution_id")
        .and_then(|v| v.as_str())
        == Some(spec_id.as_str())
    {
        return true;
    }
    if entry
        .event
        .payload
        .get("execution_id")
        .and_then(|v| v.as_str())
        == Some(spec_id.as_str())
    {
        return true;
    }
    false
}

fn matches_trigger_filter(f: &TriggerFilter, event: &Event) -> bool {
    let check_str = |wanted: &Option<String>, key: &str, top_fallback: Option<&str>| -> bool {
        let Some(ref w) = wanted else {
            return true;
        };
        let actual = event
            .payload
            .get(key)
            .and_then(|v| v.as_str())
            .or(top_fallback);
        actual == Some(w.as_str())
    };

    check_str(&f.id, "id", Some(event.id.as_str()))
        && check_str(&f.parent_id, "parent_id", None)
        && check_str(&f.child_id, "child_id", None)
        && check_str(&f.agent_id, "agent_id", Some(event.agent_id.as_str()))
        && check_str(&f.run_id, "run_id", event.run_id.as_deref())
        && check_str(
            &f.execution_id,
            "execution_id",
            event.execution_id.as_deref(),
        )
        && check_str(&f.capability, "capability", None)
        && check_str(&f.trigger_type, "trigger_type", None)
}

fn to_legacy_filter(f: &TriggerFilter) -> LegacyTriggerFilter {
    LegacyTriggerFilter {
        id: f.id.clone(),
        parent_id: f.parent_id.clone(),
        child_id: f.child_id.clone(),
        component_id: f.execution_id.clone(),
        agent_id: f.agent_id.clone(),
        run_id: f.run_id.clone(),
        capability: f.capability.clone(),
        trigger_type: f.trigger_type.clone(),
        affected_paths: f.affected_paths.clone(),
    }
}

fn compute_backoff_delay_ms(cfg: &RestartBackoffConfig, attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(20);
    let base = cfg.base_delay_ms.max(10);
    let max_d = cfg.max_delay_ms.max(base);
    let exp = base.saturating_mul(1u64 << shift).min(max_d);
    if cfg.jitter {
        exp / 2 + (now_unix_ms().unsigned_abs() % (exp / 2 + 1))
    } else {
        exp
    }
}

fn store_err_to_spawn(e: ExecutionStoreError) -> SpawnError {
    match e {
        ExecutionStoreError::AlreadyExists(id) => SpawnError::AlreadyExists(id),
        other => SpawnError::InvalidConfig(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use advance_shared_types::execution::{Environment, EventTrigger, MisfirePolicy};
    use std::sync::atomic::AtomicUsize;

    struct CountingBehavior {
        fires: AtomicUsize,
    }
    #[async_trait]
    impl BehaviorExecutionDispatcher for CountingBehavior {
        async fn dispatch_behavior(
            &self,
            _spec: &ExecutionSpec,
            _prompt: &str,
            _session_mode: BehaviorSessionMode,
            _fire_ctx: &ExecutionFireContext,
            _cancel: CancellationToken,
        ) -> Result<serde_json::Value, HookError> {
            self.fires.fetch_add(1, Ordering::SeqCst);
            Ok(json!({"ok": true}))
        }
    }

    struct NoopOneShot;
    #[async_trait]
    impl OneShotProgramDispatcher for NoopOneShot {
        async fn dispatch_oneshot_program(
            &self,
            _spec: &ExecutionSpec,
            _entrypoint: &ProgramEntrypoint,
            _agent_workspace: &Path,
            _fire_ctx: &ExecutionFireContext,
            _cancel: CancellationToken,
        ) -> Result<serde_json::Value, HookError> {
            Ok(json!({"program": true}))
        }
    }

    struct WaitCancelPersistent {
        starts: AtomicUsize,
    }
    #[async_trait]
    impl PersistentProgramSupervisor for WaitCancelPersistent {
        async fn run_persistent_program(
            &self,
            _spec: &ExecutionSpec,
            _entrypoint: &ProgramEntrypoint,
            _agent_workspace: &Path,
            _shutdown_grace_ms: u64,
            cancel: CancellationToken,
        ) -> Result<(), HookError> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            cancel.cancelled().await;
            Err(HookError::Cancelled)
        }
    }

    #[tokio::test]
    async fn three_layer_cycle_guard_blocks_self_origin_turn_commits_and_trips_depth_4() {
        let home = tempfile::tempdir().unwrap();
        let store = Arc::new(ExecutionStateStore::open_lazy_for_home(home.path()).unwrap());
        let admission = Arc::new(ExecutionAdmissionEngine::new());
        let ws_lookup = Arc::new(SingleWorkspaceLookup {
            owner_agent_id: "root".into(),
            workspace_path: home.path().to_path_buf(),
        });
        let bus = Arc::new(TriggerBusDispatchImpl::new());
        let beh = Arc::new(CountingBehavior {
            fires: AtomicUsize::new(0),
        });
        let reconciler = Arc::new(ExecutionReconciler::new(
            admission,
            store.clone(),
            ws_lookup,
            bus.clone(),
            beh.clone(),
            Arc::new(NoopOneShot),
            Arc::new(WaitCancelPersistent {
                starts: AtomicUsize::new(0),
            }),
            CancellationToken::new(),
        ));

        let spec = ExecutionSpec {
            id: ExecutionId::new("on-commit"),
            owner_agent_id: "root".into(),
            display_name: None,
            enabled: true,
            trigger: Trigger::Event(EventTrigger {
                cardinality: TriggerCardinality::Continuous,
                source: EventSource::EventBus {
                    event_type: "git.commit".into(),
                    filter: None,
                    debounce_ms: None,
                    include_agent_commits: false,
                    allow_self_trigger: false,
                },
            }),
            target: Target::Behavior {
                prompt: "Review commit".into(),
                session_mode: BehaviorSessionMode::Main,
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
        reconciler.create_execution(spec).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Layer (a): `[turn]` commit dropped by default.
        bus.dispatch(Event::observability(
            "git.commit",
            "root",
            json!({ "commit_type": "turn" }),
            None,
        ));
        // Layer (b): self-originated `origin_execution_id == "on-commit"` dropped.
        bus.dispatch(Event::observability(
            "git.commit",
            "root",
            json!({ "commit_type": "external", "origin_execution_id": "on-commit" }),
            None,
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(beh.fires.load(Ordering::SeqCst), 0);

        // External non-self commit at depth 0 -> next_depth 1 <= 4 -> FIRES!
        bus.dispatch(Event::observability(
            "git.commit",
            "root",
            json!({ "commit_type": "external", "sha": "abc123" }),
            None,
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(beh.fires.load(Ordering::SeqCst), 1);

        // Layer (c): chain_depth 4 -> next_depth 5 > 4 -> trips to `Paused(CircuitTripped)`!
        bus.dispatch(Event::observability(
            "git.commit",
            "root",
            json!({
                "commit_type": "external",
                "trigger_chain_id": "chain-deep",
                "chain_depth": 4
            }),
            None,
        ));
        tokio::time::sleep(Duration::from_millis(80)).await;
        let row = reconciler.get_execution("on-commit").unwrap().unwrap();
        assert_eq!(row.runtime_status, ExecutionRuntimeStatus::Paused);
        assert_eq!(row.pause_reason, Some(ExecutionPauseReason::CircuitTripped));

        reconciler.shutdown().await;
    }

    #[tokio::test]
    async fn wall_clock_sleep_jump_and_terminate_cascade() {
        let home = tempfile::tempdir().unwrap();
        let store = Arc::new(ExecutionStateStore::open_lazy_for_home(home.path()).unwrap());
        let catalog = Arc::new(
            crate::execution_admission::StaticNativeCatalog::new().with_services(["svc_resident"]),
        );
        let admission = Arc::new(ExecutionAdmissionEngine::new().with_native_catalog(catalog));
        let ws_lookup = Arc::new(SingleWorkspaceLookup {
            owner_agent_id: "child-1".into(),
            workspace_path: home.path().to_path_buf(),
        });
        let bus = Arc::new(TriggerBusDispatchImpl::new());
        let beh = Arc::new(CountingBehavior {
            fires: AtomicUsize::new(0),
        });
        let pers = Arc::new(WaitCancelPersistent {
            starts: AtomicUsize::new(0),
        });
        let reconciler = Arc::new(ExecutionReconciler::new(
            admission,
            store.clone(),
            ws_lookup,
            bus,
            beh.clone(),
            Arc::new(NoopOneShot),
            pers.clone(),
            CancellationToken::new(),
        ));

        // Seed an overdue interval row directly in SQLite to simulate a 10-minute laptop sleep.
        let t_now = now_unix_ms();
        let overdue_spec = ExecutionSpec {
            id: ExecutionId::new("sleep-job"),
            owner_agent_id: "child-1".into(),
            display_name: None,
            enabled: true,
            trigger: Trigger::Time(TimeTrigger::Interval {
                every_ms: 60_000,
                misfire: MisfirePolicy::CatchUpOnce,
                jitter_ratio: None,
            }),
            target: Target::Behavior {
                prompt: "Wake up".into(),
                session_mode: BehaviorSessionMode::Main,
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
        store
            .upsert_execution(
                &overdue_spec,
                ExecutionRuntimeStatus::Armed,
                None,
                Some(t_now - 300_000),
                t_now - 360_000,
                true,
            )
            .unwrap();

        // Simulate a 10s wall-clock jump (> 5s threshold on a 1s tick).
        let jumped = reconciler
            .check_wall_clock_jump(t_now + 10_000, 1_000)
            .await;
        assert!(jumped);
        assert_eq!(beh.fires.load(Ordering::SeqCst), 1);

        // Create a running persistent service owned by `child-1` and verify terminate cascade!
        let svc_spec = ExecutionSpec {
            id: ExecutionId::new("child-svc"),
            owner_agent_id: "child-1".into(),
            display_name: None,
            enabled: true,
            trigger: Trigger::Immediate,
            target: Target::Program {
                entrypoint: ProgramEntrypoint::NativeService {
                    service_id: "svc_resident".into(),
                    config: json!({}),
                },
                output_dir: None,
            },
            lifecycle: Lifecycle::Persistent {
                restart_policy: RestartPolicy::OnFailure,
                backoff: None,
                shutdown_grace_ms: 1_000,
            },
            environment: Environment::Native,
            capabilities: Vec::new(),
            requested_grants: Vec::new(),
            sensitive_params: Vec::new(),
            limits: None,
            owner_device_id: None,
        };
        reconciler.create_execution(svc_spec).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(pers.starts.load(Ordering::SeqCst), 1);
        assert_eq!(
            reconciler.counts_for_agent_keys(&["child-1"]),
            AgentExecutionCounts {
                automation_count: 1,
                service_count: 1,
                running_service_count: 1,
            }
        );

        let removed = reconciler.terminate_all_for_agent("child-1").await;
        assert_eq!(removed, 2);
        assert!(reconciler
            .list_executions(Some("child-1"))
            .unwrap()
            .is_empty());
    }
}

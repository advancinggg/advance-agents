//! MODULE-014 scheduler crate — 4-axis Agent-owned orthogonal execution runtime & C218 v2 ledger.

pub mod agent_loop;
pub mod component_emit;
pub mod contracts;
pub mod cron;
pub mod cycle_detection;
pub mod daemon;
pub mod execution_admission;
pub mod execution_cron;
pub mod execution_reconciler;
pub mod execution_store;
pub mod extension;
pub mod hook;
pub mod notify_file_watch;
pub mod observation_anchor;
pub mod output;
pub mod registry;
mod registry_codec;
pub mod scheduler;
pub mod sensitive_params;
pub mod tick_loop;
pub mod trigger_bus;
pub mod trigger_emit;
pub mod trigger_source;
pub mod turn_control;
pub mod types;
pub mod webhook_hmac;

pub use component_emit::{
    emit_component_error, emit_component_error_typed, emit_component_finished,
    emit_component_finished_with_lease, emit_component_started, COMPONENT_ERROR_EVENT_TYPE,
    COMPONENT_FINISHED_EVENT_TYPE, COMPONENT_STARTED_EVENT_TYPE, ERROR_MESSAGE_ECHO_MAX,
};
pub use contracts::{AgentLoopDriver, SchedulerExtension, TriggerBusDispatch};
pub use cron::compute_jitter;
pub use cycle_detection::{check_chain, CycleCheckOutcome};
pub use daemon::{restart_decision, RestartDecision};
pub use hook::{
    BootstrapError, CrashCascadeSink, ExecutionBreakerGate, FileWatchSource, HookError,
    MessageHandler, RunBootstrap, RuntimeReadiness, TurnEnd, TurnObserver, TurnOutcome,
    WebhookSource, WorkspaceRollbackSink,
};
pub use output::write_result_to_dir;
pub use registry::{ComponentRegistry, RegistryError};
pub use scheduler::{Scheduler, SchedulerStartError};
pub use tick_loop::run_scheduler_tick_loop;
pub use trigger_bus::{
    is_event_whitelisted, validate_subscription, CycleRejection, DispatchedEntry,
    SubscriptionRecord, TriggerBusDispatchImpl, VisitedSetState, DEFAULT_MAX_CHAIN_DEPTH,
    VISITED_SET_AGGREGATE_CAP, WHITELIST,
};
pub use trigger_emit::{emit_trigger_fired, TRIGGER_FIRED_EVENT_TYPE};
pub use trigger_source::{
    AnyOfTriggerSource, FileWatchTriggerSource, ScheduleTriggerSource, TriggerEventSource,
    TriggerFireEvent, TriggerSource, WebhookTriggerSource,
};
pub use turn_control::{ActiveTurnGuard, TurnControlRegistry};
pub use types::{
    format_rfc3339_ms, now_unix_ms, ComponentConfig, ComponentEvent, ComponentId, EventType,
    RestartPolicy, RunResult, RunStatus, SchedulerTick, SpawnError, SubscriptionId, TrapError,
    TriggerChainId, TriggerContext, TriggerFilter, TriggerSubscription, WasmInstance,
    WebhookConfig, MAX_AFFECTED_PATHS, MAX_ANY_OF, MAX_CAPABILITIES, MAX_CAPABILITY_ID_LEN,
    MAX_CHAIN_DEPTH_HARD_CAP, MAX_COMPONENT_ID_LEN, MAX_DEBOUNCE_MS, MAX_EVENT_TYPES,
    MAX_EVENT_TYPE_LEN, MAX_INITIAL_GRANTS, MAX_SUBSCRIPTIONS_PER_EVENT_TYPE,
    MAX_TOTAL_SUBSCRIPTIONS, MAX_TRIGGER_CHAIN_DEPTH, MAX_WIRE_BYTES_LEN, MAX_WIRE_STRING_LEN,
};
pub use webhook_hmac::{
    compute_signature_hex, verify_webhook, WebhookRejection, MIN_WEBHOOK_SECRET_BYTES,
    WEBHOOK_MAX_BODY_BYTES,
};

// ── Orthogonal Agent-Owned Executions (`CONTRACT-260`) ───────────────────────
pub use advance_shared_types::execution::{
    self, BehaviorSessionMode, EnvSecretBinding, Environment, EventSource, EventTrigger,
    ExecutionControlAction, ExecutionFireRecord, ExecutionId, ExecutionLimits,
    ExecutionPauseReason, ExecutionRuntimeStatus, ExecutionSpec, ExecutionTerminatePort,
    ExecutionsDocument, Lifecycle, MisfirePolicy, ProgramEntrypoint, RestartBackoffConfig, Target,
    TimeTrigger, Trigger, TriggerCardinality, EXECUTION_KIND_TARGETS,
};
pub use execution_admission::{
    compute_next_fire_ms, ExecutionAdmissionEngine, ExecutionAuthorityGate,
    FirstPartyNativeCatalog, StaticNativeCatalog, SubmitSubsetGate, SubsetGateAuthorityAdapter,
    DEFAULT_MAX_EXECUTIONS_PER_AGENT,
};
pub use execution_cron::ParsedCron;
pub use execution_reconciler::{
    AgentWorkspaceLookup, BehaviorExecutionDispatcher, ExecutionFireContext, ExecutionReconciler,
    ExecutionReconcilerCascadeHandle, ExecutionSleepJumpExtension, OneShotProgramDispatcher,
    PersistentProgramSupervisor, SensitiveParamsUpdateSink, SingleWorkspaceLookup,
    WebhookRouteRegistrar, EXECUTION_MAX_TRIGGER_CHAIN_DEPTH, WALL_CLOCK_SLEEP_JUMP_THRESHOLD_MS,
};
pub use execution_store::{
    read_agent_executions_yaml, read_workspace_owner_device_id, write_agent_executions_yaml,
    AgentExecutionCounts, ExecutionRuntimeRow, ExecutionStateStore, ExecutionStoreError,
    MisfireDecision, EXECUTIONS_DB_REL_PATH, EXECUTIONS_YAML_REL_PATH,
};
pub use notify_file_watch::{
    compile_watch_glob, is_excluded_internal_churn_path, NotifyFileWatchSource,
};

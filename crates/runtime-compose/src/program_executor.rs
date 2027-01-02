//! `CONTRACT-261` — `ProgramExecutor`, `PersistentProgramRunner`, `RuntimeBehaviorDispatcher`,
//! `NativeServiceRegistry`, `RuntimeExecutionAuthorityGate`, and `TreeWorkspaceLookup`.
//!
//! Dispatches Agent-owned 4-axis [`ExecutionSpec`] targets:
//! - `Target::Behavior`:
//!     * `BehaviorSessionMode::Main`: enqueues a protected wake turn onto the owning Agent's
//!       mailbox (`ExecutionTurnIngress` / `MailboxStore`) carrying `MessageContext.execution_id`
//!       and `trace_id = trigger_chain_id`.
//!     * `BehaviorSessionMode::IsolatedSubTurn`: runs an isolated sub-context LLM turn via
//!       `LlmGateway::chat_for_execution` + `CallableDispatcher` (`transcript_scope: None`) under
//!       the owning Agent's identity, `llm:` policy, capabilities, grants, and `(owner_agent_id,
//!       Some(ExecutionId))` cost attribution without polluting the Agent's main conversation.
//! - `Target::Program` (`OneShot` & `Persistent`):
//!     * `ProgramEntrypoint::Callable`: invokes first-party compiled-in `CallableDispatcher`
//!       under `program_call_depth <= 1` non-reentrancy.
//!     * `ProgramEntrypoint::NativeService`: invokes registered compiled-in `NativeServiceRegistry`
//!       one-shot or persistent service handlers.
//!     * `ProgramEntrypoint::WasmProgram`: invokes `LazyToolRegistry` (`tool-exports` ABI — zero
//!       duplicate WASM loader, CPU fuel + trapping epoch preemption active) under
//!       `program_call_depth <= 1` non-reentrancy.
//!     * `ProgramEntrypoint::OsProcess`: spawns via `cap_sandbox::spawn_program_sandboxed` under
//!       `SandboxKind::AgentProgram` (macOS Seatbelt `(version 1) (deny default)`, workspace/output
//!       allow + trailing control-root denies on `.advance`, `.runtime`, `.triggers`, `.agent`,
//!       `.git` + foreign `along_homes` denies + owning Agent network grant subset) with
//!       `cap-secrets` `env_secret_refs` injection and `SIGTERM -> grace -> SIGKILL` escalation.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use advance_messaging::{MailboxStore, Message, MessageKind};
use advance_runtime::callable_registry::CallableRegistry;
use advance_runtime::host_registry::HostCallContext;
use advance_scheduler::execution_admission::{ExecutionAuthorityGate, FirstPartyNativeCatalog};
use advance_scheduler::execution_reconciler::{
    AgentWorkspaceLookup, BehaviorExecutionDispatcher, ExecutionFireContext,
    OneShotProgramDispatcher, PersistentProgramSupervisor,
};
use advance_scheduler::hook::HookError;
use advance_scheduler::types::SpawnError as SchedulerSpawnError;
use advance_scheduler::SubmitSubsetGate;
use advance_shared_types::agent_tree::{
    AgentId, AgentStatus, AgentTreeReader, AgentTreeSnapshot, Capability,
};
use advance_shared_types::capability::CapParams;
use advance_shared_types::execution::{
    BehaviorSessionMode, EnvSecretBinding, Environment, ExecutionSpec, ProgramEntrypoint, Target,
};
use advance_shared_types::mailbox::MessageContext;
use advance_shared_types::process_policy::ProcessPolicy;
use advance_shared_types::security_validator::{LeakDetector, ScanContext, ScanResult};
use async_trait::async_trait;
use cap_fs::nofollow_io::open_file_read_nofollow;
use cap_grant::{GrantStatus, GrantStore};
use cap_lifecycle::AgentTreeStore;
use cap_llm::{ChatMessage, ChatParams, ChatRole, LlmGateway, ToolDefinition};
use cap_sandbox::{
    generate_profile, kill_marked_tree, signal_spawned_process_group, spawn_program_sandboxed,
    try_wait_nonblocking, SandboxKind, SandboxMark, SandboxNetworkRule, StdioMode,
};
use cap_secrets::{CallerDependencyPolicy, SecretStore};
use cap_tools::{normalize_callable_name, LazyToolRegistry, ToolRegistry};
use secrecy::ExposeSecret;
use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::callables::CallableDispatcher;
use crate::execution_turn_ingress::ExecutionTurnIngress;
use advance_shared_types::capability::CapabilityId;
use cap_grant::{validate_capability_subset, CapGrantError, Grant};

/// Maximum `WasmProgram` binary size loaded from an Agent's workspace (`16 MiB`).
const MAX_WASM_PROGRAM_BYTES: usize = 16 * 1024 * 1024;
/// Maximum captured stdout/stderr bytes per `OsProcess` invocation (`64 KiB`).
const MAX_PROCESS_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum tool-loop rounds inside a `BehaviorSessionMode::IsolatedSubTurn`.
const MAX_ISOLATED_SUB_TURN_ROUNDS: usize = 6;
/// Default `SIGTERM -> SIGKILL` grace period for cancelled one-shot `OsProcess` runs.
const ONESHOT_SHUTDOWN_GRACE_MS: u64 = 2_000;

tokio::task_local! {
    static PROGRAM_CALL_DEPTH: u32;
}

/// Current `Target::Program` nesting depth on this Tokio task (`0` outside program execution).
pub fn current_program_call_depth() -> u32 {
    PROGRAM_CALL_DEPTH.try_with(|d| *d).unwrap_or(0)
}

/// Enforce `program_call_depth <= 1` non-reentrancy around a `Target::Program` execution.
pub async fn run_at_program_depth_1<F, T>(fut: F) -> Result<T, HookError>
where
    F: Future<Output = Result<T, HookError>>,
{
    let depth = current_program_call_depth();
    if depth >= 1 {
        return Err(HookError::Failure(
            "program_call_depth_exceeded: nested Target::Program invocation is forbidden (depth > 1)"
                .to_owned(),
        ));
    }
    PROGRAM_CALL_DEPTH.scope(depth + 1, fut).await
}

// ─────────────────────────────────────────────────────────────────────────────
// Compiled-in First-Party `NativeServiceRegistry` & `FirstPartyNativeCatalog`
// ─────────────────────────────────────────────────────────────────────────────

pub type OneShotNativeServiceFn = Arc<
    dyn Fn(
            ExecutionSpec,
            Value,
            CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<Value, HookError>> + Send>>
        + Send
        + Sync,
>;

pub type PersistentNativeServiceFn = Arc<
    dyn Fn(
            ExecutionSpec,
            Value,
            u64,
            CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<(), HookError>> + Send>>
        + Send
        + Sync,
>;

/// Registry of compiled-in first-party native services (`Environment::Native` +
/// `ProgramEntrypoint::NativeService`). Arbitrary third-party code can NEVER register here at
/// runtime; only compiled-in host wiring populates it.
pub struct NativeServiceRegistry {
    oneshot: RwLock<HashMap<String, OneShotNativeServiceFn>>,
    persistent: RwLock<HashMap<String, PersistentNativeServiceFn>>,
}

impl Default for NativeServiceRegistry {
    fn default() -> Self {
        Self::with_builtins()
    }
}

impl NativeServiceRegistry {
    pub fn new() -> Self {
        Self {
            oneshot: RwLock::new(HashMap::new()),
            persistent: RwLock::new(HashMap::new()),
        }
    }

    /// Registry seeded with built-in first-party `"noop"` and `"heartbeat"` native services.
    pub fn with_builtins() -> Self {
        let reg = Self::new();
        reg.register_oneshot(
            "noop",
            Arc::new(|spec, cfg, _cancel| {
                Box::pin(async move {
                    Ok(json!({
                        "service": "noop",
                        "execution_id": spec.id.as_str(),
                        "config": cfg,
                        "status": "ok",
                    }))
                })
            }),
        );
        reg.register_persistent(
            "noop",
            Arc::new(|_spec, _cfg, _grace_ms, cancel| {
                Box::pin(async move {
                    cancel.cancelled().await;
                    Ok(())
                })
            }),
        );
        reg.register_persistent(
            "heartbeat",
            Arc::new(|_spec, cfg, _grace_ms, cancel| {
                Box::pin(async move {
                    let interval_ms = cfg
                        .get("interval_ms")
                        .and_then(Value::as_u64)
                        .unwrap_or(5_000)
                        .max(100);
                    let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => return Ok(()),
                            _ = ticker.tick() => {}
                        }
                    }
                })
            }),
        );
        reg
    }

    pub fn register_oneshot(&self, id: impl Into<String>, handler: OneShotNativeServiceFn) {
        self.oneshot
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.into(), handler);
    }

    pub fn register_persistent(&self, id: impl Into<String>, handler: PersistentNativeServiceFn) {
        self.persistent
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id.into(), handler);
    }

    pub fn has_service(&self, service_id: &str) -> bool {
        self.oneshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(service_id)
            || self
                .persistent
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(service_id)
    }

    pub async fn run_oneshot(
        &self,
        service_id: &str,
        spec: &ExecutionSpec,
        config: &Value,
        cancel: CancellationToken,
    ) -> Result<Value, HookError> {
        let handler = self
            .oneshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(service_id)
            .cloned()
            .ok_or_else(|| {
                HookError::Failure(format!("native one-shot service not found: {service_id}"))
            })?;
        handler(spec.clone(), config.clone(), cancel).await
    }

    pub async fn run_persistent(
        &self,
        service_id: &str,
        spec: &ExecutionSpec,
        config: &Value,
        shutdown_grace_ms: u64,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        let handler = self
            .persistent
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(service_id)
            .cloned()
            .ok_or_else(|| {
                HookError::Failure(format!("native persistent service not found: {service_id}"))
            })?;
        handler(spec.clone(), config.clone(), shutdown_grace_ms, cancel).await
    }
}

/// Production [`FirstPartyNativeCatalog`] backed by the host `CallableRegistry` and
/// `NativeServiceRegistry`. Forbids recursive `execution__*` callables as program targets.
pub struct RuntimeNativeCatalog {
    /// Held weakly so `ExecutionReconciler` -> `RuntimeNativeCatalog` never forms a reference
    /// cycle with `CallableRegistry` -> `ExecutionCallableHandler` -> `ExecutionReconciler`
    /// (which would otherwise keep `CallableRegistry`, `fs` callables, and the git commit queue
    /// alive after `WiringHandles` and `RuntimeHost` drop).
    callables: std::sync::Weak<dyn CallableRegistry>,
    services: Arc<NativeServiceRegistry>,
}

impl RuntimeNativeCatalog {
    pub fn new(callables: Arc<dyn CallableRegistry>, services: Arc<NativeServiceRegistry>) -> Self {
        Self {
            callables: Arc::downgrade(&callables),
            services,
        }
    }
}

impl FirstPartyNativeCatalog for RuntimeNativeCatalog {
    fn is_native_callable(&self, name: &str) -> bool {
        let norm = normalize_callable_name(name);
        if norm.starts_with("execution__") || name.starts_with("execution__") {
            return false;
        }
        let Some(callables) = self.callables.upgrade() else {
            return false;
        };
        callables.lookup(&norm).is_some() || callables.lookup(name).is_some()
    }

    fn is_native_service(&self, service_id: &str) -> bool {
        self.services.has_service(service_id)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `RuntimeExecutionAuthorityGate`, `CapGrantSubmitSubsetGate`, & `TreeWorkspaceLookup`
// ─────────────────────────────────────────────────────────────────────────────

/// Submitter-grant subset adapter validating requested execution capabilities
/// against the owning Agent's active grants.
pub struct CapGrantSubmitSubsetGate {
    grants: Arc<GrantStore>,
    /// Served-key (`agent:<handle>`) → tree-id resolution; `None` ⇒ mechanical prefix strip.
    tree: Option<Arc<dyn AgentTreeReader>>,
}

impl CapGrantSubmitSubsetGate {
    pub fn new(grants: Arc<GrantStore>) -> Self {
        Self { grants, tree: None }
    }

    pub fn with_tree(mut self, tree: Arc<dyn AgentTreeReader>) -> Self {
        self.tree = Some(tree);
        self
    }
}

impl SubmitSubsetGate for CapGrantSubmitSubsetGate {
    fn check(&self, submitter: &str, requested: &[Capability]) -> Result<(), SchedulerSpawnError> {
        let bare = match self.tree.as_ref() {
            Some(tree) => crate::agent_config::tree_id_for(tree.as_ref(), submitter),
            None => submitter
                .strip_prefix("agent:")
                .unwrap_or(submitter)
                .to_string(),
        };
        let mut grants = self.grants.list_by_grantee(submitter);
        if bare != submitter {
            grants.extend(self.grants.list_by_grantee(&bare));
        }
        let parent: Vec<Capability> = grants
            .iter()
            .filter(|grant| grant.status == GrantStatus::Active)
            .map(grant_to_capability)
            .collect();
        match validate_capability_subset(&parent, requested) {
            Ok(()) => Ok(()),
            Err(CapGrantError::SubsetViolation(message)) => {
                Err(SchedulerSpawnError::SubsetViolation(message))
            }
            Err(error) => Err(SchedulerSpawnError::SubsetViolation(format!(
                "cap-grant projection error: {error}"
            ))),
        }
    }
}

fn grant_to_capability(grant: &Grant) -> Capability {
    let mut params = serde_json::Map::new();
    for param in &grant.params {
        let tokens: Vec<&str> = param
            .value
            .split(',')
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .collect();
        let value = if tokens.len() > 1 {
            serde_json::Value::Array(
                tokens
                    .into_iter()
                    .map(|token| serde_json::Value::String(token.to_owned()))
                    .collect(),
            )
        } else {
            serde_json::Value::String(tokens.first().copied().unwrap_or("").to_owned())
        };
        params.insert(param.key.clone(), value);
    }
    Capability {
        id: CapabilityId::from(grant.capability.as_str()),
        params: if params.is_empty() {
            CapParams::empty()
        } else {
            CapParams::new(serde_json::Value::Object(params))
        },
    }
}

/// Enforces `requested_capabilities ⊆ owner_agent.capabilities` AND
/// `requested_grants ⊆ owner_agent.active_grants` at admission time (`CONTRACT-260`).
pub struct RuntimeExecutionAuthorityGate {
    root_agent_id: String,
    root_capabilities: HashSet<String>,
    agent_tree: Option<Arc<AgentTreeStore>>,
    grant_gate: CapGrantSubmitSubsetGate,
}

impl RuntimeExecutionAuthorityGate {
    pub fn new(
        root_agent_id: String,
        root_capabilities: impl IntoIterator<Item = String>,
        agent_tree: Option<Arc<AgentTreeStore>>,
        grant_store: Arc<GrantStore>,
    ) -> Self {
        let grant_gate = match agent_tree.as_ref() {
            Some(tree) => CapGrantSubmitSubsetGate::new(grant_store)
                .with_tree(Arc::clone(tree) as Arc<dyn AgentTreeReader>),
            None => CapGrantSubmitSubsetGate::new(grant_store),
        };
        Self {
            root_agent_id,
            root_capabilities: root_capabilities.into_iter().collect(),
            agent_tree,
            grant_gate,
        }
    }

    fn owner_declared_caps(&self, owner_agent_id: &str) -> HashSet<String> {
        let bare = owner_agent_id
            .strip_prefix("agent:")
            .unwrap_or(owner_agent_id);
        if let Some(tree) = self.agent_tree.as_ref() {
            let resolved = crate::agent_config::tree_id_for(tree.as_ref(), bare);
            let caps = tree.capabilities(&resolved);
            if !caps.is_empty() {
                return caps.into_iter().map(|c| c.id.as_str().to_owned()).collect();
            }
            if resolved != self.root_agent_id {
                // Node present in tree with explicitly empty capabilities -> empty set!
                if tree.agent_exists(&resolved) {
                    return HashSet::new();
                }
            }
        }
        if bare == self.root_agent_id || bare == "root" {
            return self.root_capabilities.clone();
        }
        HashSet::new()
    }
}

impl ExecutionAuthorityGate for RuntimeExecutionAuthorityGate {
    fn check_authority(
        &self,
        owner_agent_id: &str,
        requested_capabilities: &[Capability],
        requested_grants: &[Capability],
    ) -> Result<(), SchedulerSpawnError> {
        if !requested_capabilities.is_empty() {
            let declared = self.owner_declared_caps(owner_agent_id);
            let mut parameterized = Vec::new();
            for cap in requested_capabilities {
                if !declared.contains(cap.id.as_str()) {
                    return Err(SchedulerSpawnError::SubsetViolation(format!(
                        "owner agent {owner_agent_id} does not hold capability '{}'",
                        cap.id.as_str()
                    )));
                }
                if !cap.params.as_value().is_null() && cap.params != CapParams::empty() {
                    parameterized.push(cap.clone());
                }
            }
            if !parameterized.is_empty() {
                self.grant_gate.check(owner_agent_id, &parameterized)?;
            }
        }
        if !requested_grants.is_empty() {
            self.grant_gate.check(owner_agent_id, requested_grants)?;
        }
        Ok(())
    }
}

/// Resolves `(canonical_owner_uuid, workspace_path)` across the Home's live `AgentTreeStore`
/// (with root fallback on single-agent homes where no tree was built).
pub struct TreeWorkspaceLookup {
    root_agent_id: String,
    root_handle: String,
    root_workspace: PathBuf,
    agent_tree: Option<Arc<AgentTreeStore>>,
}

impl TreeWorkspaceLookup {
    pub fn new(
        root_agent_id: String,
        root_handle: String,
        root_workspace: PathBuf,
        agent_tree: Option<Arc<AgentTreeStore>>,
    ) -> Self {
        Self {
            root_agent_id,
            root_handle,
            root_workspace,
            agent_tree,
        }
    }

    pub fn agent_tree(&self) -> Option<&Arc<AgentTreeStore>> {
        self.agent_tree.as_ref()
    }
}

impl AgentWorkspaceLookup for TreeWorkspaceLookup {
    fn resolve_agent_workspace(&self, agent_id_or_handle: &str) -> Option<(String, PathBuf)> {
        let bare = agent_id_or_handle
            .strip_prefix("agent:")
            .unwrap_or(agent_id_or_handle);
        if let Some(tree) = self.agent_tree.as_ref() {
            if let Some(node) = tree
                .get_node(&AgentId(bare.to_owned()))
                .or_else(|| tree.node_by_handle(bare))
            {
                if node.status == AgentStatus::Terminated {
                    return None;
                }
                return Some((node.id.0, node.workspace_path));
            }
            if bare == "root" {
                if let Some(node) = tree.get_node(&AgentId(self.root_agent_id.clone())) {
                    if node.status != AgentStatus::Terminated {
                        return Some((node.id.0, node.workspace_path));
                    }
                }
            }
            return None;
        }
        if bare == self.root_agent_id || bare == self.root_handle || bare == "root" {
            Some((self.root_agent_id.clone(), self.root_workspace.clone()))
        } else {
            None
        }
    }

    fn list_agent_workspaces(&self) -> Vec<(String, PathBuf)> {
        if let Some(tree) = self.agent_tree.as_ref() {
            let mut out: Vec<(String, PathBuf)> = tree
                .snapshot()
                .nodes
                .into_iter()
                .filter(|n| n.status != AgentStatus::Terminated)
                .map(|n| (n.id.0, n.workspace_path))
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            return out;
        }
        vec![(self.root_agent_id.clone(), self.root_workspace.clone())]
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `RuntimeBehaviorDispatcher` (`Target::Behavior`: `Main` vs `IsolatedSubTurn`)
// ─────────────────────────────────────────────────────────────────────────────

/// Production context-assembly dependencies late-bound onto [`RuntimeBehaviorDispatcher`]
/// so `BehaviorSessionMode::IsolatedSubTurn` receives the owning Agent's full 4-tier
/// static/semi-static/recall context (`AGENTS.md`, `# Runtime Architecture`,
/// `# Security Model`, `# Runtime State` with `active_grants` & timezone,
/// `# Available Children`, `# User Preferences`, `# Knowledge Map`, `# Available Skills`,
/// scoped `# Available Tools` excluding `execution__*`, `# Available Delegates`,
/// `# Recalled Context`, prompt-cache breakpoints, and Tier 3 `# Current Time`)
/// while strictly omitting main-conversation task/turn history (`tasks_root: None`)
/// and leaving the main conversation's `ContextSnapshotStore` untouched (`report_sink: None`).
pub struct IsolatedContextDeps {
    pub event_bus: Arc<dyn advance_shared_types::traits::EventBusEmit>,
    pub agent_tree: Option<Arc<dyn AgentTreeSnapshot>>,
    pub decomposition: Option<Arc<cap_lifecycle::DefaultDecompositionStore>>,
    pub memory_store: Option<Arc<cap_memory::MemoryStore>>,
    pub home_memory_root: Option<PathBuf>,
    pub pack_runtime: Option<Arc<crate::pack_runtime::PackRuntime>>,
    pub tool_registry: Option<Arc<dyn ToolRegistry>>,
    pub web_grant: Option<Arc<dyn advance_shared_types::traits::GrantCheck>>,
    pub mcp: Option<Arc<crate::mcp_wiring::McpRuntime>>,
    /// `Weak` to break `CallableRegistry -> ExecutionCallableDeps -> ExecutionReconciler ->
    /// RuntimeBehaviorDispatcher -> IsolatedContextDeps -> CallableRegistry` reference cycle.
    pub callable_registry: std::sync::Weak<dyn CallableRegistry>,
    pub grant_store: Arc<GrantStore>,
    pub repetition_guard: Option<Arc<advance_run_manager::RepetitionGuard>>,
    pub runtime_version: String,
    pub llm_provider: Option<String>,
    pub assembler_model: String,
    pub context_loading: advance_runtime::config::ContextLoadingConfig,
    pub run_budget: advance_runtime::config::RunBudgetConfig,
    pub secret_dependencies: HashMap<String, Vec<String>>,
    pub home_root: PathBuf,
    shared_memory_index:
        std::sync::OnceLock<Option<Arc<dyn cap_memory::SqliteIndex + Send + Sync>>>,
}

impl IsolatedContextDeps {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        event_bus: Arc<dyn advance_shared_types::traits::EventBusEmit>,
        agent_tree: Option<Arc<dyn AgentTreeSnapshot>>,
        decomposition: Option<Arc<cap_lifecycle::DefaultDecompositionStore>>,
        memory_store: Option<Arc<cap_memory::MemoryStore>>,
        home_memory_root: Option<PathBuf>,
        pack_runtime: Option<Arc<crate::pack_runtime::PackRuntime>>,
        tool_registry: Option<Arc<dyn ToolRegistry>>,
        web_grant: Option<Arc<dyn advance_shared_types::traits::GrantCheck>>,
        mcp: Option<Arc<crate::mcp_wiring::McpRuntime>>,
        callable_registry: std::sync::Weak<dyn CallableRegistry>,
        grant_store: Arc<GrantStore>,
        repetition_guard: Option<Arc<advance_run_manager::RepetitionGuard>>,
        runtime_version: String,
        llm_provider: Option<String>,
        assembler_model: String,
        context_loading: advance_runtime::config::ContextLoadingConfig,
        run_budget: advance_runtime::config::RunBudgetConfig,
        secret_dependencies: HashMap<String, Vec<String>>,
        home_root: PathBuf,
    ) -> Self {
        Self {
            event_bus,
            agent_tree,
            decomposition,
            memory_store,
            home_memory_root,
            pack_runtime,
            tool_registry,
            web_grant,
            mcp,
            callable_registry,
            grant_store,
            repetition_guard,
            runtime_version,
            llm_provider,
            assembler_model,
            context_loading,
            run_budget,
            secret_dependencies,
            home_root,
            shared_memory_index: std::sync::OnceLock::new(),
        }
    }

    fn memory_index(
        &self,
        agent_memory_root: Option<&Path>,
    ) -> Option<Arc<dyn cap_memory::SqliteIndex + Send + Sync>> {
        self.shared_memory_index
            .get_or_init(|| {
                let root = self.home_memory_root.as_deref().or(agent_memory_root);
                crate::child_context::open_shared_memory_index(
                    root,
                    &crate::compose_log::LogHandle::null(),
                )
            })
            .clone()
    }
}

fn wrap_execution_trigger_payload(trigger_kind: &str, payload: &Value) -> String {
    use advance_shared_types::security_validator::{PromptInjectionHelpers, TrustLevel};
    let raw = match payload {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let source = format!("execution:trigger:{trigger_kind}");
    cap_http::DefaultPromptInjectionHelpers::default().wrap_with_boundary(
        &raw,
        &source,
        TrustLevel::Untrusted,
    )
}

pub struct RuntimeBehaviorDispatcher {
    workspaces: Arc<TreeWorkspaceLookup>,
    root_mailbox_id: String,
    mailbox_store: Arc<MailboxStore>,
    execution_ingress: Option<Arc<ExecutionTurnIngress>>,
    llm_gateway: RwLock<Option<std::sync::Weak<LlmGateway>>>,
    callable_dispatcher: RwLock<Option<std::sync::Weak<CallableDispatcher>>>,
    context_deps: RwLock<Option<Arc<IsolatedContextDeps>>>,
}

impl RuntimeBehaviorDispatcher {
    pub fn new(
        workspaces: Arc<TreeWorkspaceLookup>,
        root_mailbox_id: String,
        mailbox_store: Arc<MailboxStore>,
        execution_ingress: Option<Arc<ExecutionTurnIngress>>,
    ) -> Self {
        Self {
            workspaces,
            root_mailbox_id,
            mailbox_store,
            execution_ingress,
            llm_gateway: RwLock::new(None),
            callable_dispatcher: RwLock::new(None),
            context_deps: RwLock::new(None),
        }
    }

    pub fn bind_llm(
        &self,
        gateway: Option<Arc<LlmGateway>>,
        dispatcher: Option<Arc<CallableDispatcher>>,
    ) {
        *self.llm_gateway.write().unwrap_or_else(|e| e.into_inner()) =
            gateway.as_ref().map(Arc::downgrade);
        *self
            .callable_dispatcher
            .write()
            .unwrap_or_else(|e| e.into_inner()) = dispatcher.as_ref().map(Arc::downgrade);
    }

    pub fn bind_context(&self, deps: Arc<IsolatedContextDeps>) {
        *self.context_deps.write().unwrap_or_else(|e| e.into_inner()) = Some(deps);
    }

    fn mailbox_target_for(&self, owner_agent_id: &str) -> String {
        if let Some(tree) = self.workspaces.agent_tree() {
            return crate::agent_config::mailbox_key_for(tree.as_ref(), owner_agent_id);
        }
        if owner_agent_id == self.workspaces.root_agent_id || owner_agent_id == "root" {
            self.root_mailbox_id.clone()
        } else if owner_agent_id.starts_with("agent:") {
            owner_agent_id.to_owned()
        } else {
            format!("agent:{owner_agent_id}")
        }
    }

    fn read_agents_md_bounded(agent_workspace: &Path) -> Option<String> {
        let p = agent_workspace.join(".agent/AGENTS.md");
        let bytes = crate::wiring::read_regular_capped_bytes(&p, 32 * 1024)?;
        let text = String::from_utf8(bytes).ok()?;
        let cleaned: String = text
            .chars()
            .filter(|c| {
                !matches!(
                    *c,
                    '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{FEFF}'
                )
            })
            .collect();
        let trimmed = cleaned.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    fn fallback_isolated_messages(agent_ws: &Path, user_text: String) -> Vec<ChatMessage> {
        let mut messages = Vec::new();
        if let Some(agents_md) = Self::read_agents_md_bounded(agent_ws) {
            messages.push(ChatMessage::new(ChatRole::System, agents_md));
        }
        messages.push(ChatMessage::new(ChatRole::User, user_text));
        messages
    }

    #[allow(clippy::too_many_arguments)]
    async fn assemble_isolated_messages(
        &self,
        deps: &IsolatedContextDeps,
        gateway: &Arc<LlmGateway>,
        dispatcher: Option<&Arc<CallableDispatcher>>,
        spec: &ExecutionSpec,
        fire_ctx: &ExecutionFireContext,
        owner_uuid: &str,
        agent_ws: &Path,
        allowed_caps: Option<&[String]>,
        user_text: &str,
    ) -> Vec<ChatMessage> {
        use advance_context_engine::{HostFnEntry, HostFnInventoryReader};
        use advance_shared_types::context::AssemblyContext;
        use advance_shared_types::traits::{CallableInventoryReader, ToolsGrantReader};

        let agent_yaml = crate::agent_config::read_agent_yaml(agent_ws);
        let mut base_caps = match dispatcher {
            Some(disp) => disp.caps_lookup().capabilities(owner_uuid),
            None => {
                let mut caps: Vec<String> =
                    crate::agent_config::active_capabilities(agent_yaml.as_deref())
                        .into_iter()
                        .map(|r| r.capability.as_str().to_string())
                        .collect();
                for l3 in crate::agent_config::active_layer3_capabilities(agent_yaml.as_deref()) {
                    if !caps.contains(&l3) {
                        caps.push(l3);
                    }
                }
                caps
            }
        };
        if !base_caps.iter().any(|c| c == "llm") {
            base_caps.push("llm".to_string());
        }
        let effective_caps: Vec<String> = match allowed_caps {
            Some(subset) => base_caps
                .into_iter()
                .filter(|c| c == "llm" || subset.iter().any(|s| s == c))
                .collect(),
            None => base_caps,
        };
        let has_cap = |name: &str| effective_caps.iter().any(|c| c == name);

        let mailbox_id = self.mailbox_target_for(owner_uuid);
        let query_aliases = vec![owner_uuid.to_string(), mailbox_id.clone()];
        let agent_tree: Arc<dyn AgentTreeSnapshot> = match deps.agent_tree.clone() {
            Some(t) => t,
            None => Arc::new(crate::context_wiring::EmptyAgentTree),
        };
        let decomposition: Arc<dyn advance_context_engine::DecompositionReader> =
            match deps.decomposition.clone() {
                Some(store) => Arc::new(crate::context_wiring::CapDecompositionReader::new(
                    store,
                    query_aliases.clone(),
                )),
                None => Arc::new(crate::context_wiring::EmptyDecomposition),
            };

        let wasm_entries = match (deps.tool_registry.as_ref(), has_cap("tools")) {
            (Some(reg), true) => {
                let listed = cap_tools::ToolRegistry::list(reg.as_ref()).await;
                let tools_reader =
                    cap_grant::ToolsGrantReaderImpl::new(Arc::clone(&deps.grant_store));
                let allow = tools_reader.tool_allowlist(owner_uuid);
                let web_gate = has_cap("web")
                    .then_some(deps.web_grant.as_deref())
                    .flatten();
                cap_tools::web::project_callable_tool_entries(
                    listed,
                    allow.as_deref(),
                    web_gate,
                    owner_uuid,
                )
            }
            _ => Vec::new(),
        };
        let callable_inventory: Arc<dyn CallableInventoryReader> =
            match (deps.mcp.clone(), has_cap("mcp")) {
                (Some(mcp), true) => Arc::new(crate::mcp_wiring::LiveCallableInventory::for_agent(
                    wasm_entries,
                    mcp,
                    owner_uuid,
                    &query_aliases,
                )),
                _ if !wasm_entries.is_empty() => {
                    Arc::new(cap_tools::CallableInventory::new(wasm_entries, vec![]))
                }
                _ => Arc::new(crate::context_wiring::EmptyCallableInventory),
            };

        let host_fn_entries: Vec<HostFnEntry> = match deps.callable_registry.upgrade() {
            Some(reg) => reg
                .list_for_capabilities(&effective_caps)
                .into_iter()
                .filter(|s| !s.name.starts_with("execution__"))
                .map(|s| HostFnEntry {
                    name: s.name,
                    description: s.description,
                    params_schema: s.parameters,
                })
                .collect(),
            None => Vec::new(),
        };
        let host_fn_inventory: Arc<dyn HostFnInventoryReader> = Arc::new(
            crate::context_wiring::FixedHostFnInventory::new(host_fn_entries),
        );

        let memory = has_cap("memory")
            .then(|| deps.memory_store.clone())
            .flatten();
        let identity_root = agent_ws.join(".agent");
        let memory_root = memory
            .is_some()
            .then(|| agent_ws.join(".agent").join("memory"));
        let skills_root = has_cap("skills").then(|| agent_ws.join(".agent"));
        let sqlite_index = memory
            .as_ref()
            .and_then(|_| deps.memory_index(memory_root.as_deref()));
        let embedding =
            crate::context_wiring::AgentEmbedding::over_gateway(gateway.clone(), owner_uuid);

        let live_grants: crate::context_wiring::LiveGrantsSource = {
            let store = Arc::clone(&deps.grant_store);
            let ws = agent_ws.to_path_buf();
            Arc::new(move |id: &str| {
                crate::context_wiring::format_active_grants(&store, id, Some(ws.as_path()))
            })
        };
        let home_tz_source = Arc::new(crate::timezone::HomeTimezoneResolver::new(Some(
            deps.home_root.clone(),
        )))
        .into_source();
        let live_timezone: crate::context_wiring::LiveTimezoneSource = {
            let home_tz = Arc::clone(&home_tz_source);
            Arc::new(move || Some(home_tz().name().to_string()))
        };
        let turn_time: Arc<dyn advance_context_engine::TurnTimeContextReader> = Arc::new(
            crate::timezone::ProductionTurnTimeReader::new(home_tz_source, None),
        );

        let runtime_info = advance_context_engine::RuntimeInfoView {
            runtime_version: deps.runtime_version.clone(),
            agent_kind: agent_tree.agent_kind(owner_uuid).map(|k| {
                match k {
                    advance_shared_types::agent_tree::AgentKind::Root => "root",
                    advance_shared_types::agent_tree::AgentKind::Child => "child",
                    advance_shared_types::agent_tree::AgentKind::Sub => "sub",
                }
                .to_string()
            }),
            parent_agent: agent_tree.parent_of(owner_uuid),
            workspace: Some(".".to_string()),
            capabilities: effective_caps.clone(),
            mode: Some("isolated-sub-turn".to_string()),
            llm_provider: deps.llm_provider.clone(),
            llm_model: (!deps.assembler_model.is_empty()).then(|| deps.assembler_model.clone()),
            memory_enabled: memory.is_some(),
            skills_enabled: skills_root.is_some(),
            embedding_enabled: (embedding.live_model)().is_some(),
            mcp_enabled: has_cap("mcp") && deps.mcp.is_some(),
            capability_preset: crate::agent_config::yaml_capability_preset(agent_yaml.as_deref()),
            active_grants: live_grants(owner_uuid),
            execution_mode: Some("isolated-sub-turn".to_string()),
            auto_safety_limits: crate::context_wiring::format_run_safety_limits(&deps.run_budget),
            message_targets: Vec::new(),
            timezone: Some(
                crate::timezone::resolve_home_timezone(Some(deps.home_root.as_path()))
                    .name()
                    .to_string(),
            ),
            secret_placeholders: deps
                .secret_dependencies
                .get(owner_uuid)
                .cloned()
                .unwrap_or_default(),
            contractors_status: has_cap("contractors")
                .then(|| dispatcher.and_then(|d| d.contractors_status_for(owner_uuid)))
                .flatten(),
        };

        let assembler = crate::context_wiring::build_context_assembler_for_agent_production(
            crate::context_wiring::ProductionAssemblerParts {
                event_bus: deps.event_bus.clone(),
                callable_inventory,
                host_fn_inventory,
                agent_tree,
                memory,
                write_agent_id: owner_uuid,
                query_aliases: &query_aliases,
                memory_root: memory_root.as_deref(),
                // Strictly None: isolated sub-turns never load main-conversation turn/task logs.
                tasks_root: None,
                workspace_root: Some(agent_ws),
                skills_agent_root: skills_root.as_deref(),
                decomposition,
                pack_skills: deps
                    .pack_runtime
                    .clone()
                    .filter(|_| has_cap("tools") && deps.tool_registry.is_some())
                    .map(|runtime| {
                        Arc::new(crate::context_wiring::PackSkillSummaryReader::new(runtime))
                            as Arc<dyn advance_context_engine::ports::SkillSummaryReader>
                    }),
                identity_agent_root: Some(&identity_root),
                embedding: Some(embedding),
                sqlite_index,
                runtime_info: Some(runtime_info),
                // Strictly None: never overwrite the owning Agent's main-conversation
                // Client API context inspector snapshot.
                report_sink: None,
                light_llm: None,
                native_tools: Some(Arc::new(crate::context_wiring::GatewayNativeTools::new(
                    gateway.clone(),
                ))),
                chat_model: Some(crate::context_wiring::gateway_chat_model_source(
                    gateway.clone(),
                    owner_uuid,
                )),
                context_loading: Some(deps.context_loading.clone()),
                live_capabilities: None,
                contractors_status: None,
                live_timezone: Some(live_timezone),
                live_grants: Some(live_grants),
                turn_time: Some(turn_time),
            },
        );

        let iso_task_id = Some(format!("auto:exec:{}", spec.id.as_str()));
        let trigger_msg = Message {
            id: format!("exec_iso_{}", Uuid::new_v4().simple()),
            kind: MessageKind::Auto,
            from: format!("auto:execution:{}", spec.id.as_str()),
            to: mailbox_id.clone(),
            payload: user_text.as_bytes().to_vec(),
            context: Some(MessageContext {
                task_id: iso_task_id.clone(),
                run_id: None,
                execution_id: Some(spec.id.as_str().to_owned()),
                trace_id: Some(fire_ctx.trigger_chain_id.clone()),
                in_reply_to: None,
                correlation_id: None,
            }),
            timestamp: SystemTime::now(),
            origin: None,
        };
        let ctx = AssemblyContext {
            agent_id: mailbox_id.clone(),
            task_id: iso_task_id.clone(),
            message: trigger_msg,
            prompt: user_text.to_owned(),
            model: deps.assembler_model.clone(),
            turn_buffer: Vec::new(),
            prior_state: advance_shared_types::agent_tree::AgentState {
                agent_id: mailbox_id,
                status: AgentStatus::Active,
                current_task_id: iso_task_id,
                current_run_id: None,
                iteration: 0,
                turn_counter: 0,
                last_handle_message_at: None,
            },
        };
        match assembler.assemble(ctx).await {
            Ok(assembled) if !assembled.messages.is_empty() => assembled
                .messages
                .into_iter()
                .map(|m| {
                    let role = match m.role.as_str() {
                        "user" => ChatRole::User,
                        "assistant" => ChatRole::Assistant,
                        "tool" => ChatRole::Tool,
                        _ => ChatRole::System,
                    };
                    ChatMessage::new(role, m.content)
                })
                .collect(),
            _ => Self::fallback_isolated_messages(agent_ws, user_text.to_owned()),
        }
    }
}

#[async_trait]
impl BehaviorExecutionDispatcher for RuntimeBehaviorDispatcher {
    async fn dispatch_behavior(
        &self,
        spec: &ExecutionSpec,
        prompt: &str,
        session_mode: BehaviorSessionMode,
        fire_ctx: &ExecutionFireContext,
        cancel: CancellationToken,
    ) -> Result<Value, HookError> {
        match session_mode {
            BehaviorSessionMode::Main => {
                let target = self.mailbox_target_for(&spec.owner_agent_id);
                let msg_id = format!("exec_{}", Uuid::new_v4().simple());
                let wake_body = if fire_ctx.trigger_payload.is_null() {
                    format!(
                        "[Execution `{}` triggered by `{}` (slot `{}`)]\n{}",
                        spec.id.as_str(),
                        fire_ctx.trigger_kind,
                        fire_ctx.slot_key,
                        prompt
                    )
                } else {
                    let wrapped_payload = wrap_execution_trigger_payload(
                        &fire_ctx.trigger_kind,
                        &fire_ctx.trigger_payload,
                    );
                    format!(
                        "[Execution `{}` triggered by `{}` (slot `{}`)]\n{}\n\nTrigger Payload:\n{}",
                        spec.id.as_str(),
                        fire_ctx.trigger_kind,
                        fire_ctx.slot_key,
                        prompt,
                        wrapped_payload
                    )
                };
                let msg = Message {
                    id: msg_id.clone(),
                    kind: MessageKind::User,
                    from: "user:execution".to_owned(),
                    to: target.clone(),
                    payload: wake_body.into_bytes(),
                    context: Some(MessageContext {
                        task_id: None,
                        run_id: None,
                        execution_id: Some(spec.id.as_str().to_owned()),
                        trace_id: Some(fire_ctx.trigger_chain_id.clone()),
                        in_reply_to: None,
                        correlation_id: None,
                    }),
                    timestamp: SystemTime::now(),
                    origin: None,
                };
                let delivered = match self.execution_ingress.as_ref() {
                    Some(ingress) => ingress.publish(msg),
                    None => self
                        .mailbox_store
                        .get_or_create(&target)
                        .and_then(|mb| mb.deliver(msg)),
                };
                delivered.map_err(|e| {
                    HookError::Failure(format!(
                        "failed to enqueue Behavior::Main wake turn onto {target}: {e:?}"
                    ))
                })?;
                Ok(json!({
                    "session_mode": "main",
                    "target_mailbox": target,
                    "message_id": msg_id,
                    "execution_id": spec.id.as_str(),
                }))
            }
            BehaviorSessionMode::IsolatedSubTurn => {
                let gateway = self
                    .llm_gateway
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .and_then(std::sync::Weak::upgrade)
                    .ok_or_else(|| {
                        HookError::Failure(
                            "Behavior::IsolatedSubTurn requires `llm` capability / LlmGateway"
                                .to_owned(),
                        )
                    })?;
                let dispatcher = self
                    .callable_dispatcher
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .and_then(std::sync::Weak::upgrade);

                let (owner_uuid, agent_ws) = self
                    .workspaces
                    .resolve_agent_workspace(&spec.owner_agent_id)
                    .ok_or_else(|| {
                        HookError::Failure(format!(
                            "owning agent '{}' not found for IsolatedSubTurn",
                            spec.owner_agent_id
                        ))
                    })?;

                let context_deps = self
                    .context_deps
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(guard) = context_deps
                    .as_ref()
                    .and_then(|d| d.repetition_guard.as_ref())
                {
                    guard.reset_output_streak(&owner_uuid);
                }

                let allowed_caps: Option<Vec<String>> =
                    (!spec.capabilities.is_empty()).then(|| {
                        spec.capabilities
                            .iter()
                            .map(|c| c.id.as_str().to_owned())
                            .collect()
                    });

                let user_text = if fire_ctx.trigger_payload.is_null() {
                    prompt.to_owned()
                } else {
                    let wrapped_payload = wrap_execution_trigger_payload(
                        &fire_ctx.trigger_kind,
                        &fire_ctx.trigger_payload,
                    );
                    format!(
                        "{prompt}\n\n[Trigger `{}` payload]:\n{wrapped_payload}",
                        fire_ctx.trigger_kind
                    )
                };

                let mut messages = match context_deps.as_ref() {
                    Some(deps) => {
                        self.assemble_isolated_messages(
                            deps,
                            &gateway,
                            dispatcher.as_ref(),
                            spec,
                            fire_ctx,
                            &owner_uuid,
                            &agent_ws,
                            allowed_caps.as_deref(),
                            &user_text,
                        )
                        .await
                    }
                    None => Self::fallback_isolated_messages(&agent_ws, user_text),
                };

                let tools: Option<Vec<ToolDefinition>> = dispatcher.as_ref().and_then(|disp| {
                    let projected = match allowed_caps.as_deref() {
                        Some(caps) => disp.project_for_capability_subset(&owner_uuid, caps),
                        None => disp.project(&owner_uuid),
                    };
                    let defs: Vec<ToolDefinition> = projected
                        .entries
                        .into_iter()
                        .filter(|entry| !entry.name.starts_with("execution__"))
                        .map(|entry| ToolDefinition {
                            name: entry.name,
                            description: entry.description,
                            parameters: entry.parameters,
                        })
                        .collect();
                    (!defs.is_empty()).then_some(defs)
                });

                let mut total_in = 0u64;
                let mut total_out = 0u64;
                let mut last_model = String::new();
                let mut final_text = String::new();

                for _round in 0..MAX_ISOLATED_SUB_TURN_ROUNDS {
                    let params = ChatParams {
                        tools: tools.clone(),
                        ..ChatParams::default()
                    };
                    let chat_fut = gateway.chat_for_execution(
                        &owner_uuid,
                        Some(spec.id.as_str().to_owned()),
                        None,
                        messages.clone(),
                        params,
                    );
                    let resp = tokio::select! {
                        _ = cancel.cancelled() => {
                            return Err(HookError::Cancelled);
                        }
                        res = chat_fut => res.map_err(|e| HookError::Failure(format!("IsolatedSubTurn LLM error: {e}")))?,
                    };
                    total_in = total_in.saturating_add(resp.input_tokens);
                    total_out = total_out.saturating_add(resp.output_tokens);
                    last_model = resp.model.clone();
                    final_text = resp.text.clone();

                    if resp.tool_calls.is_empty() {
                        break;
                    }
                    let Some(disp) = dispatcher.as_ref() else {
                        break;
                    };
                    messages.push(ChatMessage::assistant_with_calls(
                        resp.text.clone(),
                        resp.tool_calls.clone(),
                    ));
                    for call in resp.tool_calls {
                        let ctx = HostCallContext {
                            agent_id: owner_uuid.clone(),
                            trace_id: fire_ctx.trigger_chain_id.clone(),
                            turn_id: None,
                            // CRITICAL: `transcript_scope: None` guarantees zero mutation of the
                            // owning Agent's main conversation transcript!
                            transcript_scope: None,
                            capability: String::new(),
                            function: format!("isolated_sub_turn::{}", spec.id.as_str()),
                            run_id: None,
                            iteration: None,
                        };
                        let outcome = tokio::select! {
                            _ = cancel.cancelled() => {
                                return Err(HookError::Cancelled);
                            }
                            res = disp.invoke(ctx, call.id.clone(), call.name.clone(), call.arguments.clone()) => res,
                        };
                        let content = match outcome {
                            Ok(o) => o.content,
                            Err(e) => format!("[callable error: {}] {}", e.wit_case(), e.payload()),
                        };
                        messages.push(ChatMessage::tool(call.id, content));
                    }
                }

                Ok(json!({
                    "session_mode": "isolated_sub_turn",
                    "execution_id": spec.id.as_str(),
                    "model": last_model,
                    "text": final_text,
                    "input_tokens": total_in,
                    "output_tokens": total_out,
                }))
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `ProgramExecutor` (`OneShotProgramDispatcher` & `PersistentProgramSupervisor`)
// ─────────────────────────────────────────────────────────────────────────────

pub struct ProgramExecutor {
    home_root: PathBuf,
    process_policy: ProcessPolicy,
    native_services: Arc<NativeServiceRegistry>,
    grant_store: Arc<GrantStore>,
    secret_store: Option<Arc<SecretStore>>,
    secret_policy: Option<Arc<dyn CallerDependencyPolicy>>,
    leak_detector: Arc<dyn LeakDetector>,
    callable_dispatcher: RwLock<Option<std::sync::Weak<CallableDispatcher>>>,
    lazy_tools: RwLock<Option<std::sync::Weak<LazyToolRegistry>>>,
}

impl ProgramExecutor {
    pub fn new(
        home_root: PathBuf,
        process_policy: ProcessPolicy,
        native_services: Arc<NativeServiceRegistry>,
        grant_store: Arc<GrantStore>,
        secret_store: Option<Arc<SecretStore>>,
        secret_policy: Option<Arc<dyn CallerDependencyPolicy>>,
        leak_detector: Arc<dyn LeakDetector>,
    ) -> Self {
        Self {
            home_root,
            process_policy,
            native_services,
            grant_store,
            secret_store,
            secret_policy,
            leak_detector,
            callable_dispatcher: RwLock::new(None),
            lazy_tools: RwLock::new(None),
        }
    }

    pub fn bind_callable_dispatcher(&self, dispatcher: Option<Arc<CallableDispatcher>>) {
        *self
            .callable_dispatcher
            .write()
            .unwrap_or_else(|e| e.into_inner()) = dispatcher.as_ref().map(Arc::downgrade);
    }

    pub fn bind_lazy_tools(&self, registry: Option<Arc<LazyToolRegistry>>) {
        *self.lazy_tools.write().unwrap_or_else(|e| e.into_inner()) =
            registry.as_ref().map(Arc::downgrade);
    }

    fn along_homes(&self) -> Vec<PathBuf> {
        let mut homes = crate::registry::reserved_homes_snapshot();
        if !homes.iter().any(|p| p == &self.home_root) {
            homes.push(self.home_root.clone());
        }
        homes
    }

    fn redact_output(&self, raw: &[u8]) -> String {
        let text = String::from_utf8_lossy(raw).into_owned();
        match self.leak_detector.scan(&text, ScanContext::ToolOutput) {
            ScanResult::Clean | ScanResult::Warned { .. } => text,
            ScanResult::Redacted { redacted, .. } => redacted,
            ScanResult::Blocked { .. } => "[REDACTED: blocked by leak detector]".to_owned(),
        }
    }

    fn resolve_confined_subpath(
        agent_workspace: &Path,
        rel: &str,
        must_exist: bool,
    ) -> Result<PathBuf, HookError> {
        let trimmed = rel.trim();
        if trimmed.is_empty() || trimmed == "." {
            return Ok(agent_workspace.to_path_buf());
        }
        let p = Path::new(trimmed);
        if p.is_absolute() {
            return Err(HookError::Failure(format!(
                "path {trimmed:?} must be workspace-relative"
            )));
        }
        for comp in p.components() {
            match comp {
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(HookError::Failure(format!(
                        "path {trimmed:?} escapes agent workspace"
                    )));
                }
                Component::Normal(seg) => {
                    let s = seg.to_string_lossy();
                    if matches!(
                        s.as_ref(),
                        ".advance" | ".runtime" | ".triggers" | ".agent" | ".git"
                    ) {
                        return Err(HookError::Failure(format!(
                            "path {trimmed:?} targets protected control directory"
                        )));
                    }
                }
                Component::CurDir => {}
            }
        }
        let canon_ws = agent_workspace
            .canonicalize()
            .map_err(|e| HookError::Failure(format!("canonicalize agent workspace failed: {e}")))?;
        let candidate = agent_workspace.join(p);
        if !must_exist && !candidate.exists() {
            std::fs::create_dir_all(&candidate).map_err(|e| {
                HookError::Failure(format!("create workspace subpath {trimmed:?} failed: {e}"))
            })?;
        }
        let canon_target = candidate.canonicalize().map_err(|e| {
            HookError::Failure(format!("resolve workspace subpath {trimmed:?} failed: {e}"))
        })?;
        if !canon_target.starts_with(&canon_ws) {
            return Err(HookError::Failure(format!(
                "path {trimmed:?} escapes agent workspace via symlink"
            )));
        }
        Ok(canon_target)
    }

    fn derive_network_rule(&self, spec: &ExecutionSpec) -> SandboxNetworkRule {
        let requests_network = spec
            .capabilities
            .iter()
            .chain(spec.requested_grants.iter())
            .any(|c| matches!(c.id.as_str(), "http" | "web" | "network"));
        if !requests_network {
            return SandboxNetworkRule::None;
        }
        let bare = spec
            .owner_agent_id
            .strip_prefix("agent:")
            .unwrap_or(&spec.owner_agent_id);
        let has_active_net_grant = self
            .grant_store
            .list_by_grantee(bare)
            .into_iter()
            .chain(self.grant_store.list_by_grantee(&spec.owner_agent_id))
            .any(|g| {
                g.status == GrantStatus::Active
                    && matches!(g.capability.as_str(), "http" | "web" | "network")
            });
        if has_active_net_grant {
            SandboxNetworkRule::Direct
        } else {
            SandboxNetworkRule::None
        }
    }

    fn resolve_program_binary(agent_workspace: &Path, command: &str) -> Result<PathBuf, HookError> {
        let trimmed = command.trim();
        if trimmed.is_empty() {
            return Err(HookError::Failure("OsProcess command is empty".to_owned()));
        }
        let cmd_path = Path::new(trimmed);
        if cmd_path.is_absolute() {
            return Ok(cmd_path.to_path_buf());
        }
        if trimmed.contains('/') {
            let canon_ws = agent_workspace.canonicalize().map_err(|e| {
                HookError::Failure(format!("canonicalize agent workspace failed: {e}"))
            })?;
            let candidate = agent_workspace.join(cmd_path);
            let canon_bin = candidate.canonicalize().map_err(|e| {
                HookError::Failure(format!("resolve workspace command {trimmed:?} failed: {e}"))
            })?;
            if !canon_bin.starts_with(&canon_ws) {
                return Err(HookError::Failure(format!(
                    "workspace command {trimmed:?} escapes agent workspace"
                )));
            }
            return Ok(canon_bin);
        }
        for dir in ["/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin"] {
            let candidate = Path::new(dir).join(trimmed);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        Err(HookError::Failure(format!(
            "executable {trimmed:?} not found in standard system PATH"
        )))
    }

    fn build_sandbox_env(
        &self,
        owner_agent_id: &str,
        agent_workspace: &Path,
        output_dir: Option<&Path>,
        env_secret_refs: &[EnvSecretBinding],
    ) -> Result<BTreeMap<String, String>, HookError> {
        let mut env = BTreeMap::new();
        env.insert(
            "PATH".to_owned(),
            "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin".to_owned(),
        );
        env.insert(
            "HOME".to_owned(),
            agent_workspace.to_string_lossy().into_owned(),
        );
        let tmp = output_dir.unwrap_or(agent_workspace);
        env.insert("TMPDIR".to_owned(), tmp.to_string_lossy().into_owned());
        env.insert("LANG".to_owned(), "en_US.UTF-8".to_owned());

        if !env_secret_refs.is_empty() {
            let store = self.secret_store.as_ref().ok_or_else(|| {
                HookError::Failure(
                    "OsProcess declares env_secret_refs, but cap-secrets SecretStore is not wired"
                        .to_owned(),
                )
            })?;
            let bare_owner = owner_agent_id
                .strip_prefix("agent:")
                .unwrap_or(owner_agent_id);
            let make_ctx = |id: &str| HostCallContext {
                agent_id: id.to_owned(),
                trace_id: String::new(),
                turn_id: None,
                transcript_scope: None,
                capability: "secrets".to_owned(),
                function: "os-process-env".to_owned(),
                run_id: None,
                iteration: None,
            };
            for binding in env_secret_refs {
                let env_key = &binding.env_name;
                let secret_ref = &binding.secret_ref;
                if env_key.trim().is_empty() || env_key.contains('=') || env_key.contains('\0') {
                    return Err(HookError::Failure(format!(
                        "invalid environment variable name {env_key:?}"
                    )));
                }
                if let Some(policy) = self.secret_policy.as_ref() {
                    if !policy.permits(&make_ctx(bare_owner), secret_ref)
                        && !policy.permits(&make_ctx(owner_agent_id), secret_ref)
                    {
                        return Err(HookError::Failure(format!(
                            "secret_ref {secret_ref:?} is not authorized for agent {owner_agent_id}"
                        )));
                    }
                }
                let secret = store.resolve(secret_ref).map_err(|_| {
                    HookError::Failure(format!(
                        "failed to resolve secret_ref {secret_ref:?} from cap-secrets"
                    ))
                })?;
                env.insert(env_key.clone(), secret.expose_secret().clone());
            }
        }
        Ok(env)
    }

    async fn read_pipe_bounded(pipe: Option<std::fs::File>) -> Vec<u8> {
        let Some(std_file) = pipe else {
            return Vec::new();
        };
        let mut async_file = tokio::fs::File::from_std(std_file);
        let mut out = Vec::new();
        let mut chunk = [0u8; 4096];
        while out.len() < MAX_PROCESS_OUTPUT_BYTES {
            match async_file.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = MAX_PROCESS_OUTPUT_BYTES - out.len();
                    out.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
        }
        out
    }

    async fn run_os_process_inner(
        &self,
        spec: &ExecutionSpec,
        command: &str,
        args: &[String],
        env_secret_refs: &[EnvSecretBinding],
        cwd_rel: Option<&str>,
        agent_workspace: &Path,
        shutdown_grace_ms: u64,
        cancel: CancellationToken,
    ) -> Result<(i32, String, String), HookError> {
        if spec.environment != Environment::OsSandbox {
            return Err(HookError::Failure(
                "ProgramEntrypoint::OsProcess requires Environment::OsSandbox".to_owned(),
            ));
        }
        let canon_ws = agent_workspace
            .canonicalize()
            .map_err(|e| HookError::Failure(format!("canonicalize agent workspace failed: {e}")))?;
        let cwd = match cwd_rel {
            Some(rel) => Self::resolve_confined_subpath(&canon_ws, rel, true)?,
            None => canon_ws.clone(),
        };
        let output_dir = match &spec.target {
            Target::Program {
                output_dir: Some(rel),
                ..
            } => Some(Self::resolve_confined_subpath(&canon_ws, rel, false)?),
            _ => None,
        };
        let program_bin = Self::resolve_program_binary(&canon_ws, command)?;
        let network = self.derive_network_rule(spec);
        let mark = SandboxMark::from_id(spec.id.as_str());
        let profile = generate_profile(
            &SandboxKind::AgentProgram {
                workspace: canon_ws.clone(),
                output_dir: output_dir.clone(),
                read_only_roots: Vec::new(),
                network,
            },
            &self.along_homes(),
            mark.clone(),
        )
        .map_err(|e| HookError::Failure(format!("Seatbelt profile generation failed: {e}")))?;

        let mut env_map = self.build_sandbox_env(
            &spec.owner_agent_id,
            &canon_ws,
            output_dir.as_deref(),
            env_secret_refs,
        )?;
        let spawn_res = spawn_program_sandboxed(
            self.process_policy,
            &profile,
            &program_bin,
            args,
            &env_map,
            &cwd,
            StdioMode::Null,
            StdioMode::Piped,
            StdioMode::Piped,
        );
        for val in env_map.values_mut() {
            zeroize::Zeroize::zeroize(val);
        }
        drop(env_map);

        let mut child =
            spawn_res.map_err(|e| HookError::Failure(format!("OsSandbox spawn refused: {e}")))?;
        let pid = child.pid;
        let stdout_task = tokio::spawn(Self::read_pipe_bounded(child.pipes.stdout.take()));
        let stderr_task = tokio::spawn(Self::read_pipe_bounded(child.pipes.stderr.take()));

        let mut poll = tokio::time::interval(Duration::from_millis(25));
        let exit_code = loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    signal_spawned_process_group(pid, libc::SIGTERM);
                    let grace_deadline = Instant::now() + Duration::from_millis(shutdown_grace_ms.max(50));
                    let mut exited = None;
                    while Instant::now() < grace_deadline {
                        if let Ok(Some(code)) = try_wait_nonblocking(pid) {
                            exited = Some(code);
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    if exited.is_none() {
                        signal_spawned_process_group(pid, libc::SIGKILL);
                        kill_marked_tree(&mark, Duration::from_millis(250));
                        let _ = try_wait_nonblocking(pid);
                    }
                    stdout_task.abort();
                    stderr_task.abort();
                    return Err(HookError::Cancelled);
                }
                _ = poll.tick() => {
                    match try_wait_nonblocking(pid) {
                        Ok(Some(code)) => break code,
                        Ok(None) => {}
                        Err(e) => {
                            return Err(HookError::Failure(format!("waitpid({pid}) failed: {e}")));
                        }
                    }
                }
            }
        };

        let raw_out = stdout_task.await.unwrap_or_default();
        let raw_err = stderr_task.await.unwrap_or_default();
        drop(child);

        let stdout = self.redact_output(&raw_out);
        let stderr = self.redact_output(&raw_err);
        Ok((exit_code, stdout, stderr))
    }

    async fn run_wasm_program_inner(
        &self,
        spec: &ExecutionSpec,
        wasm_path: &str,
        method: &str,
        args: &Value,
        agent_workspace: &Path,
        cancel: CancellationToken,
    ) -> Result<Value, HookError> {
        if spec.environment != Environment::Wasm {
            return Err(HookError::Failure(
                "ProgramEntrypoint::WasmProgram requires Environment::Wasm".to_owned(),
            ));
        }
        let registry = self
            .lazy_tools
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
            .ok_or_else(|| {
                HookError::Failure(
                    "WasmProgram execution requires `tools` capability / LazyToolRegistry"
                        .to_owned(),
                )
            })?;

        let tool_id = if registry.is_registered(wasm_path).await {
            wasm_path.to_owned()
        } else {
            let p = Path::new(wasm_path);
            if p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
            {
                return Err(HookError::Failure(format!(
                    "WasmProgram path {wasm_path:?} must be workspace-relative"
                )));
            }
            let full_path = agent_workspace.join(p);
            let (mut file, _) = open_file_read_nofollow(Some(agent_workspace), &full_path)
                .map_err(|e| {
                    HookError::Failure(format!("WasmProgram read refused for {wasm_path:?}: {e}"))
                })?;
            use std::io::Read;
            let mut bytes = Vec::new();
            file.by_ref()
                .take((MAX_WASM_PROGRAM_BYTES as u64) + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| HookError::Failure(format!("WasmProgram read failed: {e}")))?;
            if bytes.len() > MAX_WASM_PROGRAM_BYTES {
                return Err(HookError::Failure(format!(
                    "WasmProgram {wasm_path:?} exceeds {MAX_WASM_PROGRAM_BYTES} byte limit"
                )));
            }
            let dynamic_id = format!("exec_wasm::{}", spec.id.as_str());
            registry.register_binary(dynamic_id.clone(), bytes).await;
            dynamic_id
        };

        let param_bytes = serde_json::to_vec(args)
            .map_err(|e| HookError::Failure(format!("serialize WasmProgram args: {e}")))?;
        let invoke_fut = registry.invoke_as(&spec.owner_agent_id, &tool_id, method, &param_bytes);
        let raw_result = tokio::select! {
            _ = cancel.cancelled() => {
                return Err(HookError::Cancelled);
            }
            res = invoke_fut => res.map_err(|e| HookError::Failure(format!("WasmProgram invoke failed: {e}")))?,
        };
        let redacted = self.redact_output(&raw_result);
        Ok(serde_json::from_str::<Value>(&redacted)
            .unwrap_or_else(|_| json!({ "output": redacted })))
    }
}

#[async_trait]
impl OneShotProgramDispatcher for ProgramExecutor {
    async fn dispatch_oneshot_program(
        &self,
        spec: &ExecutionSpec,
        entrypoint: &ProgramEntrypoint,
        agent_workspace: &Path,
        fire_ctx: &ExecutionFireContext,
        cancel: CancellationToken,
    ) -> Result<Value, HookError> {
        run_at_program_depth_1(async move {
            match entrypoint {
                ProgramEntrypoint::Callable { name, args } => {
                    let dispatcher = self
                        .callable_dispatcher
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_ref()
                        .and_then(std::sync::Weak::upgrade)
                        .ok_or_else(|| {
                            HookError::Failure(
                                "ProgramEntrypoint::Callable requires CallableDispatcher"
                                    .to_owned(),
                            )
                        })?;
                    let norm = normalize_callable_name(name);
                    if norm.starts_with("execution__") || name.starts_with("execution__") {
                        return Err(HookError::Failure(
                            "Target::Program cannot invoke execution__* callables".to_owned(),
                        ));
                    }
                    if !spec.capabilities.is_empty() {
                        let allowed_caps: Vec<String> = spec
                            .capabilities
                            .iter()
                            .map(|c| c.id.as_str().to_owned())
                            .collect();
                        if let Some(req_cap) = dispatcher.host_callable_capability(name) {
                            if !req_cap.is_empty() && !allowed_caps.contains(&req_cap) {
                                return Err(HookError::Failure(format!(
                                    "callable '{}' requires capability '{}' not declared on execution '{}'",
                                    name, req_cap, spec.id
                                )));
                            }
                        } else {
                            let projected = dispatcher
                                .project_for_capability_subset(&spec.owner_agent_id, &allowed_caps);
                            if !projected
                                .entries
                                .iter()
                                .any(|e| e.name == norm || e.name == *name)
                            {
                                return Err(HookError::Failure(format!(
                                    "callable '{}' is not available within execution '{}' capability subset",
                                    name, spec.id
                                )));
                            }
                        }
                    }
                    let ctx = HostCallContext {
                        agent_id: spec.owner_agent_id.clone(),
                        trace_id: fire_ctx.trigger_chain_id.clone(),
                        turn_id: None,
                        transcript_scope: None,
                        capability: String::new(),
                        function: format!("execution::{}", spec.id.as_str()),
                        run_id: None,
                        iteration: None,
                    };
                    let args_str = serde_json::to_string(args)
                        .map_err(|e| HookError::Failure(format!("serialize callable args: {e}")))?;
                    let call_id = format!("exec_call_{}", Uuid::new_v4().simple());
                    let outcome = tokio::select! {
                        _ = cancel.cancelled() => {
                            return Err(HookError::Cancelled);
                        }
                        res = dispatcher.invoke(ctx, call_id, name.clone(), args_str) => {
                            res.map_err(|e| HookError::Failure(format!("callable '{}' failed: {} ({})", name, e.wit_case(), e.payload())))?
                        }
                    };
                    if outcome.is_error {
                        return Err(HookError::Failure(outcome.content));
                    }
                    Ok(serde_json::from_str::<Value>(&outcome.content)
                        .unwrap_or_else(|_| json!({ "output": outcome.content })))
                }
                ProgramEntrypoint::NativeService { service_id, config } => {
                    self.native_services
                        .run_oneshot(service_id, spec, config, cancel)
                        .await
                }
                ProgramEntrypoint::WasmProgram {
                    program_ref,
                    config,
                } => {
                    let method = config
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("run");
                    let args = config.get("args").unwrap_or(config);
                    self.run_wasm_program_inner(
                        spec,
                        program_ref,
                        method,
                        args,
                        agent_workspace,
                        cancel,
                    )
                    .await
                }
                ProgramEntrypoint::OsProcess {
                    command,
                    args,
                    env_secret_refs,
                    cwd_rel,
                } => {
                    let (code, stdout, stderr) = self
                        .run_os_process_inner(
                            spec,
                            command,
                            args,
                            env_secret_refs,
                            cwd_rel.as_deref(),
                            agent_workspace,
                            ONESHOT_SHUTDOWN_GRACE_MS,
                            cancel,
                        )
                        .await?;
                    if code != 0 {
                        return Err(HookError::Failure(format!(
                            "OsSandbox process exited with status {code}: {stderr}"
                        )));
                    }
                    Ok(json!({
                        "exit_code": code,
                        "stdout": stdout,
                        "stderr": stderr,
                    }))
                }
            }
        })
        .await
    }
}

#[async_trait]
impl PersistentProgramSupervisor for ProgramExecutor {
    async fn run_persistent_program(
        &self,
        spec: &ExecutionSpec,
        entrypoint: &ProgramEntrypoint,
        agent_workspace: &Path,
        shutdown_grace_ms: u64,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        run_at_program_depth_1(async move {
            match entrypoint {
                ProgramEntrypoint::Callable { .. } => Err(HookError::Failure(
                    "ProgramEntrypoint::Callable cannot run under Lifecycle::Persistent".to_owned(),
                )),
                ProgramEntrypoint::NativeService { service_id, config } => {
                    self.native_services
                        .run_persistent(service_id, spec, config, shutdown_grace_ms, cancel)
                        .await
                }
                ProgramEntrypoint::WasmProgram {
                    program_ref,
                    config,
                } => {
                    let method = config
                        .get("method")
                        .and_then(Value::as_str)
                        .unwrap_or("run");
                    let args = config.get("args").unwrap_or(config);
                    self.run_wasm_program_inner(
                        spec,
                        program_ref,
                        method,
                        args,
                        agent_workspace,
                        cancel,
                    )
                    .await
                    .map(|_| ())
                }
                ProgramEntrypoint::OsProcess {
                    command,
                    args,
                    env_secret_refs,
                    cwd_rel,
                } => {
                    let (code, _stdout, stderr) = self
                        .run_os_process_inner(
                            spec,
                            command,
                            args,
                            env_secret_refs,
                            cwd_rel.as_deref(),
                            agent_workspace,
                            shutdown_grace_ms,
                            cancel.clone(),
                        )
                        .await?;
                    if code != 0 && !cancel.is_cancelled() {
                        return Err(HookError::Failure(format!(
                            "persistent OsSandbox process exited with status {code}: {stderr}"
                        )));
                    }
                    Ok(())
                }
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use advance_shared_types::execution::{ExecutionId, Lifecycle, Trigger};
    #[cfg(target_os = "macos")]
    use cap_http::DefaultLeakDetector;
    use std::num::NonZeroUsize;

    fn sample_os_spec(owner: &str) -> ExecutionSpec {
        ExecutionSpec {
            id: ExecutionId::new("os-echo-1"),
            owner_agent_id: owner.to_owned(),
            display_name: None,
            enabled: true,
            trigger: Trigger::Manual,
            target: Target::Program {
                entrypoint: ProgramEntrypoint::OsProcess {
                    command: "/bin/sh".to_owned(),
                    args: vec![
                        "-c".to_owned(),
                        "echo hello-sandbox > output/out.txt && printf 'done-stdout'".to_owned(),
                    ],
                    env_secret_refs: Vec::new(),
                    cwd_rel: None,
                },
                output_dir: Some("output".to_owned()),
            },
            lifecycle: Lifecycle::OneShot {
                timeout_ms: Some(10_000),
                retry: None,
            },
            environment: Environment::OsSandbox,
            capabilities: Vec::new(),
            requested_grants: Vec::new(),
            limits: None,
            sensitive_params: Vec::new(),
            owner_device_id: None,
        }
    }

    #[tokio::test]
    async fn non_reentrancy_guard_blocks_nested_program_call_depth() {
        let res = run_at_program_depth_1(async {
            assert_eq!(current_program_call_depth(), 1);
            run_at_program_depth_1(async { Ok::<_, HookError>(()) }).await
        })
        .await;
        assert!(res.is_err());
        assert!(res
            .unwrap_err()
            .to_string()
            .contains("program_call_depth_exceeded"));
    }

    #[tokio::test]
    async fn behavior_main_enqueues_wake_turn_with_execution_id_context() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(MailboxStore::new(NonZeroUsize::new(16).unwrap()));
        let lookup = Arc::new(TreeWorkspaceLookup::new(
            "root-uuid".to_owned(),
            "root".to_owned(),
            tmp.path().to_path_buf(),
            None,
        ));
        let dispatcher = RuntimeBehaviorDispatcher::new(
            lookup,
            "agent:root".to_owned(),
            Arc::clone(&store),
            None,
        );
        let mut spec = sample_os_spec("root-uuid");
        spec.environment = Environment::Native;
        spec.target = Target::Behavior {
            prompt: "Summarize daily PRs".to_owned(),
            session_mode: BehaviorSessionMode::Main,
        };
        let fire_ctx = ExecutionFireContext {
            execution_id: spec.id.clone(),
            owner_agent_id: "root-uuid".to_owned(),
            slot_key: "manual:1".to_owned(),
            trigger_kind: "manual".to_owned(),
            trigger_chain_id: "chain-123".to_owned(),
            chain_depth: 0,
            trigger_payload: json!({"pr": 42}),
        };
        let out = dispatcher
            .dispatch_behavior(
                &spec,
                "Summarize daily PRs",
                BehaviorSessionMode::Main,
                &fire_ctx,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(out["session_mode"], "main");
        let mb = store.get_or_create("agent:root").unwrap();
        let msg = mb.poll().expect("wake message enqueued");
        assert_eq!(
            msg.context.as_ref().unwrap().execution_id.as_deref(),
            Some("os-echo-1")
        );
        assert_eq!(
            msg.context.as_ref().unwrap().trace_id.as_deref(),
            Some("chain-123")
        );
    }

    #[cfg(target_os = "macos")]
    struct NullBus;
    #[cfg(target_os = "macos")]
    impl advance_shared_types::traits::EventBusEmit for NullBus {
        fn emit(&self, _: advance_shared_types::event::Event) {}
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn program_executor_runs_os_process_in_seatbelt_and_refuses_under_forbid_policy() {
        let home = tempfile::tempdir().unwrap();
        let sqlite: Arc<dyn advance_database::SqliteIndexHandle> =
            Arc::new(advance_database::R2d2SqliteIndexHandle::new_in_memory().unwrap());
        let index = cap_grant::GrantSqliteIndex::new(sqlite);
        index.ensure_schema().unwrap();
        let grant_store = Arc::new(GrantStore::new(index, Arc::new(NullBus)));
        let leak: Arc<dyn LeakDetector> = Arc::new(DefaultLeakDetector::new());
        let services = Arc::new(NativeServiceRegistry::with_builtins());

        let spec = sample_os_spec("root-uuid");
        let fire_ctx = ExecutionFireContext {
            execution_id: spec.id.clone(),
            owner_agent_id: "root-uuid".to_owned(),
            slot_key: "manual:1".to_owned(),
            trigger_kind: "manual".to_owned(),
            trigger_chain_id: "chain-os".to_owned(),
            chain_depth: 0,
            trigger_payload: Value::Null,
        };

        // 1. ProcessPolicy::Forbid refuses before spawning.
        let forbid_exec = ProgramExecutor::new(
            home.path().to_path_buf(),
            ProcessPolicy::Forbid,
            Arc::clone(&services),
            Arc::clone(&grant_store),
            None,
            None,
            Arc::clone(&leak),
        );
        let err = forbid_exec
            .dispatch_oneshot_program(
                &spec,
                match &spec.target {
                    Target::Program { entrypoint, .. } => entrypoint,
                    _ => unreachable!(),
                },
                home.path(),
                &fire_ctx,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("OsSandbox spawn refused"));

        // 2. ProcessPolicy::Allow executes inside Seatbelt, writes to `output/out.txt`, and captures stdout.
        let allow_exec = ProgramExecutor::new(
            home.path().to_path_buf(),
            ProcessPolicy::Allow,
            services,
            grant_store,
            None,
            None,
            leak,
        );
        let res = allow_exec
            .dispatch_oneshot_program(
                &spec,
                match &spec.target {
                    Target::Program { entrypoint, .. } => entrypoint,
                    _ => unreachable!(),
                },
                home.path(),
                &fire_ctx,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(res["exit_code"], 0);
        assert_eq!(res["stdout"], "done-stdout");
        assert_eq!(
            std::fs::read_to_string(home.path().join("output/out.txt"))
                .unwrap()
                .trim(),
            "hello-sandbox"
        );
    }
}

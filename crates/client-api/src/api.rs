//! CONTRACT-190 — the `ClientApi` orchestration spine.
//!
//! Pipeline: admission (loopback-only default bind) → version fail-closed → body-size →
//! CORS/origin → session ops OR generic route → auth → (mutation: idempotency-required + CSRF +
//! reserve-before-execute) → handler → commit → envelope. Every step emits secret-free
//! `client_api.*` audit events through the [`AuditSink`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use serde_json::json;
use sha2::{Digest, Sha256};

use advance_shared_types::security_validator::LeakDetector;
use advance_shared_types::sensitive_observation::SensitiveObservationRedactor;

use crate::audit::{AuditEvent, AuditSink, NoopSink};
use crate::auth::ClientSessionAuth;
use crate::clock::{Clock, SystemClock};
use crate::config::{ClientApiConfig, SessionAdmission};
use crate::cursor::ClientCursorCodec;
use crate::durable_idempotency::{
    DurableBegin, DurableIdempotencyRepository, DurableReservation, DurableReserveInput,
};
use crate::envelope::{ClientEnvelope, ClientError, ClientErrorCode, ClientWarning, API_VERSION};
use crate::events::{ClientEventProvider, EventConcurrency};
use crate::files_raw::RawSlotTable;
use crate::idempotency::{Begin, IdempotencyOutcome, IdempotencyScope, IdempotencyStore};
use crate::provider::FilesProviderSlot;
use crate::provider::{
    AgentAdminProvider, AgentProviderSlot, BoundGrantProviderSlot, BoundHistoryProviderSlot,
    CursorCodecSlot, EventProviderSlot, LeakDetectorSlot, MessagingProvider, MessagingProviderSlot,
    ObservationRedactorSlot, PendingGrantListSlot, RunControlProvider, RunProviderSlot,
    ToolsProvider, ToolsProviderSlot, UnboundHistoryProviderSlot,
};
use crate::providers::grants::{BoundGrantApprovalPort, PendingGrantListPort};
use crate::providers::history::{BoundHistoryReadPort, UnboundHistoryReadPort};
use crate::request::{ClientRequest, Method};
use crate::routes::{self, RoutePattern, SessionOp};
use crate::session::{Platform, Principal, Scope, SessionInfo, SessionStore};

/// Context passed to a registered handler (owned; no borrow of request internals).
#[derive(Clone)]
pub struct HandlerCtx {
    /// Correlated request id (CONTRACT-190 additive; same id as the response envelope).
    pub request_id: String,
    pub principal: Option<Principal>,
    pub scopes: Vec<Scope>,
    pub body: serde_json::Value,
    /// Path parameters bound by a templated route (e.g. `run_id`, `message_id`); empty for exact
    /// routes. Additive since m020-s2 — s1 handlers ignore it.
    pub path_params: Vec<(String, String)>,
    /// Present only after the mutation idempotency reservation succeeds.
    pub mutation: Option<ClientMutationContext>,
    /// Whether the underlying connection peer is loopback (copied from
    /// [`ClientRequest::is_loopback_peer`](crate::request::ClientRequest::is_loopback_peer)).
    /// Handlers that accept key material (the providers family `:set-key`) refuse a
    /// non-loopback cleartext peer with `forbidden`. Trust model: only a transport that accepted
    /// the request on a loopback socket of this host may set this flag; no transport, relay or
    /// composition extension may mark any other request as loopback. Remote peers have no
    /// principal of their own until one is defined.
    pub is_loopback_peer: bool,
    /// Live session id after auth (files family provenance + ticket binding).
    pub session_id: Option<String>,
    /// Declared client platform after auth.
    pub platform: Option<Platform>,
}

/// Stable provider correlation for one admitted mutating request.
#[derive(Clone)]
pub struct ClientMutationContext {
    request_fingerprint: [u8; 32],
    mutation_id: [u8; 32],
    provider_entry_started: Arc<AtomicBool>,
    recovery_pending: Arc<AtomicBool>,
    durable: Option<DurableMutationControl>,
}

#[derive(Clone)]
struct DurableMutationControl {
    repository: Arc<DurableIdempotencyRepository>,
    reservation: DurableReservation,
    now_ms: u64,
}

impl ClientMutationContext {
    pub fn request_fingerprint(&self) -> [u8; 32] {
        self.request_fingerprint
    }

    pub fn mutation_id(&self) -> [u8; 32] {
        self.mutation_id
    }

    /// Mark the irreversible provider-entry boundary. Provider-backed handlers call this
    /// immediately before the first prepare method; errors after this point become replayable
    /// terminal outcomes instead of releasing the idempotency reservation.
    pub fn mark_provider_entry(&self) -> Result<(), ClientError> {
        if let Some(durable) = &self.durable {
            durable
                .repository
                .mark_provider_entry(&durable.reservation, durable.now_ms)
                .map_err(|_| durable_failure())?;
        }
        self.provider_entry_started.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Mark that an authenticated provider ticket is now the only safe recovery path. The outer
    /// pipeline retains the reservation if the provider still reports an unknown outcome.
    pub fn store_prepared_ticket(
        &self,
        ticket: &crate::ProviderMutationRecovery,
    ) -> Result<(), ClientError> {
        if let Some(durable) = &self.durable {
            durable
                .repository
                .store_prepared_ticket(&durable.reservation, ticket, durable.now_ms)
                .map_err(|_| durable_failure())?;
        }
        Ok(())
    }

    pub fn mark_recovering(
        &self,
        replacement: Option<&crate::ProviderMutationRecovery>,
    ) -> Result<(), ClientError> {
        if let Some(durable) = &self.durable {
            durable
                .repository
                .mark_recovering(&durable.reservation, replacement, durable.now_ms)
                .map_err(|_| durable_failure())?;
        }
        self.recovery_pending.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Mark a provider terminal outcome. Any later projection failure is a static replayable Done
    /// error rather than an indefinitely recovering mutation.
    pub fn mark_provider_terminal(&self) {
        self.recovery_pending.store(false, Ordering::SeqCst);
    }

    pub(crate) fn provider_entry_started(&self) -> bool {
        self.provider_entry_started.load(Ordering::SeqCst)
    }

    pub(crate) fn recovery_pending(&self) -> bool {
        self.recovery_pending.load(Ordering::SeqCst)
    }
}

impl HandlerCtx {
    /// Fetch a path parameter bound by the templated route (e.g. `run_id`, `message_id`).
    pub fn path_param(&self, name: &str) -> Result<String, ClientError> {
        self.path_params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .ok_or_else(|| ClientError::new(ClientErrorCode::NotFound, "missing path parameter"))
    }
}

/// A handler result before the outer versioned envelope is constructed.
pub struct HandlerResponse {
    pub data: serde_json::Value,
    pub warnings: Vec<ClientWarning>,
}

impl HandlerResponse {
    pub fn data(data: serde_json::Value) -> Self {
        Self {
            data,
            warnings: Vec::new(),
        }
    }

    pub fn with_warnings(data: serde_json::Value, warnings: Vec<ClientWarning>) -> Self {
        Self { data, warnings }
    }
}

/// Outcome of [`ClientApi::pre_auth_gate`] (handle() steps 1–4).
pub struct PreAuthOk {
    pub request_id: String,
    pub family: String,
    pub method_str: String,
    pub now: u64,
}

pub(crate) type HandlerFn =
    Arc<dyn Fn(&HandlerCtx) -> Result<HandlerResponse, ClientError> + Send + Sync>;

/// Registration for a non-session route (health, and — in later slices — provider families).
#[derive(Clone)]
pub struct HandlerSpec {
    pub requires_session: bool,
    pub is_mutation: bool,
    /// An explicit read served over POST (the body carries the query). Not gated as a mutation
    /// (no idempotency key, no CSRF). Ignored for GET. The extension registrar requires every POST
    /// to be a mutation or an explicit post-read.
    pub post_read: bool,
    /// Scopes the session MUST carry. Enforced by the pipeline AFTER authentication and BEFORE the
    /// mutation gate (so a replay by an under-scoped session is denied before the idempotency
    /// replay lookup) — never inside the handler. Empty = no scope requirement.
    pub required_scopes: Vec<Scope>,
    pub func: HandlerFn,
}

impl HandlerSpec {
    pub fn read<F>(requires_session: bool, func: F) -> Self
    where
        F: Fn(&HandlerCtx) -> Result<serde_json::Value, ClientError> + Send + Sync + 'static,
    {
        Self {
            requires_session,
            is_mutation: false,
            post_read: false,
            required_scopes: Vec::new(),
            func: Arc::new(move |ctx| func(ctx).map(HandlerResponse::data)),
        }
    }

    pub fn mutation<F>(requires_session: bool, func: F) -> Self
    where
        F: Fn(&HandlerCtx) -> Result<serde_json::Value, ClientError> + Send + Sync + 'static,
    {
        Self {
            requires_session,
            is_mutation: true,
            post_read: false,
            required_scopes: Vec::new(),
            func: Arc::new(move |ctx| func(ctx).map(HandlerResponse::data)),
        }
    }

    pub fn read_with_warnings<F>(requires_session: bool, func: F) -> Self
    where
        F: Fn(&HandlerCtx) -> Result<HandlerResponse, ClientError> + Send + Sync + 'static,
    {
        Self {
            requires_session,
            is_mutation: false,
            post_read: false,
            required_scopes: Vec::new(),
            func: Arc::new(func),
        }
    }

    pub fn mutation_with_warnings<F>(requires_session: bool, func: F) -> Self
    where
        F: Fn(&HandlerCtx) -> Result<HandlerResponse, ClientError> + Send + Sync + 'static,
    {
        Self {
            requires_session,
            is_mutation: true,
            post_read: false,
            required_scopes: Vec::new(),
            func: Arc::new(func),
        }
    }

    /// An explicit POST read: the body carries the query. Not gated as a mutation.
    pub fn post_read<F>(requires_session: bool, func: F) -> Self
    where
        F: Fn(&HandlerCtx) -> Result<serde_json::Value, ClientError> + Send + Sync + 'static,
    {
        Self {
            requires_session,
            is_mutation: false,
            post_read: true,
            required_scopes: Vec::new(),
            func: Arc::new(move |ctx| func(ctx).map(HandlerResponse::data)),
        }
    }

    /// An explicit POST read that may attach warnings.
    pub fn post_read_with_warnings<F>(requires_session: bool, func: F) -> Self
    where
        F: Fn(&HandlerCtx) -> Result<HandlerResponse, ClientError> + Send + Sync + 'static,
    {
        Self {
            requires_session,
            is_mutation: false,
            post_read: true,
            required_scopes: Vec::new(),
            func: Arc::new(func),
        }
    }

    /// Require these client scopes (pipeline-enforced after auth, before the mutation gate).
    pub fn with_scopes(mut self, scopes: Vec<Scope>) -> Self {
        self.required_scopes = scopes;
        self
    }

    /// Invoke the registered function (extension-wrapper tests of the race-window gate).
    #[cfg(any(test, feature = "test-support"))]
    pub fn invoke_for_test(&self, ctx: &HandlerCtx) -> Result<HandlerResponse, ClientError> {
        (self.func)(ctx)
    }
}

/// The public Client API gateway (CONTRACT-190) + session/auth (CONTRACT-193).
pub struct ClientApi {
    config: ClientApiConfig,
    auth: Arc<ClientSessionAuth>,
    sessions: SessionStore,
    idempotency: IdempotencyStore,
    audit: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    handlers: HashMap<(Method, String), HandlerSpec>,
    /// Templated routes (m020-s2), consulted only after an exact-path miss (see `handle`).
    routes: Vec<(Method, RoutePattern, HandlerSpec)>,
    /// Interior-mutable provider slots (m020-s2). Empty by default → `module_unavailable`; the
    /// composition root (Wave-25) / a witness injects a concrete adapter via a builder.
    run_provider: RunProviderSlot,
    context_provider: crate::provider::ContextProviderSlot,
    messaging_provider: MessagingProviderSlot,
    tools_provider: ToolsProviderSlot,
    /// Agents family (CONTRACT-190 agent CRUD) provider slot. Empty by default →
    /// `module_unavailable`; the cli composition root installs the tree-backed adapter.
    agent_provider: AgentProviderSlot,
    /// Costs family (lane cost-attribution) provider slot.
    cost_provider: crate::provider::CostProviderSlot,
    /// Packs family (MODULE-018 pack administration) provider slot.
    pack_provider: crate::provider::PackProviderSlot,
    /// Providers family (LLM provider administration) provider slot.
    provider_admin: crate::provider::ProviderAdminSlot,
    /// Secrets family (secrets mode: File vs keychain-sync) provider slot.
    secrets_provider: crate::provider::SecretsProviderSlot,
    /// Schema + entities families (entity-data lane E3) provider slot.
    entity_provider: crate::provider::EntityProviderSlot,
    /// Git family (workspace history) provider slot.
    git_provider: crate::provider::GitProviderSlot,
    /// Files family (vault working tree) provider slot.
    files_provider: FilesProviderSlot,
    /// Executions family (`CONTRACT-262`) provider slot.
    executions_provider: crate::provider::ExecutionsProviderSlot,
    /// Conversation & semantic topics family (`CONTRACT-263`) provider slot.
    conversation_provider: crate::provider::ConversationProviderSlot,
    /// Transport-owned inbound webhook dispatcher (`/webhooks/{execution_id}`).
    webhook_dispatch: crate::provider::WebhookDispatchSlot,
    /// Dedicated write-ticket store (TTL 120 s, cap 4096). Separate from the JSON-mutation store.
    files_raw_idempotency: IdempotencyStore,
    /// Raw GET/PUT slot table.
    raw_slots: Arc<RawSlotTable>,
    /// m020-s3 CONTRACT-191 slots (event provider / leak detector / cursor codec).
    event_provider: EventProviderSlot,
    leak_detector: LeakDetectorSlot,
    cursor_codec: CursorCodecSlot,
    bound_grant_provider: BoundGrantProviderSlot,
    bound_history_provider: BoundHistoryProviderSlot,
    observation_redactor: ObservationRedactorSlot,
    unbound_history_provider: UnboundHistoryProviderSlot,
    pending_grant_list: PendingGrantListSlot,
    /// Tee T2 (CONTRACT-235) `LlmDeltaHub` slot. Empty by default → `module_unavailable`;
    /// the cli root wiring is EXPLICITLY out of scope (backlog #12) — the headless default
    /// upstream stays `NotWiredDeltaSink` and this slot stays empty.
    llm_delta_hub: crate::deltas::LlmDeltaHubSlot,
    /// Test-support pump-exit observer (T26 witnesses discriminate cuts by exit reason).
    #[cfg(feature = "test-support")]
    delta_pump_observer: Arc<RwLock<Option<crate::deltas::DeltaPumpExitObserver>>>,
    durable_idempotency: Option<Arc<DurableIdempotencyRepository>>,
    /// Per-instance event-read concurrency limiter.
    event_concurrency: Arc<EventConcurrency>,
    /// Family label → the extension budget that owns it (empty without extensions).
    extension_budgets: HashMap<String, Arc<crate::families::ExtensionBudget>>,
    extension_routes: Vec<crate::families::ExtensionRouteInfo>,
    extension_gate: Option<crate::families::ExtensionRouteGate>,
    poll_streams: HashMap<String, Arc<crate::families::PollStreamEntry>>,
}

impl ClientApi {
    /// Construct with the OS user detected from the environment, a system clock, and a no-op
    /// audit sink.
    pub fn new(config: ClientApiConfig) -> Self {
        let os_user = std::env::var("USER")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "operator".to_string());
        Self::with_parts(config, os_user, Arc::new(SystemClock), Arc::new(NoopSink))
    }

    /// Construct with explicit parts (used by tests to inject a deterministic clock, os user,
    /// and recording audit sink).
    pub fn with_parts(
        config: ClientApiConfig,
        os_user: impl Into<String>,
        clock: Arc<dyn Clock>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        let auth = Arc::new(ClientSessionAuth::new(
            os_user,
            config.bootstrap_code_ttl_ms,
            config.bootstrap_max_attempts,
        ));
        let idempotency =
            IdempotencyStore::new(config.idempotency_ttl_ms, config.idempotency_store_cap);
        let sessions = SessionStore::new(config.session_store_cap);
        let max_reads = config
            .max_concurrent_event_reads
            .clamp(1, crate::events::MAX_CONCURRENT_EVENT_READS_HARD);
        let files_raw_ttl = config.files_raw_idempotency_ttl_ms;
        let files_raw_cap = config.files_raw_idempotency_cap;
        let raw_slots = Arc::new(RawSlotTable::new(&config));
        let mut api = Self {
            config,
            auth,
            sessions,
            idempotency,
            audit,
            clock,
            handlers: HashMap::new(),
            routes: Vec::new(),
            run_provider: Arc::new(RwLock::new(None)),
            context_provider: Arc::new(RwLock::new(None)),
            messaging_provider: Arc::new(RwLock::new(None)),
            tools_provider: Arc::new(RwLock::new(None)),
            agent_provider: Arc::new(RwLock::new(None)),
            cost_provider: Arc::new(RwLock::new(None)),
            pack_provider: Arc::new(RwLock::new(None)),
            provider_admin: Arc::new(RwLock::new(None)),
            secrets_provider: Arc::new(RwLock::new(None)),
            entity_provider: Arc::new(RwLock::new(None)),
            git_provider: Arc::new(RwLock::new(None)),
            files_provider: Arc::new(RwLock::new(None)),
            executions_provider: Arc::new(RwLock::new(None)),
            conversation_provider: Arc::new(RwLock::new(None)),
            webhook_dispatch: Arc::new(RwLock::new(None)),
            files_raw_idempotency: IdempotencyStore::new(files_raw_ttl, files_raw_cap),
            raw_slots,
            event_provider: Arc::new(RwLock::new(None)),
            leak_detector: Arc::new(RwLock::new(None)),
            cursor_codec: Arc::new(RwLock::new(None)),
            bound_grant_provider: Arc::new(RwLock::new(None)),
            bound_history_provider: Arc::new(RwLock::new(None)),
            observation_redactor: Arc::new(RwLock::new(None)),
            unbound_history_provider: Arc::new(RwLock::new(None)),
            pending_grant_list: Arc::new(RwLock::new(None)),
            llm_delta_hub: Arc::new(RwLock::new(None)),
            #[cfg(feature = "test-support")]
            delta_pump_observer: Arc::new(RwLock::new(None)),
            durable_idempotency: None,
            event_concurrency: Arc::new(EventConcurrency::new(max_reads)),
            extension_budgets: HashMap::new(),
            extension_routes: Vec::new(),
            extension_gate: None,
            poll_streams: HashMap::new(),
        };
        api.register_builtin_handlers();
        api.register_provider_families();
        api
    }

    fn register_builtin_handlers(&mut self) {
        // GET /client/health — unauthenticated liveness probe. When the git
        // family is wired, the same status object `/client/git/status` returns
        // is inlined under `git` (additive). An absent slot leaves the field off
        // so existing health consumers keep seeing `{status, api_version}`.
        let git = Arc::clone(&self.git_provider);
        self.register(
            Method::Get,
            routes::PATH_HEALTH,
            HandlerSpec::read(false, move |_ctx| {
                let mut data = json!({ "status": "ok", "api_version": API_VERSION });
                if let Ok(provider) = crate::provider::provider_or_unavailable(&git) {
                    if let Ok(status) = provider.status() {
                        if let Ok(value) = serde_json::to_value(status) {
                            data["git"] = value;
                        }
                    }
                }
                Ok(data)
            }),
        );
    }

    /// Register the m020-s2 provider families (runs/messages/tools) and m020-s3 event family.
    /// Each family's routes capture a clone of the shared provider slot, so a builder can inject
    /// the concrete provider AFTER registration; an absent slot yields `module_unavailable`
    /// (routes are always registered, so an absent provider is NOT `unknown_route`). The slots are
    /// cloned before each `&mut self` call to avoid a borrow conflict with the family register fns.
    fn register_provider_families(&mut self) {
        let run_slot = Arc::clone(&self.run_provider);
        crate::runs::register(self, run_slot);
        // Context-inspection family (the latest assembled prompt, per agent) over the
        // ContextInspectProvider slot.
        let context_slot = Arc::clone(&self.context_provider);
        crate::context::register(self, context_slot);
        let msg_slot = Arc::clone(&self.messaging_provider);
        crate::messages::register(self, msg_slot);
        let tools_slot = Arc::clone(&self.tools_provider);
        crate::tools::register(self, tools_slot);
        // Agents family (agent CRUD + template listing) over the AgentAdminProvider slot.
        let agent_slot = Arc::clone(&self.agent_provider);
        crate::agents::register(self, agent_slot);
        // Executions family (`CONTRACT-262` Agent-owned Automations & Services).
        let executions_slot = Arc::clone(&self.executions_provider);
        crate::executions::register(self, executions_slot);
        // Conversation & semantic topics family (`CONTRACT-263`).
        let conversation_slot = Arc::clone(&self.conversation_provider);
        let conversation_codec = Arc::clone(&self.cursor_codec);
        let conversation_detector = Arc::clone(&self.leak_detector);
        crate::conversation::register(
            self,
            conversation_slot,
            conversation_codec,
            conversation_detector,
        );
        // Costs family (per-agent / per-provider LLM spend) over the CostProvider slot.
        let cost_slot = Arc::clone(&self.cost_provider);
        crate::costs::register(self, cost_slot);
        // Packs family (installed packs / install / uninstall) over the PackAdminProvider slot.
        let pack_slot = Arc::clone(&self.pack_provider);
        crate::packs::register(self, pack_slot);
        // Providers family (LLM provider entries + key custody) over the ProviderAdminProvider
        // slot.
        let provider_admin_slot = Arc::clone(&self.provider_admin);
        crate::provider_admin::register(self, provider_admin_slot);
        // Secrets family (secrets mode read / switch) over the SecretsAdminProvider slot.
        let secrets_slot = Arc::clone(&self.secrets_provider);
        crate::secrets_admin::register(self, secrets_slot);
        // Schema + entities families (entity-data lane E3) over the EntityProvider slot.
        let entity_slot = Arc::clone(&self.entity_provider);
        crate::entities::register(self, entity_slot);
        // Git family (workspace history) over the GitHistoryProvider slot.
        let git_slot = Arc::clone(&self.git_provider);
        crate::git::register(self, git_slot);
        let files_slot = Arc::clone(&self.files_provider);
        let files_codec = Arc::clone(&self.cursor_codec);
        let files_clock = Arc::clone(&self.clock);
        crate::files::register(self, files_slot, files_codec, files_clock);
        let event_slot = Arc::clone(&self.event_provider);
        let detector_slot = Arc::clone(&self.leak_detector);
        let codec_slot = Arc::clone(&self.cursor_codec);
        let concurrency = Arc::clone(&self.event_concurrency);
        let audit = Arc::clone(&self.audit);
        let cfg = self.config.clone();
        crate::events::register(
            self,
            event_slot,
            detector_slot,
            codec_slot,
            concurrency,
            audit,
            &cfg,
        );
        let grant_slot = Arc::clone(&self.bound_grant_provider);
        let grant_list = Arc::clone(&self.pending_grant_list);
        let grant_redactor = Arc::clone(&self.observation_redactor);
        let grant_detector = Arc::clone(&self.leak_detector);
        crate::providers::grants::register(
            self,
            grant_slot,
            grant_list,
            grant_redactor,
            grant_detector,
        );
        let history_slot = Arc::clone(&self.bound_history_provider);
        let history_unbound = Arc::clone(&self.unbound_history_provider);
        let history_redactor = Arc::clone(&self.observation_redactor);
        let history_detector = Arc::clone(&self.leak_detector);
        crate::providers::history::register(
            self,
            history_slot,
            history_unbound,
            history_redactor,
            history_detector,
        );
        // Tee T2 (CONTRACT-235): the scope-gated LLM delta subscribe route.
        let delta_slot = Arc::clone(&self.llm_delta_hub);
        let llm_deltas_enabled = self.config.llm_deltas_enabled;
        crate::deltas::register(self, delta_slot, llm_deltas_enabled);
    }

    /// Register a non-session exact-path route (health, or a provider/test handler).
    pub fn register(&mut self, method: Method, path: impl Into<String>, spec: HandlerSpec) {
        self.handlers.insert((method, path.into()), spec);
    }

    /// Register a templated route (e.g. `/client/runs/{run_id}:pause`). Matched only after an
    /// exact-path miss, preserving the FROZEN s1 gate order. s3/s4 reuse this.
    pub fn register_templated(&mut self, method: Method, template: &str, spec: HandlerSpec) {
        self.routes
            .push((method, RoutePattern::parse(template), spec));
    }

    /// Inject the run-control provider (Wave-25 composition root / witness). Overwrites the slot the
    /// runs-family closures read; `None` (default) → `module_unavailable`.
    pub fn with_run_provider(self, provider: Arc<dyn RunControlProvider>) -> Self {
        *self.run_provider.write().unwrap() = Some(provider);
        self
    }

    /// Inject the messaging provider (Wave-25 composition root / witness).
    pub fn with_messaging_provider(self, provider: Arc<dyn MessagingProvider>) -> Self {
        *self.messaging_provider.write().unwrap() = Some(provider);
        self
    }

    /// Inject the tools provider (Wave-25 composition root / witness).
    pub fn with_tools_provider(self, provider: Arc<dyn ToolsProvider>) -> Self {
        *self.tools_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install tools into an already-bound `Arc<ClientApi>` (CLI spawn
    /// builds the inventory after `bind_local_factory` returns).
    pub fn install_tools_provider(&self, provider: Arc<dyn ToolsProvider>) {
        *self.tools_provider.write().unwrap() = Some(provider);
    }

    pub fn install_run_provider(&self, provider: Arc<dyn RunControlProvider>) {
        *self.run_provider.write().unwrap() = Some(provider);
    }

    /// Inject the context-inspection provider (composition root / witness). Overwrites the
    /// slot the context-family closure reads; `None` (default) → `module_unavailable`.
    pub fn with_context_provider(
        self,
        provider: Arc<dyn crate::context::ContextInspectProvider>,
    ) -> Self {
        *self.context_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the context-inspection provider into an already-bound `Arc<ClientApi>`
    /// (the daemon builds the per-agent report store after the agent loop spawns).
    pub fn install_context_provider(
        &self,
        provider: Arc<dyn crate::context::ContextInspectProvider>,
    ) {
        *self.context_provider.write().unwrap() = Some(provider);
    }

    pub fn install_messaging_provider(&self, provider: Arc<dyn MessagingProvider>) {
        *self.messaging_provider.write().unwrap() = Some(provider);
    }

    /// Inject the agents-family provider (composition root / witness). Overwrites the slot the
    /// agents-family closures read; `None` (default) → `module_unavailable`.
    pub fn with_agent_provider(self, provider: Arc<dyn AgentAdminProvider>) -> Self {
        *self.agent_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the agents-family provider into an already-bound `Arc<ClientApi>`.
    pub fn install_agent_provider(&self, provider: Arc<dyn AgentAdminProvider>) {
        *self.agent_provider.write().unwrap() = Some(provider);
    }

    /// Inject the executions-family provider (`CONTRACT-262`).
    pub fn with_executions_provider(
        self,
        provider: Arc<dyn crate::provider::ExecutionsAdminProvider>,
    ) -> Self {
        *self.executions_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the executions-family provider into an already-bound `Arc<ClientApi>`.
    pub fn install_executions_provider(
        &self,
        provider: Arc<dyn crate::provider::ExecutionsAdminProvider>,
    ) {
        *self.executions_provider.write().unwrap() = Some(provider);
    }

    /// Inject the conversation & semantic topics provider (`CONTRACT-263`).
    pub fn with_conversation_provider(
        self,
        provider: Arc<dyn crate::provider::ConversationProvider>,
    ) -> Self {
        *self.conversation_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the conversation & semantic topics provider into an already-bound `Arc<ClientApi>`.
    pub fn install_conversation_provider(
        &self,
        provider: Arc<dyn crate::provider::ConversationProvider>,
    ) {
        *self.conversation_provider.write().unwrap() = Some(provider);
    }

    /// Inject the transport-owned inbound webhook dispatcher (`/webhooks/{execution_id}`).
    pub fn with_webhook_dispatch(
        self,
        port: Arc<dyn crate::provider::WebhookDispatchPort>,
    ) -> Self {
        *self.webhook_dispatch.write().unwrap() = Some(port);
        self
    }

    /// Late-install the inbound webhook dispatcher into an already-bound `Arc<ClientApi>`.
    pub fn install_webhook_dispatch(&self, port: Arc<dyn crate::provider::WebhookDispatchPort>) {
        *self.webhook_dispatch.write().unwrap() = Some(port);
    }

    pub(crate) fn webhook_dispatch(&self) -> Option<Arc<dyn crate::provider::WebhookDispatchPort>> {
        self.webhook_dispatch
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Inject the costs-family provider (composition root / witness). Overwrites the slot the
    /// costs-family closures read; `None` (default) → `module_unavailable`.
    pub fn with_cost_provider(self, provider: Arc<dyn crate::provider::CostProvider>) -> Self {
        *self.cost_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the costs-family provider into an already-bound `Arc<ClientApi>`.
    pub fn install_cost_provider(&self, provider: Arc<dyn crate::provider::CostProvider>) {
        *self.cost_provider.write().unwrap() = Some(provider);
    }

    /// Inject the packs-family provider (composition root / witness). Overwrites the slot the
    /// packs-family closures read; `None` (default) → `module_unavailable`.
    pub fn with_pack_provider(self, provider: Arc<dyn crate::provider::PackAdminProvider>) -> Self {
        *self.pack_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the packs-family provider into an already-bound `Arc<ClientApi>`.
    pub fn install_pack_provider(&self, provider: Arc<dyn crate::provider::PackAdminProvider>) {
        *self.pack_provider.write().unwrap() = Some(provider);
    }

    /// Inject the schema + entities families' provider (composition root / witness).
    /// Overwrites the slot the entities-family closures read; `None` (default) →
    /// `module_unavailable`.
    pub fn with_entity_provider(self, provider: Arc<dyn crate::provider::EntityProvider>) -> Self {
        *self.entity_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the entities-family provider into an already-bound `Arc<ClientApi>`.
    pub fn install_entity_provider(&self, provider: Arc<dyn crate::provider::EntityProvider>) {
        *self.entity_provider.write().unwrap() = Some(provider);
    }

    /// Inject the providers-family provider (composition root / witness). Overwrites the slot
    /// the providers-family closures read; `None` (default) → `module_unavailable`.
    pub fn with_provider_admin(
        self,
        provider: Arc<dyn crate::provider::ProviderAdminProvider>,
    ) -> Self {
        *self.provider_admin.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the providers-family provider into an already-bound `Arc<ClientApi>`.
    pub fn install_provider_admin(
        &self,
        provider: Arc<dyn crate::provider::ProviderAdminProvider>,
    ) {
        *self.provider_admin.write().unwrap() = Some(provider);
    }

    /// Inject the git-family provider (composition root / witness). Overwrites the slot
    /// the git-family closures read; `None` (default) → `module_unavailable`.
    pub fn with_git_provider(self, provider: Arc<dyn crate::provider::GitHistoryProvider>) -> Self {
        *self.git_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the git-family provider into an already-bound `Arc<ClientApi>`.
    pub fn install_git_provider(&self, provider: Arc<dyn crate::provider::GitHistoryProvider>) {
        *self.git_provider.write().unwrap() = Some(provider);
    }

    pub fn with_files_provider(self, provider: Arc<dyn crate::provider::FilesProvider>) -> Self {
        *self.files_provider.write().unwrap() = Some(provider);
        self
    }

    pub fn install_files_provider(&self, provider: Arc<dyn crate::provider::FilesProvider>) {
        *self.files_provider.write().unwrap() = Some(provider);
    }

    /// Inject the secrets-family provider (composition root / witness). Overwrites the slot
    /// the secrets-family closures read; `None` (default) → `module_unavailable`.
    pub fn with_secrets_provider(
        self,
        provider: Arc<dyn crate::provider::SecretsAdminProvider>,
    ) -> Self {
        *self.secrets_provider.write().unwrap() = Some(provider);
        self
    }

    /// Late-install the secrets-family provider into an already-bound `Arc<ClientApi>`.
    pub fn install_secrets_provider(
        &self,
        provider: Arc<dyn crate::provider::SecretsAdminProvider>,
    ) {
        *self.secrets_provider.write().unwrap() = Some(provider);
    }

    /// Inject the event provider (m020-s3 / Wave-25 composition root).
    pub fn with_event_provider(self, provider: Arc<dyn ClientEventProvider>) -> Self {
        *self.event_provider.write().unwrap() = Some(provider);
        self
    }

    /// Inject the CONTRACT-112 leak detector used by event projection.
    pub fn with_leak_detector(self, detector: Arc<dyn LeakDetector>) -> Self {
        *self.leak_detector.write().unwrap() = Some(detector);
        self
    }

    /// Inject the cursor codec used to seal/open event ids and stream cursors.
    pub fn with_cursor_codec(self, codec: Arc<dyn ClientCursorCodec>) -> Self {
        *self.cursor_codec.write().unwrap() = Some(codec);
        self
    }

    pub fn with_bound_grant_provider(self, provider: Arc<dyn BoundGrantApprovalPort>) -> Self {
        *self.bound_grant_provider.write().unwrap() = Some(provider);
        self
    }

    pub fn with_bound_history_provider(self, provider: Arc<dyn BoundHistoryReadPort>) -> Self {
        *self.bound_history_provider.write().unwrap() = Some(provider);
        self
    }

    /// MODULE-020-AC-18: the history port of a home without CONTRACT-219. The bound provider,
    /// when present, always wins (the route reads the bound slot first).
    pub fn with_unbound_history_provider(self, provider: Arc<dyn UnboundHistoryReadPort>) -> Self {
        *self.unbound_history_provider.write().unwrap() = Some(provider);
        self
    }

    /// MODULE-020-AC-18: the list-only pending-grant port of a home without a grant intake.
    /// The bound grant provider, when present, always wins; mutations never read this slot.
    pub fn with_pending_grant_list_provider(self, provider: Arc<dyn PendingGrantListPort>) -> Self {
        *self.pending_grant_list.write().unwrap() = Some(provider);
        self
    }

    pub fn with_observation_redactor(self, redactor: Arc<SensitiveObservationRedactor>) -> Self {
        *self.observation_redactor.write().unwrap() = Some(redactor);
        self
    }

    /// Inject the tee T2 `LlmDeltaHub` (CONTRACT-235). Overwrites the slot the delta subscribe
    /// handler + WS pump read; `None` (default) → `module_unavailable`. The cli root wiring is
    /// EXPLICITLY out of scope (backlog #12).
    pub fn with_llm_delta_hub(self, hub: Arc<crate::deltas::LlmDeltaHub>) -> Self {
        *self.llm_delta_hub.write().unwrap() = Some(hub);
        self
    }

    /// Empty every provider slot (poison-tolerant), so each family answers `module_unavailable`
    /// and the providers the slots held are dropped (the routes, sessions and stores stay). For an
    /// owner that shuts the API down after its ingress has stopped.
    pub fn clear_providers(&self) {
        fn clear<T: ?Sized>(slot: &RwLock<Option<Arc<T>>>) {
            *slot.write().unwrap_or_else(|e| e.into_inner()) = None;
        }
        clear(&self.run_provider);
        clear(&self.context_provider);
        clear(&self.files_provider);
        clear(&self.executions_provider);
        clear(&self.webhook_dispatch);
        clear(&self.messaging_provider);
        clear(&self.tools_provider);
        clear(&self.agent_provider);
        clear(&self.cost_provider);
        clear(&self.pack_provider);
        clear(&self.provider_admin);
        clear(&self.secrets_provider);
        clear(&self.entity_provider);
        clear(&self.git_provider);
        clear(&self.event_provider);
        clear(&self.leak_detector);
        clear(&self.cursor_codec);
        clear(&self.bound_grant_provider);
        clear(&self.bound_history_provider);
        clear(&self.unbound_history_provider);
        clear(&self.pending_grant_list);
        clear(&self.observation_redactor);
        clear(&self.llm_delta_hub);
        #[cfg(feature = "test-support")]
        clear(&self.delta_pump_observer);
    }

    /// The injected delta hub, if wired (transport pump).
    pub(crate) fn llm_delta_hub(&self) -> Option<Arc<crate::deltas::LlmDeltaHub>> {
        self.llm_delta_hub
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The injected cursor codec, if wired (transport pump seals/opens delta cursors with it).
    pub(crate) fn cursor_codec(&self) -> Option<Arc<dyn ClientCursorCodec>> {
        self.cursor_codec
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Clock read for the transport (subscribe-time `expires_at` mapping).
    pub(crate) fn now_millis(&self) -> u64 {
        self.clock.now_millis()
    }

    /// The current session's `expires_at` for a bearer token (subscribe-time lifetime cap).
    pub(crate) fn session_expires_at(&self, token: &str) -> Option<u64> {
        self.sessions
            .get_valid(token, self.clock.now_millis())
            .ok()
            .map(|s| s.expires_at)
    }

    /// Install a pump-exit observer (T26 witnesses; test-support only).
    #[cfg(feature = "test-support")]
    pub fn with_delta_pump_observer(self, observer: crate::deltas::DeltaPumpExitObserver) -> Self {
        *self.delta_pump_observer.write().unwrap() = Some(observer);
        self
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn delta_pump_observer(&self) -> Option<crate::deltas::DeltaPumpExitObserver> {
        self.delta_pump_observer
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Install the externally anchored idempotency repository used by provider-backed grant
    /// mutations. Order-5 composition creates and recovers this repository before route exposure.
    pub fn with_durable_idempotency(
        mut self,
        repository: Arc<DurableIdempotencyRepository>,
    ) -> Self {
        self.durable_idempotency = Some(repository);
        self
    }

    /// Reconcile every retained CONTRACT-123 mutation before the transport exposes routes. The
    /// caller composes providers first, calls this method, and starts serving only after success.
    pub fn recover_durable_grants(&self) -> Result<(), ClientError> {
        use crate::durable_idempotency::{
            PHASE_PENDING, PHASE_PROVIDER_PREPARED, PHASE_RECOVERING,
        };
        use crate::providers::grants::{
            decode_canonical_grant_mutation, project_mutation_document, BoundMutationOutcome,
            ProviderPrepareOutcome,
        };

        let repository = self
            .durable_idempotency
            .as_ref()
            .ok_or_else(durable_failure)?;
        let provider = self
            .bound_grant_provider
            .read()
            .map_err(|_| durable_failure())?
            .clone()
            .ok_or_else(durable_failure)?;
        let redactor = self
            .observation_redactor
            .read()
            .map_err(|_| durable_failure())?
            .clone()
            .ok_or_else(durable_failure)?;
        let detector = self
            .leak_detector
            .read()
            .map_err(|_| durable_failure())?
            .clone()
            .ok_or_else(durable_failure)?;

        for receipt in repository.done_receipts(1).map_err(|_| durable_failure())? {
            provider
                .acknowledge_client_done_bound(&receipt)
                .map_err(|_| durable_failure())?;
        }

        for row in repository.recovery_rows().map_err(|_| durable_failure())? {
            if row.reservation.provider_tag != 1 {
                return Err(durable_failure());
            }
            if row.phase == PHASE_PENDING && !row.provider_entry_started {
                repository
                    .release_before_provider(&row.reservation)
                    .map_err(|_| durable_failure())?;
                continue;
            }
            let (mutation, response_kind) =
                decode_canonical_grant_mutation(row.canonical_request.as_slice())?;
            let operation_tag = mutation.operation_tag();
            if operation_tag != row.reservation.operation_tag {
                return Err(durable_failure());
            }
            let mut phase = row.phase;
            let ticket = if phase == PHASE_PENDING {
                match provider.prepare_mutation_bound(
                    row.reservation.mutation_id,
                    row.reservation.request_fingerprint,
                    mutation,
                ) {
                    ProviderPrepareOutcome::Prepared(ticket) => {
                        provider
                            .verify_recovery_ticket_bound(
                                row.reservation.mutation_id,
                                row.reservation.request_fingerprint,
                                operation_tag,
                                &ticket,
                            )
                            .map_err(|_| durable_failure())?;
                        repository
                            .store_prepared_ticket(
                                &row.reservation,
                                &ticket,
                                self.clock.now_millis(),
                            )
                            .map_err(|_| durable_failure())?;
                        phase = PHASE_PROVIDER_PREPARED;
                        ticket
                    }
                    ProviderPrepareOutcome::Rejected(error) => {
                        let envelope = ClientEnvelope::<serde_json::Value>::error(
                            row.original_request_id,
                            error.into_client_error(),
                            Vec::new(),
                        );
                        self.finish_recovered_grant(
                            repository,
                            provider.as_ref(),
                            &row.reservation,
                            &envelope,
                        )?;
                        continue;
                    }
                }
            } else {
                row.recovery_ticket.ok_or_else(durable_failure)?
            };
            provider
                .verify_recovery_ticket_bound(
                    row.reservation.mutation_id,
                    row.reservation.request_fingerprint,
                    operation_tag,
                    &ticket,
                )
                .map_err(|_| durable_failure())?;
            let outcome = if phase == PHASE_PROVIDER_PREPARED {
                repository
                    .mark_recovering(&row.reservation, None, self.clock.now_millis())
                    .map_err(|_| durable_failure())?;
                provider.execute_prepared_bound(&ticket)
            } else if phase == PHASE_RECOVERING {
                provider.recover_mutation_bound(&ticket)
            } else {
                return Err(durable_failure());
            };
            let envelope = match outcome {
                BoundMutationOutcome::Committed(bound) => {
                    match project_mutation_document(
                        bound,
                        redactor.as_ref(),
                        detector.as_ref(),
                        response_kind,
                    ) {
                        Ok(response) => ClientEnvelope::ok(
                            row.original_request_id,
                            response.data,
                            response.warnings,
                        ),
                        Err(error) => {
                            ClientEnvelope::error(row.original_request_id, error, Vec::new())
                        }
                    }
                }
                BoundMutationOutcome::Rejected(error) => ClientEnvelope::error(
                    row.original_request_id,
                    error.into_client_error(),
                    Vec::new(),
                ),
                BoundMutationOutcome::OutcomeUnknown(next) => {
                    provider
                        .verify_recovery_ticket_bound(
                            row.reservation.mutation_id,
                            row.reservation.request_fingerprint,
                            operation_tag,
                            &next,
                        )
                        .map_err(|_| durable_failure())?;
                    repository
                        .mark_recovering(&row.reservation, Some(&next), self.clock.now_millis())
                        .map_err(|_| durable_failure())?;
                    return Err(durable_failure());
                }
            };
            self.finish_recovered_grant(
                repository,
                provider.as_ref(),
                &row.reservation,
                &envelope,
            )?;
        }
        Ok(())
    }

    fn finish_recovered_grant(
        &self,
        repository: &DurableIdempotencyRepository,
        provider: &dyn BoundGrantApprovalPort,
        reservation: &DurableReservation,
        envelope: &ClientEnvelope<serde_json::Value>,
    ) -> Result<(), ClientError> {
        let blob = serde_json::to_vec(envelope).map_err(|_| durable_failure())?;
        let receipt = repository
            .finish_done(reservation, &blob, self.clock.now_millis())
            .map_err(|_| durable_failure())?;
        provider
            .acknowledge_client_done_bound(&receipt)
            .map_err(|_| durable_failure())
    }

    /// Match a templated route (m020-s2), returning its spec + bound path params. Consulted only on
    /// an exact-path miss.
    fn match_templated(
        &self,
        method: Method,
        path: &str,
    ) -> Option<(HandlerSpec, Vec<(String, String)>)> {
        for (m, pattern, spec) in &self.routes {
            if *m == method {
                if let Some(params) = pattern.matches(path) {
                    return Some((spec.clone(), params));
                }
            }
        }
        None
    }

    /// A read-only snapshot of every registered route: the exact-path routes and the templated
    /// routes (with their template text), each with the session / mutation / scope gates it was
    /// registered with. Sorted by path, then method (GET before POST), then exact before
    /// templated, so the result is deterministic.
    ///
    /// Not listed: the session operations (`POST /client/session/{login,refresh,logout}`), which
    /// `handle` dispatches before route lookup, and the transport-only routes (the WebSocket
    /// upgrades of the two stream paths and the Web Console assets), which live in
    /// [`client_api_router`](crate::transport::client_api_router). Extension routes installed
    /// through [`ExtensionFamilies::install`](crate::families::ExtensionFamilies::install) are
    /// listed too.
    pub fn route_table(&self) -> Vec<routes::RouteTableEntry> {
        fn entry(
            method: Method,
            path: String,
            templated: bool,
            spec: &HandlerSpec,
        ) -> routes::RouteTableEntry {
            routes::RouteTableEntry {
                method,
                path,
                templated,
                requires_session: spec.requires_session,
                is_mutation: spec.is_mutation,
                required_scopes: spec.required_scopes.clone(),
            }
        }
        let mut table: Vec<routes::RouteTableEntry> = self
            .handlers
            .iter()
            .map(|((method, path), spec)| entry(*method, path.clone(), false, spec))
            .chain(
                self.routes
                    .iter()
                    .map(|(method, pattern, spec)| entry(*method, pattern.template(), true, spec)),
            )
            .collect();
        let method_rank = |method: Method| match method {
            Method::Get => 0u8,
            Method::Post => 1u8,
        };
        // Stable sort: two templated routes with the same template and method (a shadowed
        // registration) keep their registration (= match) order.
        table.sort_by(|a, b| {
            (a.path.as_str(), method_rank(a.method), a.templated).cmp(&(
                b.path.as_str(),
                method_rank(b.method),
                b.templated,
            ))
        });
        table
    }

    pub fn auth(&self) -> &ClientSessionAuth {
        &self.auth
    }
    pub fn sessions(&self) -> &SessionStore {
        &self.sessions
    }
    pub fn idempotency(&self) -> &IdempotencyStore {
        &self.idempotency
    }

    pub fn files_raw_idempotency(&self) -> &IdempotencyStore {
        &self.files_raw_idempotency
    }

    pub(crate) fn files_provider_slot(&self) -> &FilesProviderSlot {
        &self.files_provider
    }

    pub(crate) fn raw_slots(&self) -> Arc<RawSlotTable> {
        Arc::clone(&self.raw_slots)
    }
}

/// Occupies one raw-read slot until dropped (test-support).
#[cfg(feature = "test-support")]
pub struct RawReadHold {
    _guard: crate::files_raw::SlotGuard,
}

impl ClientApi {
    /// Test helper: occupy one raw-read slot for `session_id` so a later GET can observe 429.
    #[cfg(feature = "test-support")]
    pub fn hold_raw_read_slot(
        &self,
        session_id: &str,
    ) -> Result<RawReadHold, crate::envelope::ClientError> {
        Ok(RawReadHold {
            _guard: self
                .raw_slots()
                .acquire(crate::session::session_digest(session_id), false)?,
        })
    }

    pub(crate) fn emit_audit(&self, event: AuditEvent) {
        self.audit.emit(event);
    }

    pub fn denied_for(
        &self,
        request_id: &str,
        family: &str,
        method_str: &str,
        err: ClientError,
    ) -> ClientEnvelope<serde_json::Value> {
        self.denied_err(request_id, family, method_str, err)
    }
    pub fn config(&self) -> &ClientApiConfig {
        &self.config
    }

    /// A native operator session minted inside the host process (ADR 2026-10-03 D3). No request, no
    /// transport and no credential check are involved: the caller already holds this `ClientApi`.
    /// The session is a credential-less loopback login's: operator principal (`auth().os_user()`),
    /// `Scope::operator_default()`, no CSRF token, lifetime `session_ttl_ms` by this API's clock.
    /// Emits no audit event (no request exists). Works under either admission. The returned
    /// `SessionInfo.token` is a bearer credential: never write, log or URL-encode it.
    pub fn mint_in_process_session(&self, platform: Platform) -> SessionInfo {
        self.mint_operator_session(platform, false, self.clock.now_millis())
    }

    /// True when `token` names a live session that stays valid at least `min_remaining_ms` longer
    /// by this API's clock (an expired session is swept, as `SessionStore::get_valid` does).
    pub fn session_valid_for(&self, token: &str, min_remaining_ms: u64) -> bool {
        self.session_expires_at(token)
            .is_some_and(|exp| exp > self.clock.now_millis().saturating_add(min_remaining_ms))
    }

    /// Every installed extension route, in registration order (empty without extensions).
    pub fn extension_route_report(&self) -> Vec<crate::families::ExtensionRouteInfo> {
        self.extension_routes.clone()
    }

    /// One entry per extension budget (current permits available, records held).
    pub fn extension_budget_stats(&self) -> Vec<crate::families::ExtensionBudgetStats> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for info in &self.extension_routes {
            if !seen.insert(info.extension) {
                continue;
            }
            let Some(budget) = self.extension_budgets.get(&routes::family_of(&info.path)) else {
                continue;
            };
            out.push(crate::families::ExtensionBudgetStats {
                extension: budget.extension,
                labels: budget.labels.clone(),
                dispatch_permits: budget.dispatch_permits,
                dispatch_available: budget.dispatch.available_permits(),
                idempotency_cap: budget.idempotency.cap(),
                idempotency_records: budget.idempotency.len(),
            });
        }
        out
    }

    /// Called only by `ExtensionFamilies::install`. Registers exact routes (skipping, with a
    /// `debug_assert!`, a key `handlers` already holds), then templated routes in the given
    /// order, then stores budgets, report and `Some(gate)` (gate only when at least one route
    /// is installed).
    pub(crate) fn install_extension_parts(
        &mut self,
        parts: crate::families::InstalledExtensionParts,
    ) {
        for (method, path, spec) in parts.exact {
            if self.handlers.contains_key(&(method, path.clone())) {
                debug_assert!(
                    false,
                    "extension exact route {method:?} {path} collides with an existing handler"
                );
                continue;
            }
            self.register(method, path, spec);
        }
        for (method, template, spec) in parts.templated {
            self.register_templated(method, &template, spec);
        }
        let installed = !parts.report.is_empty();
        self.extension_budgets = parts.budgets;
        self.extension_routes = parts.report;
        self.poll_streams = parts.poll_streams;
        if installed {
            self.extension_gate = Some(parts.gate);
        }
    }

    pub(crate) fn poll_stream_for(
        &self,
        path: &str,
    ) -> Option<Arc<crate::families::PollStreamEntry>> {
        self.poll_streams.get(path).cloned()
    }

    pub(crate) fn extension_dispatch_for(&self, path: &str) -> Option<Arc<tokio::sync::Semaphore>> {
        self.extension_budgets
            .get(&routes::family_of(path))
            .map(|b| Arc::clone(&b.dispatch))
    }

    /// One `(semaphore, permit_count)` per installed extension, in report order.
    /// `shutdown_ingress` drains these after the OSS pool and before it closes that pool.
    pub(crate) fn extension_dispatch_pools(&self) -> Vec<(Arc<tokio::sync::Semaphore>, u32)> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for info in &self.extension_routes {
            if !seen.insert(info.extension) {
                continue;
            }
            let Some(budget) = self.extension_budgets.get(&routes::family_of(&info.path)) else {
                continue;
            };
            out.push((Arc::clone(&budget.dispatch), budget.dispatch_permits));
        }
        out
    }

    fn idempotency_for(&self, family: &str) -> &IdempotencyStore {
        self.extension_budgets
            .get(family)
            .map(|b| &b.idempotency)
            .unwrap_or(&self.idempotency)
    }

    // ── Request handling ────────────────────────────────────────────────────────────────

    /// Shared pre-auth for JSON `handle()` and the transport-owned raw route.
    /// Over-long paths still audit as family `"root"`.
    pub fn pre_auth_gate(
        &self,
        req: &ClientRequest,
    ) -> Result<PreAuthOk, ClientEnvelope<serde_json::Value>> {
        let request_id = new_request_id();
        let now = self.clock.now_millis();
        let method_str = format!("{:?}", req.method);

        // Bound the path length before deriving the family / audit label (uniform with the
        // api_version and idempotency-key bounds), rejecting an over-long path at the very front.
        if req.path.len() > self.config.max_path_len {
            return Err(self.denied(
                &request_id,
                "root",
                &method_str,
                ClientErrorCode::RequestTooLarge,
                "path exceeds max length",
            ));
        }
        let family = routes::family_of(&req.path);

        self.audit.emit(AuditEvent::new(
            "client_api.request",
            &request_id,
            &family,
            &method_str,
        ));

        // 1. Admission — loopback-only default bind.
        if let Err(code) = ClientSessionAuth::check_admission(&self.config, req.is_loopback_peer) {
            return Err(self.denied(&request_id, &family, &method_str, code, "non-loopback peer"));
        }
        // 2. Version — fail closed before any handler/provider.
        if let Err(e) = crate::version::check_version(&req.api_version) {
            return Err(self.denied_err(&request_id, &family, &method_str, e));
        }
        // 3. Body size cap.
        if req.body_size() > self.config.max_body_bytes {
            return Err(self.denied(
                &request_id,
                &family,
                &method_str,
                ClientErrorCode::RequestTooLarge,
                "body exceeds max",
            ));
        }
        // 4. CORS/origin (fail-closed for a disallowed browser Origin).
        if let Err(code) = ClientSessionAuth::check_origin(&self.config, req.origin.as_deref()) {
            return Err(self.denied(
                &request_id,
                &family,
                &method_str,
                code,
                "origin not allowed",
            ));
        }
        Ok(PreAuthOk {
            request_id,
            family,
            method_str,
            now,
        })
    }

    /// Handle a client request, returning a versioned envelope. Never panics; never re-executes
    /// an idempotent mutation; never calls a handler when a gate fails.
    pub fn handle(&self, req: ClientRequest) -> ClientEnvelope<serde_json::Value> {
        let pre = match self.pre_auth_gate(&req) {
            Ok(p) => p,
            Err(env) => return env,
        };
        let request_id = pre.request_id;
        let family = pre.family;
        let method_str = pre.method_str;
        let now = pre.now;
        // 5. Session-family ops.
        if let Some(op) = routes::session_op(req.method, &req.path) {
            return self.handle_session_op(&request_id, &family, &method_str, op, &req, now);
        }
        // 6. Generic route — exact match first, then templated provider families (m020-s2). The
        //    templated fallback lives INSIDE this route-lookup step, so the gate order is unchanged.
        let (spec, path_params) = match self.handlers.get(&(req.method, req.path.clone())) {
            Some(s) => (s.clone(), Vec::new()),
            None => match self.match_templated(req.method, &req.path) {
                Some(v) => v,
                None => {
                    return self.denied(
                        &request_id,
                        &family,
                        &method_str,
                        ClientErrorCode::UnknownRoute,
                        "no route",
                    )
                }
            },
        };
        // 6.5 Extension route gate (ADR D2 containment): once the composition began shutting down,
        //     an extension route answers module_unavailable before auth, CSRF and idempotency.
        if let Some(gate) = &self.extension_gate {
            if gate.is_closed() && self.extension_budgets.contains_key(&family) {
                return self.denied(
                    &request_id,
                    &family,
                    &method_str,
                    ClientErrorCode::ModuleUnavailable,
                    crate::families::fixed_error_message(&ClientErrorCode::ModuleUnavailable),
                );
            }
        }
        // 7. Auth.
        let session = if spec.requires_session {
            match req.session_token.as_deref() {
                None => {
                    return self.denied(
                        &request_id,
                        &family,
                        &method_str,
                        ClientErrorCode::Unauthenticated,
                        "missing session",
                    )
                }
                Some(tok) => match self.sessions.get_valid(tok, now) {
                    Ok(s) => Some(s),
                    Err(code) => {
                        return self.denied(&request_id, &family, &method_str, code, "session")
                    }
                },
            }
        } else {
            None
        };

        // 7.5 Scope authorization — enforced AFTER authentication and BEFORE the mutation gate, so
        // an authenticated-but-under-scoped session is denied before any idempotency reservation or
        // replay lookup (the replay must not surface a privileged outcome to an under-scoped caller).
        // A scoped route implies a session; a scoped route with no session → forbidden.
        if !spec.required_scopes.is_empty() {
            let authorized = session
                .as_ref()
                .map(|s| spec.required_scopes.iter().all(|r| s.scopes.contains(r)))
                .unwrap_or(false);
            if !authorized {
                return self.denied(
                    &request_id,
                    &family,
                    &method_str,
                    ClientErrorCode::Forbidden,
                    "insufficient scope",
                );
            }
        }

        let ctx = HandlerCtx {
            request_id: request_id.clone(),
            principal: session.as_ref().map(|s| s.principal.clone()),
            scopes: session
                .as_ref()
                .map(|s| s.scopes.clone())
                .unwrap_or_default(),
            body: req.body.clone(),
            path_params,
            mutation: None,
            is_loopback_peer: req.is_loopback_peer,
            session_id: session.as_ref().map(|s| s.session_id.clone()),
            platform: session.as_ref().map(|s| s.platform),
        };

        // 8. Mutation gating (idempotency + CSRF + reserve-before-execute).
        if spec.is_mutation {
            let key = match req.idempotency_key.as_deref() {
                None => {
                    return self.denied(
                        &request_id,
                        &family,
                        &method_str,
                        ClientErrorCode::IdempotencyRequired,
                        "missing idempotency key",
                    )
                }
                Some(k) => k.to_string(),
            };
            if key.len() > self.config.max_idempotency_key_len {
                return self.denied(
                    &request_id,
                    &family,
                    &method_str,
                    ClientErrorCode::RequestTooLarge,
                    "idempotency key exceeds max length",
                );
            }
            let session_csrf = session.as_ref().and_then(|s| s.csrf_token.as_deref());
            if let Err(code) = ClientSessionAuth::check_csrf(
                req.origin.as_deref(),
                req.csrf_token.as_deref(),
                session_csrf,
            ) {
                return self.denied(&request_id, &family, &method_str, code, "csrf");
            }
            let principal_id = session
                .as_ref()
                .map(|s| s.principal.id.clone())
                .unwrap_or_else(|| "anonymous".to_string());
            let scope = IdempotencyScope {
                principal: principal_id,
                method: req.method,
                family: family.clone(),
                key,
            };
            let request_fingerprint = request_fingerprint(&req);
            if let (Some(repository), Some((provider_tag, operation_tag))) = (
                self.durable_idempotency.as_ref(),
                durable_provider_operation(&req.path),
            ) {
                let grant_request =
                    match crate::providers::grants::canonical_grant_request(&req.path, &req.body) {
                        Ok(request) => request,
                        Err(error) => {
                            return self.denied_err(&request_id, &family, &method_str, error)
                        }
                    };
                let canonical_request = canonical_durable_request(&req, grant_request);
                let request_fingerprint = fingerprint_canonical_request(&canonical_request);
                return self.handle_durable_mutation(
                    Arc::clone(repository),
                    provider_tag,
                    operation_tag,
                    &spec,
                    ctx,
                    &request_id,
                    &family,
                    &method_str,
                    scope,
                    request_fingerprint,
                    canonical_request,
                    now,
                );
            }
            match self.idempotency_for(&family).begin_fingerprinted(
                &scope,
                request_fingerprint,
                now,
            ) {
                Begin::Replay(record) => {
                    let mut warnings = record.warnings;
                    warnings.push(ClientWarning::new(
                        "idempotent_replay",
                        format!(
                            "replayed prior outcome; original request_id {}",
                            record.original_request_id
                        ),
                    ));
                    // Audit the CURRENT (replay) request so its request→response pair matches;
                    // the returned envelope keeps the ORIGINAL request_id (§1.4.1 replay echo).
                    self.audit.emit(AuditEvent::new(
                        "client_api.response",
                        &request_id,
                        &family,
                        &method_str,
                    ));
                    match record.outcome {
                        IdempotencyOutcome::Success(data) => {
                            ClientEnvelope::ok(record.original_request_id, data, warnings)
                        }
                        IdempotencyOutcome::Error(error) => {
                            ClientEnvelope::error(record.original_request_id, error, warnings)
                        }
                    }
                }
                Begin::InProgress => self.denied(
                    &request_id,
                    &family,
                    &method_str,
                    ClientErrorCode::IdempotencyInProgress,
                    "in progress",
                ),
                Begin::Conflict => self.denied(
                    &request_id,
                    &family,
                    &method_str,
                    ClientErrorCode::IdempotencyConflict,
                    "idempotency key used for a different request",
                ),
                Begin::Reserved(guard) => {
                    let mut mutation_ctx = ctx.clone();
                    mutation_ctx.mutation = Some(ClientMutationContext {
                        request_fingerprint,
                        mutation_id: mutation_id(&scope, request_fingerprint),
                        provider_entry_started: Arc::new(AtomicBool::new(false)),
                        recovery_pending: Arc::new(AtomicBool::new(false)),
                        durable: None,
                    });
                    match run_handler(&spec.func, &mutation_ctx) {
                        Ok(response) => {
                            guard.commit_with_warnings(
                                response.data.clone(),
                                request_id.clone(),
                                response.warnings.clone(),
                                now,
                            );
                            self.audit.emit(AuditEvent::new(
                                "client_api.response",
                                &request_id,
                                &family,
                                &method_str,
                            ));
                            ClientEnvelope::ok(request_id, response.data, response.warnings)
                        }
                        Err(e) => {
                            let provider_entered = mutation_ctx
                                .mutation
                                .as_ref()
                                .is_some_and(ClientMutationContext::provider_entry_started);
                            let recovery_pending = mutation_ctx
                                .mutation
                                .as_ref()
                                .is_some_and(ClientMutationContext::recovery_pending);
                            if recovery_pending {
                                guard.retain();
                            } else if provider_entered {
                                guard.commit_error(e.clone(), request_id.clone(), Vec::new(), now);
                            } else {
                                // Validation/provider-availability failures before provider entry
                                // remain retryable and release this reservation.
                                drop(guard);
                            }
                            self.denied_err(&request_id, &family, &method_str, e)
                        }
                    }
                }
            }
        } else {
            match run_handler(&spec.func, &ctx) {
                Ok(response) => {
                    self.audit.emit(AuditEvent::new(
                        "client_api.response",
                        &request_id,
                        &family,
                        &method_str,
                    ));
                    ClientEnvelope::ok(request_id, response.data, response.warnings)
                }
                Err(e) => self.denied_err(&request_id, &family, &method_str, e),
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_durable_mutation(
        &self,
        repository: Arc<DurableIdempotencyRepository>,
        provider_tag: u8,
        operation_tag: u8,
        spec: &HandlerSpec,
        mut ctx: HandlerCtx,
        request_id: &str,
        family: &str,
        method_str: &str,
        scope: IdempotencyScope,
        request_fingerprint: [u8; 32],
        canonical_request: Vec<u8>,
        now: u64,
    ) -> ClientEnvelope<serde_json::Value> {
        let input = DurableReserveInput {
            principal: scope.principal,
            method: method_str.to_ascii_uppercase(),
            family: scope.family,
            idempotency_key: scope.key,
            request_fingerprint,
            canonical_request,
            provider_tag,
            operation_tag,
            original_request_id: request_id.to_owned(),
            now_ms: now,
        };
        let begin = match repository.reserve(input) {
            Ok(begin) => begin,
            Err(_) => {
                return self.denied(
                    request_id,
                    family,
                    method_str,
                    ClientErrorCode::ModuleUnavailable,
                    "durable idempotency unavailable",
                )
            }
        };
        let reservation = match begin {
            DurableBegin::Replay(done) => {
                let mut envelope: ClientEnvelope<serde_json::Value> =
                    match serde_json::from_slice(&done.outcome_blob) {
                        Ok(envelope) => envelope,
                        Err(_) => {
                            return self.denied(
                                request_id,
                                family,
                                method_str,
                                ClientErrorCode::ModuleUnavailable,
                                "durable replay unavailable",
                            )
                        }
                    };
                envelope.warnings.push(ClientWarning::new(
                    "idempotent_replay",
                    format!(
                        "replayed prior outcome; original request_id {}",
                        done.original_request_id
                    ),
                ));
                self.audit.emit(AuditEvent::new(
                    "client_api.response",
                    request_id,
                    family,
                    method_str,
                ));
                return envelope;
            }
            DurableBegin::InProgress => {
                return self.denied(
                    request_id,
                    family,
                    method_str,
                    ClientErrorCode::IdempotencyInProgress,
                    "in progress",
                )
            }
            DurableBegin::Conflict => {
                return self.denied(
                    request_id,
                    family,
                    method_str,
                    ClientErrorCode::IdempotencyConflict,
                    "idempotency key used for a different request",
                )
            }
            DurableBegin::Capacity => {
                return self.denied(
                    request_id,
                    family,
                    method_str,
                    ClientErrorCode::IdempotencyCapacity,
                    "idempotency capacity exhausted",
                )
            }
            DurableBegin::Reserved(reservation) => reservation,
        };
        ctx.mutation = Some(ClientMutationContext {
            request_fingerprint,
            mutation_id: reservation.mutation_id,
            provider_entry_started: Arc::new(AtomicBool::new(false)),
            recovery_pending: Arc::new(AtomicBool::new(false)),
            durable: Some(DurableMutationControl {
                repository: Arc::clone(&repository),
                reservation: reservation.clone(),
                now_ms: now,
            }),
        });
        match run_handler(&spec.func, &ctx) {
            Ok(response) => {
                let envelope =
                    ClientEnvelope::ok(request_id.to_owned(), response.data, response.warnings);
                if self
                    .finish_durable_outcome(&repository, &reservation, &envelope)
                    .is_err()
                {
                    return self.denied(
                        request_id,
                        family,
                        method_str,
                        ClientErrorCode::ModuleUnavailable,
                        "durable outcome unavailable",
                    );
                }
                self.audit.emit(AuditEvent::new(
                    "client_api.response",
                    request_id,
                    family,
                    method_str,
                ));
                envelope
            }
            Err(error) => {
                let admitted = ctx.mutation.as_ref().expect("durable mutation context");
                if admitted.recovery_pending() {
                    return self.denied_err(request_id, family, method_str, error);
                }
                if admitted.provider_entry_started() {
                    let envelope = ClientEnvelope::<serde_json::Value>::error(
                        request_id.to_owned(),
                        error.clone(),
                        Vec::new(),
                    );
                    if self
                        .finish_durable_outcome(&repository, &reservation, &envelope)
                        .is_err()
                    {
                        return self.denied(
                            request_id,
                            family,
                            method_str,
                            ClientErrorCode::ModuleUnavailable,
                            "durable outcome unavailable",
                        );
                    }
                    self.denied_err(request_id, family, method_str, error)
                } else {
                    if repository.release_before_provider(&reservation).is_err() {
                        return self.denied(
                            request_id,
                            family,
                            method_str,
                            ClientErrorCode::ModuleUnavailable,
                            "durable reservation release unavailable",
                        );
                    }
                    self.denied_err(request_id, family, method_str, error)
                }
            }
        }
    }

    fn finish_durable_outcome(
        &self,
        repository: &DurableIdempotencyRepository,
        reservation: &DurableReservation,
        envelope: &ClientEnvelope<serde_json::Value>,
    ) -> Result<(), ()> {
        let blob = serde_json::to_vec(envelope).map_err(|_| ())?;
        let receipt = repository
            .finish_done(reservation, &blob, self.clock.now_millis())
            .map_err(|_| ())?;
        if reservation.provider_tag == 1 {
            if let Some(provider) = self.bound_grant_provider.read().unwrap().as_ref() {
                let _ = provider.acknowledge_client_done_bound(&receipt);
            }
        }
        Ok(())
    }

    fn handle_session_op(
        &self,
        request_id: &str,
        family: &str,
        method_str: &str,
        op: SessionOp,
        req: &ClientRequest,
        now: u64,
    ) -> ClientEnvelope<serde_json::Value> {
        match op {
            SessionOp::Login => self.session_login(request_id, family, method_str, req, now),
            SessionOp::Refresh => self.session_refresh(request_id, family, method_str, req, now),
            SessionOp::Logout => self.session_logout(request_id, family, method_str, req, now),
        }
    }

    fn session_login(
        &self,
        request_id: &str,
        family: &str,
        method_str: &str,
        req: &ClientRequest,
        now: u64,
    ) -> ClientEnvelope<serde_json::Value> {
        // Bootstrap: loopback → OS-user operator; non-loopback → one-time code.
        // InProcessOnly requires a credential even from loopback.
        if !req.is_loopback_peer || self.config.session_admission == SessionAdmission::InProcessOnly
        {
            let code = match req.body.get("bootstrap_code").and_then(|v| v.as_str()) {
                Some(c) => c,
                None => {
                    return self.denied(
                        request_id,
                        family,
                        method_str,
                        ClientErrorCode::InvalidBootstrapCode,
                        "bootstrap code required",
                    )
                }
            };
            if let Err(code) = self.auth.verify_bootstrap_code(code, now) {
                return self.denied(request_id, family, method_str, code, "bootstrap");
            }
        } else if let Some(expected) = self.config.loopback_login_secret.as_deref() {
            // CONTRACT-252: home-resident loopback credential check.
            let presented = req
                .body
                .get("loopback_secret")
                .or_else(|| req.body.get("bootstrap_code"))
                .and_then(|v| v.as_str());
            match presented {
                Some(secret) => {
                    if let Err(code) = ClientSessionAuth::verify_loopback_secret(expected, secret) {
                        return self.denied(
                            request_id,
                            family,
                            method_str,
                            code,
                            "invalid loopback secret",
                        );
                    }
                }
                None => {
                    return self.denied(
                        request_id,
                        family,
                        method_str,
                        ClientErrorCode::InvalidBootstrapCode,
                        "loopback secret required",
                    );
                }
            }
        }

        let platform = platform_from_body(&req.body, req.origin.is_some());
        let info = self.mint_operator_session(platform, req.origin.is_some(), now);
        self.audit.emit(AuditEvent::new(
            "client_api.response",
            request_id,
            family,
            method_str,
        ));
        ClientEnvelope::ok(
            request_id,
            serde_json::to_value(info).expect("SessionInfo serializes"),
            vec![],
        )
    }

    fn mint_operator_session(&self, platform: Platform, browser: bool, now: u64) -> SessionInfo {
        let principal = Principal::operator(self.auth.os_user());
        let csrf_token = if browser {
            Some(self.auth.generate_csrf_token())
        } else {
            None
        };
        let token = self.auth.generate_token();
        let session_id = self.auth.generate_session_id();
        let expires_at = now.saturating_add(self.config.session_ttl_ms);
        let scopes = Scope::operator_default();
        let session = crate::session::ClientSession {
            session_id: session_id.clone(),
            principal: principal.clone(),
            platform,
            scopes: scopes.clone(),
            csrf_token: csrf_token.clone(),
            expires_at,
        };
        self.sessions.insert(token.clone(), session, now);
        SessionInfo {
            session_id,
            token,
            principal,
            platform,
            scopes,
            csrf_token,
            expires_at,
        }
    }

    fn session_refresh(
        &self,
        request_id: &str,
        family: &str,
        method_str: &str,
        req: &ClientRequest,
        now: u64,
    ) -> ClientEnvelope<serde_json::Value> {
        let token = match req.session_token.as_deref() {
            Some(t) => t,
            None => {
                return self.denied(
                    request_id,
                    family,
                    method_str,
                    ClientErrorCode::Unauthenticated,
                    "missing session",
                )
            }
        };
        // Validate + CSRF (browser) before rotating.
        let current = match self.sessions.get_valid(token, now) {
            Ok(s) => s,
            Err(code) => return self.denied(request_id, family, method_str, code, "session"),
        };
        if let Err(code) = ClientSessionAuth::check_csrf(
            req.origin.as_deref(),
            req.csrf_token.as_deref(),
            current.csrf_token.as_deref(),
        ) {
            return self.denied(request_id, family, method_str, code, "csrf");
        }
        let new_token = self.auth.generate_token();
        let new_expires = now.saturating_add(self.config.session_ttl_ms);
        let (new_token, session) = match self.sessions.refresh(token, now, new_expires, new_token) {
            Ok(v) => v,
            Err(code) => return self.denied(request_id, family, method_str, code, "session"),
        };
        let info = SessionInfo {
            session_id: session.session_id,
            token: new_token,
            principal: session.principal,
            platform: session.platform,
            scopes: session.scopes,
            csrf_token: session.csrf_token,
            expires_at: session.expires_at,
        };
        self.audit.emit(AuditEvent::new(
            "client_api.response",
            request_id,
            family,
            method_str,
        ));
        ClientEnvelope::ok(
            request_id,
            serde_json::to_value(info).expect("SessionInfo serializes"),
            vec![],
        )
    }

    fn session_logout(
        &self,
        request_id: &str,
        family: &str,
        method_str: &str,
        req: &ClientRequest,
        now: u64,
    ) -> ClientEnvelope<serde_json::Value> {
        let token = match req.session_token.as_deref() {
            Some(t) => t,
            None => {
                return self.denied(
                    request_id,
                    family,
                    method_str,
                    ClientErrorCode::Unauthenticated,
                    "missing session",
                )
            }
        };
        let current = match self.sessions.get_valid(token, now) {
            Ok(s) => s,
            Err(code) => return self.denied(request_id, family, method_str, code, "session"),
        };
        if let Err(code) = ClientSessionAuth::check_csrf(
            req.origin.as_deref(),
            req.csrf_token.as_deref(),
            current.csrf_token.as_deref(),
        ) {
            return self.denied(request_id, family, method_str, code, "csrf");
        }
        // Revoke by session id (not just this token) so a concurrent refresh that rotated the
        // token in the validate→revoke window cannot keep the session alive.
        self.sessions.revoke_session(&current.session_id);
        self.audit.emit(AuditEvent::new(
            "client_api.response",
            request_id,
            family,
            method_str,
        ));
        ClientEnvelope::ok(request_id, json!({ "revoked": true }), vec![])
    }

    // ── Envelope helpers ────────────────────────────────────────────────────────────────

    fn denied(
        &self,
        request_id: &str,
        family: &str,
        method_str: &str,
        code: ClientErrorCode,
        message: &str,
    ) -> ClientEnvelope<serde_json::Value> {
        self.denied_err(
            request_id,
            family,
            method_str,
            ClientError::new(code, message),
        )
    }

    fn denied_err(
        &self,
        request_id: &str,
        family: &str,
        method_str: &str,
        err: ClientError,
    ) -> ClientEnvelope<serde_json::Value> {
        // Module unavailability → provider_unavailable; stream capacity → stream_backpressure;
        // all other denials → client_api.denied (D9).
        let kind = match err.code {
            ClientErrorCode::ModuleUnavailable => "client_api.provider_unavailable",
            ClientErrorCode::StreamBackpressure => "client_api.stream_backpressure",
            _ => "client_api.denied",
        };
        self.audit.emit(
            AuditEvent::new(kind, request_id, family, method_str).with_reason(err.code.as_str()),
        );
        ClientEnvelope::error(request_id, err, vec![])
    }
}

/// Invoke a handler, converting a panic into `module_unavailable` so the public API never
/// unwinds (the reservation guard's `Drop` still runs during unwind, releasing the slot).
fn run_handler(func: &HandlerFn, ctx: &HandlerCtx) -> Result<HandlerResponse, ClientError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| func(ctx))) {
        Ok(result) => result,
        Err(_) => Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "handler panicked",
        )),
    }
}

fn durable_failure() -> ClientError {
    ClientError::new(
        ClientErrorCode::ModuleUnavailable,
        "durable mutation state unavailable",
    )
}

fn new_request_id() -> String {
    format!("req_{}", uuid::Uuid::new_v4().simple())
}

/// Stable request fingerprint used by the foundation idempotency gate.  Provider-backed grant
/// mutations additionally use their closed typed canonical encoders; this outer fingerprint still
/// ensures every mutation family rejects key reuse across API version, method, exact path/target,
/// and JSON body before entering a provider.
fn request_fingerprint(req: &ClientRequest) -> [u8; 32] {
    let canonical = canonical_request_bytes(req);
    fingerprint_canonical_request(&canonical)
}

fn fingerprint_canonical_request(canonical: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"advance.contract190.idempotency-request.v1\0");
    hasher.update(canonical);
    hasher.finalize().into()
}

fn canonical_durable_request(
    req: &ClientRequest,
    grant: crate::providers::grants::CanonicalGrantRequest,
) -> Vec<u8> {
    fn put(output: &mut Vec<u8>, value: &[u8]) {
        output.extend_from_slice(&(value.len() as u32).to_be_bytes());
        output.extend_from_slice(value);
    }

    let mut output = vec![1];
    put(&mut output, req.api_version.as_bytes());
    put(
        &mut output,
        match req.method {
            Method::Get => b"GET",
            Method::Post => b"POST",
        },
    );
    put(&mut output, grant.route_template.as_bytes());
    output.extend_from_slice(&(grant.path_params.len() as u32).to_be_bytes());
    for (name, value) in grant.path_params {
        put(&mut output, name.as_bytes());
        put(&mut output, value.as_bytes());
    }
    // The transport-agnostic request model has no independent query collection. Grant mutations
    // accept no query parameters, so the canonical query count is exactly zero.
    output.extend_from_slice(&0u32.to_be_bytes());
    output.extend_from_slice(&grant.body_schema_tag.to_be_bytes());
    output.extend_from_slice(&(grant.typed_body.len() as u32).to_be_bytes());
    output.extend_from_slice(&grant.typed_body);
    output
}

fn canonical_request_bytes(req: &ClientRequest) -> Vec<u8> {
    fn put(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    }

    let mut canonical = Vec::new();
    canonical.push(1);
    put(&mut canonical, req.api_version.as_bytes());
    put(
        &mut canonical,
        match req.method {
            Method::Get => b"GET",
            Method::Post => b"POST",
        },
    );
    put(&mut canonical, req.path.as_bytes());
    let body = crate::schema::canonical_json(&req.body);
    put(&mut canonical, body.as_bytes());
    canonical
}

fn durable_provider_operation(path: &str) -> Option<(u8, u8)> {
    if path.starts_with("/client/grants/pending/") && path.ends_with(":approve") {
        Some((1, 1))
    } else if path.starts_with("/client/grants/pending/") && path.ends_with(":deny") {
        Some((1, 2))
    } else if path.starts_with("/client/grants/pending/") && path.ends_with(":narrow") {
        Some((1, 3))
    } else if path.starts_with("/client/grants/") && path.ends_with(":revoke") {
        Some((1, 4))
    } else if path.starts_with("/client/presets/") && path.ends_with(":apply") {
        Some((1, 5))
    } else {
        None
    }
}

fn mutation_id(scope: &IdempotencyScope, request_fingerprint: [u8; 32]) -> [u8; 32] {
    fn put(hasher: &mut Sha256, bytes: &[u8]) {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"advance.contract190.mutation-id.v1\0");
    put(&mut hasher, scope.principal.as_bytes());
    hasher.update([match scope.method {
        Method::Get => 1,
        Method::Post => 2,
    }]);
    put(&mut hasher, scope.family.as_bytes());
    put(&mut hasher, scope.key.as_bytes());
    hasher.update(request_fingerprint);
    hasher.finalize().into()
}

fn platform_from_body(body: &serde_json::Value, has_origin: bool) -> Platform {
    if let Some(p) = body.get("platform") {
        if let Ok(platform) = serde_json::from_value::<Platform>(p.clone()) {
            return platform;
        }
    }
    if has_origin {
        Platform::Web
    } else {
        Platform::Mac
    }
}

#[cfg(test)]
mod post_read_tests {
    use super::*;
    use crate::config::ClientApiConfig;
    use crate::request::Method;

    #[test]
    fn module_001_ac31_every_oss_post_is_mutation_or_post_read() {
        let api = ClientApi::with_parts(
            ClientApiConfig::default(),
            "operator",
            Arc::new(SystemClock),
            Arc::new(NoopSink),
        );
        for ((method, path), spec) in &api.handlers {
            if *method == Method::Post {
                assert!(
                    spec.is_mutation || spec.post_read,
                    "OSS POST {path} is neither a mutation nor an explicit post-read"
                );
            }
        }
        for (method, pattern, spec) in &api.routes {
            if *method == Method::Post {
                assert!(
                    spec.is_mutation || spec.post_read,
                    "OSS POST {} is neither a mutation nor an explicit post-read",
                    pattern.template()
                );
            }
        }
    }
}

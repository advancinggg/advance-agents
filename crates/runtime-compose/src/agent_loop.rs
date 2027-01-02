//! /dev Slice BS-3 (2026-06-03) — CLI-composition-root agent-loop wiring.
//!
//! The scheduler's `AgentLoopDriverImpl` is dependency-inverted over six traits
//! and takes NO compile-time dependency on the runtime / messaging / memory
//! crates (MODULE-014 trait-inversion posture). This module — living in the CLI,
//! which sits at the top of the dep graph — is the **composition root** that
//! supplies the concrete impls (the path MODULE-001 §3.6 documents as "point 4:
//! cli/src/wiring.rs", and which AC-18's runtime-crate-composition text cannot
//! take because messaging/reply-tracker/cap-lifecycle already depend on
//! advance-runtime → a cycle).
//!
//! It provides:
//! - [`WasmMessageHandler`] — the production WASM bridge: loads + instantiates a
//!   guest component through the existing `advance-host-with-capabilities` bindgen
//!   and drives `call_init` / `call_handle_message`. The reusable
//!   `(bindings, Store)` sits behind a synchronous `Mutex<Option<_>>` only while
//!   idle. `handle_message` takes the pair out before awaiting guest code, so
//!   cancellation drops the real Store instead of leaving it parked behind an
//!   async mutex.
//! - [`StoreMailboxReader`] — reads the SAME `MailboxStore` the dispatcher writes.
//! - minimal [`MinimalContextAssembler`] / [`MinimalRunBootstrap`]
//!   (the LLM/context and run-manager legs are out of this walking-skeleton's
//!   scope; the loop discards the assembled context). The action dispatcher now
//!   uses the real `EventBusRejectionSink` (production `security.action_rejected`
//!   emit) plus an optional `OutboundActionSink` (Phase-2 reply delivery — the
//!   daemon wires [`crate::reply::ReplyRouterSink`]; the harness passes `None`).
//! - [`build_agent_loop`] — assembles all six deps into an `AgentLoopDriverImpl`.

use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, PoisonError};
use std::time::Duration;

use agent_behavior_native::{NativeAgentBehavior, NativeBehaviorEngine, NativeBehaviorError};
use async_trait::async_trait;
use futures::FutureExt;
use wasmtime::Store;

// Phase-3 kickoff (2026-06-06): the live per-session run producer + per-turn
// `complete_round` budget wiring.
use advance_run_manager::{RunConfig, RunId, RunManager};
use advance_shared_types::run::RoundResult;

use advance_runtime::callable_registry::CallableError;
use advance_runtime::circuit_breaker::CircuitBreakerBus;
use advance_runtime::host_registry::HostCallContext;
use advance_runtime::wit_bindings::with_caps::advance::runtime::types as wit_types;
use advance_runtime::{
    AdvanceHostWithCapabilities, CapabilityInjector, ComponentCtx, ComponentRuntime,
    LoadedComponent,
};
use advance_scheduler::agent_loop::AgentLoopDriverImpl;
use advance_scheduler::hook::{BootstrapError, HookError, MessageHandler, RunBootstrap};
use advance_scheduler::types::ComponentConfig;
use advance_shared_types::capability::{CapParams, CapRequest, GrantDecision};
use advance_shared_types::context::{
    AssemblyContext, AssemblyError, AssemblyResult, ContextAssembler, LlmMessage, TierTokenCounts,
};
use advance_shared_types::host_capabilities::{
    CancelProbe, HostCallableError, HostCallableOutcome, HostCapabilities, HostLlmError,
    HostLlmRequest, HostLlmResponse, HostTrap, IsomorphicCallableEntry,
};
use advance_shared_types::mailbox::{
    ActionResult, AgentAction, AgentActionDispatcher, MailboxReader, MailboxTurnEnvelope, Message,
};
use advance_shared_types::memory::PostProcessorHook;
use advance_shared_types::traits::{EventBusEmit, GrantCheck};
use advance_shared_types::turn_attribution::{TurnCostAttributionReadPort, TurnMailboxError};
use advance_shared_types::turn_cancel::TurnCancelPort;

use advance_messaging::{
    AgentActionDispatcherImpl, EventBusRejectionSink, MailboxStore, OutboundActionSink,
};
use cap_http::{DefaultActionValidator, DEFAULT_MAX_DUPLICATE_PAYLOADS};
use cap_llm::LlmGateway;
use cap_memory::PostProcessor;

use crate::api::log_keys;
use crate::compose_log::LogHandle;
use crate::turn_context::{
    InFlightTurnGuard, TurnCapabilityLease, TurnEngineSlot, TurnExecutionContext,
};

/// Production WASM-bridge `MessageHandler`. One handler drives one guest
/// component; `init` instantiates a fresh per-turn instance (and runs the guest's
/// `init` export), `handle_message` drives `handle-message` on that instance.
/// Phase-3 kickoff (2026-06-06): a shared cell carrying the session `RunId`
/// minted ONCE by the driver-side [`RunManagerBootstrap`] and read by the
/// [`WasmMessageHandler`] in `init` (so there is exactly one `ensure_run`). The
/// driver's `bootstrap_and_init` runs `run_bootstrap.ensure_run` (which sets the
/// cell) strictly before `message_handler.init` (which reads it).
pub type SessionRunCell = Arc<OnceLock<RunId>>;

/// Phase-3 kickoff: the per-session run wiring handed to a production
/// [`WasmMessageHandler`] via [`WasmMessageHandler::with_run_session`]. `None`
/// (the harness/test path) preserves the prior `run_id == None` behaviour.
#[derive(Clone)]
pub struct RunSession {
    /// The live `RunManager` (shared with the driver-side bootstrap). Used for
    /// per-turn `complete_round`.
    pub run_manager: Arc<RunManager>,
    /// The shared cell the bootstrap publishes the session `RunId` into.
    pub cell: SessionRunCell,
}

type WasmInstancePair = (AdvanceHostWithCapabilities, Store<ComponentCtx>);

impl TurnEngineSlot for WasmInstancePair {
    fn is_trusted_turn_clear(&self) -> bool {
        self.1.data().turn_id.is_none()
    }
}

/// Pure-Rust call-context metadata for `Environment::Native` (`Send + Sync + Clone`),
/// free of Wasmtime `WasiCtx` / `ResourceTable` state.
#[derive(Debug, Clone)]
pub struct NativeCallMetadata {
    pub agent_id: String,
    pub trace_id: String,
    pub turn_id: Option<String>,
    pub transcript_scope: Option<String>,
    pub run_id: Option<String>,
    pub iteration: Option<u32>,
}

impl NativeCallMetadata {
    pub fn new(agent_id: String, trace_id: String) -> Self {
        Self {
            agent_id,
            trace_id,
            turn_id: None,
            transcript_scope: None,
            run_id: None,
            iteration: None,
        }
    }

    pub fn stamp_trusted_turn(&mut self, turn_id: String) {
        self.transcript_scope = Some(turn_id.clone());
        self.turn_id = Some(turn_id);
    }

    pub fn clear_trusted_turn(&mut self) {
        self.turn_id = None;
        self.transcript_scope = None;
    }

    pub fn stamp_transcript_scope(&mut self, scope: String) {
        self.transcript_scope = Some(scope);
    }

    pub fn clear_transcript_scope(&mut self) {
        self.transcript_scope = None;
    }

    pub fn to_host_call_context(&self, capability: &str, function: &str) -> HostCallContext {
        HostCallContext {
            agent_id: self.agent_id.clone(),
            trace_id: self.trace_id.clone(),
            turn_id: self.turn_id.clone(),
            transcript_scope: self.transcript_scope.clone(),
            capability: capability.to_string(),
            function: function.to_string(),
            run_id: self.run_id.clone(),
            iteration: self.iteration,
        }
    }
}

/// Per-instance engine slot for `Environment::Native` (`NativeMessageHandler`),
/// paired with [`TurnExecutionContext`].
pub struct NativeEngineSlot {
    pub ctx: NativeCallMetadata,
    pub lease: TurnCapabilityLease,
}

impl TurnEngineSlot for NativeEngineSlot {
    fn sever_on_abrupt_drop(&mut self) {
        self.lease.sever();
        self.ctx.clear_trusted_turn();
        self.ctx.clear_transcript_scope();
    }

    fn is_trusted_turn_clear(&self) -> bool {
        self.ctx.turn_id.is_none()
    }
}

/// ADR 2026-10-24 D4 — the host-minted transcript scope of ONE guest/native
/// `handle-message` invocation that runs without a CONTRACT-216 trusted turn
/// (an agent whose mailbox turns are unprotected). The id is minted here,
/// never read from the Message or the guest, and is stamped only on
/// `ComponentCtx::transcript_scope` — never on `turn_id`, so cost attribution,
/// reply routing and the progress lifecycle never see it. Dropping the guard
/// drops the scope's transcript; `handle_message` drops it as soon as the
/// turn call returns (normal return, guest error, trap, contained panic), and
/// a cancelled call drops it with the future, so nothing carries into the
/// next turn.
struct InvocationTranscriptScope<'a> {
    id: String,
    agent_id: &'a str,
    gateway: Option<&'a Arc<LlmGateway>>,
}

impl<'a> InvocationTranscriptScope<'a> {
    fn mint(agent_id: &'a str, gateway: Option<&'a Arc<LlmGateway>>) -> Self {
        Self {
            id: format!("invocation-{}", uuid::Uuid::new_v4()),
            agent_id,
            gateway,
        }
    }
}

impl Drop for InvocationTranscriptScope<'_> {
    fn drop(&mut self) {
        if let Some(gw) = self.gateway {
            gw.end_turn(self.agent_id, &self.id);
        }
    }
}

pub struct WasmMessageHandler {
    runtime: Arc<ComponentRuntime>,
    loaded: LoadedComponent,
    injector: Arc<CapabilityInjector>,
    caps: Vec<CapRequest>,
    agent_id: String,
    trace_id: String,
    turn_ctx: TurnExecutionContext<WasmInstancePair>,
    run_session: Option<RunSession>,
    /// The config of the latest `init`, kept to start a fresh instance.
    init_config: StdMutex<Option<ComponentConfig>>,
    /// Set when the last guest call trapped because a contained extension
    /// host-function panic left no in-band answer. `before_next_turn` also revives
    /// after any other failure that destroyed the Store; this flag only selects
    /// the log text when that revive cannot start.
    fresh_instance_due: AtomicBool,
    log: LogHandle,
    llm_gateway: Option<Arc<LlmGateway>>,
    /// Cycle-free mid-turn cancellation port (`CONTRACT-259`).
    turn_cancel: Option<Arc<dyn TurnCancelPort>>,
    notify_sender_override: Option<String>,
}

impl WasmMessageHandler {
    pub fn new(
        runtime: Arc<ComponentRuntime>,
        loaded: LoadedComponent,
        injector: Arc<CapabilityInjector>,
        caps: Vec<CapRequest>,
        agent_id: String,
        trace_id: String,
    ) -> Self {
        Self {
            runtime,
            loaded,
            injector,
            caps,
            agent_id,
            trace_id,
            turn_ctx: TurnExecutionContext::new(),
            run_session: None,
            init_config: StdMutex::new(None),
            fresh_instance_due: AtomicBool::new(false),
            log: LogHandle::null(),
            llm_gateway: None,
            turn_cancel: None,
            notify_sender_override: None,
        }
    }

    pub fn with_run_session(mut self, run_session: RunSession) -> Self {
        self.run_session = Some(run_session);
        self
    }

    pub fn with_log(mut self, log: LogHandle) -> Self {
        self.log = log;
        self
    }

    pub fn with_llm_gateway(mut self, gateway: Arc<LlmGateway>) -> Self {
        self.llm_gateway = Some(gateway);
        self
    }

    pub fn with_turn_cancel_port(mut self, port: Arc<dyn TurnCancelPort>) -> Self {
        self.turn_cancel = Some(port);
        self
    }

    pub fn with_notify_sender_override(mut self, sender: impl Into<String>) -> Self {
        self.notify_sender_override = Some(sender.into());
        self
    }

    fn drop_transcript(&self, turn_id: &str) {
        if let Some(gw) = &self.llm_gateway {
            gw.end_turn(&self.agent_id, turn_id);
        }
    }
}

async fn wait_turn_cancelled(mut rx: tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn complete_round_if_wired(run_session: Option<&RunSession>, msg: &Message, log: &LogHandle) {
    if let Some(rs) = run_session {
        if let Some(rid) = rs.cell.get() {
            if let Err(e) = rs
                .run_manager
                .complete_round_with_trace(
                    rid,
                    RoundResult {
                        summary: None,
                        metrics: Vec::new(),
                    },
                    msg.context.as_ref().and_then(|c| c.trace_id.clone()),
                    Some(advance_shared_types::event::chain_root_span_id(&msg.id)),
                )
                .await
            {
                log.err(
                    log_keys::COMPLETE_ROUND_FAILED,
                    format!(
                        "advance: complete_round failed for run {}: {e:?}",
                        rid.as_ref()
                    ),
                );
            }
        }
    }
}

#[async_trait]
impl MessageHandler for WasmMessageHandler {
    async fn init(&self, config: ComponentConfig) -> Result<Vec<u8>, HookError> {
        *self
            .init_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(config.clone());
        let mut ctx = ComponentCtx::new(self.agent_id.clone(), self.trace_id.clone(), Vec::new());
        if let Some(ref sender) = self.notify_sender_override {
            ctx = ctx.with_notify_sender_override(sender.clone());
        }
        if let Some(rs) = &self.run_session {
            match rs.cell.get() {
                Some(rid) => ctx.run_id = Some(rid.as_ref().to_string()),
                None => {
                    return Err(HookError::Failure(
                        "session run not established (run_session set but cell empty)".into(),
                    ))
                }
            }
        }
        let (bindings, mut store) = self
            .runtime
            .instantiate_advance_host_with_capabilities_async(
                &self.loaded,
                ctx,
                &self.caps,
                &self.injector,
            )
            .await
            .map_err(|e| HookError::Failure(format!("instantiate: {e:?}")))?;
        if let Some(port) = self.turn_cancel.clone() {
            let agent_id = self.agent_id.clone();
            store.epoch_deadline_callback(move |ctx| {
                if port.is_turn_cancelled(&agent_id, ctx.data().turn_id.as_deref()) {
                    Ok(wasmtime::UpdateDeadline::Interrupt)
                } else {
                    Ok(wasmtime::UpdateDeadline::Yield(1))
                }
            });
        }
        let wit_cfg = wit_types::ComponentConfig {
            id: config.id,
            config_data: config.config_data,
            trigger_context: None,
        };
        let state = bindings
            .advance_runtime_message_driven()
            .call_init(&mut store, &wit_cfg)
            .await
            .map_err(|e| HookError::Failure(format!("call_init trap: {e:?}")))?
            .map_err(|e| HookError::Failure(format!("init returned err: {e}")))?;
        self.turn_ctx.install_initialized((bindings, store))?;
        Ok(state)
    }

    async fn handle_message(
        &self,
        msg: &Message,
        state: Vec<u8>,
    ) -> Result<ActionResult, HookError> {
        let mut owned: InFlightTurnGuard<'_, WasmInstancePair> = self.turn_ctx.checkout()?;
        if let Some(gw) = &self.llm_gateway {
            gw.begin_invocation(&self.agent_id);
        }
        let trusted_turn_id = self.turn_ctx.active_turn_id()?;
        let mut invocation_scope = trusted_turn_id
            .is_none()
            .then(|| InvocationTranscriptScope::mint(&self.agent_id, self.llm_gateway.as_ref()));
        {
            let pair = owned.get_mut();
            if let Some(tid) = msg.context.as_ref().and_then(|c| c.trace_id.clone()) {
                pair.1.data_mut().trace_id = tid;
            }
            if let Some(turn_id) = trusted_turn_id.as_ref() {
                if pair.1.data().turn_id.is_some() {
                    self.turn_ctx.mark_poisoned();
                    return Err(HookError::Failure("trusted turn Store not clear".into()));
                }
                pair.1.data_mut().stamp_trusted_turn(turn_id.clone());
            } else if let Some(scope) = invocation_scope.as_ref() {
                pair.1.data_mut().stamp_transcript_scope(scope.id.clone());
            }
        }
        if self
            .turn_cancel
            .as_ref()
            .is_some_and(|p| p.is_turn_cancelled(&self.agent_id, trusted_turn_id.as_deref()))
        {
            drop(invocation_scope.take());
            drop(owned);
            return Err(HookError::Cancelled);
        }
        let wit_msg = wit_types::Message {
            payload: msg.payload.clone(),
        };
        let cancel_rx = self
            .turn_cancel
            .as_ref()
            .and_then(|p| p.subscribe_turn_cancel(&self.agent_id, trusted_turn_id.as_deref()));
        let (call_result, trapped_by_contained_panic) = {
            let pair = owned.get_mut();
            let guest_fut = crate::extension::guest_call::run(
                pair.0.advance_runtime_message_driven().call_handle_message(
                    &mut pair.1,
                    &wit_msg,
                    &state,
                ),
            );
            match cancel_rx {
                Some(rx) => {
                    tokio::select! {
                        biased;
                        () = wait_turn_cancelled(rx) => {
                            drop(invocation_scope.take());
                            drop(owned);
                            return Err(HookError::Cancelled);
                        }
                        res = guest_fut => res,
                    }
                }
                None => guest_fut.await,
            }
        };
        if let Some(scope) = invocation_scope.take() {
            owned.get_mut().1.data_mut().clear_transcript_scope();
            drop(scope);
        }

        let is_cancelled_now = self
            .turn_cancel
            .as_ref()
            .is_some_and(|p| p.is_turn_cancelled(&self.agent_id, trusted_turn_id.as_deref()));
        let wit_result = match call_result {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => {
                self.turn_ctx.mark_poisoned();
                drop(owned);
                if is_cancelled_now {
                    return Err(HookError::Cancelled);
                }
                return Err(HookError::Failure(format!(
                    "handle_message returned err: {error}"
                )));
            }
            Err(error) => {
                self.turn_ctx.mark_poisoned();
                drop(owned);
                if is_cancelled_now {
                    return Err(HookError::Cancelled);
                }
                if trapped_by_contained_panic {
                    self.fresh_instance_due.store(true, Ordering::Release);
                }
                return Err(HookError::Failure(format!(
                    "call_handle_message trap: {error:?}"
                )));
            }
        };
        if let Some(turn_id) = trusted_turn_id.as_ref() {
            let pair = owned.get_mut();
            if pair.1.data().turn_id.as_deref() != Some(turn_id.as_str()) {
                self.turn_ctx.mark_poisoned();
                return Err(HookError::Failure("trusted turn identity mismatch".into()));
            }
            pair.1.data_mut().clear_trusted_turn();
        }
        owned.return_to(&self.turn_ctx)?;

        complete_round_if_wired(self.run_session.as_ref(), msg, &self.log).await;

        Ok(ActionResult {
            new_state: wit_result.new_state,
            actions: wit_result
                .actions
                .into_iter()
                .map(|a| AgentAction { payload: a.payload })
                .collect(),
        })
    }

    fn trusted_store_incarnation(&self) -> Option<[u8; 16]> {
        self.turn_ctx.trusted_incarnation()
    }

    async fn stamp_trusted_turn(&self, turn_id: &str) -> Result<(), HookError> {
        self.turn_ctx.stamp_trusted_turn(turn_id)
    }

    async fn clear_trusted_turn(&self, turn_id: &str) -> Result<u64, HookError> {
        self.turn_ctx
            .clear_trusted_turn(turn_id, |tid| self.drop_transcript(tid))
    }

    async fn destroy_trusted_turn(&self, turn_id: &str) -> Result<(), HookError> {
        self.destroy_trusted_turn_now(turn_id)
    }

    fn destroy_trusted_turn_now(&self, turn_id: &str) -> Result<(), HookError> {
        self.turn_ctx
            .destroy_trusted_turn_now(turn_id, |tid| self.drop_transcript(tid))
    }

    async fn before_next_turn(&self) {
        if self.turn_ctx.is_in_flight() || self.turn_ctx.has_idle_slot() {
            return;
        }
        let poisoned = self.turn_ctx.is_poisoned();
        let from_panic = self.fresh_instance_due.load(Ordering::Acquire);
        if !poisoned && !from_panic {
            return;
        }
        self.fresh_instance_due.store(false, Ordering::Release);
        let config = self
            .init_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(config) = config else {
            return;
        };
        if let Err(error) = self.init(config).await {
            let why = if from_panic {
                "after a contained extension panic"
            } else {
                "after the previous turn destroyed the guest Store"
            };
            self.log.err(
                log_keys::FRESH_INSTANCE_FAILED,
                format!(
                    "advance: WARN agent {}: no fresh guest instance {why}: {error}",
                    self.agent_id
                ),
            );
        }
    }
}

const CALLABLES_LIST_FN: &str = "advance:runtime/agent-callables@0.1.0::list-callables";
const CALLABLES_INVOKE_FN: &str = "advance:runtime/agent-callables@0.1.0::invoke-callable";
const AGENT_LLM_GENERATE_FN: &str = "advance:runtime/agent-llm@0.1.0::generate";
const MAX_CALLABLE_CALL_ID_BYTES: usize = 128;
const MAX_CALLABLE_NAME_BYTES: usize = 256;
const MAX_CALLABLE_ARGUMENTS_BYTES: usize = 1024 * 1024;

fn to_host_callable_error(err: CallableError) -> HostCallableError {
    match err {
        CallableError::NotFound(s) => HostCallableError::NotFound(s),
        CallableError::PermissionDenied(s) => HostCallableError::PermissionDenied(s),
        CallableError::InvalidArguments(s) => HostCallableError::InvalidArguments(s),
        CallableError::RepetitionTerminated(s) => HostCallableError::RepetitionTerminated(s),
        CallableError::BudgetExceeded(s) => HostCallableError::BudgetExceeded(s),
        CallableError::Internal(s) => HostCallableError::Internal(s),
    }
}

struct TurnCancelProbe<'a> {
    port: Option<&'a Arc<dyn TurnCancelPort>>,
    agent_id: &'a str,
    turn_id: Option<&'a str>,
    lease: &'a TurnCapabilityLease,
}

impl CancelProbe for TurnCancelProbe<'_> {
    fn is_cancelled(&self) -> bool {
        !self.lease.is_alive()
            || self
                .port
                .is_some_and(|p| p.is_turn_cancelled(self.agent_id, self.turn_id))
    }
}

/// Production [`HostCapabilities`] implementation for `Environment::Native`
/// (`NativeMessageHandler`), enforcing identical L0/L1/`CircuitBreakerBus` `"llm"`
/// gates, `TurnCapabilityLease` revocation, and direct-JSON Layer-3 callable /
/// `LlmGateway` dispatch as `WasmMessageHandler` + `CapabilityInjector` with
/// zero `wasmtime::component::Val` round-trips.
pub struct NativeHostCapabilities {
    base_ctx: NativeCallMetadata,
    lease: TurnCapabilityLease,
    has_llm_cap: bool,
    grant_check: Arc<dyn GrantCheck>,
    breaker: Arc<dyn CircuitBreakerBus>,
    llm_gateway: Option<Arc<LlmGateway>>,
    turn_cost: Option<Arc<dyn TurnCostAttributionReadPort>>,
    callable_dispatcher: Option<Arc<crate::callables::CallableDispatcher>>,
}

impl NativeHostCapabilities {
    fn check_llm_gate(
        &self,
        function: &str,
        cancel: &dyn CancelProbe,
    ) -> Result<HostCallContext, HostTrap> {
        if !self.lease.is_alive() {
            return Err(HostTrap::ContextDestroyed);
        }
        if cancel.is_cancelled() {
            return Err(HostTrap::Cancelled);
        }
        if !self.has_llm_cap {
            return Err(HostTrap::CapabilityDenied(
                "capability `llm` is not declared".into(),
            ));
        }
        let ctx = self.base_ctx.to_host_call_context("llm", function);
        match self
            .grant_check
            .check(&ctx.agent_id, "llm", &ctx.function, &CapParams::empty())
        {
            GrantDecision::Allow => {}
            GrantDecision::Deny(reason) => return Err(HostTrap::CapabilityDenied(reason)),
        }
        if let Some(reason) = self.breaker.is_open_capability("llm") {
            return Err(HostTrap::CircuitBreakerOpen(reason));
        }
        Ok(ctx)
    }

    fn verify_post_await(&self, cancel: &dyn CancelProbe) -> Result<(), HostTrap> {
        if !self.lease.is_alive() {
            return Err(HostTrap::ContextDestroyed);
        }
        if cancel.is_cancelled() {
            return Err(HostTrap::Cancelled);
        }
        Ok(())
    }
}

#[async_trait]
impl HostCapabilities for NativeHostCapabilities {
    fn agent_id(&self) -> &str {
        &self.base_ctx.agent_id
    }

    fn turn_id(&self) -> Option<&str> {
        self.base_ctx.turn_id.as_deref()
    }

    async fn list_callables(
        &self,
        cancel: &dyn CancelProbe,
    ) -> Result<Vec<IsomorphicCallableEntry>, HostCallableError> {
        let ctx = self
            .check_llm_gate(CALLABLES_LIST_FN, cancel)
            .map_err(HostCallableError::Trap)?;
        let Some(disp) = self.callable_dispatcher.as_ref() else {
            return Ok(Vec::new());
        };
        let defs = disp.list(&ctx.agent_id).map_err(to_host_callable_error)?;
        Ok(defs
            .into_iter()
            .map(|d| IsomorphicCallableEntry {
                name: d.name,
                description: d.description,
                parameters: d.parameters,
                idempotent: d.idempotent,
            })
            .collect())
    }

    async fn invoke_callable(
        &self,
        call_id: &str,
        name: &str,
        arguments: serde_json::Value,
        cancel: &dyn CancelProbe,
    ) -> Result<HostCallableOutcome, HostCallableError> {
        let ctx = self
            .check_llm_gate(CALLABLES_INVOKE_FN, cancel)
            .map_err(HostCallableError::Trap)?;
        if call_id.len() > MAX_CALLABLE_CALL_ID_BYTES {
            return Err(HostCallableError::InvalidArguments(format!(
                "call-id exceeds {MAX_CALLABLE_CALL_ID_BYTES} bytes"
            )));
        }
        if name.len() > MAX_CALLABLE_NAME_BYTES {
            return Err(HostCallableError::InvalidArguments(format!(
                "name exceeds {MAX_CALLABLE_NAME_BYTES} bytes"
            )));
        }
        let Some(disp) = self.callable_dispatcher.as_ref() else {
            return Err(HostCallableError::NotFound(name.to_string()));
        };
        let outcome = disp
            .invoke_value(ctx, call_id.to_string(), name.to_string(), arguments)
            .await
            .map_err(to_host_callable_error)?;
        self.verify_post_await(cancel)
            .map_err(HostCallableError::Trap)?;
        Ok(HostCallableOutcome {
            call_id: outcome.call_id,
            content: outcome.content,
            is_error: outcome.is_error,
        })
    }

    async fn invoke_callable_raw(
        &self,
        call_id: &str,
        name: &str,
        raw_arguments_json: &str,
        cancel: &dyn CancelProbe,
    ) -> Result<HostCallableOutcome, HostCallableError> {
        let ctx = self
            .check_llm_gate(CALLABLES_INVOKE_FN, cancel)
            .map_err(HostCallableError::Trap)?;
        if call_id.len() > MAX_CALLABLE_CALL_ID_BYTES {
            return Err(HostCallableError::InvalidArguments(format!(
                "call-id exceeds {MAX_CALLABLE_CALL_ID_BYTES} bytes"
            )));
        }
        if name.len() > MAX_CALLABLE_NAME_BYTES {
            return Err(HostCallableError::InvalidArguments(format!(
                "name exceeds {MAX_CALLABLE_NAME_BYTES} bytes"
            )));
        }
        if raw_arguments_json.len() > MAX_CALLABLE_ARGUMENTS_BYTES {
            return Err(HostCallableError::InvalidArguments(format!(
                "arguments exceed {MAX_CALLABLE_ARGUMENTS_BYTES} bytes"
            )));
        }
        let Some(disp) = self.callable_dispatcher.as_ref() else {
            return Err(HostCallableError::NotFound(name.to_string()));
        };
        let trimmed = raw_arguments_json.trim();
        let normalized = if trimmed.is_empty() { "{}" } else { trimmed };
        let outcome = match serde_json::from_str::<serde_json::Value>(normalized) {
            Ok(serde_json::Value::Object(map)) => {
                disp.invoke_value(
                    ctx,
                    call_id.to_string(),
                    name.to_string(),
                    serde_json::Value::Object(map),
                )
                .await
            }
            _ => {
                // Delegate malformed / non-object JSON to `CallableDispatcher::invoke`
                // so `callable.invoked` (is_error=true) and the `[invoke-callable error: ...]`
                // turn transcript entry are recorded identically to WASM guests.
                disp.invoke(
                    ctx,
                    call_id.to_string(),
                    name.to_string(),
                    raw_arguments_json.to_string(),
                )
                .await
            }
        }
        .map_err(to_host_callable_error)?;
        self.verify_post_await(cancel)
            .map_err(HostCallableError::Trap)?;
        Ok(HostCallableOutcome {
            call_id: outcome.call_id,
            content: outcome.content,
            is_error: outcome.is_error,
        })
    }

    async fn llm_generate(
        &self,
        request: HostLlmRequest,
        cancel: &dyn CancelProbe,
    ) -> Result<HostLlmResponse, HostLlmError> {
        let ctx = self
            .check_llm_gate(AGENT_LLM_GENERATE_FN, cancel)
            .map_err(HostLlmError::Trap)?;
        let Some(gateway) = self.llm_gateway.as_ref() else {
            return Err(HostLlmError::ProviderError("provider error".into()));
        };
        let outcome = cap_llm::generate_host_llm(gateway, self.turn_cost.as_deref(), &ctx, request)
            .await
            .map_err(|e| HostLlmError::Trap(HostTrap::Fault(e.to_string())))?;
        self.verify_post_await(cancel).map_err(HostLlmError::Trap)?;
        outcome
    }
}

/// Production `Environment::Native` [`MessageHandler`] (`CONTRACT-261`),
/// driving [`NativeAgentBehavior`] (`crates/agent-behavior-native`) inside the
/// engine-agnostic CONTRACT-216 [`TurnExecutionContext`] with `catch_unwind`
/// containment, optional turn timeout, and [`TurnCancelPort`] preemption.
pub struct NativeMessageHandler {
    behavior: Arc<dyn NativeAgentBehavior>,
    grant_check: Arc<dyn GrantCheck>,
    breaker: Arc<dyn CircuitBreakerBus>,
    caps: Vec<CapRequest>,
    agent_id: String,
    trace_id: String,
    turn_ctx: TurnExecutionContext<NativeEngineSlot>,
    run_session: Option<RunSession>,
    init_config: StdMutex<Option<ComponentConfig>>,
    fresh_instance_due: AtomicBool,
    log: LogHandle,
    llm_gateway: Option<Arc<LlmGateway>>,
    turn_cost: Option<Arc<dyn TurnCostAttributionReadPort>>,
    callable_dispatcher: Option<Arc<crate::callables::CallableDispatcher>>,
    turn_cancel: Option<Arc<dyn TurnCancelPort>>,
    turn_timeout: Option<Duration>,
}

impl NativeMessageHandler {
    pub fn new(
        grant_check: Arc<dyn GrantCheck>,
        breaker: Arc<dyn CircuitBreakerBus>,
        caps: Vec<CapRequest>,
        agent_id: String,
        trace_id: String,
    ) -> Self {
        Self::with_behavior(
            Arc::new(NativeBehaviorEngine::new()),
            grant_check,
            breaker,
            caps,
            agent_id,
            trace_id,
        )
    }

    pub fn with_behavior(
        behavior: Arc<dyn NativeAgentBehavior>,
        grant_check: Arc<dyn GrantCheck>,
        breaker: Arc<dyn CircuitBreakerBus>,
        caps: Vec<CapRequest>,
        agent_id: String,
        trace_id: String,
    ) -> Self {
        Self {
            behavior,
            grant_check,
            breaker,
            caps,
            agent_id,
            trace_id,
            turn_ctx: TurnExecutionContext::new(),
            run_session: None,
            init_config: StdMutex::new(None),
            fresh_instance_due: AtomicBool::new(false),
            log: LogHandle::null(),
            llm_gateway: None,
            turn_cost: None,
            callable_dispatcher: None,
            turn_cancel: None,
            turn_timeout: None,
        }
    }

    pub fn with_run_session(mut self, run_session: RunSession) -> Self {
        self.run_session = Some(run_session);
        self
    }

    pub fn with_log(mut self, log: LogHandle) -> Self {
        self.log = log;
        self
    }

    pub fn with_llm_gateway(mut self, gateway: Arc<LlmGateway>) -> Self {
        self.llm_gateway = Some(gateway);
        self
    }

    pub fn with_turn_cost(mut self, turn_cost: Arc<dyn TurnCostAttributionReadPort>) -> Self {
        self.turn_cost = Some(turn_cost);
        self
    }

    pub fn with_callable_dispatcher(
        mut self,
        dispatcher: Arc<crate::callables::CallableDispatcher>,
    ) -> Self {
        self.callable_dispatcher = Some(dispatcher);
        self
    }

    pub fn with_turn_cancel_port(mut self, port: Arc<dyn TurnCancelPort>) -> Self {
        self.turn_cancel = Some(port);
        self
    }

    pub fn with_turn_timeout(mut self, timeout: Duration) -> Self {
        self.turn_timeout = Some(timeout);
        self
    }

    fn has_llm_cap(&self) -> bool {
        self.caps.iter().any(|c| c.capability.as_str() == "llm")
    }

    fn drop_transcript(&self, turn_id: &str) {
        if let Some(gw) = &self.llm_gateway {
            gw.end_turn(&self.agent_id, turn_id);
        }
    }
}

#[async_trait]
impl MessageHandler for NativeMessageHandler {
    async fn init(&self, config: ComponentConfig) -> Result<Vec<u8>, HookError> {
        *self
            .init_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(config.clone());
        let mut ctx = NativeCallMetadata::new(self.agent_id.clone(), self.trace_id.clone());
        if let Some(rs) = &self.run_session {
            match rs.cell.get() {
                Some(rid) => ctx.run_id = Some(rid.as_ref().to_string()),
                None => {
                    return Err(HookError::Failure(
                        "session run not established (run_session set but cell empty)".into(),
                    ))
                }
            }
        }
        let init_outcome = AssertUnwindSafe(
            self.behavior
                .init(&config.id, config.config_data.as_deref()),
        )
        .catch_unwind()
        .await;
        let state = match init_outcome {
            Ok(Ok(s)) => s,
            Ok(Err(NativeBehaviorError::GuestError(e))) => {
                return Err(HookError::Failure(format!("init returned err: {e}")))
            }
            Ok(Err(NativeBehaviorError::Trap(trap))) => {
                return Err(HookError::Failure(format!("call_init trap: {trap}")))
            }
            Err(_) => {
                return Err(HookError::Failure(
                    "call_init trap: native behavior init panicked".into(),
                ))
            }
        };
        self.turn_ctx.install_initialized(NativeEngineSlot {
            ctx,
            lease: TurnCapabilityLease::new_alive(),
        })?;
        Ok(state)
    }

    async fn handle_message(
        &self,
        msg: &Message,
        state: Vec<u8>,
    ) -> Result<ActionResult, HookError> {
        let mut owned: InFlightTurnGuard<'_, NativeEngineSlot> = self.turn_ctx.checkout()?;
        if let Some(gw) = &self.llm_gateway {
            gw.begin_invocation(&self.agent_id);
        }
        let trusted_turn_id = self.turn_ctx.active_turn_id()?;
        let mut invocation_scope = trusted_turn_id
            .is_none()
            .then(|| InvocationTranscriptScope::mint(&self.agent_id, self.llm_gateway.as_ref()));
        {
            let slot = owned.get_mut();
            if let Some(tid) = msg.context.as_ref().and_then(|c| c.trace_id.clone()) {
                slot.ctx.trace_id = tid;
            }
            if let Some(turn_id) = trusted_turn_id.as_ref() {
                if slot.ctx.turn_id.is_some() {
                    self.turn_ctx.mark_poisoned();
                    return Err(HookError::Failure("trusted turn Store not clear".into()));
                }
                slot.ctx.stamp_trusted_turn(turn_id.clone());
            } else if let Some(scope) = invocation_scope.as_ref() {
                slot.ctx.stamp_transcript_scope(scope.id.clone());
            }
        }
        if self
            .turn_cancel
            .as_ref()
            .is_some_and(|p| p.is_turn_cancelled(&self.agent_id, trusted_turn_id.as_deref()))
        {
            drop(invocation_scope.take());
            drop(owned);
            return Err(HookError::Cancelled);
        }

        let host_caps = NativeHostCapabilities {
            base_ctx: owned.get_ref().ctx.clone(),
            lease: owned.get_ref().lease.clone(),
            has_llm_cap: self.has_llm_cap(),
            grant_check: Arc::clone(&self.grant_check),
            breaker: Arc::clone(&self.breaker),
            llm_gateway: self.llm_gateway.clone(),
            turn_cost: self.turn_cost.clone(),
            callable_dispatcher: self.callable_dispatcher.clone(),
        };
        let lease_for_probe = owned.get_ref().lease.clone();
        let cancel_probe = TurnCancelProbe {
            port: self.turn_cancel.as_ref(),
            agent_id: &self.agent_id,
            turn_id: trusted_turn_id.as_deref(),
            lease: &lease_for_probe,
        };
        let cancel_rx = self
            .turn_cancel
            .as_ref()
            .and_then(|p| p.subscribe_turn_cancel(&self.agent_id, trusted_turn_id.as_deref()));

        enum NativeTurnExit {
            Completed(Result<ActionResult, NativeBehaviorError>),
            Panicked,
            TimedOut,
        }

        let run_fut = async {
            match AssertUnwindSafe(self.behavior.handle_message(
                &host_caps,
                &cancel_probe,
                msg,
                state,
            ))
            .catch_unwind()
            .await
            {
                Ok(res) => NativeTurnExit::Completed(res),
                Err(_) => NativeTurnExit::Panicked,
            }
        };

        let timed_fut = async {
            match self.turn_timeout {
                Some(dur) => match tokio::time::timeout(dur, run_fut).await {
                    Ok(exit) => exit,
                    Err(_) => NativeTurnExit::TimedOut,
                },
                None => run_fut.await,
            }
        };

        let exit = match cancel_rx {
            Some(rx) => {
                tokio::select! {
                    biased;
                    () = wait_turn_cancelled(rx) => {
                        drop(invocation_scope.take());
                        drop(owned);
                        return Err(HookError::Cancelled);
                    }
                    res = timed_fut => res,
                }
            }
            None => timed_fut.await,
        };

        if let Some(scope) = invocation_scope.take() {
            owned.get_mut().ctx.clear_transcript_scope();
            drop(scope);
        }

        let is_cancelled_now = self
            .turn_cancel
            .as_ref()
            .is_some_and(|p| p.is_turn_cancelled(&self.agent_id, trusted_turn_id.as_deref()));

        let action_result = match exit {
            NativeTurnExit::Completed(Ok(result)) => result,
            NativeTurnExit::Completed(Err(NativeBehaviorError::Trap(HostTrap::Cancelled))) => {
                self.turn_ctx.mark_poisoned();
                drop(owned);
                return Err(HookError::Cancelled);
            }
            NativeTurnExit::Completed(Err(NativeBehaviorError::GuestError(error))) => {
                self.turn_ctx.mark_poisoned();
                drop(owned);
                if is_cancelled_now {
                    return Err(HookError::Cancelled);
                }
                return Err(HookError::Failure(format!(
                    "handle_message returned err: {error}"
                )));
            }
            NativeTurnExit::Completed(Err(NativeBehaviorError::Trap(trap))) => {
                self.turn_ctx.mark_poisoned();
                drop(owned);
                if is_cancelled_now {
                    return Err(HookError::Cancelled);
                }
                return Err(HookError::Failure(format!(
                    "call_handle_message trap: {trap}"
                )));
            }
            NativeTurnExit::Panicked => {
                self.turn_ctx.mark_poisoned();
                self.fresh_instance_due.store(true, Ordering::Release);
                drop(owned);
                if is_cancelled_now {
                    return Err(HookError::Cancelled);
                }
                return Err(HookError::Failure(
                    "call_handle_message trap: native behavior panicked".into(),
                ));
            }
            NativeTurnExit::TimedOut => {
                self.turn_ctx.mark_poisoned();
                drop(owned);
                if is_cancelled_now {
                    return Err(HookError::Cancelled);
                }
                return Err(HookError::Failure(
                    "call_handle_message trap: native behavior turn timed out".into(),
                ));
            }
        };

        if let Some(turn_id) = trusted_turn_id.as_ref() {
            let slot = owned.get_mut();
            if slot.ctx.turn_id.as_deref() != Some(turn_id.as_str()) {
                self.turn_ctx.mark_poisoned();
                return Err(HookError::Failure("trusted turn identity mismatch".into()));
            }
            slot.ctx.clear_trusted_turn();
        }
        owned.return_to(&self.turn_ctx)?;

        complete_round_if_wired(self.run_session.as_ref(), msg, &self.log).await;

        Ok(action_result)
    }

    fn trusted_store_incarnation(&self) -> Option<[u8; 16]> {
        self.turn_ctx.trusted_incarnation()
    }

    async fn stamp_trusted_turn(&self, turn_id: &str) -> Result<(), HookError> {
        self.turn_ctx.stamp_trusted_turn(turn_id)
    }

    async fn clear_trusted_turn(&self, turn_id: &str) -> Result<u64, HookError> {
        self.turn_ctx
            .clear_trusted_turn(turn_id, |tid| self.drop_transcript(tid))
    }

    async fn destroy_trusted_turn(&self, turn_id: &str) -> Result<(), HookError> {
        self.destroy_trusted_turn_now(turn_id)
    }

    fn destroy_trusted_turn_now(&self, turn_id: &str) -> Result<(), HookError> {
        self.turn_ctx
            .destroy_trusted_turn_now(turn_id, |tid| self.drop_transcript(tid))
    }

    async fn before_next_turn(&self) {
        if self.turn_ctx.is_in_flight() || self.turn_ctx.has_idle_slot() {
            return;
        }
        let poisoned = self.turn_ctx.is_poisoned();
        let from_panic = self.fresh_instance_due.load(Ordering::Acquire);
        if !poisoned && !from_panic {
            return;
        }
        self.fresh_instance_due.store(false, Ordering::Release);
        let config = self
            .init_config
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let Some(config) = config else {
            return;
        };
        if let Err(error) = self.init(config).await {
            let why = if from_panic {
                "after a contained extension panic"
            } else {
                "after the previous turn destroyed the guest Store"
            };
            self.log.err(
                log_keys::FRESH_INSTANCE_FAILED,
                format!(
                    "advance: WARN agent {}: no fresh guest instance {why}: {error}",
                    self.agent_id
                ),
            );
        }
    }
}

/// `MailboxReader` adapter over a shared `MailboxStore` — the loop's `recv` reads
/// the same per-agent `Mailbox` the dispatcher's `deliver` writes.
pub struct StoreMailboxReader {
    store: Arc<MailboxStore>,
}

impl StoreMailboxReader {
    pub fn new(store: Arc<MailboxStore>) -> Self {
        Self { store }
    }
}

#[async_trait]
impl MailboxReader for StoreMailboxReader {
    async fn recv(&self, agent_id: &str) -> Message {
        self.store
            .get_or_create(agent_id)
            .expect("mailbox for a valid agent id")
            .recv()
            .await
    }
    async fn recv_turn(&self, agent_id: &str) -> Result<MailboxTurnEnvelope, TurnMailboxError> {
        self.store
            .get_or_create(agent_id)
            .map_err(|_| TurnMailboxError::Busy)?
            .recv_turn()
            .await
    }
    fn poll(&self, agent_id: &str) -> Option<Message> {
        self.store
            .get_or_create(agent_id)
            .ok()
            .and_then(|mb| mb.poll())
    }
    fn poll_turn(&self, agent_id: &str) -> Result<Option<MailboxTurnEnvelope>, TurnMailboxError> {
        self.store
            .get_or_create(agent_id)
            .map_err(|_| TurnMailboxError::Busy)?
            .poll_turn()
    }
    fn depth(&self, _agent_id: &str) -> usize {
        0
    }
    fn freeze(&self, _agent_id: &str) {}
    fn unfreeze(&self, _agent_id: &str) {}
}

/// Minimal `ContextAssembler` — the agent loop builds an `AssemblyContext`, calls
/// `assemble`, and DISCARDS the result (no LLM-generate wiring in the loop; the
/// guest drives any LLM call itself). Returning an empty `AssemblyResult` is
/// sufficient for the walking skeleton.
pub struct MinimalContextAssembler;

#[async_trait]
impl ContextAssembler for MinimalContextAssembler {
    async fn assemble(&self, _ctx: AssemblyContext) -> Result<AssemblyResult, AssemblyError> {
        Ok(AssemblyResult {
            messages: Vec::new(),
            routing_method: "search".to_string(),
            routing_confidence: 0.0,
            is_new_task: true,
            tier_token_counts: TierTokenCounts {
                tier1a: 0,
                tier1b: 0,
                tier2: 0,
                tier3: 0,
            },
            task_id: None,
        })
    }
    fn inject_tier3_warning(&self, _agent_id: &str, _msg: &str) {}
}

/// Backbone Step 2 (2026-06-07) — the production `ContextAssembler` that makes
/// host-assembled layered context actually feed the LLM. It WRAPS the real
/// `ContextAssemblerImpl` (built by [`crate::context_wiring::build_context_assembler`])
/// and, on each `assemble`, PUBLISHES the assembled `AssemblyResult.messages` into
/// the [`LlmGateway`]'s per-agent assembled-context store (keyed by the bare cap
/// `agent_id` that also seeds `ComponentCtx.agent_id`). The guest's
/// `agent-llm/generate` later peeks them as the stable seed of every generate /
/// stream of the turn (cap-llm `AgentLlmGenerateHandler`; ADR 2026-10-24 D4).
///
/// Why publish here (a side channel) rather than thread the result through the
/// scheduler: the scheduler's `run_turn_once` is dependency-inverted and must not
/// depend on cap-llm, so it returns-and-drops the `AssemblyResult`. The wrapper —
/// living at the cli composition root, which DOES depend on cap-llm — turns that
/// dropped result into the gateway-store publish. `assemble` runs strictly before
/// the guest's generate within a turn, so the publish happens-before the read.
/// Keying on the FIXED `agent_id` (not `AssemblyContext.agent_id`, the colon
/// messaging id) makes the publish key match the generate handler's
/// `HostCallContext.agent_id` in both production and the harness.
pub struct PublishingContextAssembler {
    inner: Arc<dyn ContextAssembler>,
    gateway: Arc<LlmGateway>,
    /// Bare cap id (= `WasmMessageHandler.agent_id` = `ComponentCtx.agent_id`).
    agent_id: String,
    repetition_guard: Option<Arc<advance_run_manager::RepetitionGuard>>,
}

impl PublishingContextAssembler {
    pub fn new(
        inner: Arc<dyn ContextAssembler>,
        gateway: Arc<LlmGateway>,
        agent_id: String,
    ) -> Self {
        Self {
            inner,
            gateway,
            agent_id,
            repetition_guard: None,
        }
    }

    pub fn with_repetition_guard(
        mut self,
        repetition_guard: Option<Arc<advance_run_manager::RepetitionGuard>>,
    ) -> Self {
        self.repetition_guard = repetition_guard;
        self
    }
}

#[async_trait]
impl ContextAssembler for PublishingContextAssembler {
    async fn assemble(&self, ctx: AssemblyContext) -> Result<AssemblyResult, AssemblyError> {
        if ctx.message.kind == advance_shared_types::mailbox::MessageKind::User {
            if let Some(guard) = &self.repetition_guard {
                guard.reset_output_streak(&self.agent_id);
            }
        }
        let result = self.inner.assemble(ctx).await?;
        // Overwrite each turn (per-turn freshness). Cheap Arc<[..]> from the Vec. The task
        // the assembly settled goes with it: the turn's model calls are that task's.
        let msgs: Arc<[LlmMessage]> = Arc::from(result.messages.clone());
        self.gateway
            .publish_assembled_in_task(&self.agent_id, msgs, result.task_id.clone());
        Ok(result)
    }

    fn inject_tier3_warning(&self, agent_id: &str, msg: &str) {
        self.inner.inject_tier3_warning(agent_id, msg);
    }
}

/// Minimal `RunBootstrap` — returns a synthetic run id. Retained as the
/// `build_agent_loop` default for the harness/test path (where `run_session`
/// is `None`, so the synthetic id is never set on a `ComponentCtx`).
pub struct MinimalRunBootstrap;

#[async_trait]
impl RunBootstrap for MinimalRunBootstrap {
    async fn ensure_run(&self, controller_agent: &str) -> Result<String, BootstrapError> {
        Ok(format!("run-{controller_agent}"))
    }
}

/// Phase-3 kickoff (2026-06-06): the production `RunBootstrap`. Mints the ONE
/// session run via `RunManager::ensure_run` at serve start and publishes its
/// `RunId` into the shared [`SessionRunCell`] the [`WasmMessageHandler`] reads in
/// `init`. The driver's `bootstrap_and_init` discards the returned String (it
/// only checks `Err`), so the cell is the real hand-off. Keyed on the **bare cap
/// id** (`session_agent`, matching `WasmMessageHandler.agent_id` + cap-fs/cap-grant
/// controller resolution), NOT the colon messaging id the driver passes.
pub struct RunManagerBootstrap {
    pub run_manager: Arc<RunManager>,
    pub run_config: RunConfig,
    pub session_agent: String,
    pub cell: SessionRunCell,
}

#[async_trait]
impl RunBootstrap for RunManagerBootstrap {
    async fn ensure_run(&self, _controller_agent: &str) -> Result<String, BootstrapError> {
        // Ignore the driver's `controller_agent` (the colon messaging id); use the
        // bare cap id so the run's controller resolves consistently with the
        // producer (`WasmMessageHandler.agent_id`).
        let rid = self
            .run_manager
            .ensure_run(
                &self.session_agent,
                &self.session_agent,
                self.run_config.clone(),
            )
            .map_err(|e| BootstrapError::EnsureRun(format!("{e:?}")))?;
        // Publish into the shared cell for the handler's `init` to read. `set`
        // errors only if already set (idempotent across a re-bootstrap) — ignore.
        let _ = self.cell.set(rid.clone());
        Ok(rid.to_string())
    }
}

/// Assemble all six `AgentLoopDriverImpl` dependencies. `mailbox_reader` reads the
/// shared `store` the dispatcher writes; `message_handler` is the production WASM
/// bridge. The action-validator is the real `cap_http::DefaultActionValidator`,
/// gated through the real [`EventBusRejectionSink`] (emits `security.action_rejected`
/// via `event_bus` on rejection — completing the production path of MODULE-006-AC-11).
///
/// `outbound` is the optional post-dispatch delivery seam (MODULE-006 §2.7):
/// `Some(sink)` (the daemon wires [`crate::reply::ReplyRouterSink`]) routes each
/// validated action batch — including an empty one — to the sink so the guest's
/// reply becomes observable; `None` (the system-acceptance harness + the
/// fs-only full-turn test) keeps the dispatcher gate-only, preserving prior
/// behavior.
/// BYTE-IDENTICAL 4-arg form — the action-validator uses the compile-time
/// default thresholds (`DefaultActionValidator::new()`). Kept so the ~16 existing
/// test/system-acceptance callers compile unchanged. Production
/// (`commands/start.rs`) calls [`build_agent_loop_with_action_limit`] to apply the
/// `security.action_validator.max_message_size` config snapshot (MODULE-012 AC-17).
pub fn build_agent_loop(
    store: Arc<MailboxStore>,
    message_handler: Arc<dyn MessageHandler>,
    event_bus: Arc<dyn EventBusEmit>,
    outbound: Option<Arc<dyn OutboundActionSink>>,
) -> AgentLoopDriverImpl {
    build_agent_loop_inner(
        store,
        message_handler,
        event_bus,
        outbound,
        Arc::new(DefaultActionValidator::new()),
    )
}

/// Wave-16 Lane-4 (MODULE-012 AC-17): like [`build_agent_loop`] but builds the
/// `ActionValidator` from `security.action_validator.max_message_size` (read once
/// at construction — a **snapshot**, NOT a live source, to preserve the
/// CONTRACT-113 determinism invariant: same `(agent_id, actions)` → same result,
/// no clock/RNG/I/O). The duplicate-payload threshold keeps its default
/// (`DEFAULT_MAX_DUPLICATE_PAYLOADS`; not an AC-17 config key).
pub fn build_agent_loop_with_action_limit(
    store: Arc<MailboxStore>,
    message_handler: Arc<dyn MessageHandler>,
    event_bus: Arc<dyn EventBusEmit>,
    outbound: Option<Arc<dyn OutboundActionSink>>,
    max_message_size: usize,
) -> AgentLoopDriverImpl {
    build_agent_loop_inner(
        store,
        message_handler,
        event_bus,
        outbound,
        Arc::new(DefaultActionValidator::with_thresholds(
            max_message_size,
            DEFAULT_MAX_DUPLICATE_PAYLOADS,
        )),
    )
}

/// Assemble the loop around an already-published action dispatcher. Atomic
/// C215/C216 composition uses this entry point so no dormant legacy dispatcher
/// is constructed and then overwritten after joint activation.
pub fn build_agent_loop_with_prebuilt_dispatcher(
    store: Arc<MailboxStore>,
    message_handler: Arc<dyn MessageHandler>,
    action_dispatcher: Arc<dyn AgentActionDispatcher>,
) -> AgentLoopDriverImpl {
    build_agent_loop_from_dispatcher(store, message_handler, action_dispatcher)
}

fn build_agent_loop_inner(
    store: Arc<MailboxStore>,
    message_handler: Arc<dyn MessageHandler>,
    event_bus: Arc<dyn EventBusEmit>,
    outbound: Option<Arc<dyn OutboundActionSink>>,
    action_validator: Arc<DefaultActionValidator>,
) -> AgentLoopDriverImpl {
    // Validator-first gate (CONTRACT-113) + production rejection emit (CONTRACT-180)
    // + the optional outbound delivery seam.
    let mut dispatcher = AgentActionDispatcherImpl::new(
        action_validator,
        Arc::new(EventBusRejectionSink::new(event_bus)),
    );
    if let Some(outbound) = outbound {
        dispatcher = dispatcher.with_outbound(outbound);
    }
    let action_dispatcher: Arc<dyn AgentActionDispatcher> = Arc::new(dispatcher);
    build_agent_loop_from_dispatcher(store, message_handler, action_dispatcher)
}

fn build_agent_loop_from_dispatcher(
    store: Arc<MailboxStore>,
    message_handler: Arc<dyn MessageHandler>,
    action_dispatcher: Arc<dyn AgentActionDispatcher>,
) -> AgentLoopDriverImpl {
    let mailbox_reader: Arc<dyn MailboxReader> = Arc::new(StoreMailboxReader::new(store));
    let context_assembler: Arc<dyn ContextAssembler> = Arc::new(MinimalContextAssembler);
    let post_processor: Arc<dyn PostProcessorHook> = Arc::new(PostProcessor::new());
    let run_bootstrap: Arc<dyn RunBootstrap> = Arc::new(MinimalRunBootstrap);
    AgentLoopDriverImpl::new(
        mailbox_reader,
        context_assembler,
        post_processor,
        action_dispatcher,
        run_bootstrap,
        message_handler,
    )
}

#[cfg(test)]
mod invocation_transcript_scope_tests {
    //! ADR 2026-10-24 D4 — the host-owned transcript scope of every guest invocation, over the
    //! real hello-llm guest, the real `CapabilityInjector` and the real cap-llm `generate`
    //! handler and gateway (only the upstream is scripted). An invocation without a trusted
    //! turn runs under a scope the host mints for that call only: it reaches the transcript
    //! paths and never `turn_id`, and every exit of the guest call drops it.

    use std::collections::HashSet;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::time::{Duration, SystemTime};

    use advance_runtime::circuit_breaker::DefaultCircuitBreakerBus;
    use advance_runtime::config::{RuntimeConfig, WasmConfig};
    use advance_runtime::host_registry::{
        HostCallContext, HostCallError, HostFunctionHandler, HostFunctionSpec, HostRegistry,
        InMemoryHostRegistry,
    };
    use advance_shared_types::capability::{CapParams, CapabilityId, GrantDecision};
    use advance_shared_types::mailbox::MessageKind;
    use advance_shared_types::security_validator::{
        HttpCapability, HttpError, HttpRequest, HttpResponse, HttpSecurityChain,
    };
    use advance_shared_types::traits::GrantCheck;
    use advance_shared_types::turn_attribution::{
        CostAttributionLookup, TurnCostAttributionReadPort,
    };
    use cap_llm::TranscriptMode;
    use wasmtime::component::types::ComponentFunc;
    use wasmtime::component::Val;
    use wit_component::ComponentEncoder;

    use super::*;

    const AGENT: &str = "agent:scoped";
    const PROMPT: &str = "what is in the notes";
    const REPLY: &str = "the notes list three things";

    struct AllowAll;

    impl GrantCheck for AllowAll {
        fn check(&self, _: &str, _: &str, _: &str, _: &CapParams) -> GrantDecision {
            GrantDecision::Allow
        }
    }

    /// The scripted upstream: a chat completion answering [`REPLY`], or a 401 while `fail`.
    #[derive(Default)]
    struct Upstream {
        fail: AtomicBool,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl HttpSecurityChain for Upstream {
        async fn execute(
            &self,
            _: &str,
            _: HttpRequest,
            _: &HttpCapability,
        ) -> Result<HttpResponse, HttpError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Ok(HttpResponse {
                    status: 401,
                    headers: Vec::new(),
                    body: b"{}".to_vec(),
                });
            }
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: serde_json::to_vec(&serde_json::json!({
                    "choices": [{"message": {"content": REPLY}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 2},
                    "model": "scoped-model",
                }))
                .expect("answer serializes"),
            })
        }
    }

    /// Every turn id cost attribution is asked about.
    #[derive(Default)]
    struct RecordingTurnCost(Mutex<Vec<String>>);

    impl TurnCostAttributionReadPort for RecordingTurnCost {
        fn cost_attribution(&self, turn_id: &str, _: &str) -> CostAttributionLookup {
            self.0.lock().unwrap().push(turn_id.to_string());
            CostAttributionLookup::Untracked
        }
    }

    /// How the scripted `generate` leaves the guest call.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Exit {
        /// The real handler answers; the guest returns its action.
        Return,
        /// The real handler answers a model error; the guest returns an error.
        GuestError,
        /// The host function fails: the guest call traps.
        Trap,
        /// The host function fails as a contained extension panic does.
        ContainedPanic,
        /// The host function never answers; the caller gives up on the call.
        Cancelled,
    }

    /// What one `generate` call saw.
    #[derive(Clone, Debug)]
    struct Seen {
        turn_id: Option<String>,
        scope: Option<String>,
        /// Transcript messages under the scope when the call left.
        recorded: usize,
    }

    /// Transcript messages recorded for `scope` (seed and prompt excluded).
    fn transcript_len(gateway: &LlmGateway, scope: &str) -> usize {
        let with = gateway.build_guest_messages(AGENT, Some(scope), "", TranscriptMode::Continue);
        let without = gateway.build_guest_messages(AGENT, None, "", TranscriptMode::Continue);
        with.len() - without.len()
    }

    /// Wraps the real `generate` handler. Each call records what it saw; every exit but
    /// [`Exit::Return`] first records one transcript entry under the scope, so the exit has
    /// something to drop.
    struct ScriptedGenerate {
        inner: Arc<dyn HostFunctionHandler>,
        gateway: Arc<LlmGateway>,
        exit: Mutex<Exit>,
        seen: Arc<Mutex<Vec<Seen>>>,
    }

    impl ScriptedGenerate {
        fn run(
            &self,
            ctx: HostCallContext,
            inner: Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>>,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>>
        {
            let exit = *self.exit.lock().unwrap();
            let gateway = Arc::clone(&self.gateway);
            let seen = Arc::clone(&self.seen);
            Box::pin(async move {
                let scope = ctx.transcript_scope.clone();
                let note = |recorded| Seen {
                    turn_id: ctx.turn_id.clone(),
                    scope: scope.clone(),
                    recorded,
                };
                if exit != Exit::Return {
                    if let Some(scope) = scope.as_deref() {
                        gateway.record_tool_result(AGENT, scope, "call-1", "notes", "three things");
                    }
                }
                let recorded = scope.as_deref().map_or(0, |s| transcript_len(&gateway, s));
                match exit {
                    Exit::Return | Exit::GuestError => {
                        let out = inner.await;
                        let recorded = scope.as_deref().map_or(0, |s| transcript_len(&gateway, s));
                        seen.lock().unwrap().push(note(recorded));
                        out
                    }
                    Exit::Trap => {
                        seen.lock().unwrap().push(note(recorded));
                        Err(HostCallError::HandlerError("scripted trap".into()))
                    }
                    Exit::ContainedPanic => {
                        seen.lock().unwrap().push(note(recorded));
                        crate::extension::guest_call::mark_trapped_by_contained_panic();
                        Err(HostCallError::HandlerError(
                            "scripted contained panic".into(),
                        ))
                    }
                    Exit::Cancelled => {
                        seen.lock().unwrap().push(note(recorded));
                        std::future::pending().await
                    }
                }
            })
        }
    }

    impl HostFunctionHandler for ScriptedGenerate {
        fn call(
            &self,
            ctx: HostCallContext,
            params: Vec<Val>,
            results_len: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>>
        {
            let inner = self.inner.call(ctx.clone(), params, results_len);
            self.run(ctx, inner)
        }

        fn call_typed(
            &self,
            func: &ComponentFunc,
            ctx: HostCallContext,
            params: Vec<Val>,
            results_len: usize,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>>
        {
            let inner = self
                .inner
                .call_typed(func, ctx.clone(), params, results_len);
            self.run(ctx, inner)
        }
    }

    struct Rig {
        handler: WasmMessageHandler,
        gateway: Arc<LlmGateway>,
        upstream: Arc<Upstream>,
        generate: Arc<ScriptedGenerate>,
        seen: Arc<Mutex<Vec<Seen>>>,
        turn_cost: Arc<RecordingTurnCost>,
    }

    impl Rig {
        async fn new() -> Self {
            let config: RuntimeConfig = serde_yml::from_str(
                "wasm:\n  max_memory_pages: 1024\n  epoch_interruption_ms: 100\n  fuel_enabled: false\n\
                 llm-providers:\n  - id: scoped\n    endpoint: https://api.example.test\n    \
                 api-key-secret: scoped-api-key\n    model-aliases:\n      default: scoped-model\n    \
                 cost-per-mtoken-in: 1.0\n    cost-per-mtoken-out: 2.0\n    rate-limit:\n      \
                 requests-per-minute: 1000\n      tokens-per-minute: 400000\n\
                 cron:\n  max_jitter_ratio: 0.1\ngit:\n  gc_interval_hours: 24\n  max_tracked_file_mb: 10\n\
                 secrets:\n  master-key-source: env-var\n  env-var-name: SCOPED_TEST_MASTER_KEY\n\
                 post-processor:\n  llm-model: scoped-model\n  llm-failure-cooldown-seconds: 600\n",
            )
            .expect("runtime config parses");
            let upstream = Arc::new(Upstream::default());
            let gateway = Arc::new(LlmGateway::new(
                Arc::new(cap_llm::StaticConfig(Arc::new(config))),
                Arc::clone(&upstream) as Arc<dyn HttpSecurityChain>,
                Arc::new(cap_llm::PreflightAllowBudget),
                Arc::new(cap_llm::DiscardEventBus),
                Arc::new(cap_llm::NoopRepetition),
                AGENT.to_string(),
            ));
            let turn_cost = Arc::new(RecordingTurnCost::default());
            // The production registration of `agent-llm`, with `generate` wrapped.
            let real = InMemoryHostRegistry::new();
            let _reaper = cap_llm::register_agent_llm_with_turn_cost(
                &real,
                Arc::clone(&gateway),
                Some(Arc::clone(&turn_cost) as Arc<dyn TurnCostAttributionReadPort>),
            );
            let registry: Arc<dyn HostRegistry> = Arc::new(InMemoryHostRegistry::new());
            let seen = Arc::new(Mutex::new(Vec::new()));
            let mut generate = None;
            for spec in real.lookup("llm") {
                if spec.name == "generate" {
                    let wrapped = Arc::new(ScriptedGenerate {
                        inner: Arc::clone(&spec.handler),
                        gateway: Arc::clone(&gateway),
                        exit: Mutex::new(Exit::Return),
                        seen: Arc::clone(&seen),
                    });
                    generate = Some(Arc::clone(&wrapped));
                    registry.register(HostFunctionSpec {
                        handler: wrapped,
                        ..spec
                    });
                } else {
                    registry.register(spec);
                }
            }
            let generate = generate.expect("agent-llm registers generate");
            let injector = Arc::new(CapabilityInjector::new(
                registry,
                Arc::new(AllowAll),
                Arc::new(DefaultCircuitBreakerBus::new()),
            ));
            let component = ComponentEncoder::default()
                .validate(true)
                .module(crate::test_support::fixture::hello_llm_core())
                .expect("encoder accepts the hello-llm core")
                .encode()
                .expect("encode to a component");
            let runtime = Arc::new(
                ComponentRuntime::new(&WasmConfig {
                    max_memory_pages: 256,
                    epoch_interruption_ms: 100,
                    fuel_enabled: false,
                })
                .expect("runtime"),
            );
            let loaded = runtime.load_component(&component).expect("component loads");
            let handler = WasmMessageHandler::new(
                runtime,
                loaded,
                injector,
                vec![CapRequest {
                    capability: CapabilityId::from("llm"),
                }],
                AGENT.to_string(),
                "trace-scoped".to_string(),
            )
            .with_llm_gateway(Arc::clone(&gateway));
            handler.init(component_config()).await.expect("init");
            Self {
                handler,
                gateway,
                upstream,
                generate,
                seen,
                turn_cost,
            }
        }

        fn exit_by(&self, exit: Exit) {
            *self.generate.exit.lock().unwrap() = exit;
            self.upstream
                .fail
                .store(exit == Exit::GuestError, Ordering::SeqCst);
        }

        fn last_seen(&self) -> Seen {
            self.seen
                .lock()
                .unwrap()
                .last()
                .cloned()
                .expect("generate was called")
        }

        /// The scope stamped on the idle Store, if any.
        fn idle_store_scope(&self) -> (Option<String>, Option<String>) {
            self.handler.turn_ctx.with_idle_slot(|slot| {
                let ctx = slot.expect("idle Store").1.data();
                (
                    ctx.turn_id.clone(),
                    ctx.transcript_scope().map(str::to_string),
                )
            })
        }

        /// A seed for the turn, as the context assembler publishes one.
        fn publish_seed(&self) {
            self.gateway.publish_assembled(
                AGENT,
                Arc::from(vec![LlmMessage {
                    role: "system".into(),
                    content: "persona".into(),
                }]),
            );
        }
    }

    fn component_config() -> ComponentConfig {
        ComponentConfig {
            id: AGENT.to_string(),
            config_data: None,
            trigger_context: None,
        }
    }

    fn message(id: &str) -> Message {
        Message {
            id: id.to_string(),
            kind: MessageKind::User,
            from: "user:test".to_string(),
            to: AGENT.to_string(),
            payload: PROMPT.as_bytes().to_vec(),
            context: None,
            timestamp: SystemTime::now(),
            origin: None,
        }
    }

    /// Every exit of an unprotected invocation — a normal return, a guest error, a trap, a
    /// contained panic and a cancelled call — ran under a scope minted for that call alone,
    /// never on `turn_id`, and left neither its transcript nor the seed behind; the Store that
    /// is reused carries no scope; cost attribution was never asked about a minted id.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_exit_of_an_unprotected_invocation_drops_its_minted_scope() {
        let rig = Rig::new().await;
        let mut scopes = HashSet::new();
        let exits = [
            Exit::Return,
            Exit::Return,
            Exit::GuestError,
            Exit::Trap,
            Exit::ContainedPanic,
            Exit::Cancelled,
        ];
        for (n, exit) in exits.into_iter().enumerate() {
            rig.exit_by(exit);
            rig.publish_seed();
            let msg = message(&format!("m{n}"));
            let outcome = tokio::time::timeout(
                Duration::from_secs(2),
                rig.handler.handle_message(&msg, Vec::new()),
            )
            .await;
            match exit {
                Exit::Return => {
                    let result = outcome.expect("answers").expect("the turn returns");
                    assert_eq!(result.actions.len(), 1, "{exit:?}");
                    assert_eq!(result.actions[0].payload, REPLY.as_bytes(), "{exit:?}");
                    assert_eq!(rig.idle_store_scope(), (None, None), "{exit:?}");
                }
                Exit::GuestError | Exit::Trap | Exit::ContainedPanic => {
                    let error = outcome.expect("answers").expect_err("the turn fails");
                    assert!(
                        matches!(error, HookError::Failure(_)),
                        "{exit:?}: {error:?}"
                    );
                }
                Exit::Cancelled => assert!(outcome.is_err(), "the call never answers"),
            }
            let seen = rig.last_seen();
            assert_eq!(
                seen.turn_id, None,
                "{exit:?}: the minted id never reaches turn_id"
            );
            let scope = seen.scope.expect("every invocation has a scope");
            assert!(scope.starts_with("invocation-"), "{exit:?}: {scope}");
            assert!(
                scopes.insert(scope.clone()),
                "{exit:?}: a fresh scope per invocation"
            );
            let expected = if exit == Exit::Return {
                2 // the prompt and the reply
            } else {
                1 // the scripted entry
            };
            assert_eq!(
                seen.recorded, expected,
                "{exit:?}: recorded under the scope"
            );
            assert_eq!(
                transcript_len(&rig.gateway, &scope),
                0,
                "{exit:?}: the minted transcript is dropped when the call leaves"
            );
            assert!(
                rig.gateway.assembled_for(AGENT).is_none(),
                "{exit:?}: the seed goes with it"
            );
            match exit {
                // A failed call destroyed the Store: start the fresh instance the next turn
                // gets.
                Exit::GuestError | Exit::Trap | Exit::ContainedPanic => {
                    rig.handler.before_next_turn().await;
                }
                // A cancelled call dropped its Store with the future.
                Exit::Cancelled => assert!(!rig.handler.turn_ctx.has_idle_slot()),
                Exit::Return => {}
            }
        }
        assert_eq!(scopes.len(), exits.len());
        assert!(
            rig.turn_cost.0.lock().unwrap().is_empty(),
            "cost attribution reads turn_id only, and no unprotected call has one"
        );
        assert_eq!(rig.upstream.calls.load(Ordering::SeqCst), 3);
    }

    /// A trusted turn is its own transcript scope, exactly as before: the call sees the turn
    /// id on both fields, no scope is minted, the transcript outlives the invocation until the
    /// trusted turn is cleared, and cost attribution is asked about the turn id.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_protected_turn_keeps_its_trusted_turn_as_the_transcript_scope() {
        let rig = Rig::new().await;
        rig.exit_by(Exit::Return);
        rig.handler
            .stamp_trusted_turn("turn-7")
            .await
            .expect("stamp");
        let result = rig
            .handler
            .handle_message(&message("m1"), Vec::new())
            .await
            .expect("the turn returns");
        assert_eq!(result.actions[0].payload, REPLY.as_bytes());
        let seen = rig.last_seen();
        assert_eq!(seen.turn_id.as_deref(), Some("turn-7"));
        assert_eq!(seen.scope.as_deref(), Some("turn-7"));
        assert_eq!(seen.recorded, 2);
        assert_eq!(
            transcript_len(&rig.gateway, "turn-7"),
            2,
            "the trusted turn's transcript lives until the turn is cleared"
        );
        assert_eq!(rig.idle_store_scope(), (None, None));
        rig.handler
            .clear_trusted_turn("turn-7")
            .await
            .expect("clear");
        assert_eq!(transcript_len(&rig.gateway, "turn-7"), 0);
        assert_eq!(rig.turn_cost.0.lock().unwrap().as_slice(), ["turn-7"]);
    }
}

//! CONTRACT-261 — Dual-Layer Isomorphism `HostCapabilities` boundary.
//!
//! Defines the engine-agnostic capability surface shared 1:1 between
//! `Environment::Native` (`crates/agent-behavior-native`) and `Environment::Wasm`
//! (`WasmMessageHandler` over the narrowed 5-function WIT surface:
//! `agent-llm::{generate, stream, poll-stream}` +
//! `agent-callables::{list-callables, invoke-callable}`).
//!
//! Native behaviors hold no ambient OS authority (`std::fs`, `std::net`,
//! `std::process`, `tokio::fs`, `wasmtime` are forbidden in
//! `agent-behavior-native`); every model call and capability invocation crosses
//! [`HostCapabilities`] as typed Rust / `serde_json::Value` without any
//! `wasmtime::component::Val` round-trip.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Engine-agnostic cooperative cancellation probe threaded into native behavior
/// turns, LLM calls, and direct-JSON callable dispatch.
pub trait CancelProbe: Send + Sync {
    /// Non-blocking check returning `true` once the enclosing turn or execution
    /// has been cancelled (e.g. via `POST /client/agents/{id}:stop`).
    fn is_cancelled(&self) -> bool;
}

/// Default uncancelled probe for unit tests.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopCancelProbe;

impl CancelProbe for NoopCancelProbe {
    fn is_cancelled(&self) -> bool {
        false
    }
}

/// Host-level boundary trap that aborts the turn immediately (isomorphic to a
/// Wasmtime host trap from `run_capability_gates`, epoch cancellation, or C216
/// context destruction). Never caught as an in-band tool result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "kebab-case")]
pub enum HostTrap {
    /// Turn was cancelled mid-flight (`CONTRACT-259`).
    Cancelled,
    /// Enclosing `TurnExecutionContext` lease was severed after timeout/abort (`CONTRACT-216`).
    ContextDestroyed,
    /// L0 declaration or L1 grant gate denied the host interface itself (e.g. `llm`).
    CapabilityDenied(String),
    /// Capability circuit breaker is open.
    CircuitBreakerOpen(String),
    /// Non-recoverable host attribution or boundary fault.
    Fault(String),
}

impl std::fmt::Display for HostTrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("turn cancelled"),
            Self::ContextDestroyed => f.write_str("turn execution context destroyed"),
            Self::CapabilityDenied(msg) => write!(f, "capability-denied: {msg}"),
            Self::CircuitBreakerOpen(msg) => write!(f, "circuit-breaker: {msg}"),
            Self::Fault(msg) => write!(f, "host-fault: {msg}"),
        }
    }
}

impl std::error::Error for HostTrap {}

/// Layer-3 callable catalog entry visible identically to `Native` and `Wasm` behaviors.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IsomorphicCallableEntry {
    pub name: String,
    pub description: String,
    pub parameters: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotent: Option<bool>,
}

/// Successful Layer-3 callable execution outcome (isomorphic to WIT `callable-result`).
/// `is_error == true` denotes an in-band execution-object error reported back to the model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCallableOutcome {
    pub call_id: String,
    pub content: String,
    pub is_error: bool,
}

/// Layer-3 callable dispatch error (isomorphic to WIT `callable-error`, plus
/// out-of-band [`HostTrap`] propagation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostCallableError {
    NotFound(String),
    PermissionDenied(String),
    InvalidArguments(String),
    RepetitionTerminated(String),
    BudgetExceeded(String),
    Internal(String),
    Trap(HostTrap),
}

impl HostCallableError {
    pub fn wit_case(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "not-found",
            Self::PermissionDenied(_) => "permission-denied",
            Self::InvalidArguments(_) => "invalid-arguments",
            Self::RepetitionTerminated(_) => "repetition-terminated",
            Self::BudgetExceeded(_) => "budget-exceeded",
            Self::Internal(_) => "internal",
            Self::Trap(_) => "trap",
        }
    }

    pub fn payload(&self) -> String {
        match self {
            Self::NotFound(s)
            | Self::PermissionDenied(s)
            | Self::InvalidArguments(s)
            | Self::RepetitionTerminated(s)
            | Self::BudgetExceeded(s)
            | Self::Internal(s) => s.clone(),
            Self::Trap(t) => t.to_string(),
        }
    }
}

impl std::fmt::Display for HostCallableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Trap(t) => write!(f, "{t}"),
            other => write!(f, "{}: {}", other.wit_case(), other.payload()),
        }
    }
}

impl std::error::Error for HostCallableError {}

/// Callable projection selector on an LLM request (isomorphic to WIT `callable-selection`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "names", rename_all = "kebab-case")]
pub enum HostCallableSelection {
    All,
    Only(Vec<String>),
}

/// Host-owned turn transcript mode (isomorphic to WIT `transcript-mode`, ADR 2026-10-24 D4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostTranscriptMode {
    Fresh,
    #[default]
    Continue,
}

/// Per-call LLM generation parameters (isomorphic to WIT `llm-params`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HostLlmParams {
    pub model: Option<String>,
    pub temperature: Option<f64>,
    pub max_tokens: Option<u32>,
    pub stop_sequences: Option<Vec<String>>,
    pub callables: Option<HostCallableSelection>,
    pub transcript: Option<HostTranscriptMode>,
}

/// LLM generation request (isomorphic to WIT `llm-request`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HostLlmRequest {
    pub task_id: Option<String>,
    pub prompt: String,
    pub params: Option<HostLlmParams>,
    pub output_schema: Option<String>,
}

/// Normalized tool-call invocation emitted by an LLM generation step.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostToolCall {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// Raw JSON object string (or serialized JSON arguments) supplied by the model.
    #[serde(default)]
    pub arguments_json: String,
}

/// LLM generation response (isomorphic to WIT `llm-response`, carrying typed
/// `tool_calls` directly without forcing a redundant guest-side JSON byte scan).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HostLlmResponse {
    pub text: String,
    pub model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub finish_reason: String,
    pub parsed_output: Option<Vec<u8>>,
    pub tool_calls: Vec<HostToolCall>,
}

/// LLM generation error (isomorphic to redacted WIT `llm-error`, plus
/// out-of-band [`HostTrap`] propagation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostLlmError {
    ContextTooLong(String),
    ProviderError(String),
    ModelNotAvailable(String),
    RateLimited(String),
    StructuredOutputFailed(String),
    BudgetExceeded(String),
    RepetitionTerminated(String),
    Trap(HostTrap),
}

impl std::fmt::Display for HostLlmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ContextTooLong(s) => write!(f, "context-too-long: {s}"),
            Self::ProviderError(s) => write!(f, "provider-error: {s}"),
            Self::ModelNotAvailable(s) => write!(f, "model-not-available: {s}"),
            Self::RateLimited(s) => write!(f, "rate-limited: {s}"),
            Self::StructuredOutputFailed(s) => write!(f, "structured-output-failed: {s}"),
            Self::BudgetExceeded(s) => write!(f, "budget-exceeded: {s}"),
            Self::RepetitionTerminated(s) => write!(f, "repetition-terminated: {s}"),
            Self::Trap(t) => write!(f, "{t}"),
        }
    }
}

impl std::error::Error for HostLlmError {}

/// Unified capability gate visible identically to `Environment::Native` and
/// `Environment::Wasm` during an Agent `Target::Behavior` turn (`CONTRACT-261`).
#[async_trait]
pub trait HostCapabilities: Send + Sync {
    /// Canonical bare capability/grant identity of the executing Agent.
    fn agent_id(&self) -> &str;

    /// Trusted C216 turn identifier when executing inside a protected mailbox turn.
    fn turn_id(&self) -> Option<&str>;

    /// List all Layer-3 callables active for this Agent (`agent-callables.list-callables`).
    async fn list_callables(
        &self,
        cancel: &dyn CancelProbe,
    ) -> Result<Vec<IsomorphicCallableEntry>, HostCallableError>;

    /// Invoke a Layer-3 callable directly with structured JSON arguments
    /// (`agent-callables.invoke-callable`, zero `wasmtime::component::Val` round-trip).
    async fn invoke_callable(
        &self,
        call_id: &str,
        name: &str,
        arguments: Value,
        cancel: &dyn CancelProbe,
    ) -> Result<HostCallableOutcome, HostCallableError>;

    /// Invoke a Layer-3 callable from a raw JSON argument string emitted by an LLM
    /// tool call. Preserves `CallableDispatcher`'s exact invalid-JSON transcript
    /// feedback (`[invoke-callable error: invalid-arguments] ...`) when the model
    /// emits malformed JSON, while dispatching valid JSON directly without `Val`.
    async fn invoke_callable_raw(
        &self,
        call_id: &str,
        name: &str,
        raw_arguments_json: &str,
        cancel: &dyn CancelProbe,
    ) -> Result<HostCallableOutcome, HostCallableError> {
        let trimmed = raw_arguments_json.trim();
        let normalized = if trimmed.is_empty() { "{}" } else { trimmed };
        let parsed: Value = serde_json::from_str(normalized).map_err(|e| {
            HostCallableError::InvalidArguments(format!("invalid JSON arguments: {e}"))
        })?;
        self.invoke_callable(call_id, name, parsed, cancel).await
    }

    /// Execute one LLM generation round (`agent-llm.generate`), enforcing the exact
    /// same L0/L1 gates, `TurnLoop` streak/model-call bounds, window fitting, cost
    /// attribution, and host-owned turn transcript recording as WASM guests.
    async fn llm_generate(
        &self,
        request: HostLlmRequest,
        cancel: &dyn CancelProbe,
    ) -> Result<HostLlmResponse, HostLlmError>;
}

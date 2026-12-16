#![forbid(unsafe_code)]
//! First-party `Environment::Native` Agent `Target::Behavior` dialogue engine
//! (`CONTRACT-261` Dual-Layer Isomorphism).
//!
//! This crate is structurally fenced from ambient OS I/O and WASM engines: its
//! dependency graph contains only `advance-shared-types`, `async-trait`,
//! `serde`, and `serde_json`. Every model generation and Layer-3 tool/capability
//! call crosses [`HostCapabilities`] directly as typed Rust / `serde_json::Value`.

use advance_shared_types::host_capabilities::{
    CancelProbe, HostCallableError, HostCallableSelection, HostCapabilities, HostLlmError,
    HostLlmParams, HostLlmRequest, HostToolCall, HostTranscriptMode, HostTrap,
};
use advance_shared_types::mailbox::{ActionResult, AgentAction, Message};
use async_trait::async_trait;
use serde::Deserialize;

/// Backstop above the host's highest `run-budget.model-calls-per-turn` limit
/// (1000, MODULE-009), matching the canonical WASM behavior guest 1:1.
pub const MAX_TOOL_ROUNDS: usize = 1024;

/// Terminal outcome when a native Agent behavior turn fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeBehaviorError {
    /// Out-of-band host trap (cancellation, severed turn context, capability
    /// gate denial, or open circuit breaker) — isomorphic to a Wasmtime guest trap.
    Trap(HostTrap),
    /// In-band guest-equivalent error returned by the behavior (`Err(string)`
    /// on WIT `message-driven::init` / `handle-message`).
    GuestError(String),
}

impl std::fmt::Display for NativeBehaviorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Trap(trap) => write!(f, "native_behavior_trap: {trap}"),
            Self::GuestError(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for NativeBehaviorError {}

/// Engine-agnostic native Agent dialogue behavior contract.
#[async_trait]
pub trait NativeAgentBehavior: Send + Sync {
    /// Initialize per-instance behavior state prior to serving turns.
    async fn init(
        &self,
        agent_id: &str,
        config_data: Option<&[u8]>,
    ) -> Result<Vec<u8>, NativeBehaviorError>;

    /// Drive one Agent `Target::Behavior` turn to completion over [`HostCapabilities`].
    async fn handle_message(
        &self,
        host: &dyn HostCapabilities,
        cancel: &dyn CancelProbe,
        msg: &Message,
        state: Vec<u8>,
    ) -> Result<ActionResult, NativeBehaviorError>;
}

/// First-party catalog-driven ReAct behavior engine (`Environment::Native`),
/// behaviorally 1:1 isomorphic to the canonical `advance-behavior` WASM guest:
///
/// 1. Calls [`HostCapabilities::list_callables`] once at turn start (enforcing
///    the same `"llm"` L0/L1/circuit-breaker gate as WASM `list-callables`);
/// 2. Calls [`HostCapabilities::llm_generate`] with `callables: All` and
///    `transcript: Continue`;
/// 3. Dispatches any returned `tool_calls` sequentially through
///    [`HostCapabilities::invoke_callable_raw`] (or structured JSON when
///    parsed), propagating out-of-band [`HostTrap`]s immediately while recording
///    in-band tool outcomes in the host-owned turn transcript;
/// 4. Repeats with an empty prompt until the model answers without tool calls
///    (bounded by host `TurnLoop` limits and [`MAX_TOOL_ROUNDS`]);
/// 5. Performs one closing tool-less generation if [`MAX_TOOL_ROUNDS`] still
///    emitted tool calls (ADR 2026-10-24 D7 / A2).
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeBehaviorEngine;

impl NativeBehaviorEngine {
    pub const fn new() -> Self {
        Self
    }
}

#[derive(Deserialize)]
struct ParsedToolCallsEnvelope {
    #[serde(default)]
    tool_calls: Vec<EnvelopeToolCall>,
}

#[derive(Deserialize)]
struct EnvelopeToolCall {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    arguments: serde_json::Value,
}

fn extract_tool_calls(
    typed_calls: &[HostToolCall],
    parsed_output: Option<&[u8]>,
) -> Vec<HostToolCall> {
    if !typed_calls.is_empty() {
        return typed_calls
            .iter()
            .filter(|c| !c.name.is_empty())
            .cloned()
            .collect();
    }
    let Some(bytes) = parsed_output else {
        return Vec::new();
    };
    let Ok(env) = serde_json::from_slice::<ParsedToolCallsEnvelope>(bytes) else {
        return Vec::new();
    };
    env.tool_calls
        .into_iter()
        .filter(|c| !c.name.is_empty())
        .map(|c| {
            let arguments_json = match c.arguments {
                serde_json::Value::Null => "{}".to_string(),
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            };
            HostToolCall {
                id: c.id,
                name: c.name,
                arguments_json,
            }
        })
        .collect()
}

#[async_trait]
impl NativeAgentBehavior for NativeBehaviorEngine {
    async fn init(
        &self,
        _agent_id: &str,
        _config_data: Option<&[u8]>,
    ) -> Result<Vec<u8>, NativeBehaviorError> {
        Ok(Vec::new())
    }

    async fn handle_message(
        &self,
        host: &dyn HostCapabilities,
        cancel: &dyn CancelProbe,
        msg: &Message,
        _state: Vec<u8>,
    ) -> Result<ActionResult, NativeBehaviorError> {
        if cancel.is_cancelled() {
            return Err(NativeBehaviorError::Trap(HostTrap::Cancelled));
        }
        let user = String::from_utf8(msg.payload.clone()).unwrap_or_default();
        if let Err(HostCallableError::Trap(trap)) = host.list_callables(cancel).await {
            return Err(NativeBehaviorError::Trap(trap));
        }

        let params = Some(HostLlmParams {
            model: None,
            temperature: None,
            max_tokens: None,
            stop_sequences: None,
            callables: Some(HostCallableSelection::All),
            transcript: Some(HostTranscriptMode::Continue),
        });

        let mut last_text = String::new();
        let mut last_result = String::new();
        let mut last_had_calls = false;

        for round in 0..MAX_TOOL_ROUNDS {
            if cancel.is_cancelled() {
                return Err(NativeBehaviorError::Trap(HostTrap::Cancelled));
            }
            let prompt = if round == 0 {
                user.clone()
            } else {
                String::new()
            };
            let request = HostLlmRequest {
                task_id: None,
                prompt,
                params: params.clone(),
                output_schema: None,
            };
            let response = match host.llm_generate(request, cancel).await {
                Ok(resp) => resp,
                Err(HostLlmError::Trap(trap)) => return Err(NativeBehaviorError::Trap(trap)),
                Err(err) => {
                    return Err(NativeBehaviorError::GuestError(format!(
                        "llm_generate_failed: {err:?}"
                    )))
                }
            };
            last_text = response.text.clone();

            let calls = extract_tool_calls(&response.tool_calls, response.parsed_output.as_deref());
            if calls.is_empty() {
                last_had_calls = false;
                break;
            }
            last_had_calls = true;

            for (i, call) in calls.iter().enumerate() {
                if cancel.is_cancelled() {
                    return Err(NativeBehaviorError::Trap(HostTrap::Cancelled));
                }
                let id = if call.id.is_empty() {
                    format!("r{round}-{i}")
                } else {
                    call.id.clone()
                };
                let arguments = if call.arguments_json.is_empty() {
                    "{}"
                } else {
                    call.arguments_json.as_str()
                };
                match host
                    .invoke_callable_raw(&id, &call.name, arguments, cancel)
                    .await
                {
                    Ok(outcome) => last_result = outcome.content,
                    Err(HostCallableError::Trap(trap)) => {
                        return Err(NativeBehaviorError::Trap(trap))
                    }
                    Err(err) => last_result = format!("invoke failed: {err:?}"),
                }
            }
        }

        if last_had_calls {
            if cancel.is_cancelled() {
                return Err(NativeBehaviorError::Trap(HostTrap::Cancelled));
            }
            let request = HostLlmRequest {
                task_id: None,
                prompt: String::new(),
                params: Some(HostLlmParams {
                    model: None,
                    temperature: None,
                    max_tokens: None,
                    stop_sequences: None,
                    callables: None,
                    transcript: Some(HostTranscriptMode::Continue),
                }),
                output_schema: None,
            };
            let response = match host.llm_generate(request, cancel).await {
                Ok(resp) => resp,
                Err(HostLlmError::Trap(trap)) => return Err(NativeBehaviorError::Trap(trap)),
                Err(err) => {
                    return Err(NativeBehaviorError::GuestError(format!(
                        "llm_generate_failed: {err:?}"
                    )))
                }
            };
            last_text = response.text;
        }

        let payload = if last_text.trim().is_empty() {
            last_result
        } else {
            last_text
        };

        Ok(ActionResult {
            new_state: Vec::new(),
            actions: vec![AgentAction {
                payload: payload.into_bytes(),
            }],
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::Future;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread::{self, Thread};
    use std::time::SystemTime;

    use advance_shared_types::host_capabilities::{
        HostCallableOutcome, HostLlmResponse, IsomorphicCallableEntry, NoopCancelProbe,
    };
    use advance_shared_types::mailbox::MessageKind;
    use serde_json::{json, Value};

    use super::*;

    struct ThreadWaker(Thread);

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => thread::park(),
            }
        }
    }

    struct FlagCancel(AtomicBool);

    impl CancelProbe for FlagCancel {
        fn is_cancelled(&self) -> bool {
            self.0.load(Ordering::Acquire)
        }
    }

    struct ScriptedHost {
        llm_replies: Mutex<VecDeque<Result<HostLlmResponse, HostLlmError>>>,
        callable_replies: Mutex<VecDeque<Result<HostCallableOutcome, HostCallableError>>>,
        list_result: Mutex<Result<Vec<IsomorphicCallableEntry>, HostCallableError>>,
        recorded_prompts: Mutex<Vec<String>>,
        recorded_calls: Mutex<Vec<(String, String, Value)>>,
    }

    impl ScriptedHost {
        fn new(
            llm_replies: Vec<Result<HostLlmResponse, HostLlmError>>,
            callable_replies: Vec<Result<HostCallableOutcome, HostCallableError>>,
        ) -> Self {
            Self {
                llm_replies: Mutex::new(llm_replies.into()),
                callable_replies: Mutex::new(callable_replies.into()),
                list_result: Mutex::new(Ok(vec![IsomorphicCallableEntry {
                    name: "fs__read".into(),
                    description: "read virtual file".into(),
                    parameters: json!({"type": "object"}),
                    idempotent: Some(true),
                }])),
                recorded_prompts: Mutex::new(Vec::new()),
                recorded_calls: Mutex::new(Vec::new()),
            }
        }
    }

    #[async_trait]
    impl HostCapabilities for ScriptedHost {
        fn agent_id(&self) -> &str {
            "root"
        }

        fn turn_id(&self) -> Option<&str> {
            Some("turn-1")
        }

        async fn list_callables(
            &self,
            _cancel: &dyn CancelProbe,
        ) -> Result<Vec<IsomorphicCallableEntry>, HostCallableError> {
            self.list_result.lock().unwrap().clone()
        }

        async fn invoke_callable(
            &self,
            call_id: &str,
            name: &str,
            arguments: Value,
            _cancel: &dyn CancelProbe,
        ) -> Result<HostCallableOutcome, HostCallableError> {
            self.recorded_calls.lock().unwrap().push((
                call_id.to_string(),
                name.to_string(),
                arguments,
            ));
            self.callable_replies
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| {
                    Ok(HostCallableOutcome {
                        call_id: call_id.to_string(),
                        content: "ok".into(),
                        is_error: false,
                    })
                })
        }

        async fn llm_generate(
            &self,
            request: HostLlmRequest,
            _cancel: &dyn CancelProbe,
        ) -> Result<HostLlmResponse, HostLlmError> {
            self.recorded_prompts.lock().unwrap().push(request.prompt);
            self.llm_replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted llm response")
        }
    }

    fn user_msg(text: &str) -> Message {
        Message {
            id: "m1".into(),
            kind: MessageKind::User,
            from: "user:operator".into(),
            to: "agent:root".into(),
            payload: text.as_bytes().to_vec(),
            context: None,
            timestamp: SystemTime::UNIX_EPOCH,
            origin: None,
        }
    }

    #[test]
    fn multi_round_react_loop_dispatches_tools_and_returns_final_reply() {
        let host = ScriptedHost::new(
            vec![
                Ok(HostLlmResponse {
                    text: String::new(),
                    model: "test-model".into(),
                    input_tokens: 10,
                    output_tokens: 4,
                    finish_reason: "tool_calls".into(),
                    parsed_output: None,
                    tool_calls: vec![HostToolCall {
                        id: "c1".into(),
                        name: "fs__read".into(),
                        arguments_json: r#"{"path":"notes.md"}"#.into(),
                    }],
                }),
                Ok(HostLlmResponse {
                    text: "notes say hello".into(),
                    model: "test-model".into(),
                    input_tokens: 18,
                    output_tokens: 5,
                    finish_reason: "stop".into(),
                    parsed_output: None,
                    tool_calls: Vec::new(),
                }),
            ],
            vec![Ok(HostCallableOutcome {
                call_id: "c1".into(),
                content: "hello".into(),
                is_error: false,
            })],
        );
        let engine = NativeBehaviorEngine::new();
        let state = block_on(engine.init("root", None)).expect("init");
        let out = block_on(engine.handle_message(
            &host,
            &NoopCancelProbe,
            &user_msg("read notes.md"),
            state,
        ))
        .expect("turn succeeds");

        assert_eq!(out.actions.len(), 1);
        assert_eq!(out.actions[0].payload, b"notes say hello");
        assert_eq!(
            *host.recorded_prompts.lock().unwrap(),
            vec!["read notes.md".to_string(), String::new()]
        );
        assert_eq!(
            *host.recorded_calls.lock().unwrap(),
            vec![(
                "c1".to_string(),
                "fs__read".to_string(),
                json!({"path": "notes.md"})
            )]
        );
    }

    #[test]
    fn capability_denied_trap_propagates_out_of_band() {
        let host = ScriptedHost::new(Vec::new(), Vec::new());
        *host.list_result.lock().unwrap() = Err(HostCallableError::Trap(
            HostTrap::CapabilityDenied("llm grant denied".into()),
        ));
        let engine = NativeBehaviorEngine::new();
        let err =
            block_on(engine.handle_message(&host, &NoopCancelProbe, &user_msg("hi"), Vec::new()))
                .expect_err("must trap");
        assert_eq!(
            err,
            NativeBehaviorError::Trap(HostTrap::CapabilityDenied("llm grant denied".into()))
        );
    }

    #[test]
    fn cancellation_probe_aborts_before_generation() {
        let host = ScriptedHost::new(Vec::new(), Vec::new());
        let cancel = FlagCancel(AtomicBool::new(true));
        let engine = NativeBehaviorEngine::new();
        let err = block_on(engine.handle_message(&host, &cancel, &user_msg("hi"), Vec::new()))
            .expect_err("cancelled");
        assert_eq!(err, NativeBehaviorError::Trap(HostTrap::Cancelled));
    }
}

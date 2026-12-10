//! Layer 3 model-facing `lifecycle__*` and `messaging__*` callables.
//!
//! Bridges conversational multi-agent orchestration (creating persistent child
//! agents or ephemeral sub-agent delegates, inspecting/updating/terminating
//! descendants, delegating tasks with `AwaitSession` completion, and sending
//! mailbox messages) onto the existing Layer 2 `AgentAdminAdapter`,
//! `AwaitSessionManagerImpl`, and C216 turn-reply attribution ports.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use advance_client_api::ProviderError;
use advance_messaging::MAX_PAYLOAD_BYTES as MSG_MAX_PAYLOAD_BYTES;
use advance_reply_tracker::{
    AwaitSessionManagerImpl, RunSuspendSink, SendHandler, MAX_FANOUT, MAX_IDLE_TIMEOUT_SECS_CAP,
    MAX_PAYLOAD_BYTES as AWAIT_MAX_PAYLOAD_BYTES,
};
use advance_runtime::callable_registry::{
    CallableError, CallableHandler, CallableOutcome, CallableRegistry, CallableSpec,
};
use advance_runtime::host_registry::HostCallContext;
use advance_shared_types::await_session::{
    AgentAwaitRequest, AwaitMode, AwaitOptions, AwaitRequest, AwaitSessionStatus, ReplyStatus,
    SessionId, TimeoutPolicy,
};
use advance_shared_types::mailbox::MessageContext;
use advance_shared_types::turn_attribution::TurnReplyRoutingPort;
use serde_json::{json, Value};

use crate::client_api_agents::{AgentAdminAdapter, CallerSpawnOutcome};
use crate::perchild_daemon::PerChildLoopManager;

const LIFECYCLE_CAPABILITY: &str = "lifecycle";
const LIFECYCLE_NS: &str = "advance:runtime/agent-lifecycle@0.2.0";

const MESSAGING_CAPABILITY: &str = "messaging";
const MESSAGING_NS: &str = "advance:runtime/agent-messaging@0.1.0";

const DEFAULT_DELEGATE_TIMEOUT_SECS: u32 = 300;

pub struct LifecycleCallableDeps {
    pub admin: Arc<AgentAdminAdapter>,
    pub perchild: Option<Weak<PerChildLoopManager>>,
}

pub struct MessagingCallableDeps {
    pub manager: Arc<AwaitSessionManagerImpl>,
    pub run_suspend_sink: Option<Arc<dyn RunSuspendSink>>,
    pub turn_reply: Option<Arc<dyn TurnReplyRoutingPort>>,
}

/// Register model-facing `lifecycle__*` callables for creating, inspecting,
/// configuring, and terminating child and sub-agents in the caller's subtree.
pub fn register_lifecycle_callables(callables: &dyn CallableRegistry, deps: LifecycleCallableDeps) {
    let shared = Arc::new(deps);

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "lifecycle__spawn_child".into(),
        description: "Create and start a persistent child agent under your workspace territory. The child receives an isolated workspace subdirectory, AGENTS.md instructions, a subset of your capabilities (including llm automatically when held), and a live message loop ready for task delegation via messaging__delegate.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "handle": {
                    "type": "string",
                    "description": "Short URL-safe handle for the child agent (e.g. \"reviewer\", \"researcher\"). Derived from display_name when omitted."
                },
                "display_name": {
                    "type": "string",
                    "description": "Human-readable display name shown in the UI."
                },
                "template": {
                    "type": "string",
                    "description": "Template name: \"general-purpose\" (default), \"explorer\", \"planner\", \"reviewer\", or an installed pack template."
                },
                "instructions": {
                    "type": "string",
                    "description": "Custom Markdown role instructions written to the child agent's .agent/AGENTS.md."
                },
                "workspace_path": {
                    "type": "string",
                    "description": "Relative subdirectory under your workspace (defaults to the handle)."
                },
                "capabilities": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional subset of capabilities YOU currently hold (see `# Runtime State` -> capabilities) to grant the child. Omit this field to automatically grant all of your delegatable capabilities. Capabilities you do not hold are unavailable and automatically omitted without failing creation."
                }
            },
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{LIFECYCLE_NS}::spawn-child"),
        handler: Arc::new(LifecycleHandler {
            op: LifecycleOp::SpawnChild,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "lifecycle__spawn_sub".into(),
        description: "Spawn an ephemeral sub-agent delegate under .sub/<uuid> for a short-lived subtask. Sub-agents persist no memory, cannot spawn further children, and accept delegated work via messaging__delegate.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "template": {
                    "type": "string",
                    "description": "Template name: \"general-purpose\" (default), \"explorer\", \"planner\", \"reviewer\", or an installed pack template."
                },
                "instructions": {
                    "type": "string",
                    "description": "Custom Markdown instructions written to the sub-agent's .agent/AGENTS.md."
                },
                "capabilities": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional subset of capabilities YOU currently hold (excluding memory) to grant the sub-agent. Omit this field to automatically grant all of your delegatable capabilities. Capabilities you do not hold (or memory) are automatically omitted without failing creation."
                }
            },
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{LIFECYCLE_NS}::spawn-sub"),
        handler: Arc::new(LifecycleHandler {
            op: LifecycleOp::SpawnSub,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "lifecycle__list_children".into(),
        description:
            "List all child and sub-agents in your subtree together with available agent templates."
                .into(),
        parameters: json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
        idempotent: true,
        original_function: format!("{LIFECYCLE_NS}::list-children"),
        handler: Arc::new(LifecycleHandler {
            op: LifecycleOp::ListChildren,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "lifecycle__update_child".into(),
        description: "Update a descendant child agent's AGENTS.md instructions or display_name.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Target child agent handle (e.g. \"reviewer\" or \"agent:reviewer\")."
                },
                "instructions": {
                    "type": "string",
                    "description": "Replacement Markdown content for the child's .agent/AGENTS.md."
                },
                "display_name": {
                    "type": "string",
                    "description": "Updated human-readable display name."
                }
            },
            "required": ["agent_id"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{LIFECYCLE_NS}::configure-child"),
        handler: Arc::new(LifecycleHandler {
            op: LifecycleOp::UpdateChild,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "lifecycle__terminate_child".into(),
        description: "Terminate a child or sub-agent in your subtree, stopping its serve loop, archiving its task history, revoking delegated grants, and removing its config declaration.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Target descendant agent handle or id (e.g. \"reviewer\" or \"agent:reviewer\")."
                },
                "remove_workspace": {
                    "type": "boolean",
                    "description": "When true, delete the child's workspace directory as well (default false preserves user files while removing .agent/)."
                }
            },
            "required": ["agent_id"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{LIFECYCLE_NS}::terminate-child"),
        handler: Arc::new(LifecycleHandler {
            op: LifecycleOp::TerminateChild,
            deps: shared,
        }),
    });
}

/// Register model-facing `messaging__*` callables for delegating tasks to
/// child/sub-agents and awaiting their replies or sending async mailbox messages.
pub fn register_messaging_callables(callables: &dyn CallableRegistry, deps: MessagingCallableDeps) {
    let mut send_handler = SendHandler::new(Arc::clone(&deps.manager));
    if let Some(turn_reply) = deps.turn_reply.clone() {
        send_handler = send_handler.with_turn_reply_routing(turn_reply);
    }
    let send_handler = Arc::new(send_handler);
    let shared = Arc::new(deps);

    callables.register(CallableSpec {
        capability: MESSAGING_CAPABILITY.into(),
        name: "messaging__delegate".into(),
        description: "Send a task to one child/sub-agent (via `target` + `task`) or fan out tasks in parallel to multiple agents (via `tasks`) and wait for their completed replies.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target agent handle (e.g. \"reviewer\" or \"agent:reviewer\") for single-agent delegation."
                },
                "task": {
                    "type": "string",
                    "description": "Task prompt to send to `target`."
                },
                "tasks": {
                    "type": "array",
                    "description": "Parallel fan-out tasks, each naming a distinct target agent and task prompt.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "target": { "type": "string" },
                            "task": { "type": "string" }
                        },
                        "required": ["target", "task"],
                        "additionalProperties": false
                    }
                },
                "mode": {
                    "type": "string",
                    "enum": ["all-of", "any-of"],
                    "description": "Wait for all targets (\"all-of\", default) or return on first completion (\"any-of\")."
                },
                "timeout_secs": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3600,
                    "description": "Idle timeout in seconds (default 300)."
                }
            },
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{MESSAGING_NS}::await-replies"),
        handler: Arc::new(DelegateHandler {
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: MESSAGING_CAPABILITY.into(),
        name: "messaging__send".into(),
        description: "Send an asynchronous message to another agent's mailbox without waiting for a reply (or explicitly send a reply back to an awaiting parent).".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Target agent handle (e.g. \"reviewer\" or \"agent:reviewer\")."
                },
                "message": {
                    "type": "string",
                    "description": "UTF-8 message text to deliver."
                }
            },
            "required": ["target", "message"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{MESSAGING_NS}::send"),
        handler: Arc::new(MessagingSendCallableHandler { send_handler }),
    });
}

#[derive(Clone, Copy)]
enum LifecycleOp {
    SpawnChild,
    SpawnSub,
    ListChildren,
    UpdateChild,
    TerminateChild,
}

struct LifecycleHandler {
    op: LifecycleOp,
    deps: Arc<LifecycleCallableDeps>,
}

impl CallableHandler for LifecycleHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let op = self.op;
        let deps = Arc::clone(&self.deps);
        Box::pin(async move {
            let outcome = match op {
                LifecycleOp::SpawnChild => exec_spawn_child(&deps, &ctx.agent_id, &arguments),
                LifecycleOp::SpawnSub => exec_spawn_sub(&deps, &ctx.agent_id, &arguments),
                LifecycleOp::ListChildren => exec_list_children(&deps, &ctx.agent_id),
                LifecycleOp::UpdateChild => exec_update_child(&deps, &ctx.agent_id, &arguments),
                LifecycleOp::TerminateChild => {
                    exec_terminate_child(&deps, &ctx.agent_id, &arguments)
                }
            };
            match outcome {
                Ok(val) => Ok(CallableOutcome {
                    call_id,
                    content: serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()),
                    is_error: false,
                }),
                Err(ProviderError::InvalidState(msg)) => Err(CallableError::PermissionDenied(msg)),
                Err(ProviderError::InvalidRequest(msg)) => {
                    Err(CallableError::InvalidArguments(msg))
                }
                Err(err) => Ok(CallableOutcome {
                    call_id,
                    content: format_provider_error(&err),
                    is_error: true,
                }),
            }
        })
    }
}

fn opt_non_empty_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn opt_string_vec(args: &Value, key: &str) -> Result<Option<Vec<String>>, ProviderError> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let arr = val
        .as_array()
        .ok_or_else(|| ProviderError::InvalidRequest(format!("{key} must be an array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            ProviderError::InvalidRequest(format!("{key} entries must be strings"))
        })?;
        out.push(s.to_string());
    }
    Ok(Some(out))
}

fn agent_detail_json(detail: &advance_client_api::agents::ClientAgentDetail) -> Value {
    json!({
        "agent_id": detail.agent.agent_id,
        "id": detail.agent.id,
        "mailbox": format!("agent:{}", detail.agent.agent_id),
        "kind": detail.agent.kind,
        "parent": detail.agent.parent,
        "status": detail.agent.status,
        "display_name": detail.agent.display_name,
        "template_ref": detail.agent.template_ref,
        "workspace_path": detail.agent.workspace_path,
        "capabilities": detail.capabilities,
        "children": detail.children,
        "driver_present": detail.driver_present,
    })
}

fn spawned_agent_json(outcome: &CallerSpawnOutcome) -> Value {
    let mut payload = agent_detail_json(&outcome.detail);
    if !outcome.omitted_capabilities.is_empty() {
        if let Some(map) = payload.as_object_mut() {
            map.insert(
                "omitted_unavailable_capabilities".to_string(),
                json!(outcome.omitted_capabilities),
            );
            map.insert(
                "capability_note".to_string(),
                json!(
                    "Agent created and active. Requested capabilities not held by the caller were automatically omitted; do not retry."
                ),
            );
        }
    }
    payload
}

fn exec_spawn_child(
    deps: &LifecycleCallableDeps,
    caller_id: &str,
    args: &Value,
) -> Result<Value, ProviderError> {
    let handle = opt_non_empty_str(args, "handle");
    let display_name = opt_non_empty_str(args, "display_name");
    let template = opt_non_empty_str(args, "template");
    let instructions = args
        .get("instructions")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let workspace_path = opt_non_empty_str(args, "workspace_path");
    let capabilities = opt_string_vec(args, "capabilities")?;

    let outcome = deps.admin.spawn_child_for_caller(
        caller_id,
        handle,
        display_name,
        template,
        instructions,
        workspace_path,
        capabilities,
    )?;
    Ok(spawned_agent_json(&outcome))
}

fn exec_spawn_sub(
    deps: &LifecycleCallableDeps,
    caller_id: &str,
    args: &Value,
) -> Result<Value, ProviderError> {
    let template = opt_non_empty_str(args, "template");
    let instructions = args
        .get("instructions")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let capabilities = opt_string_vec(args, "capabilities")?;
    let perchild = deps.perchild.as_ref().and_then(Weak::upgrade);

    let outcome = deps.admin.spawn_sub_for_caller(
        caller_id,
        template,
        instructions,
        capabilities,
        perchild.as_deref(),
    )?;
    Ok(spawned_agent_json(&outcome))
}

fn exec_list_children(
    deps: &LifecycleCallableDeps,
    caller_id: &str,
) -> Result<Value, ProviderError> {
    let (children, templates) = deps.admin.list_children_for_caller(caller_id)?;
    let children_json: Vec<Value> = children.iter().map(agent_detail_json).collect();
    let templates_json: Vec<Value> = templates
        .into_iter()
        .map(|t| {
            json!({
                "template_ref": t.template_ref,
                "description": t.description,
            })
        })
        .collect();
    Ok(json!({
        "children": children_json,
        "templates": templates_json,
    }))
}

fn exec_update_child(
    deps: &LifecycleCallableDeps,
    caller_id: &str,
    args: &Value,
) -> Result<Value, ProviderError> {
    let target = opt_non_empty_str(args, "agent_id")
        .ok_or_else(|| ProviderError::InvalidRequest("agent_id is required".into()))?;
    let instructions = args
        .get("instructions")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let display_name = opt_non_empty_str(args, "display_name");
    let detail =
        deps.admin
            .update_descendant_for_caller(caller_id, &target, instructions, display_name)?;
    Ok(agent_detail_json(&detail))
}

fn exec_terminate_child(
    deps: &LifecycleCallableDeps,
    caller_id: &str,
    args: &Value,
) -> Result<Value, ProviderError> {
    let target = opt_non_empty_str(args, "agent_id")
        .ok_or_else(|| ProviderError::InvalidRequest("agent_id is required".into()))?;
    let remove_workspace = args
        .get("remove_workspace")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let res = deps
        .admin
        .terminate_descendant_for_caller(caller_id, &target, remove_workspace)?;
    Ok(json!({
        "agent_id": res.agent_id,
        "removed_agent_ids": res.removed_agent_ids,
        "workspace_removed": res.workspace_removed,
    }))
}

fn format_provider_error(err: &ProviderError) -> String {
    match err {
        ProviderError::NotFound(what) => format!("not_found: {what}"),
        ProviderError::AlreadyExists(what) => format!("already_exists: {what}"),
        ProviderError::InvalidRequest(what) => format!("invalid_request: {what}"),
        ProviderError::InvalidState(what) => format!("permission_denied: {what}"),
        ProviderError::TooLarge(what) => format!("too_large: {what}"),
        ProviderError::UnknownProvider(what) => format!("unknown_provider: {what}"),
        ProviderError::Unavailable(what) => format!("unavailable: {what}"),
        _ => format!("error: {err:?}"),
    }
}

fn normalize_agent_target(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "system" || trimmed.starts_with("agent:") || trimmed.starts_with("user:") {
        trimmed.to_string()
    } else {
        format!("agent:{trimmed}")
    }
}

struct DelegateHandler {
    deps: Arc<MessagingCallableDeps>,
}

impl CallableHandler for DelegateHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let deps = Arc::clone(&self.deps);
        Box::pin(async move {
            let mut pairs: Vec<(String, String)> = Vec::new();
            let single_target = opt_non_empty_str(&arguments, "target");
            let single_task = arguments
                .get("task")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            match (single_target, single_task) {
                (Some(t), Some(task)) => pairs.push((normalize_agent_target(&t), task)),
                (Some(_), None) => {
                    return Err(CallableError::InvalidArguments(
                        "`task` is required when `target` is provided".into(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(CallableError::InvalidArguments(
                        "`target` is required when `task` is provided".into(),
                    ));
                }
                (None, None) => {}
            }
            if let Some(tasks_val) = arguments.get("tasks") {
                if !tasks_val.is_null() {
                    let arr = tasks_val.as_array().ok_or_else(|| {
                        CallableError::InvalidArguments("`tasks` must be an array".into())
                    })?;
                    for item in arr {
                        let t = item
                            .get("target")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                CallableError::InvalidArguments(
                                    "each entry in `tasks` requires a non-empty `target`".into(),
                                )
                            })?;
                        let task = item.get("task").and_then(Value::as_str).ok_or_else(|| {
                            CallableError::InvalidArguments(
                                "each entry in `tasks` requires a `task` string".into(),
                            )
                        })?;
                        pairs.push((normalize_agent_target(t), task.to_string()));
                    }
                }
            }
            if pairs.is_empty() {
                return Err(CallableError::InvalidArguments(
                    "provide `target` + `task` or a non-empty `tasks` array".into(),
                ));
            }
            if pairs.len() > MAX_FANOUT {
                return Err(CallableError::InvalidArguments(format!(
                    "too many delegation targets ({} > {MAX_FANOUT})",
                    pairs.len()
                )));
            }
            let mode = match arguments.get("mode").and_then(Value::as_str) {
                None | Some("all-of") => AwaitMode::AllOf,
                Some("any-of") => AwaitMode::AnyOf,
                Some(other) => {
                    return Err(CallableError::InvalidArguments(format!(
                        "unsupported mode '{other}' (expected 'all-of' or 'any-of')"
                    )));
                }
            };
            let timeout_secs = match arguments.get("timeout_secs").and_then(Value::as_u64) {
                Some(secs) if (1..=MAX_IDLE_TIMEOUT_SECS_CAP as u64).contains(&secs) => secs as u32,
                Some(secs) => {
                    return Err(CallableError::InvalidArguments(format!(
                        "timeout_secs ({secs}) must be between 1 and {MAX_IDLE_TIMEOUT_SECS_CAP}"
                    )));
                }
                None => DEFAULT_DELEGATE_TIMEOUT_SECS,
            };

            let mut requests = Vec::with_capacity(pairs.len());
            for (idx, (target, task)) in pairs.into_iter().enumerate() {
                let payload = task.into_bytes();
                if payload.len() > AWAIT_MAX_PAYLOAD_BYTES {
                    return Err(CallableError::InvalidArguments(format!(
                        "task payload for '{target}' exceeds {AWAIT_MAX_PAYLOAD_BYTES} bytes"
                    )));
                }
                requests.push(AwaitRequest::AgentRequest(AgentAwaitRequest {
                    target,
                    payload,
                    context: Some(MessageContext {
                        task_id: None,
                        run_id: ctx.run_id.clone(),
                        execution_id: None,
                        trace_id: Some(ctx.trace_id.clone()),
                        in_reply_to: None,
                        correlation_id: None,
                    }),
                    correlation_id: format!("delegate-{idx}"),
                }));
            }
            let options = AwaitOptions {
                mode,
                idle_timeout_secs: Some(timeout_secs),
                on_idle_timeout: TimeoutPolicy::ReturnPartial,
                keep_losers: false,
            };

            let result = match (deps.run_suspend_sink.as_ref(), ctx.run_id.as_deref()) {
                (Some(sink), Some(run_id)) => {
                    let sid = SessionId(uuid::Uuid::new_v4().to_string());
                    let suspended = Arc::new(AtomicBool::new(false));
                    let on_park: Box<dyn FnOnce() + Send> = {
                        let sink = Arc::clone(sink);
                        let suspended = Arc::clone(&suspended);
                        let run_id = run_id.to_string();
                        let sid = sid.clone();
                        Box::new(move || {
                            suspended.store(sink.on_await_start(&run_id, &sid), Ordering::SeqCst);
                        })
                    };
                    let r = deps
                        .manager
                        .start_with_run_and_session(
                            sid.clone(),
                            &ctx.agent_id,
                            ctx.run_id.as_deref(),
                            requests,
                            options,
                            Some(on_park),
                        )
                        .await;
                    let resolved_not_closed =
                        !matches!(
                        &r,
                        Err(advance_shared_types::await_session::OrchestrationError::SessionClosed(
                            _
                        ))
                    );
                    if suspended.load(Ordering::SeqCst) && resolved_not_closed {
                        sink.on_await_resolve(run_id, &sid);
                    }
                    r
                }
                _ => {
                    deps.manager
                        .start_with_run(&ctx.agent_id, ctx.run_id.as_deref(), requests, options)
                        .await
                }
            };

            match result {
                Ok(await_res) => {
                    let status_str = match await_res.status {
                        AwaitSessionStatus::Completed => "completed",
                        AwaitSessionStatus::PartialTimeout => "partial_timeout",
                        AwaitSessionStatus::FailedTimeout => "failed_timeout",
                        AwaitSessionStatus::Cancelled => "cancelled",
                        AwaitSessionStatus::FailedDispatch => "failed_dispatch",
                    };
                    let replies: Vec<Value> = await_res
                        .replies
                        .iter()
                        .map(|rep| {
                            let (rep_status, err_detail) = match &rep.status {
                                ReplyStatus::Completed => ("completed", None),
                                ReplyStatus::Failed(reason) => ("failed", Some(reason.as_str())),
                                ReplyStatus::TimedOut => ("timed_out", None),
                                ReplyStatus::Cancelled => ("cancelled", None),
                            };
                            let text = String::from_utf8_lossy(&rep.payload).into_owned();
                            json!({
                                "target": rep.source,
                                "status": rep_status,
                                "reply": text,
                                "error": err_detail,
                            })
                        })
                        .collect();
                    let body = json!({
                        "session_id": await_res.session_id,
                        "status": status_str,
                        "replies": replies,
                    });
                    Ok(CallableOutcome {
                        call_id,
                        content: serde_json::to_string_pretty(&body)
                            .unwrap_or_else(|_| body.to_string()),
                        is_error: matches!(await_res.status, AwaitSessionStatus::FailedDispatch),
                    })
                }
                Err(err) => Ok(CallableOutcome {
                    call_id,
                    content: format!("delegation_failed: {err:?}"),
                    is_error: true,
                }),
            }
        })
    }
}

struct MessagingSendCallableHandler {
    send_handler: Arc<SendHandler>,
}

impl CallableHandler for MessagingSendCallableHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let send_handler = Arc::clone(&self.send_handler);
        Box::pin(async move {
            let raw_target = opt_non_empty_str(&arguments, "target")
                .ok_or_else(|| CallableError::InvalidArguments("`target` is required".into()))?;
            let message = arguments
                .get("message")
                .and_then(Value::as_str)
                .ok_or_else(|| CallableError::InvalidArguments("`message` is required".into()))?;
            let payload = message.as_bytes().to_vec();
            if payload.len() > MSG_MAX_PAYLOAD_BYTES {
                return Err(CallableError::InvalidArguments(format!(
                    "message exceeds {MSG_MAX_PAYLOAD_BYTES} bytes"
                )));
            }
            let target = normalize_agent_target(&raw_target);
            let msg_ctx = Some(MessageContext {
                task_id: None,
                run_id: ctx.run_id.clone(),
                execution_id: None,
                trace_id: Some(ctx.trace_id.clone()),
                in_reply_to: None,
                correlation_id: None,
            });
            match send_handler
                .deliver_or_route(&ctx, &target, payload, msg_ctx)
                .await
            {
                Ok(()) => Ok(CallableOutcome {
                    call_id,
                    content: json!({
                        "delivered": true,
                        "target": target,
                    })
                    .to_string(),
                    is_error: false,
                }),
                Err(err) => Ok(CallableOutcome {
                    call_id,
                    content: format!("send_failed: {err:?}"),
                    is_error: true,
                }),
            }
        })
    }
}

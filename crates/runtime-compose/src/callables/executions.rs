//! `CONTRACT-262` Layer-3 model-facing `execution__*` callables:
//! - `execution__create`
//! - `execution__list`
//! - `execution__get`
//! - `execution__update`
//! - `execution__control` (`pause | resume | run_now | stop | restart`)
//! - `execution__delete`
//!
//! Enforces strict self-or-descendant ownership: an Agent can only create, inspect, update,
//! control, or delete executions owned by itself or by a Child/Sub Agent in its own subtree.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use advance_runtime::callable_registry::{
    CallableError, CallableHandler, CallableOutcome, CallableRegistry, CallableSpec,
};
use advance_runtime::host_registry::HostCallContext;
use advance_scheduler::execution_reconciler::ExecutionReconciler;
use advance_shared_types::agent_tree::{derive_agent_id, AgentId, AgentTreeReader, Capability};
use advance_shared_types::execution::{
    Environment, ExecutionControlAction, ExecutionId, ExecutionLimits, ExecutionSpec, Lifecycle,
    ProgramEntrypoint, Target, Trigger,
};
use cap_lifecycle::AgentTreeStore;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::client_api_executions::{
    lifecycle_kind_label, project_execution_summary, status_kind_label, webhook_paths_for_spec,
};

const LIFECYCLE_CAPABILITY: &str = "lifecycle";
const LIFECYCLE_NS: &str = "advance:runtime/agent-lifecycle@0.2.0";

pub struct ExecutionCallableDeps {
    pub reconciler: Arc<ExecutionReconciler>,
    pub root_agent_id: String,
    pub root_handle: String,
    pub agent_tree: Option<Arc<AgentTreeStore>>,
}

/// Register the 6 singular `execution__*` Layer-3 callables (`CONTRACT-262`).
pub fn register_execution_callables(callables: &dyn CallableRegistry, deps: ExecutionCallableDeps) {
    let shared = Arc::new(deps);

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "execution__create".into(),
        description: "Create and arm an Agent-owned 4-axis Execution (Automation or Background Service) persisted in `.agent/executions.yaml` and supervised by `ExecutionReconciler`.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "description": "Optional execution ID (1 to 64 lowercase alphanumeric, underscore, or hyphen characters). Derived from name or generated if omitted."
                },
                "owner_agent_id": {
                    "type": "string",
                    "description": "Optional target owner Agent (defaults to yourself; may name a descendant child agent in your subtree)."
                },
                "name": {
                    "type": "string",
                    "description": "Human-readable name for the automation or service."
                },
                "description": {
                    "type": "string",
                    "description": "Optional description of what this execution does."
                },
                "enabled": {
                    "type": "boolean",
                    "description": "Whether to arm immediately (default true)."
                },
                "trigger": {
                    "type": "object",
                    "description": "Trigger object with kind = manual | immediate | startup | time (schedule = at | delay | interval | cron with expr and timezone) | event (cardinality = once | continuous, source with type = mailbox_message | file_watch | event_bus | webhook) | any_of (triggers array)."
                },
                "target": {
                    "type": "object",
                    "description": "Target object with kind = behavior (prompt string and optional session_mode = main | isolated_sub_turn) or kind = program (entrypoint object with type = callable | native_service | wasm_program | os_process, plus optional output_dir)."
                },
                "lifecycle": {
                    "type": "object",
                    "description": "Optional lifecycle object with kind = one_shot (default, optional timeout_ms and retry) or kind = persistent (for background services, optional restart_policy, backoff, shutdown_grace_ms)."
                },
                "environment": {
                    "type": "string",
                    "enum": ["native", "wasm", "os_sandbox", "os-sandbox"],
                    "description": "Optional execution environment (inferred from target if omitted)."
                },
                "capabilities": {
                    "type": "array",
                    "items": {
                        "anyOf": [
                            { "type": "string" },
                            { "type": "object" }
                        ]
                    },
                    "description": "Optional subset of capabilities granted to this execution (capability ID strings or id/params objects)."
                },
                "requested_grants": {
                    "type": "array",
                    "items": {
                        "anyOf": [
                            { "type": "string" },
                            { "type": "object" }
                        ]
                    },
                    "description": "Optional subset of parameterized active grants delegated to this execution."
                },
                "limits": {
                    "type": "object",
                    "description": "Optional execution limits (`max_fires_per_hour`, `max_cost_usd`, `max_memory_mb`, `max_cpu_fuel`)."
                },
                "sensitive_params": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Optional parameter keys redacted from EventBus telemetry."
                }
            },
            "required": ["trigger", "target"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{LIFECYCLE_NS}::execution-create"),
        handler: Arc::new(ExecutionCallableHandler {
            op: ExecutionOp::Create,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "execution__list".into(),
        description: "List executions (automations and background services) owned by yourself or a descendant child agent.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "owner_agent_id": {
                    "type": "string",
                    "description": "Optional owner agent handle/id (defaults to yourself; pass \"*\" to include all descendants in your subtree)."
                },
                "view": {
                    "type": "string",
                    "enum": ["all", "automations", "services"],
                    "description": "Optional filter: \"automations\" (`one_shot`), \"services\" (`persistent`), or \"all\" (default)."
                },
                "status": {
                    "type": "string",
                    "enum": ["armed", "running", "paused", "completed", "failed", "degraded"],
                    "description": "Optional runtime status filter."
                }
            },
            "additionalProperties": false
        }),
        idempotent: true,
        original_function: format!("{LIFECYCLE_NS}::execution-list"),
        handler: Arc::new(ExecutionCallableHandler {
            op: ExecutionOp::List,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "execution__get".into(),
        description: "Inspect one execution's full 4-axis spec, live runtime status, webhook paths, and recent fire ledger records.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "execution_id": {
                    "type": "string",
                    "description": "Target execution ID."
                },
                "history_limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Maximum recent fire records to include (default 20)."
                }
            },
            "required": ["execution_id"],
            "additionalProperties": false
        }),
        idempotent: true,
        original_function: format!("{LIFECYCLE_NS}::execution-get"),
        handler: Arc::new(ExecutionCallableHandler {
            op: ExecutionOp::Get,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "execution__update".into(),
        description: "Update an existing execution owned by yourself or a descendant agent, re-validating admission invariants and hot-reloading its live schedule or supervisor.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "execution_id": {
                    "type": "string",
                    "description": "Target execution ID."
                },
                "name": { "type": "string" },
                "description": { "type": "string" },
                "enabled": { "type": "boolean" },
                "trigger": { "type": "object" },
                "target": { "type": "object" },
                "lifecycle": { "type": "object" },
                "environment": {
                    "type": "string",
                    "enum": ["native", "wasm", "os_sandbox", "os-sandbox"]
                },
                "capabilities": {
                    "type": "array",
                    "items": {
                        "anyOf": [
                            { "type": "string" },
                            { "type": "object" }
                        ]
                    }
                },
                "requested_grants": {
                    "type": "array",
                    "items": {
                        "anyOf": [
                            { "type": "string" },
                            { "type": "object" }
                        ]
                    }
                },
                "limits": { "type": "object" },
                "sensitive_params": {
                    "type": "array",
                    "items": { "type": "string" }
                }
            },
            "required": ["execution_id"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{LIFECYCLE_NS}::execution-update"),
        handler: Arc::new(ExecutionCallableHandler {
            op: ExecutionOp::Update,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "execution__control".into(),
        description: "Control a live execution: pause, resume, run_now, stop, or restart.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "execution_id": {
                    "type": "string",
                    "description": "Target execution ID."
                },
                "action": {
                    "type": "string",
                    "enum": ["pause", "resume", "run_now", "run-now", "trigger-now", "stop", "stop-current", "restart"],
                    "description": "Control action to apply."
                }
            },
            "required": ["execution_id", "action"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{LIFECYCLE_NS}::execution-control"),
        handler: Arc::new(ExecutionCallableHandler {
            op: ExecutionOp::Control,
            deps: Arc::clone(&shared),
        }),
    });

    callables.register(CallableSpec {
        capability: LIFECYCLE_CAPABILITY.into(),
        name: "execution__delete".into(),
        description: "Cancel, disarm, and delete an execution from `.agent/executions.yaml` and the runtime ledger.".into(),
        parameters: json!({
            "type": "object",
            "properties": {
                "execution_id": {
                    "type": "string",
                    "description": "Target execution ID."
                }
            },
            "required": ["execution_id"],
            "additionalProperties": false
        }),
        idempotent: false,
        original_function: format!("{LIFECYCLE_NS}::execution-delete"),
        handler: Arc::new(ExecutionCallableHandler {
            op: ExecutionOp::Delete,
            deps: shared,
        }),
    });
}

#[derive(Clone, Copy)]
enum ExecutionOp {
    Create,
    List,
    Get,
    Update,
    Control,
    Delete,
}

struct ExecutionCallableHandler {
    op: ExecutionOp,
    deps: Arc<ExecutionCallableDeps>,
}

impl ExecutionCallableDeps {
    fn resolve_agent_uuid(&self, id_or_handle: &str) -> Option<String> {
        let bare = id_or_handle.strip_prefix("agent:").unwrap_or(id_or_handle);
        if let Some(tree) = self.agent_tree.as_ref() {
            if let Some(node) = tree
                .get_node(&AgentId(bare.to_owned()))
                .or_else(|| tree.node_by_handle(bare))
            {
                return Some(node.id.0);
            }
            if bare == "root" {
                return Some(self.root_agent_id.clone());
            }
            return None;
        }
        if bare == self.root_agent_id || bare == self.root_handle || bare == "root" {
            Some(self.root_agent_id.clone())
        } else {
            None
        }
    }

    fn handle_for_uuid(&self, uuid: &str) -> String {
        if let Some(tree) = self.agent_tree.as_ref() {
            if let Some(h) = tree.handle(&AgentId(uuid.to_owned())) {
                return h;
            }
        }
        if uuid == self.root_agent_id {
            self.root_handle.clone()
        } else {
            uuid.to_owned()
        }
    }

    /// Strict self-or-descendant authorization: `caller_uuid` must equal `target_owner_uuid` or be
    /// an ancestor of `target_owner_uuid` in `AgentTreeStore`.
    fn is_self_or_descendant(&self, caller_uuid: &str, target_owner_uuid: &str) -> bool {
        if caller_uuid == target_owner_uuid {
            return true;
        }
        let Some(tree) = self.agent_tree.as_ref() else {
            return false;
        };
        let mut cursor = Some(target_owner_uuid.to_owned());
        let mut hops = 0usize;
        while let Some(curr) = cursor {
            if hops > 64 {
                break;
            }
            hops += 1;
            let parent = tree.parent_of(&curr);
            if parent.as_deref() == Some(caller_uuid) {
                return true;
            }
            cursor = parent;
        }
        false
    }

    fn infer_default_environment(target: &Target) -> Environment {
        match target {
            Target::Behavior { .. } => Environment::Native,
            Target::Program { entrypoint, .. } => match entrypoint {
                ProgramEntrypoint::Callable { .. } | ProgramEntrypoint::NativeService { .. } => {
                    Environment::Native
                }
                ProgramEntrypoint::WasmProgram { .. } => Environment::Wasm,
                ProgramEntrypoint::OsProcess { .. } => Environment::OsSandbox,
            },
        }
    }

    fn parse_capabilities_arg(val: Option<&Value>) -> Result<Vec<Capability>, CallableError> {
        let Some(v) = val else {
            return Ok(Vec::new());
        };
        let arr = v.as_array().ok_or_else(|| {
            CallableError::InvalidArguments("capabilities must be an array".into())
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(s) = item.as_str() {
                out.push(Capability {
                    id: advance_shared_types::capability::CapabilityId::new(s),
                    params: advance_shared_types::capability::CapParams::empty(),
                });
            } else {
                let cap: Capability = serde_json::from_value(item.clone()).map_err(|e| {
                    CallableError::InvalidArguments(format!("invalid capability entry: {e}"))
                })?;
                out.push(cap);
            }
        }
        Ok(out)
    }

    fn mint_or_parse_id(
        &self,
        explicit: Option<&str>,
        name: Option<&str>,
    ) -> Result<ExecutionId, CallableError> {
        if let Some(raw) = explicit {
            return ExecutionId::try_new(raw).map_err(|e| {
                CallableError::InvalidArguments(format!("invalid execution id: {e}"))
            });
        }
        if let Some(derived) = name.and_then(derive_agent_id) {
            let stem = derived.trim_start_matches(['-', '_']).to_ascii_lowercase();
            if !stem.is_empty() {
                let base = &stem[..stem.len().min(54)];
                if let Ok(id) = ExecutionId::try_new(base) {
                    if self
                        .reconciler
                        .get_execution(id.as_str())
                        .ok()
                        .flatten()
                        .is_none()
                    {
                        return Ok(id);
                    }
                }
                for n in 2..=100u32 {
                    let cand = format!("{base}-{n}");
                    if let Ok(id) = ExecutionId::try_new(&cand) {
                        if self
                            .reconciler
                            .get_execution(id.as_str())
                            .ok()
                            .flatten()
                            .is_none()
                        {
                            return Ok(id);
                        }
                    }
                }
            }
        }
        let short = &Uuid::new_v4().simple().to_string()[..12];
        ExecutionId::try_new(format!("exec-{short}"))
            .map_err(|e| CallableError::Internal(format!("mint execution id: {e}")))
    }
}

fn ok_json(call_id: String, body: Value) -> CallableOutcome {
    CallableOutcome {
        call_id,
        content: serde_json::to_string(&body).unwrap_or_else(|_| "{}".to_owned()),
        is_error: false,
    }
}

fn parse_action(raw: &str) -> Result<ExecutionControlAction, CallableError> {
    match raw {
        "pause" => Ok(ExecutionControlAction::Pause),
        "resume" => Ok(ExecutionControlAction::Resume),
        "run_now" | "run-now" | "trigger-now" => Ok(ExecutionControlAction::RunNow),
        "stop" | "stop-current" => Ok(ExecutionControlAction::Stop),
        "restart" => Ok(ExecutionControlAction::Restart),
        other => Err(CallableError::InvalidArguments(format!(
            "unknown control action {other:?}"
        ))),
    }
}

impl CallableHandler for ExecutionCallableHandler {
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
            let caller_uuid = deps
                .resolve_agent_uuid(&ctx.agent_id)
                .unwrap_or_else(|| ctx.agent_id.clone());

            match op {
                ExecutionOp::Create => {
                    let target_owner = match arguments.get("owner_agent_id").and_then(Value::as_str)
                    {
                        Some(requested) => {
                            let uuid = deps.resolve_agent_uuid(requested).ok_or_else(|| {
                                CallableError::InvalidArguments(format!(
                                    "unknown owner_agent_id {requested:?}"
                                ))
                            })?;
                            if !deps.is_self_or_descendant(&caller_uuid, &uuid) {
                                return Err(CallableError::PermissionDenied(
                                    "cannot create execution for an agent outside your subtree"
                                        .into(),
                                ));
                            }
                            uuid
                        }
                        None => caller_uuid.clone(),
                    };

                    let trigger_val = arguments.get("trigger").cloned().ok_or_else(|| {
                        CallableError::InvalidArguments("missing required field `trigger`".into())
                    })?;
                    let trigger: Trigger = serde_json::from_value(trigger_val).map_err(|e| {
                        CallableError::InvalidArguments(format!("invalid `trigger`: {e}"))
                    })?;

                    let target_val = arguments.get("target").cloned().ok_or_else(|| {
                        CallableError::InvalidArguments("missing required field `target`".into())
                    })?;
                    let target: Target = serde_json::from_value(target_val).map_err(|e| {
                        CallableError::InvalidArguments(format!("invalid `target`: {e}"))
                    })?;

                    let lifecycle: Lifecycle = match arguments.get("lifecycle") {
                        Some(v) if !v.is_null() => {
                            serde_json::from_value(v.clone()).map_err(|e| {
                                CallableError::InvalidArguments(format!("invalid `lifecycle`: {e}"))
                            })?
                        }
                        _ => Lifecycle::OneShot {
                            timeout_ms: None,
                            retry: None,
                        },
                    };

                    let environment: Environment = match arguments.get("environment") {
                        Some(v) if !v.is_null() => {
                            serde_json::from_value(v.clone()).map_err(|e| {
                                CallableError::InvalidArguments(format!(
                                    "invalid `environment`: {e}"
                                ))
                            })?
                        }
                        _ => ExecutionCallableDeps::infer_default_environment(&target),
                    };

                    let name = arguments
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let description = arguments
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let enabled = arguments
                        .get("enabled")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let id = deps.mint_or_parse_id(
                        arguments.get("id").and_then(Value::as_str),
                        name.as_deref(),
                    )?;
                    let capabilities = ExecutionCallableDeps::parse_capabilities_arg(
                        arguments.get("capabilities"),
                    )?;
                    let requested_grants = ExecutionCallableDeps::parse_capabilities_arg(
                        arguments.get("requested_grants"),
                    )?;
                    let limits: Option<ExecutionLimits> = match arguments.get("limits") {
                        Some(v) if !v.is_null() => {
                            Some(serde_json::from_value(v.clone()).map_err(|e| {
                                CallableError::InvalidArguments(format!("invalid `limits`: {e}"))
                            })?)
                        }
                        _ => None,
                    };
                    let sensitive_params: Vec<String> = match arguments.get("sensitive_params") {
                        Some(v) if !v.is_null() => {
                            serde_json::from_value(v.clone()).map_err(|e| {
                                CallableError::InvalidArguments(format!(
                                    "invalid `sensitive_params`: {e}"
                                ))
                            })?
                        }
                        _ => Vec::new(),
                    };

                    let spec = ExecutionSpec {
                        id,
                        owner_agent_id: target_owner,
                        display_name: name.or(description),
                        enabled,
                        trigger,
                        target,
                        lifecycle,
                        environment,
                        capabilities,
                        requested_grants,
                        limits,
                        sensitive_params,
                        owner_device_id: None,
                    };

                    let row = deps
                        .reconciler
                        .create_execution(spec)
                        .await
                        .map_err(|e| CallableError::InvalidArguments(e.to_string()))?;
                    let summary = project_execution_summary(
                        &row,
                        &deps.handle_for_uuid(&row.spec.owner_agent_id),
                    );
                    Ok(ok_json(
                        call_id,
                        json!({
                            "execution": summary,
                            "webhook_paths": webhook_paths_for_spec(&row.spec),
                        }),
                    ))
                }

                ExecutionOp::List => {
                    let owner_arg = arguments.get("owner_agent_id").and_then(Value::as_str);
                    let rows = match owner_arg {
                        Some("*") => deps
                            .reconciler
                            .list_executions(None)
                            .map_err(|e| CallableError::Internal(e.to_string()))?
                            .into_iter()
                            .filter(|r| {
                                deps.is_self_or_descendant(&caller_uuid, &r.spec.owner_agent_id)
                            })
                            .collect::<Vec<_>>(),
                        Some(specific) => {
                            let uuid = deps.resolve_agent_uuid(specific).ok_or_else(|| {
                                CallableError::InvalidArguments(format!(
                                    "unknown owner_agent_id {specific:?}"
                                ))
                            })?;
                            if !deps.is_self_or_descendant(&caller_uuid, &uuid) {
                                return Err(CallableError::PermissionDenied(
                                    "cannot list executions for an agent outside your subtree"
                                        .into(),
                                ));
                            }
                            deps.reconciler
                                .list_executions(Some(&uuid))
                                .map_err(|e| CallableError::Internal(e.to_string()))?
                        }
                        None => deps
                            .reconciler
                            .list_executions(Some(&caller_uuid))
                            .map_err(|e| CallableError::Internal(e.to_string()))?,
                    };

                    let view = arguments
                        .get("view")
                        .and_then(Value::as_str)
                        .unwrap_or("all");
                    let status_filter = arguments.get("status").and_then(Value::as_str);

                    let summaries: Vec<_> = rows
                        .iter()
                        .filter(|r| match view {
                            "automations" => lifecycle_kind_label(&r.spec.lifecycle) == "one_shot",
                            "services" => lifecycle_kind_label(&r.spec.lifecycle) == "persistent",
                            _ => true,
                        })
                        .filter(|r| match status_filter {
                            Some(st) => status_kind_label(r.runtime_status) == st,
                            None => true,
                        })
                        .map(|r| {
                            project_execution_summary(
                                r,
                                &deps.handle_for_uuid(&r.spec.owner_agent_id),
                            )
                        })
                        .collect();

                    Ok(ok_json(call_id, json!({ "executions": summaries })))
                }

                ExecutionOp::Get => {
                    let exec_id = arguments
                        .get("execution_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            CallableError::InvalidArguments("missing `execution_id`".into())
                        })?;
                    let history_limit = arguments
                        .get("history_limit")
                        .and_then(Value::as_u64)
                        .unwrap_or(20)
                        .clamp(1, 100) as usize;
                    let row = deps
                        .reconciler
                        .get_execution(exec_id)
                        .map_err(|e| CallableError::Internal(e.to_string()))?
                        .ok_or_else(|| {
                            CallableError::InvalidArguments(format!(
                                "execution {exec_id:?} not found"
                            ))
                        })?;
                    if !deps.is_self_or_descendant(&caller_uuid, &row.spec.owner_agent_id) {
                        return Err(CallableError::PermissionDenied(
                            "cannot inspect an execution outside your subtree".into(),
                        ));
                    }
                    let recent_fires = deps
                        .reconciler
                        .list_fire_records(exec_id, history_limit)
                        .unwrap_or_default();
                    let summary = project_execution_summary(
                        &row,
                        &deps.handle_for_uuid(&row.spec.owner_agent_id),
                    );
                    Ok(ok_json(
                        call_id,
                        json!({
                            "summary": summary,
                            "spec": row.spec,
                            "recent_fires": recent_fires,
                            "webhook_paths": webhook_paths_for_spec(&row.spec),
                        }),
                    ))
                }

                ExecutionOp::Update => {
                    let exec_id = arguments
                        .get("execution_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            CallableError::InvalidArguments("missing `execution_id`".into())
                        })?;
                    let existing = deps
                        .reconciler
                        .get_execution(exec_id)
                        .map_err(|e| CallableError::Internal(e.to_string()))?
                        .ok_or_else(|| {
                            CallableError::InvalidArguments(format!(
                                "execution {exec_id:?} not found"
                            ))
                        })?;
                    if !deps.is_self_or_descendant(&caller_uuid, &existing.spec.owner_agent_id) {
                        return Err(CallableError::PermissionDenied(
                            "cannot update an execution outside your subtree".into(),
                        ));
                    }
                    let mut spec = existing.spec;
                    if let Some(name) = arguments.get("name").and_then(Value::as_str) {
                        spec.display_name = (!name.is_empty()).then(|| name.to_owned());
                    } else if let Some(desc) = arguments.get("description").and_then(Value::as_str)
                    {
                        if spec.display_name.is_none() {
                            spec.display_name = (!desc.is_empty()).then(|| desc.to_owned());
                        }
                    }
                    if let Some(en) = arguments.get("enabled").and_then(Value::as_bool) {
                        spec.enabled = en;
                    }
                    if let Some(tr) = arguments.get("trigger") {
                        spec.trigger = serde_json::from_value(tr.clone()).map_err(|e| {
                            CallableError::InvalidArguments(format!("invalid `trigger`: {e}"))
                        })?;
                    }
                    if let Some(tg) = arguments.get("target") {
                        spec.target = serde_json::from_value(tg.clone()).map_err(|e| {
                            CallableError::InvalidArguments(format!("invalid `target`: {e}"))
                        })?;
                    }
                    if let Some(lc) = arguments.get("lifecycle") {
                        spec.lifecycle = serde_json::from_value(lc.clone()).map_err(|e| {
                            CallableError::InvalidArguments(format!("invalid `lifecycle`: {e}"))
                        })?;
                    }
                    if let Some(env) = arguments.get("environment") {
                        spec.environment = serde_json::from_value(env.clone()).map_err(|e| {
                            CallableError::InvalidArguments(format!("invalid `environment`: {e}"))
                        })?;
                    }
                    if arguments.get("capabilities").is_some() {
                        spec.capabilities = ExecutionCallableDeps::parse_capabilities_arg(
                            arguments.get("capabilities"),
                        )?;
                    }
                    if arguments.get("requested_grants").is_some() {
                        spec.requested_grants = ExecutionCallableDeps::parse_capabilities_arg(
                            arguments.get("requested_grants"),
                        )?;
                    }
                    if let Some(lim) = arguments.get("limits") {
                        spec.limits = if lim.is_null() {
                            None
                        } else {
                            Some(serde_json::from_value(lim.clone()).map_err(|e| {
                                CallableError::InvalidArguments(format!("invalid `limits`: {e}"))
                            })?)
                        };
                    }
                    if let Some(sp) = arguments.get("sensitive_params") {
                        spec.sensitive_params =
                            serde_json::from_value(sp.clone()).map_err(|e| {
                                CallableError::InvalidArguments(format!(
                                    "invalid `sensitive_params`: {e}"
                                ))
                            })?;
                    }

                    let row = deps
                        .reconciler
                        .update_execution(spec)
                        .await
                        .map_err(|e| CallableError::InvalidArguments(e.to_string()))?;
                    let summary = project_execution_summary(
                        &row,
                        &deps.handle_for_uuid(&row.spec.owner_agent_id),
                    );
                    Ok(ok_json(call_id, json!({ "execution": summary })))
                }

                ExecutionOp::Control => {
                    let exec_id = arguments
                        .get("execution_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            CallableError::InvalidArguments("missing `execution_id`".into())
                        })?;
                    let raw_action =
                        arguments
                            .get("action")
                            .and_then(Value::as_str)
                            .ok_or_else(|| {
                                CallableError::InvalidArguments("missing `action`".into())
                            })?;
                    let action = parse_action(raw_action)?;
                    let existing = deps
                        .reconciler
                        .get_execution(exec_id)
                        .map_err(|e| CallableError::Internal(e.to_string()))?
                        .ok_or_else(|| {
                            CallableError::InvalidArguments(format!(
                                "execution {exec_id:?} not found"
                            ))
                        })?;
                    if !deps.is_self_or_descendant(&caller_uuid, &existing.spec.owner_agent_id) {
                        return Err(CallableError::PermissionDenied(
                            "cannot control an execution outside your subtree".into(),
                        ));
                    }
                    let row = deps
                        .reconciler
                        .control_execution(exec_id, action)
                        .await
                        .map_err(|e| CallableError::InvalidArguments(e.to_string()))?;
                    let summary = project_execution_summary(
                        &row,
                        &deps.handle_for_uuid(&row.spec.owner_agent_id),
                    );
                    Ok(ok_json(call_id, json!({ "execution": summary })))
                }

                ExecutionOp::Delete => {
                    let exec_id = arguments
                        .get("execution_id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            CallableError::InvalidArguments("missing `execution_id`".into())
                        })?;
                    let existing = deps
                        .reconciler
                        .get_execution(exec_id)
                        .map_err(|e| CallableError::Internal(e.to_string()))?
                        .ok_or_else(|| {
                            CallableError::InvalidArguments(format!(
                                "execution {exec_id:?} not found"
                            ))
                        })?;
                    if !deps.is_self_or_descendant(&caller_uuid, &existing.spec.owner_agent_id) {
                        return Err(CallableError::PermissionDenied(
                            "cannot delete an execution outside your subtree".into(),
                        ));
                    }
                    let deleted = deps
                        .reconciler
                        .delete_execution(exec_id)
                        .await
                        .map_err(|e| CallableError::InvalidArguments(e.to_string()))?;
                    Ok(ok_json(
                        call_id,
                        json!({
                            "execution_id": exec_id,
                            "deleted": deleted,
                        }),
                    ))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use advance_runtime::callable_registry::InMemoryCallableRegistry;
    use advance_scheduler::execution_admission::ExecutionAdmissionEngine;
    use advance_scheduler::execution_reconciler::{
        BehaviorExecutionDispatcher, ExecutionFireContext, OneShotProgramDispatcher,
        PersistentProgramSupervisor, SingleWorkspaceLookup,
    };
    use advance_scheduler::execution_store::ExecutionStateStore;
    use advance_scheduler::hook::HookError;
    use advance_scheduler::trigger_bus::TriggerBusDispatchImpl;
    use advance_shared_types::execution::BehaviorSessionMode;
    use async_trait::async_trait;
    use std::path::Path;
    use tokio_util::sync::CancellationToken;

    struct NoopExecPorts;

    #[async_trait]
    impl BehaviorExecutionDispatcher for NoopExecPorts {
        async fn dispatch_behavior(
            &self,
            _spec: &ExecutionSpec,
            _prompt: &str,
            _mode: BehaviorSessionMode,
            _ctx: &ExecutionFireContext,
            _cancel: CancellationToken,
        ) -> Result<Value, HookError> {
            Ok(json!({}))
        }
    }

    #[async_trait]
    impl OneShotProgramDispatcher for NoopExecPorts {
        async fn dispatch_oneshot_program(
            &self,
            _spec: &ExecutionSpec,
            _entry: &ProgramEntrypoint,
            _ws: &Path,
            _ctx: &ExecutionFireContext,
            _cancel: CancellationToken,
        ) -> Result<Value, HookError> {
            Ok(json!({}))
        }
    }

    #[async_trait]
    impl PersistentProgramSupervisor for NoopExecPorts {
        async fn run_persistent_program(
            &self,
            _spec: &ExecutionSpec,
            _entry: &ProgramEntrypoint,
            _ws: &Path,
            _grace_ms: u64,
            _cancel: CancellationToken,
        ) -> Result<(), HookError> {
            Ok(())
        }
    }

    fn contains_secret_placeholder(s: &str) -> Option<String> {
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'-'
                        || bytes[end] == b'_'
                        || bytes[end] == b'.')
                {
                    end += 1;
                }
                if end > start && end < bytes.len() && bytes[end] == b'}' {
                    return Some(s[i..=end].to_owned());
                }
            }
            i += 1;
        }
        None
    }

    fn assert_arrays_define_items(path: &str, schema: &Value) {
        if let Some(obj) = schema.as_object() {
            if obj.get("type").and_then(Value::as_str) == Some("array") {
                assert!(
                    obj.get("items").is_some_and(Value::is_object),
                    "array schema at {path} must define an `items` schema object"
                );
            }
            for (k, v) in obj {
                assert_arrays_define_items(&format!("{path}.{k}"), v);
            }
        } else if let Some(arr) = schema.as_array() {
            for (idx, v) in arr.iter().enumerate() {
                assert_arrays_define_items(&format!("{path}[{idx}]"), v);
            }
        }
    }

    #[test]
    fn execution_callable_schemas_have_zero_secret_placeholders_and_strict_array_items() {
        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(ExecutionStateStore::open_lazy_for_home(tmp.path()).unwrap());
        let noop = Arc::new(NoopExecPorts);
        let reconciler = Arc::new(ExecutionReconciler::new(
            Arc::new(ExecutionAdmissionEngine::new()),
            store,
            Arc::new(SingleWorkspaceLookup {
                owner_agent_id: "root".into(),
                workspace_path: tmp.path().to_path_buf(),
            }),
            Arc::new(TriggerBusDispatchImpl::new()),
            Arc::clone(&noop) as Arc<dyn BehaviorExecutionDispatcher>,
            Arc::clone(&noop) as Arc<dyn OneShotProgramDispatcher>,
            noop as Arc<dyn PersistentProgramSupervisor>,
            CancellationToken::new(),
        ));

        let reg = InMemoryCallableRegistry::new();
        register_execution_callables(
            &reg,
            ExecutionCallableDeps {
                reconciler,
                root_agent_id: "root".into(),
                root_handle: "root".into(),
                agent_tree: None,
            },
        );
        let specs = reg.list_for_capabilities(&[String::from("lifecycle")]);
        assert_eq!(specs.len(), 6);
        for spec in &specs {
            let wire = serde_json::to_string(&json!({
                "type": "function",
                "function": {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": spec.parameters,
                }
            }))
            .unwrap();
            assert_eq!(
                contains_secret_placeholder(&wire),
                None,
                "callable {} contains cap-http secret placeholder token in serialized tool wire payload",
                spec.name
            );
            assert_arrays_define_items(&spec.name, &spec.parameters);
        }
    }
}

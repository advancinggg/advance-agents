//! `CONTRACT-262` — Orthogonal 4-Axis Agent-Owned Executions Client API family.
//!
//! Routes:
//! - `GET    /client/agents/{agent_id}/executions`       list executions owned by `{agent_id}` (`ReadRuns`)
//! - `POST   /client/agents/{agent_id}/executions`       create execution owned by `{agent_id}` (`ControlRuns`, mutation)
//! - `GET    /client/executions`                         list executions across the Home (`ReadRuns`)
//! - `POST   /client/executions:query`                   query executions across the Home (`ReadRuns`, post-read)
//! - `GET    /client/executions/{execution_id}`          read execution spec + runtime status + fire ledger (`ReadRuns`)
//! - `POST   /client/executions/{execution_id}:update`   update execution spec (`ControlRuns`, mutation; also HTTP `PATCH`)
//! - `POST   /client/executions/{execution_id}:delete`   delete execution (`ControlRuns`, mutation; also HTTP `DELETE`)
//! - `POST   /client/executions/{execution_id}:pause`    pause execution (`ControlRuns`, mutation)
//! - `POST   /client/executions/{execution_id}:resume`   resume execution (`ControlRuns`, mutation)
//! - `POST   /client/executions/{execution_id}:run`      trigger immediate execution fire (`ControlRuns`, mutation)
//! - `POST   /client/executions/{execution_id}:stop`     stop active fire / persistent service (`ControlRuns`, mutation)
//! - `POST   /client/executions/{execution_id}:restart`  restart persistent service / re-fire (`ControlRuns`, mutation)

use advance_shared_types::agent_tree::Capability;
use advance_shared_types::execution::{
    Environment, ExecutionControlAction, ExecutionFireRecord, ExecutionId, ExecutionLimits,
    ExecutionRuntimeStatus, ExecutionSpec, Lifecycle, Target, Trigger,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agents::{validate_agent_id, MAX_CONTROL_REASON_BYTES, MAX_DISPLAY_NAME_BYTES};
use crate::api::{ClientApi, HandlerCtx, HandlerSpec};
use crate::envelope::{ClientError, ClientErrorCode};
use crate::provider::{provider_or_unavailable, ExecutionsProviderSlot, ProviderError};
use crate::request::Method;
use crate::routes;
use crate::session::Scope;

/// Maximum optional description length on an execution create/update request.
pub const MAX_EXECUTION_DESCRIPTION_BYTES: usize = 2048;
/// Maximum query page limit on `/client/executions` and `/client/executions:query`.
pub const MAX_EXECUTION_QUERY_LIMIT: usize = 500;

// ── DTOs (CONTRACT-192 / CONTRACT-262 schema components) ─────────────────────────────────────

/// Summary projection of one Agent-owned execution (`Automation` when `OneShot`, `Service` when
/// `Persistent`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientExecutionSummary {
    pub execution_id: String,
    /// Owning Agent handle (`root`, `research`, ...).
    pub owner_agent_id: String,
    /// Owning Agent immutable UUID.
    pub owner_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub enabled: bool,
    /// `"immediate" | "manual" | "startup" | "time" | "event" | "any_of"`.
    pub trigger_kind: String,
    /// `"behavior" | "program"`.
    pub target_kind: String,
    /// `"one_shot" | "persistent"`.
    pub lifecycle_kind: String,
    pub environment: Environment,
    pub status: ExecutionRuntimeStatus,
    pub fire_count: u64,
    pub consecutive_failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fired_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_fire_at_ms: Option<i64>,
    pub updated_at_ms: i64,
}

/// Full execution detail (`GET /client/executions/{execution_id}`, create, update, control).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientExecutionDetail {
    pub summary: ClientExecutionSummary,
    pub spec: ExecutionSpec,
    #[serde(default)]
    pub recent_fires: Vec<ExecutionFireRecord>,
    #[serde(default)]
    pub webhook_paths: Vec<String>,
}

/// Collection wrapper returned by `GET /client/agents/{agent_id}/executions`,
/// `GET /client/executions`, and `POST /client/executions:query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientExecutionList {
    pub executions: Vec<ClientExecutionSummary>,
}

/// Response of `POST /client/executions/{execution_id}:delete` / `DELETE /client/executions/{execution_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientExecutionDeleteResult {
    pub execution_id: String,
    pub deleted: bool,
}

/// Request body of `POST /client/agents/{agent_id}/executions`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientCreateExecutionRequest {
    /// Optional explicit execution ID (`^[a-z0-9][a-z0-9_-]{0,63}$`). Derived from `name` or
    /// minted when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    pub trigger: Trigger,
    pub target: Target,
    pub lifecycle: Lifecycle,
    pub environment: Environment,
    #[serde(
        default,
        deserialize_with = "advance_shared_types::execution::deserialize_flexible_capabilities"
    )]
    pub capabilities: Vec<Capability>,
    #[serde(
        default,
        deserialize_with = "advance_shared_types::execution::deserialize_flexible_capabilities"
    )]
    pub requested_grants: Vec<Capability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ExecutionLimits>,
    #[serde(default)]
    pub sensitive_params: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_device_id: Option<String>,
}

/// Request body of `POST /client/executions/{execution_id}:update` /
/// `PATCH /client/executions/{execution_id}`. At least one field is required.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientUpdateExecutionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger: Option<Trigger>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Target>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<Lifecycle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<Environment>,
    #[serde(
        default,
        deserialize_with = "advance_shared_types::execution::deserialize_opt_flexible_capabilities",
        skip_serializing_if = "Option::is_none"
    )]
    pub capabilities: Option<Vec<Capability>>,
    #[serde(
        default,
        deserialize_with = "advance_shared_types::execution::deserialize_opt_flexible_capabilities",
        skip_serializing_if = "Option::is_none"
    )]
    pub requested_grants: Option<Vec<Capability>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ExecutionLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitive_params: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_device_id: Option<String>,
}

impl ClientUpdateExecutionRequest {
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.description.is_none()
            && self.enabled.is_none()
            && self.trigger.is_none()
            && self.target.is_none()
            && self.lifecycle.is_none()
            && self.environment.is_none()
            && self.capabilities.is_none()
            && self.requested_grants.is_none()
            && self.limits.is_none()
            && self.sensitive_params.is_none()
            && self.owner_device_id.is_none()
    }
}

/// Filter/query body of `GET /client/executions` and `POST /client/executions:query`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientExecutionQueryRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    /// Optional `"one_shot"` or `"persistent"` filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_kind: Option<String>,
    /// Optional `"armed" | "running" | "paused" | "completed" | "failed" | "degraded"` filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// Optional body of `:pause`, `:resume`, `:run`, `:stop`, `:restart`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientExecutionControlRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

// ── Validation helpers ───────────────────────────────────────────────────────────────────────

pub fn validate_execution_id(id: &str) -> Result<(), ClientError> {
    ExecutionId::try_new(id)
        .map(|_| ())
        .map_err(|_| ClientError::new(ClientErrorCode::InvalidRequest, "invalid execution_id"))
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &Value) -> Result<T, ClientError> {
    serde_json::from_value(body.clone())
        .map_err(|_| ClientError::new(ClientErrorCode::InvalidRequest, "invalid request body"))
}

fn mark_provider_entry(ctx: &HandlerCtx) -> Result<(), ClientError> {
    if let Some(m) = &ctx.mutation {
        m.mark_provider_entry()?;
    }
    Ok(())
}

fn validate_create_request(req: &ClientCreateExecutionRequest) -> Result<(), ClientError> {
    if let Some(id) = req.id.as_deref() {
        validate_execution_id(id)?;
    }
    if let Some(name) = req.name.as_deref() {
        if name.is_empty() || name.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "invalid execution name",
            ));
        }
    }
    if let Some(desc) = req.description.as_deref() {
        if desc.len() > MAX_EXECUTION_DESCRIPTION_BYTES {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "execution description exceeds maximum length",
            ));
        }
    }
    Ok(())
}

fn validate_update_request(req: &ClientUpdateExecutionRequest) -> Result<(), ClientError> {
    if req.is_empty() {
        return Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "at least one field is required",
        ));
    }
    if let Some(name) = req.name.as_deref() {
        if name.len() > MAX_DISPLAY_NAME_BYTES {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "invalid execution name",
            ));
        }
    }
    if let Some(desc) = req.description.as_deref() {
        if desc.len() > MAX_EXECUTION_DESCRIPTION_BYTES {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "execution description exceeds maximum length",
            ));
        }
    }
    Ok(())
}

fn validate_query_request(req: &ClientExecutionQueryRequest) -> Result<(), ClientError> {
    if let Some(agent_id) = req.agent_id.as_deref() {
        validate_agent_id(agent_id)?;
    }
    if let Some(lk) = req.lifecycle_kind.as_deref() {
        if !matches!(lk, "one_shot" | "one-shot" | "persistent") {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "invalid lifecycle_kind filter",
            ));
        }
    }
    if let Some(st) = req.status.as_deref() {
        if !matches!(
            st,
            "armed" | "running" | "paused" | "completed" | "failed" | "degraded"
        ) {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "invalid status filter",
            ));
        }
    }
    if let Some(limit) = req.limit {
        if limit == 0 || limit > MAX_EXECUTION_QUERY_LIMIT {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "invalid limit",
            ));
        }
    }
    Ok(())
}

fn validate_control_request(req: &ClientExecutionControlRequest) -> Result<(), ClientError> {
    if let Some(reason) = req.reason.as_deref() {
        if reason.len() > MAX_CONTROL_REASON_BYTES || reason.chars().any(char::is_control) {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "invalid control reason",
            ));
        }
    }
    Ok(())
}

// ── Route registration ───────────────────────────────────────────────────────────────────────

pub(crate) fn register(api: &mut ClientApi, slot: ExecutionsProviderSlot) {
    // GET /client/agents/{agent_id}/executions
    let s = slot.clone();
    api.register_templated(
        Method::Get,
        routes::TPL_AGENT_EXECUTIONS,
        HandlerSpec::read(true, move |ctx| {
            let agent_id = ctx.path_param("agent_id")?;
            validate_agent_id(&agent_id)?;
            let provider = provider_or_unavailable(&s)?;
            let list = provider
                .list_agent_executions(&agent_id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(list).expect("ClientExecutionList serializes"))
        })
        .with_scopes(vec![Scope::ReadRuns]),
    );

    // POST /client/agents/{agent_id}/executions
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_AGENT_EXECUTIONS,
        HandlerSpec::mutation(true, move |ctx| {
            let agent_id = ctx.path_param("agent_id")?;
            validate_agent_id(&agent_id)?;
            let req: ClientCreateExecutionRequest = parse_body(&ctx.body)?;
            validate_create_request(&req)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let detail = provider
                .create_execution(&agent_id, &req)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(detail).expect("ClientExecutionDetail serializes"))
        })
        .with_scopes(vec![Scope::ControlRuns]),
    );

    // GET /client/executions
    let s = slot.clone();
    api.register(
        Method::Get,
        routes::PATH_EXECUTIONS,
        HandlerSpec::read(true, move |ctx| {
            let req: ClientExecutionQueryRequest = if ctx.body.is_null() {
                ClientExecutionQueryRequest::default()
            } else {
                parse_body(&ctx.body)?
            };
            validate_query_request(&req)?;
            let provider = provider_or_unavailable(&s)?;
            let list = provider
                .query_executions(&req)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(list).expect("ClientExecutionList serializes"))
        })
        .with_scopes(vec![Scope::ReadRuns]),
    );

    // POST /client/executions:query (post-read)
    let s = slot.clone();
    api.register(
        Method::Post,
        routes::PATH_EXECUTIONS_QUERY,
        HandlerSpec::post_read(true, move |ctx| {
            let req: ClientExecutionQueryRequest = if ctx.body.is_null() {
                ClientExecutionQueryRequest::default()
            } else {
                parse_body(&ctx.body)?
            };
            validate_query_request(&req)?;
            let provider = provider_or_unavailable(&s)?;
            let list = provider
                .query_executions(&req)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(list).expect("ClientExecutionList serializes"))
        })
        .with_scopes(vec![Scope::ReadRuns]),
    );

    // GET /client/executions/{execution_id}
    let s = slot.clone();
    api.register_templated(
        Method::Get,
        routes::TPL_EXECUTION_GET,
        HandlerSpec::read(true, move |ctx| {
            let execution_id = ctx.path_param("execution_id")?;
            validate_execution_id(&execution_id)?;
            let provider = provider_or_unavailable(&s)?;
            let detail = provider
                .get_execution(&execution_id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(detail).expect("ClientExecutionDetail serializes"))
        })
        .with_scopes(vec![Scope::ReadRuns]),
    );

    // POST /client/executions/{execution_id}:update (also HTTP PATCH /client/executions/{execution_id})
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_EXECUTION_UPDATE,
        HandlerSpec::mutation(true, move |ctx| {
            let execution_id = ctx.path_param("execution_id")?;
            validate_execution_id(&execution_id)?;
            let req: ClientUpdateExecutionRequest = parse_body(&ctx.body)?;
            validate_update_request(&req)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let detail = provider
                .update_execution(&execution_id, &req)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(detail).expect("ClientExecutionDetail serializes"))
        })
        .with_scopes(vec![Scope::ControlRuns]),
    );

    // POST /client/executions/{execution_id}:delete (also HTTP DELETE /client/executions/{execution_id})
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_EXECUTION_DELETE,
        HandlerSpec::mutation(true, move |ctx| {
            let execution_id = ctx.path_param("execution_id")?;
            validate_execution_id(&execution_id)?;
            if !ctx.body.is_null() {
                let obj = ctx.body.as_object().ok_or_else(|| {
                    ClientError::new(ClientErrorCode::InvalidRequest, "invalid request body")
                })?;
                if !obj.is_empty() {
                    return Err(ClientError::new(
                        ClientErrorCode::InvalidRequest,
                        "unexpected fields in delete body",
                    ));
                }
            }
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let result = provider
                .delete_execution(&execution_id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(result).expect("ClientExecutionDeleteResult serializes"))
        })
        .with_scopes(vec![Scope::ControlRuns]),
    );

    // Control actions: :pause, :resume, :run, :stop, :restart
    for (tpl, action) in [
        (routes::TPL_EXECUTION_PAUSE, ExecutionControlAction::Pause),
        (routes::TPL_EXECUTION_RESUME, ExecutionControlAction::Resume),
        (routes::TPL_EXECUTION_RUN, ExecutionControlAction::RunNow),
        (routes::TPL_EXECUTION_STOP, ExecutionControlAction::Stop),
        (
            routes::TPL_EXECUTION_RESTART,
            ExecutionControlAction::Restart,
        ),
    ] {
        let s = slot.clone();
        api.register_templated(
            Method::Post,
            tpl,
            HandlerSpec::mutation(true, move |ctx| {
                let execution_id = ctx.path_param("execution_id")?;
                validate_execution_id(&execution_id)?;
                let req: ClientExecutionControlRequest = if ctx.body.is_null() {
                    ClientExecutionControlRequest::default()
                } else {
                    parse_body(&ctx.body)?
                };
                validate_control_request(&req)?;
                let provider = provider_or_unavailable(&s)?;
                mark_provider_entry(ctx)?;
                let detail = provider
                    .control_execution(&execution_id, action, req.reason.as_deref())
                    .map_err(ProviderError::into_client_error)?;
                Ok(serde_json::to_value(detail).expect("ClientExecutionDetail serializes"))
            })
            .with_scopes(vec![Scope::ControlRuns]),
        );
    }
}

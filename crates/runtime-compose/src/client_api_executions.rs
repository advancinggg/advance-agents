//! Production `ExecutionsAdminProvider` (`CONTRACT-262`) over `ExecutionReconciler`.

use std::sync::{mpsc, Arc};

use advance_client_api::executions::{
    ClientCreateExecutionRequest, ClientExecutionDeleteResult, ClientExecutionDetail,
    ClientExecutionList, ClientExecutionQueryRequest, ClientExecutionSummary,
    ClientUpdateExecutionRequest, MAX_EXECUTION_QUERY_LIMIT,
};
use advance_client_api::{ExecutionsAdminProvider, ProviderError};
use advance_scheduler::execution_reconciler::ExecutionReconciler;
use advance_scheduler::execution_store::ExecutionRuntimeRow;
use advance_scheduler::types::SpawnError as SchedulerSpawnError;
use advance_shared_types::agent_tree::{derive_agent_id, AgentId};
use advance_shared_types::execution::{
    EventSource, ExecutionControlAction, ExecutionId, ExecutionRuntimeStatus,
    ExecutionSpec, Lifecycle, Target, Trigger,
};
use advance_shared_types::process_policy::PROCESS_FORBIDDEN;
use cap_lifecycle::AgentTreeStore;
use uuid::Uuid;

use crate::client_api_adapters::{track, AdapterWorker, WorkerControl};

const DEFAULT_RECENT_FIRES_LIMIT: usize = 25;

enum ExecutionsJob {
    Create {
        spec: ExecutionSpec,
        reply: mpsc::Sender<Result<ExecutionRuntimeRow, SchedulerSpawnError>>,
    },
    Update {
        spec: ExecutionSpec,
        reply: mpsc::Sender<Result<ExecutionRuntimeRow, SchedulerSpawnError>>,
    },
    Control {
        execution_id: String,
        action: ExecutionControlAction,
        reply: mpsc::Sender<Result<ExecutionRuntimeRow, SchedulerSpawnError>>,
    },
    Delete {
        execution_id: String,
        reply: mpsc::Sender<Result<bool, SchedulerSpawnError>>,
    },
}

/// Production Client API adapter for `/client/agents/{agent_id}/executions` and
/// `/client/executions*`.
pub struct WiredExecutionsAdminProvider {
    reconciler: Arc<ExecutionReconciler>,
    root_agent_id: String,
    root_handle: String,
    agent_tree: Option<Arc<AgentTreeStore>>,
    jobs: Arc<AdapterWorker<ExecutionsJob>>,
}

impl WiredExecutionsAdminProvider {
    pub fn new(
        reconciler: Arc<ExecutionReconciler>,
        root_agent_id: String,
        root_handle: String,
        agent_tree: Option<Arc<AgentTreeStore>>,
    ) -> Self {
        Self::new_tracked(
            reconciler,
            root_agent_id,
            root_handle,
            agent_tree,
            &mut Vec::new(),
        )
    }

    pub(crate) fn new_tracked(
        reconciler: Arc<ExecutionReconciler>,
        root_agent_id: String,
        root_handle: String,
        agent_tree: Option<Arc<AgentTreeStore>>,
        workers: &mut Vec<Arc<dyn WorkerControl>>,
    ) -> Self {
        let worker_rec = Arc::clone(&reconciler);
        let jobs = AdapterWorker::spawn_or_closed(
            "advance-client-executions",
            move |receiver: mpsc::Receiver<ExecutionsJob>| {
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(_) => return,
                };
                while let Ok(job) = receiver.recv() {
                    match job {
                        ExecutionsJob::Create { spec, reply } => {
                            let _ = reply.send(runtime.block_on(worker_rec.create_execution(spec)));
                        }
                        ExecutionsJob::Update { spec, reply } => {
                            let _ = reply.send(runtime.block_on(worker_rec.update_execution(spec)));
                        }
                        ExecutionsJob::Control {
                            execution_id,
                            action,
                            reply,
                        } => {
                            let _ = reply.send(
                                runtime.block_on(
                                    worker_rec.control_execution(&execution_id, action),
                                ),
                            );
                        }
                        ExecutionsJob::Delete {
                            execution_id,
                            reply,
                        } => {
                            let _ = reply
                                .send(runtime.block_on(worker_rec.delete_execution(&execution_id)));
                        }
                    }
                }
            },
        );
        track(&jobs, workers);
        Self {
            reconciler,
            root_agent_id,
            root_handle,
            agent_tree,
            jobs,
        }
    }

    fn resolve_owner_uuid(&self, agent_id_or_handle: &str) -> Result<String, ProviderError> {
        let bare = agent_id_or_handle
            .strip_prefix("agent:")
            .unwrap_or(agent_id_or_handle);
        if let Some(tree) = self.agent_tree.as_ref() {
            if let Some(node) = tree
                .node_by_handle(bare)
                .or_else(|| tree.get_node(&AgentId(bare.to_owned())))
            {
                return Ok(node.id.0);
            }
            return Err(ProviderError::NotFound("agent".into()));
        }
        if bare == self.root_handle || bare == self.root_agent_id || bare == "root" {
            Ok(self.root_agent_id.clone())
        } else {
            Err(ProviderError::NotFound("agent".into()))
        }
    }

    fn handle_for_uuid(&self, owner_uuid: &str) -> String {
        if let Some(tree) = self.agent_tree.as_ref() {
            if let Some(h) = tree.handle(&AgentId(owner_uuid.to_owned())) {
                return h;
            }
        }
        if owner_uuid == self.root_agent_id {
            self.root_handle.clone()
        } else {
            owner_uuid.to_owned()
        }
    }

    fn project_summary(&self, row: &ExecutionRuntimeRow) -> ClientExecutionSummary {
        project_execution_summary(row, &self.handle_for_uuid(&row.spec.owner_agent_id))
    }

    fn project_detail(&self, row: ExecutionRuntimeRow) -> ClientExecutionDetail {
        let summary = self.project_summary(&row);
        let recent_fires = self
            .reconciler
            .list_fire_records(row.spec.id.as_str(), DEFAULT_RECENT_FIRES_LIMIT)
            .unwrap_or_default();
        let webhook_paths = webhook_paths_for_spec(&row.spec);
        ClientExecutionDetail {
            summary,
            spec: row.spec,
            recent_fires,
            webhook_paths,
        }
    }

    fn settle_execution_id(
        &self,
        explicit: Option<&str>,
        name: Option<&str>,
    ) -> Result<ExecutionId, ProviderError> {
        if let Some(id) = explicit {
            return ExecutionId::try_new(id)
                .map_err(|e| ProviderError::InvalidRequest(format!("invalid execution id: {e}")));
        }
        if let Some(derived) = name.and_then(derive_agent_id) {
            let stem = derived.trim_start_matches(['-', '_']);
            if !stem.is_empty() {
                let candidate = stem[..stem.len().min(56)].to_ascii_lowercase();
                if let Ok(id) = ExecutionId::try_new(&candidate) {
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
                    let suffixed = format!("{}-{n}", &candidate[..candidate.len().min(52)]);
                    if let Ok(id) = ExecutionId::try_new(&suffixed) {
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
            .map_err(|e| ProviderError::InvalidRequest(format!("mint execution id: {e}")))
    }
}

impl Drop for WiredExecutionsAdminProvider {
    fn drop(&mut self) {
        self.jobs.close();
    }
}

pub(crate) fn trigger_kind_label(trigger: &Trigger) -> &'static str {
    match trigger {
        Trigger::Immediate => "immediate",
        Trigger::Manual => "manual",
        Trigger::Startup => "startup",
        Trigger::Time(_) => "time",
        Trigger::Event(_) => "event",
        Trigger::AnyOf { .. } => "any_of",
    }
}

pub(crate) fn target_kind_label(target: &Target) -> &'static str {
    match target {
        Target::Behavior { .. } => "behavior",
        Target::Program { .. } => "program",
    }
}

pub(crate) fn lifecycle_kind_label(lifecycle: &Lifecycle) -> &'static str {
    match lifecycle {
        Lifecycle::OneShot { .. } => "one_shot",
        Lifecycle::Persistent { .. } => "persistent",
    }
}

pub(crate) fn status_kind_label(status: ExecutionRuntimeStatus) -> &'static str {
    match status {
        ExecutionRuntimeStatus::Armed => "armed",
        ExecutionRuntimeStatus::Running => "running",
        ExecutionRuntimeStatus::Paused => "paused",
        ExecutionRuntimeStatus::Completed => "completed",
        ExecutionRuntimeStatus::Failed => "failed",
        ExecutionRuntimeStatus::Degraded => "degraded",
    }
}

pub(crate) fn project_execution_summary(
    row: &ExecutionRuntimeRow,
    owner_handle: &str,
) -> ClientExecutionSummary {
    ClientExecutionSummary {
        execution_id: row.spec.id.as_str().to_owned(),
        owner_agent_id: owner_handle.to_owned(),
        owner_id: row.spec.owner_agent_id.clone(),
        name: row.spec.display_name.clone(),
        description: None,
        enabled: row.spec.enabled,
        trigger_kind: trigger_kind_label(&row.spec.trigger).to_owned(),
        target_kind: target_kind_label(&row.spec.target).to_owned(),
        lifecycle_kind: lifecycle_kind_label(&row.spec.lifecycle).to_owned(),
        environment: row.spec.environment,
        status: row.runtime_status,
        fire_count: row.fire_count,
        consecutive_failures: row.consecutive_failures,
        last_fired_at_ms: row.last_fired_at_ms,
        next_fire_at_ms: row.expected_next_fire_at_ms,
        updated_at_ms: row.updated_at_ms,
    }
}

pub(crate) fn webhook_paths_for_spec(spec: &ExecutionSpec) -> Vec<String> {
    fn has_webhook(trigger: &Trigger, custom: &mut Vec<String>) -> bool {
        match trigger {
            Trigger::Event(ev) => match &ev.source {
                EventSource::Webhook { path, .. } => {
                    if let Some(p) = path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        let norm = if p.starts_with('/') {
                            p.to_owned()
                        } else {
                            format!("/{p}")
                        };
                        custom.push(norm);
                    }
                    true
                }
                _ => false,
            },
            Trigger::AnyOf { triggers: arms } => {
                let mut any = false;
                for arm in arms {
                    if has_webhook(arm, custom) {
                        any = true;
                    }
                }
                any
            }
            _ => false,
        }
    }

    let mut custom = Vec::new();
    if !has_webhook(&spec.trigger, &mut custom) {
        return Vec::new();
    }
    let mut paths = vec![
        format!("/webhooks/{}", spec.id.as_str()),
        format!("/client/webhooks/{}", spec.id.as_str()),
    ];
    for c in custom {
        if !paths.contains(&c) {
            paths.push(c);
        }
    }
    paths
}

pub(crate) fn map_spawn_error(err: SchedulerSpawnError) -> ProviderError {
    match err {
        SchedulerSpawnError::AlreadyExists(msg) => ProviderError::AlreadyExists(msg),
        SchedulerSpawnError::SubsetViolation(msg) => ProviderError::InvalidRequest(msg),
        SchedulerSpawnError::CapabilityDenied(msg) => {
            if msg.contains(PROCESS_FORBIDDEN) {
                ProviderError::ProcessForbidden(msg)
            } else {
                ProviderError::InvalidRequest(msg)
            }
        }
        SchedulerSpawnError::ResourceLimit(msg) => ProviderError::InvalidState(msg),
        SchedulerSpawnError::InvalidConfig(msg) => {
            if msg.contains("not found") {
                ProviderError::NotFound(msg)
            } else if msg.contains("device_fenced") {
                ProviderError::InvalidState(msg)
            } else {
                ProviderError::InvalidRequest(msg)
            }
        }
    }
}

impl ExecutionsAdminProvider for WiredExecutionsAdminProvider {
    fn list_agent_executions(&self, agent_id: &str) -> Result<ClientExecutionList, ProviderError> {
        let owner_uuid = self.resolve_owner_uuid(agent_id)?;
        let rows = self
            .reconciler
            .list_executions(Some(&owner_uuid))
            .map_err(map_spawn_error)?;
        Ok(ClientExecutionList {
            executions: rows.iter().map(|r| self.project_summary(r)).collect(),
        })
    }

    fn query_executions(
        &self,
        query: &ClientExecutionQueryRequest,
    ) -> Result<ClientExecutionList, ProviderError> {
        let owner_filter = match query.agent_id.as_deref() {
            Some(agent_id) => Some(self.resolve_owner_uuid(agent_id)?),
            None => None,
        };
        let rows = self
            .reconciler
            .list_executions(owner_filter.as_deref())
            .map_err(map_spawn_error)?;
        let limit = query
            .limit
            .unwrap_or(MAX_EXECUTION_QUERY_LIMIT)
            .min(MAX_EXECUTION_QUERY_LIMIT);
        let mut executions = Vec::new();
        for row in &rows {
            if let Some(lk) = query.lifecycle_kind.as_deref() {
                let norm_lk = if lk == "one-shot" { "one_shot" } else { lk };
                if lifecycle_kind_label(&row.spec.lifecycle) != norm_lk {
                    continue;
                }
            }
            if let Some(st) = query.status.as_deref() {
                if status_kind_label(row.runtime_status) != st {
                    continue;
                }
            }
            executions.push(self.project_summary(row));
            if executions.len() >= limit {
                break;
            }
        }
        Ok(ClientExecutionList { executions })
    }

    fn get_execution(&self, execution_id: &str) -> Result<ClientExecutionDetail, ProviderError> {
        let row = self
            .reconciler
            .get_execution(execution_id)
            .map_err(map_spawn_error)?
            .ok_or_else(|| ProviderError::NotFound("execution".into()))?;
        Ok(self.project_detail(row))
    }

    fn create_execution(
        &self,
        agent_id: &str,
        request: &ClientCreateExecutionRequest,
    ) -> Result<ClientExecutionDetail, ProviderError> {
        let owner_uuid = self.resolve_owner_uuid(agent_id)?;
        let id = self.settle_execution_id(request.id.as_deref(), request.name.as_deref())?;
        let spec = ExecutionSpec {
            id,
            owner_agent_id: owner_uuid,
            display_name: request.name.clone().or_else(|| request.description.clone()),
            enabled: request.enabled.unwrap_or(true),
            trigger: request.trigger.clone(),
            target: request.target.clone(),
            lifecycle: request.lifecycle.clone(),
            environment: request.environment,
            capabilities: request.capabilities.clone(),
            requested_grants: request.requested_grants.clone(),
            limits: request.limits.clone(),
            sensitive_params: request.sensitive_params.clone(),
            owner_device_id: request.owner_device_id.clone(),
        };
        let (reply, response) = mpsc::channel();
        self.jobs
            .submit(ExecutionsJob::Create { spec, reply })
            .map_err(|_| ProviderError::Unavailable("executions worker stopped".into()))?;
        let row = response
            .recv()
            .map_err(|_| ProviderError::Unavailable("executions worker disconnected".into()))?
            .map_err(map_spawn_error)?;
        Ok(self.project_detail(row))
    }

    fn update_execution(
        &self,
        execution_id: &str,
        request: &ClientUpdateExecutionRequest,
    ) -> Result<ClientExecutionDetail, ProviderError> {
        let existing = self
            .reconciler
            .get_execution(execution_id)
            .map_err(map_spawn_error)?
            .ok_or_else(|| ProviderError::NotFound("execution".into()))?;
        let mut spec = existing.spec;
        if let Some(name) = &request.name {
            spec.display_name = (!name.is_empty()).then(|| name.clone());
        } else if let Some(desc) = &request.description {
            if spec.display_name.is_none() {
                spec.display_name = (!desc.is_empty()).then(|| desc.clone());
            }
        }
        if let Some(enabled) = request.enabled {
            spec.enabled = enabled;
        }
        if let Some(trigger) = &request.trigger {
            spec.trigger = trigger.clone();
        }
        if let Some(target) = &request.target {
            spec.target = target.clone();
        }
        if let Some(lifecycle) = &request.lifecycle {
            spec.lifecycle = lifecycle.clone();
        }
        if let Some(environment) = request.environment {
            spec.environment = environment;
        }
        if let Some(caps) = &request.capabilities {
            spec.capabilities = caps.clone();
        }
        if let Some(grants) = &request.requested_grants {
            spec.requested_grants = grants.clone();
        }
        if let Some(limits) = &request.limits {
            spec.limits = Some(limits.clone());
        }
        if let Some(sensitive) = &request.sensitive_params {
            spec.sensitive_params = sensitive.clone();
        }
        if let Some(dev) = &request.owner_device_id {
            spec.owner_device_id = (!dev.is_empty()).then(|| dev.clone());
        }

        let (reply, response) = mpsc::channel();
        self.jobs
            .submit(ExecutionsJob::Update { spec, reply })
            .map_err(|_| ProviderError::Unavailable("executions worker stopped".into()))?;
        let row = response
            .recv()
            .map_err(|_| ProviderError::Unavailable("executions worker disconnected".into()))?
            .map_err(map_spawn_error)?;
        Ok(self.project_detail(row))
    }

    fn control_execution(
        &self,
        execution_id: &str,
        action: ExecutionControlAction,
        _reason: Option<&str>,
    ) -> Result<ClientExecutionDetail, ProviderError> {
        let (reply, response) = mpsc::channel();
        self.jobs
            .submit(ExecutionsJob::Control {
                execution_id: execution_id.to_owned(),
                action,
                reply,
            })
            .map_err(|_| ProviderError::Unavailable("executions worker stopped".into()))?;
        let row = response
            .recv()
            .map_err(|_| ProviderError::Unavailable("executions worker disconnected".into()))?
            .map_err(map_spawn_error)?;
        Ok(self.project_detail(row))
    }

    fn delete_execution(
        &self,
        execution_id: &str,
    ) -> Result<ClientExecutionDeleteResult, ProviderError> {
        let (reply, response) = mpsc::channel();
        self.jobs
            .submit(ExecutionsJob::Delete {
                execution_id: execution_id.to_owned(),
                reply,
            })
            .map_err(|_| ProviderError::Unavailable("executions worker stopped".into()))?;
        let deleted = response
            .recv()
            .map_err(|_| ProviderError::Unavailable("executions worker disconnected".into()))?
            .map_err(map_spawn_error)?;
        if !deleted {
            return Err(ProviderError::NotFound("execution".into()));
        }
        Ok(ClientExecutionDeleteResult {
            execution_id: execution_id.to_owned(),
            deleted: true,
        })
    }
}

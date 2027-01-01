//! Production `ContractorsProvider` (`CONTRACT-255`) adapter over [`cap_contractors::ContractorsManager`].

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use advance_client_api::{map_contractor_error, ClientError, ClientErrorCode, ContractorsProvider};
use cap_contractors::{
    CommissionRequest, ContractorNetworkMode, ContractorRunParams, ContractorSettingsPatch,
    ContractorsManager, VendorSignInOptions, CONTRACTORS_CAPABILITY,
};
use chrono::Utc;
use serde::Serialize;
use serde_json::Value;

use crate::agent_config::{
    ensure_yaml_declares_capability, read_agent_yaml, yaml_explicitly_disables_capability,
};
use crate::callables::AgentCapsLookup;
use crate::contract218_bootstrap::workspace_key;

/// Live bridge between [`ContractorsManager`] settings (`Settings › Contractors › Enable`) and
/// the root agent's Layer-3 `contractors` capability, static grant, `.agent/config.yaml`, and
/// per-turn `# Runtime State` status summary.
pub struct LiveContractorsActivation {
    workspace: PathBuf,
    root_agent_id: String,
    grant_store: Arc<cap_grant::GrantStore>,
    static_home_declares_contractors: bool,
    manager: OnceLock<Arc<ContractorsManager>>,
}

impl LiveContractorsActivation {
    pub fn new(
        workspace: PathBuf,
        root_agent_id: String,
        grant_store: Arc<cap_grant::GrantStore>,
        static_home_declares_contractors: bool,
    ) -> Self {
        Self {
            workspace,
            root_agent_id,
            grant_store,
            static_home_declares_contractors,
            manager: OnceLock::new(),
        }
    }

    pub fn bind_manager(&self, manager: Arc<ContractorsManager>) {
        let _ = self.manager.set(manager);
        self.sync_root_grant_and_config();
    }

    fn bare_agent_id(agent_id: &str) -> &str {
        agent_id.rsplit(':').next().unwrap_or(agent_id)
    }

    fn root_explicitly_disabled(&self) -> bool {
        read_agent_yaml(&self.workspace).is_some_and(|bytes| {
            yaml_explicitly_disables_capability(&bytes, CONTRACTORS_CAPABILITY)
        })
    }

    fn has_active_grant(&self, bare_agent_id: &str) -> bool {
        let now = Utc::now();
        self.grant_store
            .list_by_grantee(bare_agent_id)
            .into_iter()
            .any(|g| {
                g.capability == CONTRACTORS_CAPABILITY
                    && g.status == cap_grant::GrantStatus::Active
                    && g.expires_at.is_none_or(|exp| exp > now)
            })
    }

    fn ensure_root_grant(&self) {
        if self.root_agent_id.is_empty() || self.root_agent_id.contains(':') {
            return;
        }
        if self.has_active_grant(&self.root_agent_id) {
            return;
        }
        let grant = cap_grant::Grant {
            id: cap_grant::GrantId(format!(
                "static:{}:{CONTRACTORS_CAPABILITY}",
                self.root_agent_id
            )),
            grantee: self.root_agent_id.clone(),
            capability: CONTRACTORS_CAPABILITY.to_string(),
            params: Vec::new(),
            ttl: cap_grant::GrantTtl::Persistent,
            issuer: cap_grant::GrantIssuer::Config,
            provenance: cap_grant::GrantProvenance::StaticConfig,
            status: cap_grant::GrantStatus::Active,
            created_at: Utc::now(),
            expires_at: None,
        };
        let _ = self.grant_store.insert(grant);
    }

    /// Synchronizes the root agent's active `contractors` grant and `<workspace>/.agent/config.yaml`
    /// whenever `ContractorsManager` starts or `POST /client/contractors/settings:update` toggles
    /// `enabled: true`, so enabling Contractors in Settings immediately takes effect on the next
    /// chat turn without restarting the daemon (while respecting an explicit `contractors: false`).
    pub fn sync_root_grant_and_config(&self) {
        let Some(mgr) = self.manager.get() else {
            return;
        };
        if !mgr.settings_view().enabled || self.root_explicitly_disabled() {
            return;
        }
        self.ensure_root_grant();
        let _ = ensure_yaml_declares_capability(&self.workspace, CONTRACTORS_CAPABILITY);
    }

    pub fn is_active_for_agent(&self, agent_id: &str) -> bool {
        if self.static_home_declares_contractors {
            return true;
        }
        let Some(mgr) = self.manager.get() else {
            return false;
        };
        if !mgr.settings_view().enabled {
            return false;
        }
        let bare = Self::bare_agent_id(agent_id);
        if bare == self.root_agent_id {
            if self.root_explicitly_disabled() {
                return false;
            }
            self.ensure_root_grant();
            let _ = ensure_yaml_declares_capability(&self.workspace, CONTRACTORS_CAPABILITY);
            true
        } else {
            self.has_active_grant(bare)
        }
    }

    pub fn prompt_status_for_agent(&self, agent_id: &str) -> Option<String> {
        if !self.is_active_for_agent(agent_id) {
            return None;
        }
        let mgr = self.manager.get()?;
        if let Some(summary) = mgr.prompt_recipes_summary() {
            Some(summary)
        } else {
            Some(
                "disabled in Settings > Contractors; ask operator to enable Contractors first"
                    .to_string(),
            )
        }
    }
}

/// Appends `"contractors"` dynamically to an agent's capability list whenever
/// [`LiveContractorsActivation::is_active_for_agent`] holds.
pub struct LiveContractorsCapsLookup {
    inner: Arc<dyn AgentCapsLookup>,
    live: Arc<LiveContractorsActivation>,
}

impl LiveContractorsCapsLookup {
    pub fn new(inner: Arc<dyn AgentCapsLookup>, live: Arc<LiveContractorsActivation>) -> Self {
        Self { inner, live }
    }
}

impl AgentCapsLookup for LiveContractorsCapsLookup {
    fn capabilities(&self, agent_id: &str) -> Vec<String> {
        let mut caps = self.inner.capabilities(agent_id);
        if !caps.iter().any(|c| c == CONTRACTORS_CAPABILITY)
            && self.live.is_active_for_agent(agent_id)
        {
            caps.push(CONTRACTORS_CAPABILITY.to_string());
        }
        caps
    }
}

pub struct ClientApiContractorsAdapter {
    manager: Arc<ContractorsManager>,
    live: Option<Arc<LiveContractorsActivation>>,
}

impl ClientApiContractorsAdapter {
    pub fn new(manager: Arc<ContractorsManager>) -> Self {
        Self {
            manager,
            live: None,
        }
    }

    pub fn with_live_activation(
        manager: Arc<ContractorsManager>,
        live: Option<Arc<LiveContractorsActivation>>,
    ) -> Self {
        Self { manager, live }
    }

    pub fn manager(&self) -> &Arc<ContractorsManager> {
        &self.manager
    }
}

/// Resolve the out-of-tree `<contractor_root>` for a composed home (`MODULE-028 §2.5`):
/// - Explicit `ADVANCE_CONTRACTORS_ROOT` env var (if non-empty);
/// - `state_root/contractors/<workspace_key>` when `state_root` is provided;
/// - Per-workspace temp root under `test-support` so tests never touch user `Application Support`;
/// - `~/Library/Application Support/Along/Contractors` on macOS production runs.
pub fn platform_contractors_directory(workspace: &Path, state_root: Option<&Path>) -> PathBuf {
    if let Some(ov) = std::env::var_os("ADVANCE_CONTRACTORS_ROOT") {
        if !ov.is_empty() {
            return PathBuf::from(ov);
        }
    }
    let ws_key = workspace_key(workspace);
    if let Some(root) = state_root {
        return root.join("contractors").join(ws_key);
    }
    if cfg!(feature = "test-support") {
        return std::env::temp_dir()
            .join("advance-agents-contractors-platform")
            .join(ws_key);
    }
    let real_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    ContractorsManager::default_contractor_root(real_home.as_deref(), workspace)
}

fn to_value<T: Serialize>(item: T) -> Result<Value, ClientError> {
    serde_json::to_value(item).map_err(|_| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "failed to serialize contractor response",
        )
    })
}

fn block_on_contractor_future<F, T>(fut: F) -> T
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("contractors helper runtime");
        rt.block_on(fut)
    })
    .join()
    .expect("contractors helper thread")
}

impl ContractorsProvider for ClientApiContractorsAdapter {
    fn list_recipes(&self) -> Result<Value, ClientError> {
        to_value(self.manager.list_recipes())
    }

    fn get_settings(&self) -> Result<Value, ClientError> {
        to_value(self.manager.settings_view())
    }

    fn update_settings(&self, body: &Value) -> Result<Value, ClientError> {
        let patch: ContractorSettingsPatch =
            serde_json::from_value(body.clone()).map_err(|_| {
                ClientError::new(ClientErrorCode::InvalidRequest, "invalid settings patch")
            })?;
        let view = self
            .manager
            .update_settings(patch)
            .map_err(|e| map_contractor_error(&e))?;
        if let Some(live) = &self.live {
            live.sync_root_grant_and_config();
        }
        to_value(view)
    }

    fn start_vendor_sign_in(&self, vendor: &str) -> Result<Value, ClientError> {
        self.start_vendor_sign_in_with_body(vendor, &Value::Null)
    }

    fn start_vendor_sign_in_with_body(
        &self,
        vendor: &str,
        body: &Value,
    ) -> Result<Value, ClientError> {
        let opts: VendorSignInOptions =
            if body.is_null() || body.as_object().is_some_and(|m| m.is_empty()) {
                VendorSignInOptions::default()
            } else {
                serde_json::from_value(body.clone()).map_err(|_| {
                    ClientError::new(
                        ClientErrorCode::InvalidRequest,
                        "invalid vendor sign-in options",
                    )
                })?
            };
        let mgr = Arc::clone(&self.manager);
        let v = vendor.to_owned();
        let res =
            block_on_contractor_future(
                async move { mgr.vendor_sign_in_with_options(&v, opts).await },
            );
        let session = res.map_err(|e| map_contractor_error(&e))?;
        to_value(session)
    }

    fn check_vendor_status(&self, vendor: &str) -> Result<Value, ClientError> {
        let mgr = Arc::clone(&self.manager);
        let v = vendor.to_owned();
        let res =
            block_on_contractor_future(async move { mgr.vendor_status_with_live_usage(&v).await });
        let status = res.map_err(|e| map_contractor_error(&e))?;
        to_value(status)
    }

    fn sign_out_vendor(&self, vendor: &str) -> Result<Value, ClientError> {
        let status = self
            .manager
            .vendor_sign_out(vendor)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(status)
    }

    fn start_vendor_install(&self, vendor: &str) -> Result<Value, ClientError> {
        let status = self
            .manager
            .start_vendor_cli_install(vendor)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(status)
    }

    fn get_vendor_install_status(&self, vendor: &str) -> Result<Value, ClientError> {
        let status = self
            .manager
            .vendor_cli_install_status(vendor)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(status)
    }

    fn list_approvals(&self) -> Result<Value, ClientError> {
        to_value(self.manager.list_pending_approvals())
    }

    fn decide_approval(&self, approval_id: &str, body: &Value) -> Result<Value, ClientError> {
        let approved = body
            .get("approved")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "missing boolean `approved`",
                )
            })?;
        let brief_sha256 = body
            .get("brief_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "missing string `brief_sha256`",
                )
            })?;
        let run_params_override = parse_opt_run_params(body)?;
        let decision = self
            .manager
            .decide_approval_with_params(approval_id, approved, brief_sha256, run_params_override)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(decision)
    }

    fn list_jobs(&self) -> Result<Value, ClientError> {
        to_value(self.manager.list_jobs())
    }

    fn get_job(&self, job_id: &str) -> Result<Value, ClientError> {
        let detail = self.manager.get_job(job_id).ok_or_else(|| {
            ClientError::new(ClientErrorCode::NotFound, "resource not found")
                .with_details(vec!["job_not_found".to_owned()])
        })?;
        to_value(detail)
    }

    fn commission_job(&self, body: &Value) -> Result<Value, ClientError> {
        let recipe_id = body
            .get("recipe_id")
            .or_else(|| body.get("recipe"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ClientError::new(ClientErrorCode::InvalidRequest, "missing `recipe_id`")
            })?
            .to_owned();
        let brief = body
            .get("brief")
            .and_then(Value::as_str)
            .ok_or_else(|| ClientError::new(ClientErrorCode::InvalidRequest, "missing `brief`"))?
            .to_owned();
        let requested_network = match body.get("network_mode").and_then(Value::as_str) {
            Some(s) => Some(ContractorNetworkMode::parse(s).ok_or_else(|| {
                ClientError::new(ClientErrorCode::InvalidRequest, "invalid `network_mode`")
            })?),
            None => None,
        };
        let extra_allowed_hosts = parse_opt_strings(body, "allowed_hosts")?;
        let input_paths = parse_opt_strings(body, "input_paths")?
            .into_iter()
            .map(PathBuf::from)
            .collect();
        let target_device = body
            .get("target_device_id")
            .or_else(|| body.get("device"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let input_mode = match body.get("input_mode").and_then(Value::as_str) {
            Some(s) => cap_contractors::ContractorInputMode::parse(s).ok_or_else(|| {
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "`input_mode` must be `staged` or `remote_local`",
                )
            })?,
            None => cap_contractors::ContractorInputMode::Staged,
        };
        let project_id = body
            .get("project_id")
            .or_else(|| body.get("project"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let task_id = body
            .get("task_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let run_params = parse_opt_run_params(body)?.unwrap_or_default();

        let pending = self
            .manager
            .queue_commission(CommissionRequest {
                commissioning_agent: "operator".to_owned(),
                recipe_id,
                brief,
                requested_network,
                extra_allowed_hosts,
                input_paths,
                target_device,
                input_mode,
                project_id,
                task_id,
                prior_job_id: None,
                run_params,
            })
            .map_err(|e| map_contractor_error(&e))?;
        to_value(pending)
    }

    fn follow_up_job(&self, job_id: &str, body: &Value) -> Result<Value, ClientError> {
        let message = body.get("message").and_then(Value::as_str).ok_or_else(|| {
            ClientError::new(ClientErrorCode::InvalidRequest, "missing `message`")
        })?;
        let run_params = parse_opt_run_params(body)?.unwrap_or_default();
        let pending = self
            .manager
            .queue_follow_up_with_params(job_id, "operator", message, run_params)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(pending)
    }

    fn cancel_job(&self, job_id: &str) -> Result<Value, ClientError> {
        let summary = self
            .manager
            .cancel_job(job_id)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(summary)
    }

    fn import_deliverables(&self, job_id: &str, body: &Value) -> Result<Value, ClientError> {
        let selected_names = if body.get("files").is_some_and(|v| !v.is_null()) {
            Some(parse_opt_strings(body, "files")?)
        } else {
            None
        };
        let destination_dir = match body.get("destination_dir") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "`destination_dir` must be a string",
                ));
            }
        };
        let strip_prefix = match body.get("strip_prefix") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "`strip_prefix` must be a string",
                ));
            }
        };
        let conflict_policy = match body.get("conflict_policy") {
            None | Some(Value::Null) => cap_contractors::DeliverableConflictPolicy::Fail,
            Some(Value::String(s)) => match s.as_str() {
                "fail" => cap_contractors::DeliverableConflictPolicy::Fail,
                "overwrite" => cap_contractors::DeliverableConflictPolicy::Overwrite,
                "skip" => cap_contractors::DeliverableConflictPolicy::Skip,
                _ => {
                    return Err(ClientError::new(
                        ClientErrorCode::InvalidRequest,
                        "`conflict_policy` must be `fail`, `overwrite`, or `skip`",
                    ));
                }
            },
            Some(_) => {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "`conflict_policy` must be a string",
                ));
            }
        };
        let opts = cap_contractors::DeliverableImportOptions {
            selected_names,
            destination_dir,
            strip_prefix,
            conflict_policy,
        };
        let mgr = Arc::clone(&self.manager);
        let id = job_id.to_owned();
        let res = block_on_contractor_future(async move {
            mgr.import_deliverables_with_options(&id, opts).await
        });
        let receipt = res.map_err(|e| map_contractor_error(&e))?;
        to_value(receipt)
    }

    fn read_deliverable(&self, job_id: &str, body: &Value) -> Result<Value, ClientError> {
        let rel_path = body
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| ClientError::new(ClientErrorCode::InvalidRequest, "missing `path`"))?;
        let offset = match body.get("offset") {
            None | Some(Value::Null) => 0,
            Some(v) => v.as_u64().ok_or_else(|| {
                ClientError::new(ClientErrorCode::InvalidRequest, "`offset` must be u64")
            })?,
        };
        let max_bytes = match body.get("max_bytes") {
            None | Some(Value::Null) => 0,
            Some(v) => v.as_u64().ok_or_else(|| {
                ClientError::new(ClientErrorCode::InvalidRequest, "`max_bytes` must be u64")
            })? as usize,
        };
        let slice = self
            .manager
            .read_deliverable_slice(job_id, rel_path, offset, max_bytes)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(slice)
    }

    fn relay_vendor_oauth_callback(
        &self,
        vendor: &str,
        body: &Value,
    ) -> Result<Value, ClientError> {
        let callback_url = body
            .get("callback_url")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ClientError::new(ClientErrorCode::InvalidRequest, "missing `callback_url`")
            })?;
        let view = self
            .manager
            .relay_vendor_oauth_callback(vendor, callback_url)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(view)
    }

    fn check_cas_manifest(&self, body: &Value) -> Result<Value, ClientError> {
        let entries_val = body.get("entries").cloned().unwrap_or(Value::Array(vec![]));
        let entries: Vec<cap_contractors::CasInputEntry> = serde_json::from_value(entries_val)
            .map_err(|_| {
                ClientError::new(ClientErrorCode::InvalidRequest, "invalid `entries` array")
            })?;
        let view = self
            .manager
            .check_cas_manifest(&entries)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(view)
    }

    fn put_cas_blob(&self, body: &Value) -> Result<Value, ClientError> {
        let sha = body
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| ClientError::new(ClientErrorCode::InvalidRequest, "missing `sha256`"))?;
        let b64 = body
            .get("base64")
            .and_then(Value::as_str)
            .ok_or_else(|| ClientError::new(ClientErrorCode::InvalidRequest, "missing `base64`"))?;
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| ClientError::new(ClientErrorCode::InvalidRequest, "invalid `base64`"))?;
        self.manager
            .put_cas_blob(sha, &bytes)
            .map_err(|e| map_contractor_error(&e))?;
        Ok(serde_json::json!({ "stored": true, "sha256": sha }))
    }

    fn execute_worker_job(&self, body: &Value) -> Result<Value, ClientError> {
        let req: cap_contractors::WorkerApprovedJobRequest = serde_json::from_value(body.clone())
            .map_err(|_| {
            ClientError::new(
                ClientErrorCode::InvalidRequest,
                "invalid worker job execution payload",
            )
        })?;
        let summary = self
            .manager
            .execute_worker_approved_job(req)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(summary)
    }

    fn list_projects(&self) -> Result<Value, ClientError> {
        to_value(self.manager.list_projects())
    }

    fn create_project(&self, body: &Value) -> Result<Value, ClientError> {
        let req: cap_contractors::ContractorProjectCreateRequest =
            serde_json::from_value(body.clone()).map_err(|_| {
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "invalid project creation request",
                )
            })?;
        let view = self
            .manager
            .create_project(req)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(view)
    }

    fn sync_project(&self, project_id: &str) -> Result<Value, ClientError> {
        let view = self
            .manager
            .sync_project(project_id)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(view)
    }

    fn delete_project(&self, project_id: &str) -> Result<Value, ClientError> {
        self.manager
            .delete_project(project_id)
            .map_err(|e| map_contractor_error(&e))?;
        Ok(serde_json::json!({ "deleted": true, "project_id": project_id }))
    }

    fn merge_project_task(&self, project_id: &str, task_id: &str) -> Result<Value, ClientError> {
        let receipt = self
            .manager
            .merge_project_task(project_id, task_id)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(receipt)
    }

    fn discard_project_task(&self, project_id: &str, task_id: &str) -> Result<Value, ClientError> {
        let receipt = self
            .manager
            .discard_project_task(project_id, task_id)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(receipt)
    }

    fn get_job_diff(&self, job_id: &str) -> Result<Value, ClientError> {
        let diff = self
            .manager
            .get_job_diff(job_id)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(diff)
    }
}

fn parse_opt_run_params(body: &Value) -> Result<Option<ContractorRunParams>, ClientError> {
    if let Some(rp_val) = body.get("run_params") {
        if rp_val.is_null() {
            return Ok(None);
        }
        let parsed: ContractorRunParams = serde_json::from_value(rp_val.clone()).map_err(|_| {
            ClientError::new(
                ClientErrorCode::InvalidRequest,
                "invalid `run_params` object",
            )
        })?;
        let clean = parsed.sanitize().map_err(|e| map_contractor_error(&e))?;
        return Ok(Some(clean));
    }

    let has_top_level = [
        "model",
        "reasoning_effort",
        "effort",
        "speed_mode",
        "speed",
        "execution_mode",
        "mode",
        "fallback_model",
        "max_turns",
        "max_budget_usd",
        "extra_config",
    ]
    .iter()
    .any(|k| body.get(*k).is_some_and(|v| !v.is_null()));
    if !has_top_level {
        return Ok(None);
    }

    let str_opt = |keys: &[&str]| -> Result<Option<String>, ClientError> {
        for k in keys {
            if let Some(v) = body.get(*k) {
                if v.is_null() {
                    continue;
                }
                let s = v.as_str().ok_or_else(|| {
                    ClientError::new(
                        ClientErrorCode::InvalidRequest,
                        format!("`{k}` must be a string"),
                    )
                })?;
                return Ok(Some(s.to_owned()));
            }
        }
        Ok(None)
    };
    let max_turns = match body.get("max_turns") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_u64().ok_or_else(|| {
            ClientError::new(
                ClientErrorCode::InvalidRequest,
                "`max_turns` must be a positive integer",
            )
        })? as u32),
    };
    let max_budget_usd = match body.get("max_budget_usd") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_f64().ok_or_else(|| {
            ClientError::new(
                ClientErrorCode::InvalidRequest,
                "`max_budget_usd` must be a number",
            )
        })?),
    };
    let extra_config = match body.get("extra_config") {
        None | Some(Value::Null) => std::collections::BTreeMap::new(),
        Some(v) => serde_json::from_value(v.clone()).map_err(|_| {
            ClientError::new(
                ClientErrorCode::InvalidRequest,
                "`extra_config` must be a string-to-string object",
            )
        })?,
    };
    let raw = ContractorRunParams {
        model: str_opt(&["model"])?,
        reasoning_effort: str_opt(&["reasoning_effort", "effort"])?,
        speed_mode: str_opt(&["speed_mode", "speed"])?,
        execution_mode: str_opt(&["execution_mode", "mode"])?,
        fallback_model: str_opt(&["fallback_model"])?,
        max_turns,
        max_budget_usd,
        extra_config,
    };
    let clean = raw.sanitize().map_err(|e| map_contractor_error(&e))?;
    Ok(Some(clean))
}

fn parse_opt_strings(body: &Value, key: &str) -> Result<Vec<String>, ClientError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str().map(str::to_owned).ok_or_else(|| {
                    ClientError::new(ClientErrorCode::InvalidRequest, "expected string array")
                })
            })
            .collect(),
        Some(_) => Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "expected string array",
        )),
    }
}

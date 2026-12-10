//! Production `ContractorsProvider` (`CONTRACT-255`) adapter over [`cap_contractors::ContractorsManager`].

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use advance_client_api::{map_contractor_error, ClientError, ClientErrorCode, ContractorsProvider};
use cap_contractors::{
    CommissionRequest, ContractorNetworkMode, ContractorSettingsPatch, ContractorsManager,
};
use serde::Serialize;
use serde_json::Value;

use crate::contract218_bootstrap::workspace_key;

pub struct ClientApiContractorsAdapter {
    manager: Arc<ContractorsManager>,
}

impl ClientApiContractorsAdapter {
    pub fn new(manager: Arc<ContractorsManager>) -> Self {
        Self { manager }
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
    let real_home = std::env::var_os("HOME").map(PathBuf::from);
    ContractorsManager::default_macos_contractor_root(real_home.as_deref(), workspace)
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
        to_value(view)
    }

    fn start_vendor_sign_in(&self, vendor: &str) -> Result<Value, ClientError> {
        let mgr = Arc::clone(&self.manager);
        let v = vendor.to_owned();
        let res = block_on_contractor_future(async move { mgr.vendor_sign_in(&v).await });
        let session = res.map_err(|e| map_contractor_error(&e))?;
        to_value(session)
    }

    fn check_vendor_status(&self, vendor: &str) -> Result<Value, ClientError> {
        let status = self
            .manager
            .vendor_status(vendor)
            .map_err(|e| map_contractor_error(&e))?;
        to_value(status)
    }

    fn sign_out_vendor(&self, vendor: &str) -> Result<Value, ClientError> {
        let status = self
            .manager
            .vendor_sign_out(vendor)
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
        let decision = self
            .manager
            .decide_approval(approval_id, approved, brief_sha256)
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

        let pending = self
            .manager
            .queue_commission(CommissionRequest {
                commissioning_agent: "operator".to_owned(),
                recipe_id,
                brief,
                requested_network,
                extra_allowed_hosts,
                input_paths,
            })
            .map_err(|e| map_contractor_error(&e))?;
        to_value(pending)
    }

    fn follow_up_job(&self, job_id: &str, body: &Value) -> Result<Value, ClientError> {
        let message = body.get("message").and_then(Value::as_str).ok_or_else(|| {
            ClientError::new(ClientErrorCode::InvalidRequest, "missing `message`")
        })?;
        let pending = self
            .manager
            .queue_follow_up(job_id, "operator", message)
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
        let selected = if body.get("files").is_some_and(|v| !v.is_null()) {
            Some(parse_opt_strings(body, "files")?)
        } else {
            None
        };
        let mgr = Arc::clone(&self.manager);
        let id = job_id.to_owned();
        let res =
            block_on_contractor_future(async move { mgr.import_deliverables(&id, selected).await });
        let receipt = res.map_err(|e| map_contractor_error(&e))?;
        to_value(receipt)
    }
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

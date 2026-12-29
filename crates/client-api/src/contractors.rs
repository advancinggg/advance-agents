//! CONTRACT-255 — `/client/contractors/*` Client API family (`MODULE-028 §2.3–2.4`).
//!
//! Registers all 14 contractor control-plane routes onto a [`ClientFamilyRegistrar`]:
//! - `GET  /client/contractors/recipes`
//! - `GET  /client/contractors/settings`
//! - `POST /client/contractors/settings:update`
//! - `POST /client/contractors/vendors/{vendor}:sign-in`
//! - `GET  /client/contractors/vendors/{vendor}/status`
//! - `POST /client/contractors/vendors/{vendor}:sign-out`
//! - `POST /client/contractors/vendors/{vendor}:install`
//! - `GET  /client/contractors/vendors/{vendor}/install`
//! - `GET  /client/contractors/approvals`
//! - `POST /client/contractors/approvals/{approval_id}:decide`
//! - `GET  /client/contractors/jobs`
//! - `GET  /client/contractors/jobs/{job_id}`
//! - `POST /client/contractors/jobs:commission`
//! - `POST /client/contractors/jobs/{job_id}:follow-up`
//! - `POST /client/contractors/jobs/{job_id}:cancel`
//! - `POST /client/contractors/jobs/{job_id}:import`
//! - `POST /client/contractors/jobs/{job_id}:read-deliverable`

use std::sync::Arc;

use serde_json::{json, Value};

use crate::api::{HandlerCtx, HandlerSpec};
use crate::envelope::{ClientError, ClientErrorCode};
use crate::families::{ClientFamilyRegistrar, RouteRefusal};
use crate::request::Method;
use crate::session::Scope;

pub const PATH_CONTRACTORS_RECIPES: &str = "/client/contractors/recipes";
pub const PATH_CONTRACTORS_SETTINGS: &str = "/client/contractors/settings";
pub const PATH_CONTRACTORS_SETTINGS_UPDATE: &str = "/client/contractors/settings:update";
pub const TPL_CONTRACTORS_VENDOR_SIGN_IN: &str = "/client/contractors/vendors/{vendor}:sign-in";
pub const TPL_CONTRACTORS_VENDOR_STATUS: &str = "/client/contractors/vendors/{vendor}/status";
pub const TPL_CONTRACTORS_VENDOR_SIGN_OUT: &str = "/client/contractors/vendors/{vendor}:sign-out";
pub const TPL_CONTRACTORS_VENDOR_INSTALL: &str = "/client/contractors/vendors/{vendor}:install";
pub const TPL_CONTRACTORS_VENDOR_INSTALL_STATUS: &str =
    "/client/contractors/vendors/{vendor}/install";
pub const TPL_CONTRACTORS_VENDOR_OAUTH_CALLBACK: &str =
    "/client/contractors/vendors/{vendor}:oauth-callback";
pub const PATH_CONTRACTORS_CAS_CHECK: &str = "/client/contractors/cas:check";
pub const PATH_CONTRACTORS_CAS_PUT: &str = "/client/contractors/cas:put";
pub const PATH_CONTRACTORS_JOBS_EXECUTE_WORKER: &str = "/client/contractors/jobs:execute-worker";
pub const PATH_CONTRACTORS_APPROVALS: &str = "/client/contractors/approvals";
pub const TPL_CONTRACTORS_APPROVAL_DECIDE: &str =
    "/client/contractors/approvals/{approval_id}:decide";
pub const PATH_CONTRACTORS_JOBS: &str = "/client/contractors/jobs";
pub const TPL_CONTRACTORS_JOB_GET: &str = "/client/contractors/jobs/{job_id}";
pub const PATH_CONTRACTORS_JOBS_COMMISSION: &str = "/client/contractors/jobs:commission";
pub const TPL_CONTRACTORS_JOB_FOLLOW_UP: &str = "/client/contractors/jobs/{job_id}:follow-up";
pub const TPL_CONTRACTORS_JOB_CANCEL: &str = "/client/contractors/jobs/{job_id}:cancel";
pub const TPL_CONTRACTORS_JOB_IMPORT: &str = "/client/contractors/jobs/{job_id}:import";
pub const TPL_CONTRACTORS_JOB_READ_DELIVERABLE: &str =
    "/client/contractors/jobs/{job_id}:read-deliverable";
pub const TPL_CONTRACTORS_JOB_DIFF: &str = "/client/contractors/jobs/{job_id}/diff";
pub const PATH_CONTRACTORS_PROJECTS: &str = "/client/contractors/projects";
pub const TPL_CONTRACTORS_PROJECT_SYNC: &str = "/client/contractors/projects/{project_id}:sync";
pub const TPL_CONTRACTORS_PROJECT_DELETE: &str = "/client/contractors/projects/{project_id}:delete";
pub const TPL_CONTRACTORS_PROJECT_TASK_MERGE: &str =
    "/client/contractors/projects/{project_id}/tasks/{task_id}:merge";
pub const TPL_CONTRACTORS_PROJECT_TASK_DISCARD: &str =
    "/client/contractors/projects/{project_id}/tasks/{task_id}:discard";

/// Sync client-api port over the host's `ContractorsManager` (`CONTRACT-255`).
pub trait ContractorsProvider: Send + Sync + 'static {
    fn list_recipes(&self) -> Result<Value, ClientError>;
    fn get_settings(&self) -> Result<Value, ClientError>;
    fn update_settings(&self, body: &Value) -> Result<Value, ClientError>;
    fn start_vendor_sign_in(&self, vendor: &str) -> Result<Value, ClientError>;
    fn start_vendor_sign_in_with_body(
        &self,
        vendor: &str,
        body: &Value,
    ) -> Result<Value, ClientError> {
        let _ = body;
        self.start_vendor_sign_in(vendor)
    }
    fn check_vendor_status(&self, vendor: &str) -> Result<Value, ClientError>;
    fn sign_out_vendor(&self, vendor: &str) -> Result<Value, ClientError>;
    fn list_approvals(&self) -> Result<Value, ClientError>;
    fn decide_approval(&self, approval_id: &str, body: &Value) -> Result<Value, ClientError>;
    fn list_jobs(&self) -> Result<Value, ClientError>;
    fn get_job(&self, job_id: &str) -> Result<Value, ClientError>;
    fn commission_job(&self, body: &Value) -> Result<Value, ClientError>;
    fn follow_up_job(&self, job_id: &str, body: &Value) -> Result<Value, ClientError>;
    fn cancel_job(&self, job_id: &str) -> Result<Value, ClientError>;
    fn import_deliverables(&self, job_id: &str, body: &Value) -> Result<Value, ClientError>;
    fn read_deliverable(&self, job_id: &str, body: &Value) -> Result<Value, ClientError> {
        let _ = (job_id, body);
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "deliverable byte reader unavailable",
        ))
    }
    fn start_vendor_install(&self, vendor: &str) -> Result<Value, ClientError> {
        let _ = vendor;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "vendor CLI installer unavailable",
        ))
    }
    fn get_vendor_install_status(&self, vendor: &str) -> Result<Value, ClientError> {
        let _ = vendor;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "vendor CLI installer unavailable",
        ))
    }
    fn relay_vendor_oauth_callback(
        &self,
        vendor: &str,
        body: &Value,
    ) -> Result<Value, ClientError> {
        let _ = (vendor, body);
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "vendor OAuth callback relay unavailable",
        ))
    }
    fn check_cas_manifest(&self, body: &Value) -> Result<Value, ClientError> {
        let _ = body;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor CAS manifest check unavailable",
        ))
    }
    fn put_cas_blob(&self, body: &Value) -> Result<Value, ClientError> {
        let _ = body;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor CAS blob put unavailable",
        ))
    }
    fn execute_worker_job(&self, body: &Value) -> Result<Value, ClientError> {
        let _ = body;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor worker execution unavailable",
        ))
    }
    fn list_projects(&self) -> Result<Value, ClientError> {
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor projects unavailable",
        ))
    }
    fn create_project(&self, body: &Value) -> Result<Value, ClientError> {
        let _ = body;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor projects unavailable",
        ))
    }
    fn sync_project(&self, project_id: &str) -> Result<Value, ClientError> {
        let _ = project_id;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor projects unavailable",
        ))
    }
    fn delete_project(&self, project_id: &str) -> Result<Value, ClientError> {
        let _ = project_id;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor projects unavailable",
        ))
    }
    fn merge_project_task(&self, project_id: &str, task_id: &str) -> Result<Value, ClientError> {
        let _ = (project_id, task_id);
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor projects unavailable",
        ))
    }
    fn discard_project_task(&self, project_id: &str, task_id: &str) -> Result<Value, ClientError> {
        let _ = (project_id, task_id);
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor projects unavailable",
        ))
    }
    fn get_job_diff(&self, job_id: &str) -> Result<Value, ClientError> {
        let _ = job_id;
        Err(ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "contractor job diff unavailable",
        ))
    }
}

/// Map a typed `cap-contractors` error string (`"<token>: <reason>"`) onto a safe [`ClientError`]
/// carrying the stable snake_case detail token.
pub fn map_contractor_error(err: &str) -> ClientError {
    let raw_token = err.split(':').next().unwrap_or("").trim();
    let token_valid = !raw_token.is_empty()
        && raw_token.len() <= 64
        && raw_token
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');

    let code = match raw_token {
        "job_not_found"
        | "approval_not_found"
        | "unknown_vendor_or_recipe"
        | "unknown_recipe"
        | "unknown_target_device"
        | "project_not_found"
        | "task_not_found"
        | "cas_blob_missing"
        | "deliverable_not_found" => ClientErrorCode::NotFound,
        "egress_leak_blocked"
        | "input_not_in_approved_roots"
        | "input_symlink_refused"
        | "target_dir_symlink_refused"
        | "git_dir_symlink_refused"
        | "task_workspace_symlink_refused"
        | "credential_symlink_refused" => ClientErrorCode::Forbidden,
        "contractors_disabled"
        | "consent_required"
        | "relay_requires_pinned"
        | "daily_limit_reached"
        | "brief_hash_mismatch"
        | "vendor_auth_required"
        | "project_already_exists"
        | "project_repo_empty_commits"
        | "project_branch_missing"
        | "project_has_running_job"
        | "project_task_running"
        | "task_not_active"
        | "task_workspace_missing"
        | "merge_nothing_to_merge"
        | "merge_branch_mismatch"
        | "merge_host_dirty"
        | "merge_untracked_collision"
        | "merge_conflict"
        | "import_invalid_state"
        | "import_no_staging"
        | "import_integrity_mismatch"
        | "import_staging_folder_swapped"
        | "import_name_collision"
        | "import_directory_collision"
        | "import_duplicate_target"
        | "free_space_below_floor" => ClientErrorCode::InvalidState,
        "unsupported_platform"
        | "process_forbidden"
        | "binary_not_found"
        | "agy_upgrade_required"
        | "unsupported_vendor_install" => ClientErrorCode::ModuleUnavailable,
        "invalid_region"
        | "invalid_api_key"
        | "unsupported_api_key_auth"
        | "invalid_oauth_callback"
        | "invalid_run_param"
        | "cas_integrity_mismatch" => ClientErrorCode::InvalidRequest,
        _ => ClientErrorCode::InvalidRequest,
    };

    let msg = match code {
        ClientErrorCode::NotFound => "resource not found",
        ClientErrorCode::Forbidden => "forbidden by contractor security gate",
        ClientErrorCode::InvalidState => "operation not valid for current contractor state",
        ClientErrorCode::ModuleUnavailable => "contractor runtime unavailable",
        _ => "invalid contractor request",
    };

    let ce = ClientError::new(code, msg);
    if token_valid {
        let mut details = vec![raw_token.to_owned()];
        if raw_token == "import_name_collision" {
            if let Some((_, rest)) = err.split_once(':') {
                for item in rest.split('|').take(64) {
                    let trimmed = item.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= 240
                        && !trimmed.chars().any(|c| c.is_control())
                    {
                        details.push(format!("conflict:{trimmed}"));
                    }
                }
            }
        }
        ce.with_details(details)
    } else {
        ce
    }
}

/// Register the `/client/contractors/*` route family onto `reg` (`CONTRACT-255`).
pub fn register_contractors_family(
    reg: &mut ClientFamilyRegistrar<'_>,
    provider: Arc<dyn ContractorsProvider>,
) -> Result<(), RouteRefusal> {
    let read_scopes = || vec![Scope::ReadInventory];
    let write_scopes = || vec![Scope::ApproveGrants];

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Get,
            PATH_CONTRACTORS_RECIPES,
            HandlerSpec::read(true, move |_ctx| {
                let recipes = p.list_recipes()?;
                Ok(json!({ "recipes": recipes }))
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Get,
            PATH_CONTRACTORS_SETTINGS,
            HandlerSpec::read(true, move |_ctx| p.get_settings()).with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Post,
            PATH_CONTRACTORS_SETTINGS_UPDATE,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| p.update_settings(&ctx.body))
                .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_VENDOR_SIGN_IN,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let vendor = ctx.path_param("vendor")?;
                p.start_vendor_sign_in_with_body(&vendor, &ctx.body)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Get,
            TPL_CONTRACTORS_VENDOR_STATUS,
            HandlerSpec::read(true, move |ctx: &HandlerCtx| {
                let vendor = ctx.path_param("vendor")?;
                p.check_vendor_status(&vendor)
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_VENDOR_SIGN_OUT,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let vendor = ctx.path_param("vendor")?;
                p.sign_out_vendor(&vendor)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_VENDOR_INSTALL,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let vendor = ctx.path_param("vendor")?;
                p.start_vendor_install(&vendor)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Get,
            TPL_CONTRACTORS_VENDOR_INSTALL_STATUS,
            HandlerSpec::read(true, move |ctx: &HandlerCtx| {
                let vendor = ctx.path_param("vendor")?;
                p.get_vendor_install_status(&vendor)
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Get,
            PATH_CONTRACTORS_APPROVALS,
            HandlerSpec::read(true, move |_ctx| {
                let approvals = p.list_approvals()?;
                Ok(json!({ "approvals": approvals }))
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_APPROVAL_DECIDE,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let approval_id = ctx.path_param("approval_id")?;
                p.decide_approval(&approval_id, &ctx.body)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Get,
            PATH_CONTRACTORS_JOBS,
            HandlerSpec::read(true, move |_ctx| {
                let jobs = p.list_jobs()?;
                Ok(json!({ "jobs": jobs }))
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Get,
            TPL_CONTRACTORS_JOB_GET,
            HandlerSpec::read(true, move |ctx: &HandlerCtx| {
                let job_id = ctx.path_param("job_id")?;
                p.get_job(&job_id)
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Post,
            PATH_CONTRACTORS_JOBS_COMMISSION,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| p.commission_job(&ctx.body))
                .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_JOB_FOLLOW_UP,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let job_id = ctx.path_param("job_id")?;
                p.follow_up_job(&job_id, &ctx.body)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_JOB_CANCEL,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let job_id = ctx.path_param("job_id")?;
                p.cancel_job(&job_id)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_JOB_IMPORT,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let job_id = ctx.path_param("job_id")?;
                p.import_deliverables(&job_id, &ctx.body)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_JOB_READ_DELIVERABLE,
            HandlerSpec::post_read(true, move |ctx: &HandlerCtx| {
                let job_id = ctx.path_param("job_id")?;
                p.read_deliverable(&job_id, &ctx.body)
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_VENDOR_OAUTH_CALLBACK,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let vendor = ctx.path_param("vendor")?;
                p.relay_vendor_oauth_callback(&vendor, &ctx.body)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Post,
            PATH_CONTRACTORS_CAS_CHECK,
            HandlerSpec::post_read(true, move |ctx: &HandlerCtx| {
                p.check_cas_manifest(&ctx.body)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Post,
            PATH_CONTRACTORS_CAS_PUT,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| p.put_cas_blob(&ctx.body))
                .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Post,
            PATH_CONTRACTORS_JOBS_EXECUTE_WORKER,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                p.execute_worker_job(&ctx.body)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Get,
            TPL_CONTRACTORS_JOB_DIFF,
            HandlerSpec::read(true, move |ctx: &HandlerCtx| {
                let job_id = ctx.path_param("job_id")?;
                p.get_job_diff(&job_id)
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Get,
            PATH_CONTRACTORS_PROJECTS,
            HandlerSpec::read(true, move |_ctx| {
                let projects = p.list_projects()?;
                Ok(json!({ "projects": projects }))
            })
            .with_scopes(read_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route(
            Method::Post,
            PATH_CONTRACTORS_PROJECTS,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| p.create_project(&ctx.body))
                .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_PROJECT_SYNC,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let project_id = ctx.path_param("project_id")?;
                p.sync_project(&project_id)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_PROJECT_DELETE,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let project_id = ctx.path_param("project_id")?;
                p.delete_project(&project_id)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_PROJECT_TASK_MERGE,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let project_id = ctx.path_param("project_id")?;
                let task_id = ctx.path_param("task_id")?;
                p.merge_project_task(&project_id, &task_id)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    {
        let p = Arc::clone(&provider);
        reg.route_templated(
            Method::Post,
            TPL_CONTRACTORS_PROJECT_TASK_DISCARD,
            HandlerSpec::mutation(true, move |ctx: &HandlerCtx| {
                let project_id = ctx.path_param("project_id")?;
                let task_id = ctx.path_param("task_id")?;
                p.discard_project_task(&project_id, &task_id)
            })
            .with_scopes(write_scopes()),
        )?;
    }

    Ok(())
}

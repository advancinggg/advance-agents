//! CONTRACT-253 / CONTRACT-254 — `ContractorsManager`: out-of-tree `<contractor_root>` storage,
//! mandatory human-review approval queue (`policy = always`), 4-sign relay enforcement (`Q5`),
//! sandboxed job lifecycle (`keeper` + forward proxy + Seatbelt start probe + channel driver +
//! 4-part mark kill), post-exit `outbox/` staging, and descriptor-verified Vault import.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use advance_shared_types::event::Event;
use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};
use advance_shared_types::security_validator::{LeakDetector, ScanContext, ScanResult};
use advance_shared_types::traits::EventBusEmit;
use base64::Engine as _;
use cap_sandbox::{
    check_mounts_under_roots, count_marked_processes, detect_local_relay, generate_profile,
    kill_marked_tree, run_start_probe, scan_homes_for_multi_hardlinks, spawn_keeper,
    spawn_sandboxed, validate_root_disjoint_from_homes, ProbeSpec, RelayReport, SandboxKind,
    SandboxMark, SandboxNetworkRule, StdioMode,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::channels::drive_channel_turn_with_params;
use crate::history_sync::export_post_exit_session_history_with_cwd;
use crate::intake::{
    classify_vault_deliverable_eligibility, copy_inputs_into_workspace,
    import_staged_deliverables_with_options, read_staged_deliverable_slice,
    stage_outbox_deliverables, stage_project_task_deliverables, validate_and_scan_inputs,
    validate_deliverable_filename,
};
use crate::model::{
    escape_untrusted_display_text, ApprovalDecisionView, ApprovalKind, CasInputEntry,
    CasManifestCheckView, ChannelKind, ContractorInputMode, ContractorJobDetail,
    ContractorJobDiffView, ContractorJobState, ContractorJobSummary, ContractorNetworkMode,
    ContractorProjectCreateRequest, ContractorProjectTaskState, ContractorProjectView,
    ContractorRecipe, ContractorRecipeView, ContractorRunParams, ContractorSettings,
    ContractorSettingsPatch, ContractorSettingsView, ContractorUsageView, ContractorVendor,
    DeliverableConflictPolicy, DeliverableImportOptions, DeliverableImportReceipt,
    InputFilePreview, JobEventView, OAuthCallbackRelayView, PendingCommissionView,
    ProjectChangedFileView, ProjectFileChangeKind, ProjectTaskDiscardReceipt,
    ProjectTaskMergeReceipt, StagedDeliverableFile, StagedDeliverableSliceView,
    SyncedSessionHistoryView, VendorInstallState, VendorInstallStatusView, VendorSignInOptions,
    VendorSignInSessionView, VendorSignInStatusView, WorkerApprovedJobRequest,
};
use crate::projects::{
    build_project_view, copy_prior_ephemeral_workspace, create_project_mirror,
    discard_task_and_cleanup, ensure_task_workspace_ready, finalize_task_round_after_exit,
    is_host_repo_dirty, load_persisted_job_diff, load_stored_projects,
    merge_task_to_main_and_cleanup, project_base_git_dir, project_dir, save_stored_projects,
    sync_project_base_from_host, validate_project_id, validate_task_id, StoredProjectRecord,
    StoredProjectTaskRecord,
};
use crate::proxy::{collect_local_interface_ips, normalize_host, start_forward_proxy, ProxyPolicy};
use crate::recipes::{
    build_contractor_env, build_job_args_with_params, builtin_recipes, check_vendor_sign_in_status,
    clear_vendor_sign_in, collect_binary_path_dirs, collect_binary_read_roots_with_extras,
    configure_vendor_credential_key, discover_user_toolchain_bin_dirs,
    has_fresh_probed_capabilities_cache, prepare_job_home_and_symlinks,
    probe_live_vendor_parameter_catalog_blocking, recipe_install_command, recipe_status_note,
    resolve_recipe_binary, start_sandboxed_vendor_sign_in_with_mark_and_region,
    unlock_isolated_keychain, vendor_available_regions, vendor_parameter_catalog_for_recipe,
    verify_antigravity_cli_version, ZCODE_BRIEF_FILENAME,
};
use crate::usage::{
    compose_vendor_usage, fetch_live_vendor_usage_blocking, sanitize_vendor_plan_override,
    LIVE_USAGE_MIN_REFRESH_INTERVAL_MS,
};

const DEFAULT_DAILY_LIMIT_PER_VENDOR: u32 = 20;
const DEFAULT_JOB_DEADLINE_SECS: u64 = 1800;
const DEFAULT_FREE_SPACE_FLOOR_BYTES: u64 = 512 * 1024 * 1024;

pub struct ContractorsManagerConfig {
    pub vault_home: PathBuf,
    pub along_homes: Vec<PathBuf>,
    pub real_user_home: Option<PathBuf>,
    pub default_contractor_root: PathBuf,
    pub process_policy: ProcessPolicy,
    pub leak_detector: Arc<dyn LeakDetector>,
    pub events: Option<Arc<dyn EventBusEmit>>,
    pub git_queue: Option<Arc<dyn advance_git::GitCommitQueue>>,
    pub maintainer: Option<Arc<cap_fs::MetaMaintainer>>,
    /// Deterministic test override for the 4-sign relay detector.
    pub relay_override: Option<RelayReport>,
}

#[derive(Clone, Debug, Default)]
pub struct CommissionRequest {
    pub commissioning_agent: String,
    pub recipe_id: String,
    pub brief: String,
    pub requested_network: Option<ContractorNetworkMode>,
    pub extra_allowed_hosts: Vec<String>,
    pub input_paths: Vec<PathBuf>,
    pub target_device: Option<String>,
    pub input_mode: ContractorInputMode,
    pub project_id: Option<String>,
    pub task_id: Option<String>,
    pub prior_job_id: Option<String>,
    pub run_params: ContractorRunParams,
}

#[derive(Clone, Debug)]
pub struct RemoteApprovedCommission {
    pub job_id: String,
    pub commissioning_agent: String,
    pub target_device_id: String,
    pub target_device_name: String,
    pub recipe_id: String,
    pub brief: String,
    pub brief_sha256: String,
    pub network_mode: ContractorNetworkMode,
    pub allowed_hosts: Vec<String>,
    pub input_mode: ContractorInputMode,
    pub input_paths: Vec<PathBuf>,
    pub project_id: Option<String>,
    pub task_id: Option<String>,
    pub prior_job_id: Option<String>,
    pub run_params: ContractorRunParams,
}

#[derive(Clone, Debug)]
pub struct RemoteCompletedJob {
    pub state: ContractorJobState,
    pub final_answer: Option<String>,
    pub error: Option<String>,
    pub events: Vec<JobEventView>,
    pub staged_files: Vec<StagedDeliverableFile>,
    pub rule_set_sha256: Option<String>,
    pub synced_session: Option<SyncedSessionHistoryView>,
    pub project_id: Option<String>,
    pub task_id: Option<String>,
    pub task_state: Option<ContractorProjectTaskState>,
    pub host_dirty_warning: bool,
    pub changed_files: Vec<ProjectChangedFileView>,
}

pub type RemoteContractorEventSink = Arc<dyn for<'a, 'b> Fn(&'a str, &'b str) + Send + Sync>;

/// Optional transport-agnostic remote Mesh contractor dispatcher (`CONTRACT-257`).
/// Keeps `cap-contractors` 100% open-core clean while allowing product/mesh extensions to
/// schedule human-approved commissions onto secondary Macs, Windows PCs, BYO Linux servers,
/// or Official Cloud Workers over an authenticated E2EE peer tunnel.
#[async_trait::async_trait]
pub trait RemoteContractorDispatcher: Send + Sync + 'static {
    /// Resolve `selector` (`device_id` or `display_name`) to `Some((device_id, display_name))` for
    /// a remote Mesh compute node, or `Ok(None)` when `selector` refers to the local Primary node.
    fn resolve_target_device(
        &self,
        selector: &str,
        recipe_id: &str,
    ) -> Result<Option<(String, String)>, String>;

    /// Optionally auto-select an online remote Mesh compute node that has `recipe_id` installed
    /// and signed in when `device` was omitted and local Primary is not ready for `recipe_id`.
    fn auto_select_remote_device(&self, recipe_id: &str) -> Option<(String, String)> {
        let _ = recipe_id;
        None
    }

    /// List paired Mesh compute nodes (`CONTRACT-257`) for `contractors__nodes` (`probe_live = true`)
    /// and `# Runtime State` prompt injection (`probe_live = false`, which MUST return immediately
    /// from in-memory roster + cached readiness without blocking on network I/O).
    /// May optionally include an `is_local == true` entry carrying the local host's Mesh
    /// `device_id` and `display_name`, which `ContractorsManager` merges with local readiness.
    fn list_remote_compute_nodes(
        &self,
        probe_live: bool,
    ) -> Vec<crate::model::ContractorComputeNodeView> {
        let _ = probe_live;
        Vec::new()
    }

    /// Execute an operator-approved commission on `req.target_device_id`, streaming incremental
    /// `(kind, text)` events into `on_event` and returning Stage-1 metadata + plain-text summary.
    async fn dispatch_approved_job(
        &self,
        req: RemoteApprovedCommission,
        on_event: RemoteContractorEventSink,
    ) -> Result<RemoteCompletedJob, String>;

    /// Cancel a running job on `target_device_id`.
    fn cancel_remote_job(&self, target_device_id: &str, job_id: &str) -> Result<(), String>;

    /// Read a Stage-2 / Stage-3 deliverable byte slice lazily from `target_device_id`.
    fn read_remote_deliverable_slice(
        &self,
        target_device_id: &str,
        job_id: &str,
        rel_path: &str,
        offset: u64,
        max_bytes: usize,
    ) -> Result<StagedDeliverableSliceView, String>;

    /// List sandbox-mirrored persistent projects on `target_device_id` (`CONTRACT-258`).
    fn list_remote_projects(
        &self,
        target_device_id: &str,
    ) -> Result<Vec<ContractorProjectView>, String> {
        let _ = target_device_id;
        Err(
            "remote_projects_unsupported: mesh dispatcher does not implement remote projects"
                .into(),
        )
    }

    /// Create a persistent project on `target_device_id` (`CONTRACT-258`).
    fn create_remote_project(
        &self,
        target_device_id: &str,
        req: ContractorProjectCreateRequest,
    ) -> Result<ContractorProjectView, String> {
        let _ = (target_device_id, req);
        Err(
            "remote_projects_unsupported: mesh dispatcher does not implement remote projects"
                .into(),
        )
    }

    /// Fetch cumulative Git diff for a remote project-backed job on `target_device_id`.
    fn read_remote_job_diff(
        &self,
        target_device_id: &str,
        job_id: &str,
    ) -> Result<ContractorJobDiffView, String> {
        let _ = (target_device_id, job_id);
        Err(
            "remote_projects_unsupported: mesh dispatcher does not implement remote job diff"
                .into(),
        )
    }
}

#[derive(Clone, Debug)]
struct PendingApprovalEntry {
    view: PendingCommissionView,
    raw_brief: String,
    input_paths: Vec<PathBuf>,
    prior_job_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredJobRecord {
    detail: ContractorJobDetail,
    raw_final_answer: Option<String>,
    mark_id: Option<String>,
    staging_dev_ino: Option<(u64, u64)>,
}

struct ManagerState {
    settings: ContractorSettings,
    approvals: BTreeMap<String, PendingApprovalEntry>,
    jobs: BTreeMap<String, StoredJobRecord>,
    projects: BTreeMap<String, StoredProjectRecord>,
    /// `(utc_ymd, vendor)` -> count of approved commissions today.
    daily_counts: BTreeMap<(String, ContractorVendor), u32>,
    /// Active background `VendorSignIn` sandbox marks per vendor so re-starting sign-in or
    /// signing out tears down any prior callback listener cleanly.
    active_sign_ins: BTreeMap<ContractorVendor, SandboxMark>,
    /// Cached live quota telemetry per vendor key (`"claude"`, `"codex"`, `"antigravity"`, ...).
    usage_cache: BTreeMap<String, ContractorUsageView>,
    /// Managed in-app CLI installer status per vendor.
    install_states: BTreeMap<ContractorVendor, VendorInstallStatusView>,
    /// Active CLI installer child process-group leader PIDs per vendor for clean teardown.
    active_install_pids: BTreeMap<ContractorVendor, i32>,
    /// Deterministic test-only installer script overrides (never set in production).
    test_install_scripts: BTreeMap<ContractorVendor, String>,
    /// Recipe IDs currently running a background live protocol capability probe.
    probing_capabilities: BTreeSet<String>,
}

pub struct ContractorsManager {
    cfg: ContractorsManagerConfig,
    state: Mutex<ManagerState>,
    notify: Notify,
    rt_handle: Option<tokio::runtime::Handle>,
    remote_dispatcher: OnceLock<Arc<dyn RemoteContractorDispatcher>>,
}

impl ContractorsManager {
    pub fn open(mut cfg: ContractorsManagerConfig) -> Result<Arc<Self>, String> {
        if !cfg.along_homes.iter().any(|h| h == &cfg.vault_home) {
            cfg.along_homes.push(cfg.vault_home.clone());
        }

        let initial_root = cfg.default_contractor_root.clone();
        prepare_contractor_root_dirs(
            &initial_root,
            &cfg.along_homes,
            cfg.real_user_home.as_deref(),
        )?;

        let settings = load_or_init_settings(&initial_root)?;
        if settings.contractor_root != initial_root {
            prepare_contractor_root_dirs(
                &settings.contractor_root,
                &cfg.along_homes,
                cfg.real_user_home.as_deref(),
            )?;
        }

        let mut jobs = load_stored_jobs(&settings.contractor_root);
        sweep_orphans_on_boot(&settings.contractor_root, &mut jobs);
        let usage_cache = load_usage_cache(&settings.contractor_root);
        let projects = load_stored_projects(&settings.contractor_root);

        let mgr = Arc::new(Self {
            cfg,
            state: Mutex::new(ManagerState {
                settings,
                approvals: BTreeMap::new(),
                jobs,
                projects,
                daily_counts: BTreeMap::new(),
                active_sign_ins: BTreeMap::new(),
                usage_cache,
                install_states: BTreeMap::new(),
                active_install_pids: BTreeMap::new(),
                test_install_scripts: BTreeMap::new(),
                probing_capabilities: BTreeSet::new(),
            }),
            notify: Notify::new(),
            rt_handle: tokio::runtime::Handle::try_current().ok(),
            remote_dispatcher: OnceLock::new(),
        });
        Ok(mgr)
    }

    pub fn set_remote_dispatcher(&self, dispatcher: Arc<dyn RemoteContractorDispatcher>) {
        let _ = self.remote_dispatcher.set(dispatcher);
    }

    pub fn default_contractor_root(real_user_home: Option<&Path>, vault_home: &Path) -> PathBuf {
        #[cfg(target_os = "macos")]
        {
            Self::default_macos_contractor_root(real_user_home, vault_home)
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA") {
                if !local_appdata.is_empty() {
                    return PathBuf::from(local_appdata)
                        .join("Along")
                        .join("Contractors");
                }
            }
            if let Some(uh) = real_user_home {
                return uh
                    .join("AppData")
                    .join("Local")
                    .join("Along")
                    .join("Contractors");
            }
            vault_home
                .parent()
                .unwrap_or_else(|| Path::new("C:\\Temp"))
                .join(".along-contractors")
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
                if !xdg.is_empty() {
                    return PathBuf::from(xdg).join("along").join("contractors");
                }
            }
            if let Some(uh) = real_user_home {
                return uh
                    .join(".local")
                    .join("share")
                    .join("along")
                    .join("contractors");
            }
            vault_home
                .parent()
                .unwrap_or_else(|| Path::new("/tmp"))
                .join(".along-contractors")
        }
    }

    pub fn default_macos_contractor_root(
        real_user_home: Option<&Path>,
        vault_home: &Path,
    ) -> PathBuf {
        if let Some(uh) = real_user_home {
            return uh
                .join("Library")
                .join("Application Support")
                .join("Along")
                .join("Contractors");
        }
        vault_home
            .parent()
            .unwrap_or_else(|| Path::new("/tmp"))
            .join(".along-contractors")
    }

    pub fn shutdown_all(&self) {
        let (running_marks, signin_marks, install_pids): (
            Vec<(String, Option<String>)>,
            Vec<SandboxMark>,
            Vec<i32>,
        ) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut marks = Vec::new();
            let root = guard.settings.contractor_root.clone();
            for (job_id, rec) in guard.jobs.iter_mut() {
                if rec.detail.summary.state == ContractorJobState::Running {
                    rec.detail.summary.state = ContractorJobState::Interrupted;
                    rec.detail.summary.finished_at_ms = Some(now_ms());
                    rec.detail.summary.error = Some("interrupted by daemon shutdown".to_owned());
                    marks.push((job_id.clone(), rec.mark_id.clone()));
                    let _ = persist_job_record(&root, rec);
                }
            }
            let sin = std::mem::take(&mut guard.active_sign_ins)
                .into_values()
                .collect();
            let ipids = std::mem::take(&mut guard.active_install_pids)
                .into_values()
                .collect();
            (marks, sin, ipids)
        };
        for (_job_id, mark_opt) in running_marks {
            if let Some(mark_id) = mark_opt {
                let mark = SandboxMark::from_id(&mark_id);
                let _ = kill_marked_tree(&mark, Duration::from_millis(100));
            }
        }
        for sm in signin_marks {
            let _ = kill_marked_tree(&sm, Duration::from_millis(80));
        }
        #[cfg(unix)]
        for pid in install_pids {
            if pid > 1 {
                unsafe {
                    let _ = libc::kill(-pid, libc::SIGTERM);
                }
            }
        }
        #[cfg(not(unix))]
        let _ = install_pids;
        self.notify.notify_waiters();
    }

    fn current_relay_report(&self, perform_dns_probe: bool) -> RelayReport {
        if let Some(ov) = &self.cfg.relay_override {
            return ov.clone();
        }
        detect_local_relay(perform_dns_probe)
    }

    pub fn settings_view(&self) -> ContractorSettingsView {
        let relay = self.current_relay_report(false);
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        build_settings_view(&guard.settings, &relay)
    }

    pub fn update_settings(
        &self,
        patch: ContractorSettingsPatch,
    ) -> Result<ContractorSettingsView, String> {
        let relay = self.current_relay_report(false);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = guard.settings.clone();

        if let Some(consent) = patch.consent_accepted {
            next.consent_accepted = consent;
        }
        if let Some(enabled) = patch.enabled {
            if enabled && !next.consent_accepted {
                return Err(
                    "consent_required: first-use contractor sandbox disclosure must be accepted before enabling"
                        .into(),
                );
            }
            next.enabled = enabled;
        }
        if let Some(new_root) = patch.contractor_root {
            prepare_contractor_root_dirs(
                &new_root,
                &self.cfg.along_homes,
                self.cfg.real_user_home.as_deref(),
            )?;
            next.contractor_root = new_root;
        }
        if let Some(toolchains) = patch.approved_toolchain_roots {
            let mut validated = Vec::with_capacity(toolchains.len());
            for r in &toolchains {
                let canon = validate_root_disjoint_from_homes(
                    "approved_toolchain_root",
                    r,
                    &self.cfg.along_homes,
                    self.cfg.real_user_home.as_deref(),
                )
                .map_err(|e| e.to_string())?;
                validated.push(canon);
            }
            check_mounts_under_roots(&validated).map_err(|e| e.to_string())?;
            next.approved_toolchain_roots = validated;
        }
        if let Some(inputs) = patch.approved_input_roots {
            let mut validated = Vec::with_capacity(inputs.len());
            for r in &inputs {
                let canon = validate_root_disjoint_from_homes(
                    "approved_input_root",
                    r,
                    &self.cfg.along_homes,
                    self.cfg.real_user_home.as_deref(),
                )
                .map_err(|e| e.to_string())?;
                validated.push(canon);
            }
            check_mounts_under_roots(&validated).map_err(|e| e.to_string())?;
            next.approved_input_roots = validated;
        }
        if let Some(net) = patch.default_network {
            next.default_network = net;
        }
        if let Some(limit) = patch.daily_limit_per_vendor {
            next.daily_limit_per_vendor = limit.clamp(1, 500);
        }
        if let Some(deadline) = patch.job_deadline_secs {
            next.job_deadline_secs = deadline.clamp(5, 7200);
        }
        if let Some(plans_patch) = patch.vendor_plans {
            for (raw_key, raw_ov) in plans_patch {
                let norm_key = ContractorVendor::parse(&raw_key)
                    .map(|v| v.as_str().to_owned())
                    .unwrap_or_else(|| raw_key.trim().to_ascii_lowercase());
                if norm_key.is_empty() || norm_key.len() > 48 {
                    continue;
                }
                let clean = sanitize_vendor_plan_override(&raw_ov);
                if clean.is_empty() {
                    next.vendor_plans.remove(&norm_key);
                } else {
                    next.vendor_plans.insert(norm_key, clean);
                }
            }
        }
        if let Some(defaults_patch) = patch.vendor_defaults {
            for (raw_key, raw_params) in defaults_patch {
                let norm_key = ContractorVendor::parse(&raw_key)
                    .map(|v| v.as_str().to_owned())
                    .unwrap_or_else(|| raw_key.trim().to_ascii_lowercase());
                if norm_key.is_empty() || norm_key.len() > 48 {
                    continue;
                }
                let clean = raw_params.sanitize()?;
                if clean.is_empty() {
                    next.vendor_defaults.remove(&norm_key);
                } else {
                    let clamped = if let Ok(r) = find_recipe_by_id_or_vendor(&next, &norm_key) {
                        let resolved_bin = resolve_recipe_binary(
                            &r,
                            self.cfg.real_user_home.as_deref(),
                            &next.approved_toolchain_roots,
                        );
                        let cat = vendor_parameter_catalog_for_recipe(
                            r.vendor,
                            r.channel,
                            Some(r.id.as_str()),
                            resolved_bin.as_deref(),
                            Some(&next.contractor_root),
                            self.cfg.real_user_home.as_deref(),
                        );
                        cat.clamp_params(&clean)
                    } else {
                        clean
                    };
                    if clamped.is_empty() {
                        next.vendor_defaults.remove(&norm_key);
                    } else {
                        next.vendor_defaults.insert(norm_key, clamped);
                    }
                }
            }
        }
        if let Some(sync_hist) = patch.sync_session_history {
            next.sync_session_history = sync_hist;
        }

        save_settings(&next.contractor_root, &next)?;
        let root_changed = guard.settings.contractor_root != next.contractor_root;
        guard.settings = next;
        if root_changed {
            guard.projects = load_stored_projects(&guard.settings.contractor_root);
        }
        Ok(build_settings_view(&guard.settings, &relay))
    }

    pub fn register_custom_recipe(&self, recipe: ContractorRecipe) -> Result<(), String> {
        if recipe.id.trim().is_empty() {
            return Err("invalid_recipe_id: empty id".into());
        }
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.settings.custom_recipes.retain(|r| r.id != recipe.id);
        guard.settings.custom_recipes.push(recipe);
        save_settings(&guard.settings.contractor_root, &guard.settings)
    }

    pub fn list_recipes(self: &Arc<Self>) -> Vec<ContractorRecipeView> {
        let mut to_probe: Vec<(ContractorRecipe, PathBuf, Vec<PathBuf>)> = Vec::new();
        let views = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let today = today_utc_key();
            let all = combined_recipes(&guard.settings);
            let root_clone = guard.settings.contractor_root.clone();
            let toolchains_clone = guard.settings.approved_toolchain_roots.clone();
            let mut built = Vec::with_capacity(all.len());
            for r in all {
                let resolved_path = resolve_recipe_binary(
                    &r,
                    self.cfg.real_user_home.as_deref(),
                    &toolchains_clone,
                );
                let status_note = recipe_status_note(&r, resolved_path.as_deref());
                let install_command = recipe_install_command(r.vendor).map(str::to_owned);
                let status = check_vendor_sign_in_status(&root_clone, &r);
                let jobs_today = guard
                    .daily_counts
                    .get(&(today.clone(), r.vendor))
                    .copied()
                    .unwrap_or(0);
                let vendor_key = r.vendor.as_str();
                let manual_plan = guard
                    .settings
                    .vendor_plans
                    .get(&r.id)
                    .or_else(|| guard.settings.vendor_plans.get(vendor_key));
                let cached_live = guard.usage_cache.get(vendor_key);
                let usage = compose_vendor_usage(
                    &root_clone,
                    &r,
                    status.signed_in,
                    cached_live,
                    manual_plan,
                );
                let available_regions = vendor_available_regions(r.vendor);
                let active_region = status.active_region.clone();
                let parameter_catalog = vendor_parameter_catalog_for_recipe(
                    r.vendor,
                    r.channel,
                    Some(r.id.as_str()),
                    resolved_path.as_deref(),
                    Some(&root_clone),
                    self.cfg.real_user_home.as_deref(),
                );
                let default_params = guard
                    .settings
                    .vendor_defaults
                    .get(&r.id)
                    .or_else(|| guard.settings.vendor_defaults.get(vendor_key))
                    .map(|p| parameter_catalog.clamp_params(p))
                    .filter(|p| !p.is_empty());

                if status.signed_in
                    && matches!(
                        r.channel,
                        ChannelKind::AcpStdio | ChannelKind::CodexAppServer
                    )
                    && resolved_path
                        .as_deref()
                        .is_some_and(|b| !has_fresh_probed_capabilities_cache(&root_clone, &r, b))
                    && !guard.probing_capabilities.contains(&r.id)
                    && self.rt_handle.is_some()
                {
                    guard.probing_capabilities.insert(r.id.clone());
                    to_probe.push((r.clone(), root_clone.clone(), toolchains_clone.clone()));
                }

                let resolved = resolved_path.map(|p| p.to_string_lossy().into_owned());
                built.push(ContractorRecipeView {
                    id: r.id,
                    display_name: r.display_name,
                    vendor: r.vendor,
                    channel: r.channel,
                    resolved_binary: resolved,
                    signed_in: status.signed_in,
                    default_network: r.default_network,
                    allowed_hosts: r.allowed_hosts,
                    jobs_today,
                    daily_limit: guard.settings.daily_limit_per_vendor,
                    uses_isolated_keychain: r.uses_isolated_keychain,
                    install_command,
                    status_note,
                    usage,
                    available_regions,
                    active_region,
                    parameter_catalog,
                    default_params,
                });
            }
            built
        };

        if let Some(ref handle) = self.rt_handle {
            for (recipe_for_probe, root_for_probe, toolchains_for_probe) in to_probe {
                let mgr_weak = Arc::downgrade(self);
                let policy = self.cfg.process_policy;
                let along_homes = self.cfg.along_homes.clone();
                let real_home = self.cfg.real_user_home.clone();
                let recipe_id = recipe_for_probe.id.clone();
                handle.spawn_blocking(move || {
                    let _ = probe_live_vendor_parameter_catalog_blocking(
                        policy,
                        &root_for_probe,
                        &along_homes,
                        real_home.as_deref(),
                        &recipe_for_probe,
                        &toolchains_for_probe,
                    );
                    if let Some(mgr) = mgr_weak.upgrade() {
                        let mut g = mgr.state.lock().unwrap_or_else(|e| e.into_inner());
                        g.probing_capabilities.remove(&recipe_id);
                    }
                });
            }
        }

        views
    }

    /// Enumerate all available contractor execution nodes (local Primary/Host + paired non-mobile
    /// Mesh compute nodes when a [`RemoteContractorDispatcher`] is attached).
    pub fn list_compute_nodes(
        &self,
        probe_remote_live: bool,
    ) -> Vec<crate::model::ContractorComputeNodeView> {
        let (local_enabled, ready, sign_in_needed, installed) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let all = combined_recipes(&guard.settings);
            let mut ready = Vec::new();
            let mut sign_in_needed = Vec::new();
            let mut installed = Vec::new();
            for r in all {
                let is_installed = resolve_recipe_binary(
                    &r,
                    self.cfg.real_user_home.as_deref(),
                    &guard.settings.approved_toolchain_roots,
                )
                .is_some();
                if !is_installed {
                    continue;
                }
                let status = check_vendor_sign_in_status(&guard.settings.contractor_root, &r);
                installed.push(r.id.clone());
                let label = crate::model::canonical_prompt_recipe_label(&r.id);
                if status.signed_in {
                    ready.push(label);
                } else {
                    sign_in_needed.push(label);
                }
            }
            (guard.settings.enabled, ready, sign_in_needed, installed)
        };

        let dispatcher_nodes = self
            .remote_dispatcher
            .get()
            .map(|d| d.list_remote_compute_nodes(probe_remote_live))
            .unwrap_or_default();

        let default_platform = if cfg!(target_os = "macos") {
            "mac"
        } else if cfg!(target_os = "windows") {
            "windows"
        } else {
            "linux"
        };

        let mut local_node = crate::model::ContractorComputeNodeView {
            device_id: "local".into(),
            display_name: "Primary Host (This Device)".into(),
            platform: default_platform.into(),
            runtime_role: "primary".into(),
            is_local: true,
            is_primary: true,
            is_online: true,
            path_kind: Some("local".into()),
            rtt_ms: Some(0),
            contractors_enabled: local_enabled,
            ready_recipes: ready,
            sign_in_needed_recipes: sign_in_needed,
            installed_recipes: installed,
            note: None,
        };

        let mut remote_nodes = Vec::new();
        for n in dispatcher_nodes {
            if n.is_local {
                if !n.device_id.trim().is_empty() {
                    local_node.device_id = n.device_id;
                }
                if !n.display_name.trim().is_empty() {
                    local_node.display_name = n.display_name;
                }
                if !n.platform.trim().is_empty() {
                    local_node.platform = n.platform;
                }
                if !n.runtime_role.trim().is_empty() {
                    local_node.runtime_role = n.runtime_role;
                }
            } else {
                remote_nodes.push(n);
            }
        }

        let mut out = Vec::with_capacity(1 + remote_nodes.len());
        out.push(local_node);
        out.extend(remote_nodes);
        out
    }

    /// Fast, zero-subprocess summary of contractor recipe readiness across local Primary and
    /// paired Mesh compute nodes for per-turn prompt assembly (`# Runtime State`). Performs only
    /// filesystem existence checks + non-blocking in-memory Mesh roster lookup and omits all host
    /// paths so prompt privacy invariants are preserved.
    pub fn prompt_recipes_summary(&self) -> Option<String> {
        let enabled = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.settings.enabled
        };
        if !enabled {
            return None;
        }
        let nodes = self.list_compute_nodes(false);
        let local = nodes.first()?;
        let mut summary = match (
            !local.ready_recipes.is_empty(),
            !local.sign_in_needed_recipes.is_empty(),
        ) {
            (true, true) => format!(
                "enabled; ready: {}; sign-in needed in Settings > Contractors: {}",
                local.ready_recipes.join(" / "),
                local.sign_in_needed_recipes.join(" / ")
            ),
            (true, false) => format!("enabled; ready: {}", local.ready_recipes.join(" / ")),
            (false, true) => format!(
                "enabled; sign-in needed in Settings > Contractors: {}",
                local.sign_in_needed_recipes.join(" / ")
            ),
            (false, false) => "enabled; no contractor CLI detected on this Mac yet".to_string(),
        };

        let remote: Vec<&crate::model::ContractorComputeNodeView> = nodes.iter().skip(1).collect();
        if !remote.is_empty() {
            let rendered: Vec<String> = remote
                .into_iter()
                .map(|n| {
                    let state_str = if n.is_online { "online" } else { "offline" };
                    let readiness = if !n.is_online {
                        String::new()
                    } else if !n.ready_recipes.is_empty() {
                        format!(", ready: {}", n.ready_recipes.join(" / "))
                    } else if !n.sign_in_needed_recipes.is_empty() {
                        format!(", sign-in needed: {}", n.sign_in_needed_recipes.join(" / "))
                    } else if let Some(note) = n.note.as_deref().filter(|s| !s.trim().is_empty()) {
                        format!(", {note}")
                    } else {
                        ", call contractors__nodes to inspect installed agents".to_string()
                    };
                    format!(
                        "\"{}\" [id={}, {}, {}{}]",
                        n.display_name, n.device_id, n.platform, state_str, readiness
                    )
                })
                .collect();
            summary.push_str(&format!(
                "; local host: \"{}\" [id={}]; mesh compute nodes: {}",
                local.display_name,
                local.device_id,
                rendered.join(", ")
            ));
        }
        let proj_labels: Vec<String> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .projects
                .values()
                .map(|p| {
                    let kind = if p.host_repo_path.is_some() {
                        "linked-git"
                    } else {
                        "sandbox-git"
                    };
                    let active = p
                        .tasks
                        .values()
                        .filter(|t| t.state == ContractorProjectTaskState::Active)
                        .count();
                    format!(
                        "{} [branch={}, {}, active_tasks={}]",
                        p.project_id, p.default_branch, kind, active
                    )
                })
                .collect()
        };
        if !proj_labels.is_empty() {
            summary.push_str(&format!("; sandbox projects: {}", proj_labels.join(", ")));
        }
        Some(summary)
    }

    /// List all registered sandbox-mirrored projects on this node (`CONTRACT-258`).
    pub fn list_projects(&self) -> Vec<ContractorProjectView> {
        let (root, records) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (
                guard.settings.contractor_root.clone(),
                guard.projects.values().cloned().collect::<Vec<_>>(),
            )
        };
        let mut out: Vec<ContractorProjectView> = records
            .iter()
            .map(|r| build_project_view(self.cfg.process_policy, &root, r))
            .collect();
        out.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms));
        out
    }

    /// List projects on a remote Mesh device via [`RemoteContractorDispatcher`] (`CONTRACT-258`).
    pub fn list_projects_on_device(
        &self,
        device_selector: Option<&str>,
    ) -> Result<(Option<(String, String)>, Vec<ContractorProjectView>), String> {
        if let Some(sel) = device_selector.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(disp) = self.remote_dispatcher.get() {
                if let Some((dev_id, dev_name)) = disp.resolve_target_device(sel, "")? {
                    let projects = disp.list_remote_projects(&dev_id)?;
                    return Ok((Some((dev_id, dev_name)), projects));
                }
            } else {
                return Err(format!(
                    "unknown_target_device: mesh contractor dispatcher is not attached for device {sel:?}"
                ));
            }
        }
        Ok((None, self.list_projects()))
    }

    /// Create a standalone sandbox-managed project or mirror an approved host Git repository
    /// (`--bare --no-hardlinks`, hooks/credentials stripped) into `<contractor_root>/projects/<id>/base.git`.
    pub fn create_project(
        &self,
        req: ContractorProjectCreateRequest,
    ) -> Result<ContractorProjectView, String> {
        scan_homes_for_multi_hardlinks(&self.cfg.along_homes).map_err(|e| e.to_string())?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        check_volume_free_space(
            &guard.settings.contractor_root,
            DEFAULT_FREE_SPACE_FLOOR_BYTES,
        )?;
        let record = create_project_mirror(
            self.cfg.process_policy,
            &guard.settings.contractor_root,
            &guard.projects,
            &req,
            &guard.settings.approved_input_roots,
            &self.cfg.along_homes,
            self.cfg.real_user_home.as_deref(),
            &*self.cfg.leak_detector,
        )?;
        let view = build_project_view(
            self.cfg.process_policy,
            &guard.settings.contractor_root,
            &record,
        );
        guard.projects.insert(record.project_id.clone(), record);
        save_stored_projects(&guard.settings.contractor_root, &guard.projects)?;
        drop(guard);
        self.notify.notify_waiters();
        Ok(view)
    }

    /// Create a project on either the local node or a paired Mesh compute node (`CONTRACT-258`).
    pub fn create_project_on_device(
        &self,
        device_selector: Option<&str>,
        req: ContractorProjectCreateRequest,
    ) -> Result<(Option<(String, String)>, ContractorProjectView), String> {
        if let Some(sel) = device_selector.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(disp) = self.remote_dispatcher.get() {
                if let Some((dev_id, dev_name)) = disp.resolve_target_device(sel, "")? {
                    let view = disp.create_remote_project(&dev_id, req)?;
                    return Ok((Some((dev_id, dev_name)), view));
                }
            } else {
                return Err(format!(
                    "unknown_target_device: mesh contractor dispatcher is not attached for device {sel:?}"
                ));
            }
        }
        let view = self.create_project(req)?;
        Ok((None, view))
    }

    /// Incrementally fetch committed `HEAD` from a host-linked Git project into `base.git` (`Option 1`).
    pub fn sync_project(&self, project_id: &str) -> Result<ContractorProjectView, String> {
        let pid = validate_project_id(project_id)?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let root = guard.settings.contractor_root.clone();
        let approved_inputs = guard.settings.approved_input_roots.clone();
        let rec = guard
            .projects
            .get_mut(&pid)
            .ok_or_else(|| format!("project_not_found: {pid}"))?;
        let _ = sync_project_base_from_host(
            self.cfg.process_policy,
            &root,
            rec,
            &approved_inputs,
            &self.cfg.along_homes,
            self.cfg.real_user_home.as_deref(),
            &*self.cfg.leak_detector,
        )?;
        let view = build_project_view(self.cfg.process_policy, &root, rec);
        save_stored_projects(&root, &guard.projects)?;
        Ok(view)
    }

    /// Delete a registered project mirror (`base.git` + all non-running task directories).
    pub fn delete_project(&self, project_id: &str) -> Result<(), String> {
        let pid = validate_project_id(project_id)?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.projects.contains_key(&pid) {
            return Err(format!("project_not_found: {pid}"));
        }
        let has_busy_job = guard.jobs.values().any(|j| {
            j.detail.summary.project_id.as_deref() == Some(pid.as_str())
                && matches!(
                    j.detail.summary.state,
                    ContractorJobState::PendingApproval | ContractorJobState::Running
                )
        });
        if has_busy_job {
            return Err(format!(
                "project_has_running_job: cancel or finish pending/running jobs on project {pid:?} before deleting it"
            ));
        }
        let pdir = project_dir(&guard.settings.contractor_root, &pid);
        if pdir.exists() {
            fs::remove_dir_all(&pdir).map_err(|e| e.to_string())?;
        }
        guard.projects.remove(&pid);
        save_stored_projects(&guard.settings.contractor_root, &guard.projects)?;
        drop(guard);
        self.notify.notify_waiters();
        Ok(())
    }

    /// Merge an active project task into `main` (`host_repo_path` + `base.git`, object-only, hooks
    /// disabled) and automatically delete `projects/<project_id>/tasks/<task_id>/` (`Plan A`).
    pub fn merge_project_task(
        &self,
        project_id: &str,
        task_id: &str,
    ) -> Result<ProjectTaskMergeReceipt, String> {
        let pid = validate_project_id(project_id)?;
        let tid = validate_task_id(task_id)?;
        scan_homes_for_multi_hardlinks(&self.cfg.along_homes).map_err(|e| e.to_string())?;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let has_busy_job = guard.jobs.values().any(|j| {
            j.detail.summary.project_id.as_deref() == Some(pid.as_str())
                && j.detail.summary.task_id.as_deref() == Some(tid.as_str())
                && matches!(
                    j.detail.summary.state,
                    ContractorJobState::PendingApproval | ContractorJobState::Running
                )
        });
        if has_busy_job {
            return Err(format!(
                "project_task_running: task {tid:?} still has a pending or running job"
            ));
        }
        let root = guard.settings.contractor_root.clone();
        let approved_inputs = guard.settings.approved_input_roots.clone();
        let proj = guard
            .projects
            .get_mut(&pid)
            .ok_or_else(|| format!("project_not_found: {pid}"))?;
        let job_ids_for_task = proj
            .tasks
            .get(&tid)
            .map(|t| t.job_ids.clone())
            .unwrap_or_default();
        let receipt = merge_task_to_main_and_cleanup(
            self.cfg.process_policy,
            &root,
            proj,
            &tid,
            &approved_inputs,
            &self.cfg.along_homes,
            self.cfg.real_user_home.as_deref(),
            &*self.cfg.leak_detector,
        )?;
        save_stored_projects(&root, &guard.projects)?;
        for jid in job_ids_for_task {
            if let Some(rec) = guard.jobs.get_mut(&jid) {
                rec.detail.summary.task_state = Some(ContractorProjectTaskState::Merged);
                push_job_event(
                    &mut rec.detail,
                    "project_merged",
                    &format!(
                        "merged task {} into {} ({}) and cleaned sandbox task workspace",
                        tid,
                        receipt.target_branch,
                        &receipt.merged_commit_oid[..receipt.merged_commit_oid.len().min(8)]
                    ),
                );
                let _ = persist_job_record(&root, rec);
            }
        }
        drop(guard);
        self.emit_event(
            "contractors.project_task_merged",
            "operator",
            json!({
                "project_id": pid,
                "task_id": tid,
                "merged_commit_oid": receipt.merged_commit_oid,
            }),
        );
        self.notify.notify_waiters();
        Ok(receipt)
    }

    /// Discard an active project task without modifying `main` and automatically delete
    /// `projects/<project_id>/tasks/<task_id>/` (`Plan A`).
    pub fn discard_project_task(
        &self,
        project_id: &str,
        task_id: &str,
    ) -> Result<ProjectTaskDiscardReceipt, String> {
        let pid = validate_project_id(project_id)?;
        let tid = validate_task_id(task_id)?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let has_busy_job = guard.jobs.values().any(|j| {
            j.detail.summary.project_id.as_deref() == Some(pid.as_str())
                && j.detail.summary.task_id.as_deref() == Some(tid.as_str())
                && matches!(
                    j.detail.summary.state,
                    ContractorJobState::PendingApproval | ContractorJobState::Running
                )
        });
        if has_busy_job {
            return Err(format!(
                "project_task_running: task {tid:?} still has a pending or running job"
            ));
        }
        let root = guard.settings.contractor_root.clone();
        let proj = guard
            .projects
            .get_mut(&pid)
            .ok_or_else(|| format!("project_not_found: {pid}"))?;
        let job_ids_for_task = proj
            .tasks
            .get(&tid)
            .map(|t| t.job_ids.clone())
            .unwrap_or_default();
        let receipt = discard_task_and_cleanup(&root, proj, &tid)?;
        save_stored_projects(&root, &guard.projects)?;
        for jid in job_ids_for_task {
            if let Some(rec) = guard.jobs.get_mut(&jid) {
                rec.detail.summary.task_state = Some(ContractorProjectTaskState::Discarded);
                push_job_event(
                    &mut rec.detail,
                    "project_discarded",
                    &format!("discarded task {tid} and cleaned sandbox task workspace"),
                );
                let _ = persist_job_record(&root, rec);
            }
        }
        drop(guard);
        self.notify.notify_waiters();
        Ok(receipt)
    }

    /// Return the cumulative changed-file list and bounded unified Git diff for `job_id`
    /// (`GET /client/contractors/jobs/{job_id}/diff`, `CONTRACT-258`).
    pub fn get_job_diff(&self, job_id: &str) -> Result<ContractorJobDiffView, String> {
        let (root, summary, changed) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let rec = guard
                .jobs
                .get(job_id)
                .ok_or_else(|| format!("job_not_found: {job_id}"))?;
            (
                guard.settings.contractor_root.clone(),
                rec.detail.summary.clone(),
                rec.detail.changed_files.clone(),
            )
        };
        if let Some(ref remote_dev) = summary.target_device_id {
            if let Some(disp) = self.remote_dispatcher.get() {
                if let Ok(remote_diff) = disp.read_remote_job_diff(remote_dev, job_id) {
                    return Ok(remote_diff);
                }
            }
        }
        if let Some(saved) = load_persisted_job_diff(&root, job_id) {
            return Ok(saved);
        }
        Ok(ContractorJobDiffView {
            job_id: job_id.to_owned(),
            project_id: summary.project_id,
            task_id: summary.task_id,
            base_commit_oid: None,
            head_commit_oid: None,
            changed_files: changed,
            unified_diff: String::new(),
            truncated: false,
        })
    }

    pub async fn vendor_sign_in(
        &self,
        vendor_or_recipe: &str,
    ) -> Result<VendorSignInSessionView, String> {
        self.vendor_sign_in_with_options(vendor_or_recipe, VendorSignInOptions::default())
            .await
    }

    pub async fn vendor_sign_in_with_options(
        &self,
        vendor_or_recipe: &str,
        options: VendorSignInOptions,
    ) -> Result<VendorSignInSessionView, String> {
        if let Some(raw_key) = options
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let (recipe, root, prior_mark) = {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let r = find_recipe_by_id_or_vendor(&guard.settings, vendor_or_recipe)?;
                let prior = guard.active_sign_ins.remove(&r.vendor);
                guard.usage_cache.remove(r.vendor.as_str());
                let _ = save_usage_cache(&guard.settings.contractor_root, &guard.usage_cache);
                (r, guard.settings.contractor_root.clone(), prior)
            };
            if let Some(old_mark) = prior_mark {
                let _ = kill_marked_tree(&old_mark, Duration::from_millis(80));
            }
            scan_homes_for_multi_hardlinks(&self.cfg.along_homes).map_err(|e| e.to_string())?;
            return configure_vendor_credential_key(
                &root,
                &recipe,
                options.region.as_deref(),
                raw_key,
            );
        }

        let mark = SandboxMark::new_random();
        let (recipe, root, toolchains, prior_mark) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let r = find_recipe_by_id_or_vendor(&guard.settings, vendor_or_recipe)?;
            let prior = guard.active_sign_ins.insert(r.vendor, mark.clone());
            (
                r,
                guard.settings.contractor_root.clone(),
                guard.settings.approved_toolchain_roots.clone(),
                prior,
            )
        };
        if let Some(old_mark) = prior_mark {
            let _ = kill_marked_tree(&old_mark, Duration::from_millis(80));
        }
        scan_homes_for_multi_hardlinks(&self.cfg.along_homes).map_err(|e| e.to_string())?;
        let binary =
            resolve_recipe_binary(&recipe, self.cfg.real_user_home.as_deref(), &toolchains)
                .ok_or_else(|| {
                    if recipe.vendor == ContractorVendor::Antigravity {
                        "binary_not_found: Gemini / Antigravity CLI ('agy' v1.5+) is not installed (install Gemini.app or click Install / run: curl -fsSL https://antigravity.google/install.sh | sh)".to_owned()
                    } else {
                        format!(
                            "binary_not_found: could not locate executable for recipe {:?}",
                            recipe.id
                        )
                    }
                })?;

        start_sandboxed_vendor_sign_in_with_mark_and_region(
            self.cfg.process_policy,
            &root,
            &self.cfg.along_homes,
            self.cfg.real_user_home.as_deref(),
            &recipe,
            &binary,
            &toolchains,
            options.region.as_deref(),
            mark,
        )
        .await
    }

    pub fn vendor_status(&self, vendor_or_recipe: &str) -> Result<VendorSignInStatusView, String> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let recipe = find_recipe_by_id_or_vendor(&guard.settings, vendor_or_recipe)?;
        let mut status = check_vendor_sign_in_status(&guard.settings.contractor_root, &recipe);
        let vendor_key = recipe.vendor.as_str();
        let manual_plan = guard
            .settings
            .vendor_plans
            .get(&recipe.id)
            .or_else(|| guard.settings.vendor_plans.get(vendor_key));
        status.usage = compose_vendor_usage(
            &guard.settings.contractor_root,
            &recipe,
            status.signed_in,
            guard.usage_cache.get(vendor_key),
            manual_plan,
        );
        Ok(status)
    }

    /// Check vendor sign-in status and, when signed in, refresh live 5h/weekly quota telemetry
    /// inside [`SandboxKind::VendorSignIn`] (debounced by [`LIVE_USAGE_MIN_REFRESH_INTERVAL_MS`]).
    pub async fn vendor_status_with_live_usage(
        &self,
        vendor_or_recipe: &str,
    ) -> Result<VendorSignInStatusView, String> {
        let (recipe, root, toolchains, signed_in, skip_live_usage, needs_cap_probe) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let r = find_recipe_by_id_or_vendor(&guard.settings, vendor_or_recipe)?;
            let st = check_vendor_sign_in_status(&guard.settings.contractor_root, &r);
            let now = now_ms();
            let recently_fetched = guard
                .usage_cache
                .get(r.vendor.as_str())
                .and_then(|u| {
                    let ts = u.fetched_at_ms?;
                    if (u.five_hour_used_percent.is_some() || u.weekly_used_percent.is_some())
                        && now.saturating_sub(ts) < LIVE_USAGE_MIN_REFRESH_INTERVAL_MS
                    {
                        Some(())
                    } else {
                        None
                    }
                })
                .is_some();
            let resolved_bin = resolve_recipe_binary(
                &r,
                self.cfg.real_user_home.as_deref(),
                &guard.settings.approved_toolchain_roots,
            );
            let needs_probe = st.signed_in
                && matches!(
                    r.channel,
                    ChannelKind::AcpStdio | ChannelKind::CodexAppServer
                )
                && resolved_bin.as_deref().is_some_and(|b| {
                    !has_fresh_probed_capabilities_cache(&guard.settings.contractor_root, &r, b)
                });
            (
                r,
                guard.settings.contractor_root.clone(),
                guard.settings.approved_toolchain_roots.clone(),
                st.signed_in,
                !st.signed_in || recently_fetched,
                needs_probe,
            )
        };

        if !signed_in || (skip_live_usage && !needs_cap_probe) {
            return self.vendor_status(vendor_or_recipe);
        }

        let policy = self.cfg.process_policy;
        let along_homes = self.cfg.along_homes.clone();
        let real_home = self.cfg.real_user_home.clone();
        let recipe_for_probe = recipe.clone();
        let root_for_probe = root.clone();
        let live_opt = tokio::task::spawn_blocking(move || {
            if needs_cap_probe {
                let _ = probe_live_vendor_parameter_catalog_blocking(
                    policy,
                    &root_for_probe,
                    &along_homes,
                    real_home.as_deref(),
                    &recipe_for_probe,
                    &toolchains,
                );
            }
            if skip_live_usage {
                None
            } else {
                fetch_live_vendor_usage_blocking(
                    policy,
                    &root_for_probe,
                    &along_homes,
                    real_home.as_deref(),
                    &recipe_for_probe,
                    &toolchains,
                )
            }
        })
        .await
        .ok()
        .flatten();

        if let Some(live) = live_opt {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .usage_cache
                .insert(recipe.vendor.as_str().to_owned(), live);
            let _ = save_usage_cache(&guard.settings.contractor_root, &guard.usage_cache);
        }

        self.vendor_status(vendor_or_recipe)
    }

    pub fn vendor_sign_out(
        &self,
        vendor_or_recipe: &str,
    ) -> Result<VendorSignInStatusView, String> {
        let (recipe, root, prior_mark) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let r = find_recipe_by_id_or_vendor(&guard.settings, vendor_or_recipe)?;
            let prior = guard.active_sign_ins.remove(&r.vendor);
            guard.usage_cache.remove(r.vendor.as_str());
            let _ = save_usage_cache(&guard.settings.contractor_root, &guard.usage_cache);
            (r, guard.settings.contractor_root.clone(), prior)
        };
        if let Some(old_mark) = prior_mark {
            let _ = kill_marked_tree(&old_mark, Duration::from_millis(80));
        }
        clear_vendor_sign_in(&root, recipe.vendor).map_err(|e| e.to_string())?;
        self.vendor_status(vendor_or_recipe)
    }

    /// Deterministic test hook overriding a vendor's CLI installation script so integration suites
    /// can exercise live progress, ANSI stripping, and post-install binary resolution offline.
    pub fn set_test_install_script(&self, vendor: ContractorVendor, script: String) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.test_install_scripts.insert(vendor, script);
    }

    /// Inspect current in-app CLI installation status for `vendor_or_recipe`.
    pub fn vendor_cli_install_status(
        &self,
        vendor_or_recipe: &str,
    ) -> Result<VendorInstallStatusView, String> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let recipe = find_recipe_by_id_or_vendor(&guard.settings, vendor_or_recipe)?;
        let current_resolved = resolve_recipe_binary(
            &recipe,
            self.cfg.real_user_home.as_deref(),
            &guard.settings.approved_toolchain_roots,
        )
        .map(|p| p.to_string_lossy().into_owned());

        if let Some(st) = guard.install_states.get_mut(&recipe.vendor) {
            if st.state != VendorInstallState::Running && st.resolved_binary.is_none() {
                st.resolved_binary = current_resolved;
            }
            return Ok(st.clone());
        }

        let is_installed = current_resolved.is_some();
        Ok(VendorInstallStatusView {
            vendor: recipe.vendor.as_str().to_owned(),
            state: VendorInstallState::Idle,
            progress_percent: if is_installed { 100 } else { 0 },
            phase_label: if is_installed {
                "Installed".into()
            } else {
                "Not installed".into()
            },
            command: recipe_install_command(recipe.vendor).map(str::to_owned),
            log_lines: Vec::new(),
            resolved_binary: current_resolved,
            error: None,
            started_at_ms: None,
            finished_at_ms: None,
        })
    }

    /// Launch the official vendor CLI installer in the background with live progress & log capture,
    /// verifying binary detection upon completion. Idempotent while an install for that vendor is running.
    pub fn start_vendor_cli_install(
        self: &Arc<Self>,
        vendor_or_recipe: &str,
    ) -> Result<VendorInstallStatusView, String> {
        if self.cfg.process_policy == ProcessPolicy::Forbid {
            return Err("process_forbidden: process execution is disabled".into());
        }
        let real_home = self.cfg.real_user_home.clone().ok_or_else(|| {
            "unsupported_platform: user home directory is unavailable for CLI installation"
                .to_owned()
        })?;

        let (recipe, toolchains, custom_test_script, initial_view) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let r = find_recipe_by_id_or_vendor(&guard.settings, vendor_or_recipe)?;
            if let Some(existing) = guard.install_states.get(&r.vendor) {
                if existing.state == VendorInstallState::Running {
                    return Ok(existing.clone());
                }
            }
            let test_script = guard.test_install_scripts.get(&r.vendor).cloned();
            let display_cmd = recipe_install_command(r.vendor).map(str::to_owned);
            if test_script.is_none() && display_cmd.is_none() {
                return Err(
                    "unsupported_vendor_install: no official CLI installer registered for custom recipe"
                        .into(),
                );
            }
            let brand_title = vendor_brand_display_name(r.vendor);
            let cmd_line = display_cmd
                .clone()
                .unwrap_or_else(|| "custom-installer".into());
            let init = VendorInstallStatusView {
                vendor: r.vendor.as_str().to_owned(),
                state: VendorInstallState::Running,
                progress_percent: 10,
                phase_label: format!("Preparing {brand_title} CLI installer…"),
                command: Some(cmd_line.clone()),
                log_lines: vec![format!("$ {cmd_line}")],
                resolved_binary: None,
                error: None,
                started_at_ms: Some(now_ms()),
                finished_at_ms: None,
            };
            guard.install_states.insert(r.vendor, init.clone());
            (
                r,
                guard.settings.approved_toolchain_roots.clone(),
                test_script,
                init,
            )
        };

        let mgr = Arc::clone(self);
        std::thread::spawn(move || {
            mgr.run_vendor_cli_install_worker(recipe, real_home, toolchains, custom_test_script);
        });

        Ok(initial_view)
    }

    fn run_vendor_cli_install_worker(
        self: Arc<Self>,
        recipe: ContractorRecipe,
        real_home: PathBuf,
        initial_toolchains: Vec<PathBuf>,
        custom_test_script: Option<String>,
    ) {
        use std::io::Read;
        use std::process::{Command, Stdio};
        use std::sync::mpsc;

        let vendor = recipe.vendor;
        let brand_title = vendor_brand_display_name(vendor);

        let mut path_entries: Vec<String> =
            discover_user_toolchain_bin_dirs(Some(&real_home), &initial_toolchains)
                .into_iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
        if let Some(sys_path) = std::env::var_os("PATH") {
            let sys_str = sys_path.to_string_lossy().into_owned();
            if !sys_str.is_empty() {
                path_entries.push(sys_str);
            }
        }
        let enriched_path = path_entries.join(":");

        let script = if let Some(ov) = custom_test_script {
            ov
        } else {
            build_vetted_vendor_install_script(vendor)
        };

        self.update_install_progress(
            vendor,
            20,
            format!("Downloading & installing {brand_title} CLI…"),
            None,
        );

        if self
            .cfg
            .process_policy
            .admit(SpawnSite::Contractor)
            .is_err()
        {
            self.finish_install_failed(
                vendor,
                "process_forbidden: process execution is disabled".to_owned(),
            );
            return;
        }
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("powershell.exe");
            c.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let shell = if Path::new("/bin/zsh").exists() {
                "/bin/zsh"
            } else if Path::new("/bin/bash").exists() {
                "/bin/bash"
            } else {
                "/bin/sh"
            };
            let mut c = Command::new(shell);
            c.args(["-c", &script]);
            c
        };
        cmd.current_dir(&real_home)
            .env("HOME", &real_home)
            .env("PATH", &enriched_path)
            .env("TERM", "dumb")
            .env("NO_COLOR", "1")
            .env("FORCE_COLOR", "0")
            .env("CI", "1")
            .env("NPM_CONFIG_FUND", "false")
            .env("NPM_CONFIG_AUDIT", "false")
            .env("NPM_CONFIG_UPDATE_NOTIFIER", "false")
            .env_remove("CODEX_NPM_REGISTRY_URL")
            .env_remove("CODEX_GITHUB_RELEASE_BASE_URL")
            .env_remove("CODEX_DISABLE_GITHUB_FALLBACK")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                self.finish_install_failed(
                    vendor,
                    format!("Failed to launch installer shell: {e}"),
                );
                return;
            }
        };

        let child_pid = child.id() as i32;
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.active_install_pids.insert(vendor, child_pid);
        }

        enum StreamChunk {
            Line { text: String, is_cr_update: bool },
            Closed,
        }

        let (tx, rx) = mpsc::channel::<StreamChunk>();
        let spawn_reader = |mut stream: Box<dyn Read + Send>, sender: mpsc::Sender<StreamChunk>| {
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let mut pending = Vec::<u8>::new();
                let mut last_was_cr = false;
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            if !pending.is_empty() {
                                let s = String::from_utf8_lossy(&pending).into_owned();
                                let _ = sender.send(StreamChunk::Line {
                                    text: s,
                                    is_cr_update: last_was_cr,
                                });
                            }
                            let _ = sender.send(StreamChunk::Closed);
                            break;
                        }
                        Ok(n) => {
                            for &b in &buf[..n] {
                                if b == b'\n' || b == b'\r' {
                                    if !pending.is_empty() || b == b'\n' {
                                        let s = String::from_utf8_lossy(&pending).into_owned();
                                        pending.clear();
                                        if !s.trim().is_empty() {
                                            let _ = sender.send(StreamChunk::Line {
                                                text: s,
                                                is_cr_update: last_was_cr,
                                            });
                                        }
                                    }
                                    last_was_cr = b == b'\r';
                                } else if pending.len() < 4096 {
                                    pending.push(b);
                                }
                            }
                        }
                    }
                }
            });
        };

        let mut open_streams = 0usize;
        if let Some(out) = child.stdout.take() {
            open_streams += 1;
            spawn_reader(Box::new(out), tx.clone());
        }
        if let Some(err) = child.stderr.take() {
            open_streams += 1;
            spawn_reader(Box::new(err), tx.clone());
        }
        drop(tx);

        let started = std::time::Instant::now();
        let timeout = Duration::from_secs(300);
        let mut pct: u8 = 22;
        let mut timed_out = false;

        while open_streams > 0 {
            if started.elapsed() > timeout {
                timed_out = true;
                #[cfg(unix)]
                if child_pid > 1 {
                    unsafe {
                        let _ = libc::kill(-child_pid, libc::SIGKILL);
                    }
                }
                let _ = child.kill();
                break;
            }

            match rx.recv_timeout(Duration::from_millis(550)) {
                Ok(StreamChunk::Line { text, is_cr_update }) => {
                    let clean = strip_ansi_and_sanitize_install_line(&text);
                    if !clean.is_empty() {
                        if let Some(parsed_pct) = extract_percent_hint(&clean) {
                            let mapped =
                                22u8.saturating_add(((parsed_pct as u16 * 64) / 100) as u8);
                            pct = pct.max(mapped.min(88));
                        } else if pct < 84 {
                            pct = (pct + 3).min(84);
                        }
                        let phase = infer_install_phase_label(vendor, &clean);
                        self.append_install_log_line(vendor, pct, phase, clean, is_cr_update);
                    }
                }
                Ok(StreamChunk::Closed) => {
                    open_streams = open_streams.saturating_sub(1);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if pct < 82 {
                        pct = (pct + 2).min(82);
                        self.update_install_progress(
                            vendor,
                            pct,
                            format!("Downloading & installing {brand_title} CLI…"),
                            None,
                        );
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }

        let exit_status = child.wait().ok();
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.active_install_pids.remove(&vendor);
        }

        if timed_out {
            self.finish_install_failed(
                vendor,
                format!("{brand_title} CLI installer timed out after 5 minutes."),
            );
            return;
        }

        self.update_install_progress(
            vendor,
            94,
            format!("Verifying {brand_title} CLI binary…"),
            None,
        );

        let latest_toolchains = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.settings.approved_toolchain_roots.clone()
        };
        let resolved = resolve_recipe_binary(&recipe, Some(&real_home), &latest_toolchains);
        let exit_code = exit_status.and_then(|s| s.code()).unwrap_or(1);

        if exit_code == 0 {
            if let Some(bin_path) = resolved {
                let bin_str = bin_path.to_string_lossy().into_owned();
                {
                    let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(st) = guard.install_states.get_mut(&vendor) {
                        st.state = VendorInstallState::Succeeded;
                        st.progress_percent = 100;
                        st.phase_label = format!("{brand_title} CLI installed");
                        st.resolved_binary = Some(bin_str.clone());
                        st.error = None;
                        st.finished_at_ms = Some(now_ms());
                        st.log_lines.push(format!(
                            "Verified binary: {}",
                            escape_untrusted_display_text(&bin_str)
                        ));
                    }
                }
                self.emit_event(
                    "contractors.vendor_cli_installed",
                    "operator",
                    json!({
                        "vendor": vendor.as_str(),
                        "resolved_binary": bin_str,
                    }),
                );
                self.notify.notify_waiters();
                return;
            }
            self.finish_install_failed(
                vendor,
                format!(
                    "Installer exited 0, but {brand_title} CLI binary was not detected in standard macOS toolchain directories. Add its folder under Approved External Folders › Read-only toolchains."
                ),
            );
        } else {
            let tail_err = {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.install_states.get(&vendor).and_then(|st| {
                    st.log_lines
                        .iter()
                        .rev()
                        .find(|ln| !ln.starts_with("$ ") && !ln.trim().is_empty())
                        .cloned()
                })
            };
            let msg = match tail_err {
                Some(last_ln) => format!("Installer exited with status {exit_code}: {last_ln}"),
                None => format!("Installer exited with status {exit_code}."),
            };
            self.finish_install_failed(vendor, msg);
        }
    }

    fn update_install_progress(
        &self,
        vendor: ContractorVendor,
        pct: u8,
        phase: String,
        extra_line: Option<String>,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.install_states.get_mut(&vendor) {
            st.progress_percent = st.progress_percent.max(pct.min(99));
            st.phase_label = phase;
            if let Some(ln) = extra_line {
                if st.log_lines.len() >= 80 {
                    st.log_lines.remove(1.min(st.log_lines.len() - 1));
                }
                st.log_lines.push(ln);
            }
        }
        self.notify.notify_waiters();
    }

    fn append_install_log_line(
        &self,
        vendor: ContractorVendor,
        pct: u8,
        phase: Option<String>,
        line: String,
        replace_progress_tail: bool,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(st) = guard.install_states.get_mut(&vendor) {
            st.progress_percent = st.progress_percent.max(pct.min(95));
            if let Some(ph) = phase {
                st.phase_label = ph;
            }
            if replace_progress_tail && st.log_lines.len() > 1 {
                if let Some(last) = st.log_lines.last_mut() {
                    *last = line;
                    self.notify.notify_waiters();
                    return;
                }
            }
            if st.log_lines.len() >= 80 {
                st.log_lines.remove(1);
            }
            st.log_lines.push(line);
        }
        self.notify.notify_waiters();
    }

    fn finish_install_failed(&self, vendor: ContractorVendor, raw_err: String) {
        let clean_err = escape_untrusted_display_text(&raw_err);
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(st) = guard.install_states.get_mut(&vendor) {
                st.state = VendorInstallState::Failed;
                st.phase_label = "Installation failed".into();
                st.error = Some(clean_err.clone());
                st.finished_at_ms = Some(now_ms());
                if st.log_lines.last() != Some(&clean_err) {
                    if st.log_lines.len() >= 80 {
                        st.log_lines.remove(1);
                    }
                    st.log_lines.push(clean_err);
                }
            }
        }
        self.notify.notify_waiters();
    }

    /// Queue a new commission behind the mandatory human-review confirmation gate (`policy = always`,
    /// `Q1/Q2`, `D8 step 1–2`). Scans outbound brief and text inputs with `LeakDetector` first.
    pub fn queue_commission(
        &self,
        req: CommissionRequest,
    ) -> Result<PendingCommissionView, String> {
        if req.brief.trim().is_empty() {
            return Err("invalid_brief: brief must not be empty".into());
        }
        if matches!(
            self.cfg
                .leak_detector
                .scan(&req.brief, ScanContext::HttpOutbound),
            ScanResult::Blocked { .. } | ScanResult::Redacted { .. }
        ) {
            return Err(
                "egress_leak_blocked: commission brief contains secret or credential material"
                    .into(),
            );
        }

        let relay = self.current_relay_report(true);

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.settings.enabled || !guard.settings.consent_accepted {
            return Err(
                "contractors_disabled: contractors feature is turned off in Settings › Contractors"
                    .into(),
            );
        }

        let recipe = find_recipe(&guard.settings, &req.recipe_id)?;
        let today = today_utc_key();
        let used_today = guard
            .daily_counts
            .get(&(today, recipe.vendor))
            .copied()
            .unwrap_or(0);
        if used_today >= guard.settings.daily_limit_per_vendor {
            return Err(format!(
                "daily_limit_reached: vendor {:?} reached daily cap ({})",
                recipe.vendor.as_str(),
                guard.settings.daily_limit_per_vendor
            ));
        }

        let effective_network = match req.requested_network {
            Some(explicit) => {
                if relay.detected && explicit != ContractorNetworkMode::Pinned {
                    return Err(
                        "relay_requires_pinned: local proxy, TUN, or Fake-IP relay detected; direct and proxied modes are refused (use pinned)"
                            .into(),
                    );
                }
                explicit
            }
            None => {
                if relay.detected {
                    ContractorNetworkMode::Pinned
                } else {
                    guard.settings.default_network
                }
            }
        };

        let local_ready = resolve_recipe_binary(
            &recipe,
            self.cfg.real_user_home.as_deref(),
            &guard.settings.approved_toolchain_roots,
        )
        .is_some()
            && check_vendor_sign_in_status(&guard.settings.contractor_root, &recipe).signed_in;

        let resolved_remote_target: Option<(String, String)> = match req
            .target_device
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(selector) => {
                if let Some(disp) = self.remote_dispatcher.get() {
                    disp.resolve_target_device(selector, &recipe.id)?
                } else {
                    return Err(format!(
                        "unknown_target_device: mesh contractor dispatcher is not attached for device {selector:?}"
                    ));
                }
            }
            None => {
                if !local_ready {
                    self.remote_dispatcher
                        .get()
                        .and_then(|disp| disp.auto_select_remote_device(&recipe.id))
                } else {
                    None
                }
            }
        };

        let input_previews = if resolved_remote_target.is_some()
            && req.input_mode == ContractorInputMode::RemoteLocal
        {
            validate_remote_local_input_hints(&req.input_paths, &*self.cfg.leak_detector)?
        } else {
            validate_and_scan_inputs(
                &req.input_paths,
                &guard.settings.approved_input_roots,
                &self.cfg.along_homes,
                self.cfg.real_user_home.as_deref(),
                &*self.cfg.leak_detector,
            )?
        };

        let mut allowed_hosts = recipe.allowed_hosts.clone();
        for h in &req.extra_allowed_hosts {
            let norm = normalize_host(h);
            if !norm.is_empty() && !allowed_hosts.contains(&norm) {
                allowed_hosts.push(norm);
            }
        }

        let (target_device_id, target_device_name) = match resolved_remote_target {
            Some((id, name)) => (Some(id), Some(name)),
            None => (None, None),
        };
        let effective_input_mode = if target_device_id.is_some() {
            req.input_mode
        } else {
            ContractorInputMode::Staged
        };

        let job_id = format!("job_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let approval_id = format!("appr_{}", &Uuid::new_v4().simple().to_string()[..16]);
        let brief_sha256 = hex::encode(Sha256::digest(req.brief.as_bytes()));
        let display_brief = escape_untrusted_display_text(&req.brief);
        let created_at_ms = now_ms();

        let (resolved_project_id, resolved_task_id, host_dirty_warning) = match req
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_pid) => {
                let pid = validate_project_id(raw_pid)?;
                let explicit_tid = match req
                    .task_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(t) => Some(validate_task_id(t)?),
                    None => None,
                };
                if target_device_id.is_some() {
                    // Remote Worker will provision or reuse `<worker_root>/projects/<pid>/tasks/<tid>`.
                    let tid = explicit_tid.unwrap_or_else(|| {
                        format!("task_{}", &Uuid::new_v4().simple().to_string()[..12])
                    });
                    (Some(pid), Some(tid), false)
                } else {
                    let root = guard.settings.contractor_root.clone();
                    let approved_inputs = guard.settings.approved_input_roots.clone();
                    if !guard.projects.contains_key(&pid) {
                        let known: Vec<String> = guard.projects.keys().cloned().collect();
                        let hint = if known.is_empty() {
                            "none registered yet — call contractors__projects with action=\"create\" or register a project in Settings › External Contractors".to_owned()
                        } else {
                            format!("available projects: {}", known.join(", "))
                        };
                        return Err(format!(
                            "project_not_found: project {pid:?} not found ({hint})"
                        ));
                    }
                    let proj = guard.projects.get_mut(&pid).expect("checked above");
                    if let Some(tid) = explicit_tid {
                        let existing_task = proj.tasks.get_mut(&tid).ok_or_else(|| {
                            format!("task_not_found: task {tid:?} not found in project {pid:?}")
                        })?;
                        if existing_task.state != ContractorProjectTaskState::Active {
                            return Err(format!(
                                "task_not_active: task {tid:?} is already {} — start a new commission without task_id to open a fresh task from main",
                                existing_task.state.as_str()
                            ));
                        }
                        existing_task.job_ids.push(job_id.clone());
                        existing_task.updated_at_ms = created_at_ms;
                        let dirty = proj.host_repo_path.as_deref().is_some_and(|hp| {
                            is_host_repo_dirty(self.cfg.process_policy, &root, hp)
                        });
                        save_stored_projects(&root, &guard.projects)?;
                        (Some(pid), Some(tid), dirty)
                    } else {
                        let dirty = sync_project_base_from_host(
                            self.cfg.process_policy,
                            &root,
                            proj,
                            &approved_inputs,
                            &self.cfg.along_homes,
                            self.cfg.real_user_home.as_deref(),
                            &*self.cfg.leak_detector,
                        )?;
                        let base_git = project_base_git_dir(&root, &pid);
                        let branch_ref = format!("refs/heads/{}", proj.default_branch);
                        let base_oid = build_project_view(self.cfg.process_policy, &root, proj)
                            .base_head_oid
                            .ok_or_else(|| {
                                format!(
                                    "project_branch_missing: could not resolve {branch_ref} in {}",
                                    base_git.display()
                                )
                            })?;
                        let tid = format!("task_{}", &Uuid::new_v4().simple().to_string()[..12]);
                        let title: String = display_brief
                            .lines()
                            .next()
                            .unwrap_or("Project task")
                            .chars()
                            .take(72)
                            .collect();
                        proj.tasks.insert(
                            tid.clone(),
                            StoredProjectTaskRecord {
                                task_id: tid.clone(),
                                project_id: pid.clone(),
                                title,
                                state: ContractorProjectTaskState::Active,
                                base_commit_oid: base_oid,
                                head_commit_oid: None,
                                merged_commit_oid: None,
                                job_ids: vec![job_id.clone()],
                                changed_file_count: 0,
                                created_at_ms,
                                updated_at_ms: created_at_ms,
                            },
                        );
                        proj.updated_at_ms = created_at_ms;
                        save_stored_projects(&root, &guard.projects)?;
                        (Some(pid), Some(tid), dirty)
                    }
                }
            }
            None => (None, None, false),
        };

        let task_state = resolved_task_id
            .as_ref()
            .map(|_| ContractorProjectTaskState::Active);

        let clean_req_params = req.run_params.sanitize()?;
        let vendor_default_params = guard
            .settings
            .vendor_defaults
            .get(&recipe.id)
            .or_else(|| guard.settings.vendor_defaults.get(recipe.vendor.as_str()))
            .cloned()
            .unwrap_or_default();
        let effective_run_params = clean_req_params.merged_over(&vendor_default_params);

        let view = PendingCommissionView {
            approval_id: approval_id.clone(),
            job_id: job_id.clone(),
            kind: ApprovalKind::Commission,
            commissioning_agent: req.commissioning_agent.clone(),
            recipe_id: recipe.id.clone(),
            display_brief: display_brief.clone(),
            brief_sha256: brief_sha256.clone(),
            network_mode: effective_network,
            allowed_hosts: allowed_hosts.clone(),
            input_files: input_previews,
            created_at_ms,
            target_device_id: target_device_id.clone(),
            target_device_name: target_device_name.clone(),
            input_mode: effective_input_mode,
            project_id: resolved_project_id.clone(),
            task_id: resolved_task_id.clone(),
            host_dirty_warning,
            run_params: effective_run_params.clone(),
        };

        let summary = ContractorJobSummary {
            job_id: job_id.clone(),
            recipe_id: recipe.id,
            commissioning_agent: req.commissioning_agent,
            state: ContractorJobState::PendingApproval,
            network_mode: effective_network,
            brief_sha256,
            created_at_ms,
            finished_at_ms: None,
            staged_file_count: 0,
            error: None,
            synced_session: None,
            target_device_id,
            target_device_name,
            input_mode: effective_input_mode,
            project_id: resolved_project_id,
            task_id: resolved_task_id,
            task_state,
            host_dirty_warning,
            run_params: effective_run_params,
        };
        let record = StoredJobRecord {
            detail: ContractorJobDetail {
                summary,
                display_brief,
                allowed_hosts,
                events: vec![JobEventView {
                    seq: 1,
                    timestamp_ms: created_at_ms,
                    kind: "pending_approval".into(),
                    text: "awaiting mandatory operator review".into(),
                }],
                final_answer_plain: None,
                staged_files: Vec::new(),
                rule_set_sha256: None,
                changed_files: Vec::new(),
            },
            raw_final_answer: None,
            mark_id: None,
            staging_dev_ino: None,
        };

        persist_job_record(&guard.settings.contractor_root, &record)?;
        guard.jobs.insert(job_id, record);
        guard.approvals.insert(
            approval_id,
            PendingApprovalEntry {
                view: view.clone(),
                raw_brief: req.brief,
                input_paths: req.input_paths,
                prior_job_id: req.prior_job_id,
            },
        );
        drop(guard);

        self.emit_event(
            "contractors.approval_requested",
            &view.commissioning_agent,
            json!({
                "approval_id": view.approval_id,
                "job_id": view.job_id,
                "recipe_id": view.recipe_id,
                "network_mode": view.network_mode.as_str(),
                "brief_sha256": view.brief_sha256,
            }),
        );
        self.notify.notify_waiters();
        Ok(view)
    }

    /// Queue a follow-up message behind the same mandatory human-review confirmation gate (`Q1`,
    /// `D8 step 2`): follow-up prompts cross the wall and therefore require explicit review too.
    pub fn queue_follow_up(
        &self,
        prior_job_id: &str,
        commissioning_agent: &str,
        message: &str,
    ) -> Result<PendingCommissionView, String> {
        self.queue_follow_up_with_params(
            prior_job_id,
            commissioning_agent,
            message,
            ContractorRunParams::default(),
        )
    }

    pub fn queue_follow_up_with_params(
        &self,
        prior_job_id: &str,
        commissioning_agent: &str,
        message: &str,
        override_params: ContractorRunParams,
    ) -> Result<PendingCommissionView, String> {
        if message.trim().is_empty() {
            return Err("invalid_follow_up: message must not be empty".into());
        }
        if matches!(
            self.cfg
                .leak_detector
                .scan(message, ScanContext::HttpOutbound),
            ScanResult::Blocked { .. } | ScanResult::Redacted { .. }
        ) {
            return Err(
                "egress_leak_blocked: follow-up message contains secret or credential material"
                    .into(),
            );
        }

        let clean_override = override_params.sanitize()?;
        let (
            recipe_id,
            network_mode,
            allowed_hosts,
            target_device,
            project_id,
            task_id,
            prior_params,
        ) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let prior = guard
                .jobs
                .get(prior_job_id)
                .ok_or_else(|| format!("job_not_found: {prior_job_id}"))?;
            (
                prior.detail.summary.recipe_id.clone(),
                prior.detail.summary.network_mode,
                prior.detail.allowed_hosts.clone(),
                prior.detail.summary.target_device_id.clone(),
                prior.detail.summary.project_id.clone(),
                prior.detail.summary.task_id.clone(),
                prior.detail.summary.run_params.clone(),
            )
        };
        let merged_params = clean_override.merged_over(&prior_params);

        let mut view = self.queue_commission(CommissionRequest {
            commissioning_agent: commissioning_agent.to_owned(),
            recipe_id,
            brief: message.to_owned(),
            requested_network: Some(network_mode),
            extra_allowed_hosts: allowed_hosts,
            input_paths: Vec::new(),
            target_device,
            input_mode: ContractorInputMode::Staged,
            project_id,
            task_id,
            prior_job_id: Some(prior_job_id.to_owned()),
            run_params: merged_params,
        })?;
        view.kind = ApprovalKind::FollowUp;

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.approvals.get_mut(&view.approval_id) {
            entry.view.kind = ApprovalKind::FollowUp;
        }
        Ok(view)
    }

    pub fn list_pending_approvals(&self) -> Vec<PendingCommissionView> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<PendingCommissionView> =
            guard.approvals.values().map(|e| e.view.clone()).collect();
        out.sort_by_key(|v| v.created_at_ms);
        out
    }

    /// Operator decision on a pending approval (`POST /client/contractors/approvals/{id}:decide`).
    /// Requires `expected_brief_sha256` to match the reviewed brief byte-for-byte (`AC-06`).
    pub fn decide_approval(
        self: &Arc<Self>,
        approval_id: &str,
        approved: bool,
        expected_brief_sha256: &str,
    ) -> Result<ApprovalDecisionView, String> {
        self.decide_approval_with_params(approval_id, approved, expected_brief_sha256, None)
    }

    pub fn decide_approval_with_params(
        self: &Arc<Self>,
        approval_id: &str,
        approved: bool,
        expected_brief_sha256: &str,
        run_params_override: Option<ContractorRunParams>,
    ) -> Result<ApprovalDecisionView, String> {
        let clean_override = match run_params_override {
            Some(ov) => Some(ov.sanitize()?),
            None => None,
        };
        let entry = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let existing = guard
                .approvals
                .get(approval_id)
                .ok_or_else(|| format!("approval_not_found: {approval_id}"))?;
            if !constant_time_eq(
                existing.view.brief_sha256.as_bytes(),
                expected_brief_sha256.trim().as_bytes(),
            ) {
                return Err(
                    "brief_hash_mismatch: reviewed brief SHA-256 does not match pending commission"
                        .into(),
                );
            }
            let mut entry = guard.approvals.remove(approval_id).expect("checked above");
            if let Some(ov) = clean_override {
                entry.view.run_params = ov;
            }
            let job_id = entry.view.job_id.clone();
            let root = guard.settings.contractor_root.clone();

            if !approved {
                if let Some(rec) = guard.jobs.get_mut(&job_id) {
                    rec.detail.summary.state = ContractorJobState::Cancelled;
                    rec.detail.summary.finished_at_ms = Some(now_ms());
                    rec.detail.summary.error = Some("rejected by operator".into());
                    push_job_event(&mut rec.detail, "cancelled", "rejected by operator");
                    let _ = persist_job_record(&root, rec);
                }
                drop(guard);
                self.emit_event(
                    "contractors.approval_decided",
                    &entry.view.commissioning_agent,
                    json!({
                        "approval_id": approval_id,
                        "job_id": job_id,
                        "approved": false,
                    }),
                );
                self.notify.notify_waiters();
                return Ok(ApprovalDecisionView {
                    approval_id: approval_id.to_owned(),
                    job_id,
                    approved: false,
                    state: ContractorJobState::Cancelled,
                });
            }

            let recipe = find_recipe(&guard.settings, &entry.view.recipe_id)?;
            let today = today_utc_key();
            let daily_limit = guard.settings.daily_limit_per_vendor;
            let count = guard
                .daily_counts
                .entry((today, recipe.vendor))
                .or_insert(0);
            if *count >= daily_limit {
                return Err(format!(
                    "daily_limit_reached: vendor {:?} reached daily cap",
                    recipe.vendor.as_str()
                ));
            }
            *count += 1;

            if let Some(rec) = guard.jobs.get_mut(&job_id) {
                rec.detail.summary.state = ContractorJobState::Running;
                rec.detail.summary.run_params = entry.view.run_params.clone();
                let approved_note = match entry.view.run_params.summary_badge_text() {
                    Some(badge) => format!("approved by operator ({badge})"),
                    None => "approved by operator".to_owned(),
                };
                push_job_event(&mut rec.detail, "approved", &approved_note);
                let _ = persist_job_record(&root, rec);
            }
            entry
        };

        let job_id = entry.view.job_id.clone();
        self.emit_event(
            "contractors.approval_decided",
            &entry.view.commissioning_agent,
            json!({
                "approval_id": approval_id,
                "job_id": job_id,
                "approved": true,
            }),
        );
        self.notify.notify_waiters();

        let this = Arc::clone(self);
        let is_remote = entry.view.target_device_id.is_some();
        if let Some(handle) = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.rt_handle.clone())
        {
            handle.spawn(async move {
                if is_remote {
                    this.run_remote_approved_job(entry).await;
                } else {
                    this.run_approved_job(entry).await;
                }
            });
        } else {
            std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    if is_remote {
                        rt.block_on(this.run_remote_approved_job(entry));
                    } else {
                        rt.block_on(this.run_approved_job(entry));
                    }
                }
            });
        }

        Ok(ApprovalDecisionView {
            approval_id: approval_id.to_owned(),
            job_id,
            approved: true,
            state: ContractorJobState::Running,
        })
    }

    pub fn list_jobs(&self) -> Vec<ContractorJobSummary> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<ContractorJobSummary> = guard
            .jobs
            .values()
            .map(|r| r.detail.summary.clone())
            .collect();
        list.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
        list
    }

    pub fn get_job(&self, job_id: &str) -> Option<ContractorJobDetail> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.jobs.get(job_id).map(|r| r.detail.clone())
    }

    pub fn get_job_raw_answer(
        &self,
        job_id: &str,
    ) -> Option<(ContractorJobSummary, Option<String>)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .jobs
            .get(job_id)
            .map(|r| (r.detail.summary.clone(), r.raw_final_answer.clone()))
    }

    pub async fn wait_for_terminal(
        &self,
        job_id: &str,
        timeout: Duration,
    ) -> Option<ContractorJobDetail> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.notify.notified();
            if let Some(detail) = self.get_job(job_id) {
                if matches!(
                    detail.summary.state,
                    ContractorJobState::Finished
                        | ContractorJobState::Failed
                        | ContractorJobState::Cancelled
                        | ContractorJobState::Interrupted
                ) {
                    return Some(detail);
                }
            } else {
                return None;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return self.get_job(job_id);
            }
            let _ = tokio::time::timeout(deadline - now, notified).await;
        }
    }

    pub fn cancel_job(&self, job_id: &str) -> Result<ContractorJobSummary, String> {
        let (summary, mark_opt, remote_target_opt) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.approvals.retain(|_, v| v.view.job_id != job_id);
            let root = guard.settings.contractor_root.clone();
            let rec = guard
                .jobs
                .get_mut(job_id)
                .ok_or_else(|| format!("job_not_found: {job_id}"))?;
            let mark_opt = rec.mark_id.clone();
            let remote_target = rec.detail.summary.target_device_id.clone();
            if matches!(
                rec.detail.summary.state,
                ContractorJobState::PendingApproval | ContractorJobState::Running
            ) {
                rec.detail.summary.state = ContractorJobState::Cancelled;
                rec.detail.summary.finished_at_ms = Some(now_ms());
                rec.detail.summary.error = Some("cancelled by operator or caller".into());
                push_job_event(&mut rec.detail, "cancelled", "job cancelled");
                let _ = persist_job_record(&root, rec);
            }
            (rec.detail.summary.clone(), mark_opt, remote_target)
        };
        if let Some(mark_id) = mark_opt {
            let mark = SandboxMark::from_id(&mark_id);
            let _ = kill_marked_tree(&mark, Duration::from_millis(120));
        }
        if let (Some(dev_id), Some(disp)) = (remote_target_opt, self.remote_dispatcher.get()) {
            let _ = disp.cancel_remote_job(&dev_id, job_id);
        }
        self.notify.notify_waiters();
        Ok(summary)
    }

    pub fn read_deliverable_slice(
        &self,
        job_id: &str,
        rel_path: &str,
        offset: u64,
        max_bytes: usize,
    ) -> Result<StagedDeliverableSliceView, String> {
        let (contractor_root, staging_opt, remote_target_opt, expected_files) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let rec = guard
                .jobs
                .get(job_id)
                .ok_or_else(|| format!("job_not_found: {job_id}"))?;
            (
                guard.settings.contractor_root.clone(),
                rec.staging_dev_ino,
                rec.detail.summary.target_device_id.clone(),
                rec.detail.staged_files.clone(),
            )
        };
        let staging_dir = contractor_root.join("staging").join(job_id);
        if let Some(expected_staging_id) = staging_opt {
            if remote_target_opt.is_none() || staging_dir.join(rel_path).exists() {
                return read_staged_deliverable_slice(
                    &staging_dir,
                    expected_staging_id,
                    &expected_files,
                    job_id,
                    rel_path,
                    offset,
                    max_bytes,
                );
            }
        }
        if let Some(dev_id) = remote_target_opt {
            let expected = expected_files
                .iter()
                .find(|f| f.name == rel_path)
                .ok_or_else(|| {
                    format!("deliverable_not_found: {rel_path:?} not in staged manifest")
                })?;
            validate_deliverable_filename(&expected.name)?;
            let disp = self.remote_dispatcher.get().ok_or_else(|| {
                "remote_dispatcher_unavailable: mesh contractor dispatcher is not attached"
                    .to_owned()
            })?;
            let slice =
                disp.read_remote_deliverable_slice(&dev_id, job_id, rel_path, offset, max_bytes)?;
            if slice.total_bytes != expected.size_bytes
                || !slice.sha256.eq_ignore_ascii_case(&expected.sha256)
            {
                return Err(format!(
                    "import_integrity_mismatch: remote deliverable {rel_path:?} metadata diverged from Stage-1 manifest"
                ));
            }
            if slice.offset == 0 && slice.eof {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(slice.base64.trim())
                    .map_err(|_| {
                        "import_integrity_mismatch: invalid remote base64 slice".to_owned()
                    })?;
                if decoded.len() as u64 != expected.size_bytes {
                    return Err(format!(
                        "import_integrity_mismatch: remote deliverable {rel_path:?} byte length mismatch"
                    ));
                }
                let actual_sha = hex::encode(Sha256::digest(&decoded));
                if !actual_sha.eq_ignore_ascii_case(&expected.sha256) {
                    return Err(format!(
                        "import_integrity_mismatch: remote deliverable {rel_path:?} SHA-256 mismatch"
                    ));
                }
            }
            return Ok(slice);
        }
        Err("import_no_staging: job has no staged deliverables".to_owned())
    }

    pub async fn import_deliverables(
        &self,
        job_id: &str,
        selected_names: Option<Vec<String>>,
    ) -> Result<DeliverableImportReceipt, String> {
        self.import_deliverables_with_options(
            job_id,
            DeliverableImportOptions {
                selected_names,
                destination_dir: None,
                strip_prefix: None,
                conflict_policy: DeliverableConflictPolicy::Fail,
            },
        )
        .await
    }

    pub async fn import_deliverables_with_options(
        &self,
        job_id: &str,
        options: DeliverableImportOptions,
    ) -> Result<DeliverableImportReceipt, String> {
        let (contractor_root, recipe_id, staging_opt, remote_target_opt, expected_files) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let rec = guard
                .jobs
                .get(job_id)
                .ok_or_else(|| format!("job_not_found: {job_id}"))?;
            if rec.detail.summary.state != ContractorJobState::Finished {
                return Err(format!(
                    "import_invalid_state: job {job_id} is in state {:?}, expected Finished",
                    rec.detail.summary.state
                ));
            }
            (
                guard.settings.contractor_root.clone(),
                rec.detail.summary.recipe_id.clone(),
                rec.staging_dev_ino,
                rec.detail.summary.target_device_id.clone(),
                rec.detail.staged_files.clone(),
            )
        };

        let expected_staging_id = if let Some(ref dev_id) = remote_target_opt {
            let sid = self.ensure_remote_selected_deliverables_staged(
                job_id,
                dev_id,
                &contractor_root,
                staging_opt,
                &expected_files,
                options.selected_names.as_deref(),
            )?;
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let root = guard.settings.contractor_root.clone();
                if let Some(rec) = guard.jobs.get_mut(job_id) {
                    rec.staging_dev_ino = Some(sid);
                    let _ = persist_job_record(&root, rec);
                }
            }
            sid
        } else {
            staging_opt
                .ok_or_else(|| "import_no_staging: job has no staged deliverables".to_owned())?
        };

        let staging_dir = contractor_root.join("staging").join(job_id);
        let strip_pfx = options
            .strip_prefix
            .as_deref()
            .map(|s| s.trim().trim_matches('/'))
            .filter(|s| !s.is_empty())
            .map(|s| format!("{s}/"));
        let receipt = import_staged_deliverables_with_options(
            &staging_dir,
            expected_staging_id,
            &expected_files,
            &options,
            &self.cfg.vault_home,
            job_id,
            &recipe_id,
            self.cfg.git_queue.as_deref(),
            self.cfg.maintainer.as_ref(),
        )
        .await?;

        if !receipt.imported_files.is_empty() {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let root = guard.settings.contractor_root.clone();
            if let Some(rec) = guard.jobs.get_mut(job_id) {
                let imported_folded: BTreeSet<String> = receipt
                    .imported_files
                    .iter()
                    .map(|p| p.to_lowercase())
                    .collect();
                for f in &mut rec.detail.staged_files {
                    let rel_in_target = if let Some(ref pfx) = strip_pfx {
                        f.name
                            .strip_prefix(pfx.as_str())
                            .filter(|rest| !rest.is_empty())
                            .unwrap_or(f.name.as_str())
                    } else {
                        f.name.as_str()
                    };
                    let candidate = if receipt.vault_directory.is_empty() {
                        rel_in_target.to_lowercase()
                    } else {
                        format!("{}/{rel_in_target}", receipt.vault_directory).to_lowercase()
                    };
                    if imported_folded.contains(&candidate) {
                        f.imported = true;
                    }
                }
                let dest_disp = if receipt.vault_directory.is_empty() {
                    "/"
                } else {
                    receipt.vault_directory.as_str()
                };
                push_job_event(
                    &mut rec.detail,
                    "imported",
                    &format!(
                        "imported {} file(s) to vault ({dest_disp})",
                        receipt.imported_files.len()
                    ),
                );
                let _ = persist_job_record(&root, rec);
            }
        }
        self.notify.notify_waiters();
        Ok(receipt)
    }

    /// Forward a captured `http://127.0.0.1:<port>/...` or `http://localhost:<port>/...` OAuth
    /// redirect from a remote operator controller (macOS or iOS/iPadOS) to an active sandboxed
    /// `VendorSignIn` loopback callback listener on this Worker node (`CONTRACT-257`).
    pub fn relay_vendor_oauth_callback(
        &self,
        vendor_or_recipe: &str,
        callback_url: &str,
    ) -> Result<OAuthCallbackRelayView, String> {
        let (recipe, has_active_sign_in) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let r = find_recipe_by_id_or_vendor(&guard.settings, vendor_or_recipe)?;
            let active = guard.active_sign_ins.contains_key(&r.vendor);
            (r, active)
        };
        if !has_active_sign_in {
            return Err(
                "invalid_oauth_callback: no active vendor sign-in session is awaiting an OAuth callback"
                    .into(),
            );
        }
        let (port, path_and_query) = parse_loopback_oauth_callback_url(callback_url)?;
        let addr_v4 = SocketAddr::from(([127, 0, 0, 1], port));
        let addr_v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], port));
        let mut stream = TcpStream::connect_timeout(&addr_v4, Duration::from_secs(2))
            .or_else(|_| TcpStream::connect_timeout(&addr_v6, Duration::from_secs(2)))
            .map_err(|e| format!("invalid_oauth_callback: loopback listener unreachable: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        let req_bytes = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(req_bytes.as_bytes())
            .map_err(|e| format!("invalid_oauth_callback: loopback write failed: {e}"))?;
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let status_code = parse_http_response_status(&buf[..n]).unwrap_or(200);

        // Give the sandboxed CLI up to 3.5s to exchange the auth code, update keychain, and flush markers.
        let mut signed_in = false;
        for _ in 0..35 {
            if let Ok(st) = self.vendor_status(&recipe.id) {
                if st.signed_in {
                    signed_in = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        Ok(OAuthCallbackRelayView {
            vendor: recipe.vendor.as_str().to_owned(),
            status_code,
            signed_in,
        })
    }

    /// Check which SHA-256 blobs in `entries` are missing from `<contractor_root>/cas/` (`Mode A`).
    pub fn check_cas_manifest(
        &self,
        entries: &[CasInputEntry],
    ) -> Result<CasManifestCheckView, String> {
        if entries.len() > 256 {
            return Err("input_limit_exceeded: CAS manifest exceeds 256 files".into());
        }
        let cas_dir = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.settings.contractor_root.join("cas")
        };
        fs::create_dir_all(&cas_dir).map_err(|e| e.to_string())?;
        set_mode_0700(&cas_dir);

        let mut missing_set = BTreeSet::new();
        let mut present_count = 0usize;
        for entry in entries {
            validate_deliverable_filename(&entry.rel_path)?;
            let sha = normalize_sha256_hex(&entry.sha256)?;
            let blob_path = cas_dir.join(&sha);
            let is_present = match fs::symlink_metadata(&blob_path) {
                Ok(meta) => {
                    !meta.file_type().is_symlink()
                        && meta.is_file()
                        && meta.len() == entry.size_bytes
                }
                Err(_) => false,
            };
            if is_present {
                present_count += 1;
            } else {
                missing_set.insert(sha);
            }
        }
        Ok(CasManifestCheckView {
            missing_sha256: missing_set.into_iter().collect(),
            present_count,
        })
    }

    /// Store and SHA-256-verify a single CAS input blob under `<contractor_root>/cas/<sha256>`.
    pub fn put_cas_blob(&self, expected_sha256: &str, bytes: &[u8]) -> Result<(), String> {
        const MAX_CAS_BLOB_BYTES: usize = 64 * 1024 * 1024;
        if bytes.len() > MAX_CAS_BLOB_BYTES {
            return Err(format!(
                "input_limit_exceeded: CAS blob ({} bytes) exceeds 64 MiB limit",
                bytes.len()
            ));
        }
        let sha = normalize_sha256_hex(expected_sha256)?;
        let actual_sha = hex::encode(Sha256::digest(bytes));
        if !constant_time_eq(actual_sha.as_bytes(), sha.as_bytes()) {
            return Err(format!(
                "cas_integrity_mismatch: expected {sha}, computed {actual_sha}"
            ));
        }
        let cas_dir = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.settings.contractor_root.join("cas")
        };
        fs::create_dir_all(&cas_dir).map_err(|e| e.to_string())?;
        set_mode_0700(&cas_dir);
        check_volume_free_space(&cas_dir, DEFAULT_FREE_SPACE_FLOOR_BYTES)?;

        let final_path = cas_dir.join(&sha);
        if let Ok(meta) = fs::symlink_metadata(&final_path) {
            if !meta.file_type().is_symlink() && meta.is_file() && meta.len() == bytes.len() as u64
            {
                return Ok(());
            }
        }
        let tmp_path = cas_dir.join(format!("{sha}.tmp.{}", Uuid::new_v4().simple()));
        write_atomic_cas_blob(&tmp_path, &final_path, bytes)
    }

    /// Launch an operator-approved commission received over the authenticated Mesh tunnel on this
    /// Worker node (`POST /client/contractors/jobs:execute-worker`, `CONTRACT-257`).
    pub fn execute_worker_approved_job(
        self: &Arc<Self>,
        req: WorkerApprovedJobRequest,
    ) -> Result<ContractorJobSummary, String> {
        validate_worker_job_id(&req.job_id)?;
        if req.brief.trim().is_empty() {
            return Err("invalid_brief: brief must not be empty".into());
        }
        let computed_brief_sha = hex::encode(Sha256::digest(req.brief.as_bytes()));
        if !constant_time_eq(
            computed_brief_sha.as_bytes(),
            req.brief_sha256.trim().to_ascii_lowercase().as_bytes(),
        ) {
            return Err(
                "brief_hash_mismatch: worker job brief SHA-256 does not match approved brief"
                    .into(),
            );
        }
        if matches!(
            self.cfg
                .leak_detector
                .scan(&req.brief, ScanContext::HttpOutbound),
            ScanResult::Blocked { .. } | ScanResult::Redacted { .. }
        ) {
            return Err(
                "egress_leak_blocked: commission brief contains secret or credential material"
                    .into(),
            );
        }

        let relay = self.current_relay_report(true);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.settings.enabled || !guard.settings.consent_accepted {
            return Err(
                "contractors_disabled: contractors feature is turned off on target worker device"
                    .into(),
            );
        }
        if let Some(existing) = guard.jobs.get(&req.job_id) {
            return Ok(existing.detail.summary.clone());
        }

        let recipe = find_recipe(&guard.settings, &req.recipe_id)?;
        if recipe.uses_isolated_keychain
            && !check_vendor_sign_in_status(&guard.settings.contractor_root, &recipe).signed_in
        {
            return Err(format!(
                "vendor_auth_required: {} is not signed in inside this worker device's contractor sandbox — open Settings › External Contractors and click Sign in for this device",
                recipe.display_name
            ));
        }
        let effective_network = if relay.detected
            && req.network_mode != ContractorNetworkMode::Pinned
        {
            return Err(
                "relay_requires_pinned: local relay detected on worker device; non-pinned network refused"
                    .into(),
            );
        } else {
            req.network_mode
        };

        let remote_local_paths: Vec<PathBuf> =
            req.remote_local_inputs.iter().map(PathBuf::from).collect();
        match req.input_mode {
            ContractorInputMode::Staged => {
                validate_cas_inputs_present_and_clean(
                    &guard.settings.contractor_root,
                    &req.cas_inputs,
                    &*self.cfg.leak_detector,
                )?;
            }
            ContractorInputMode::RemoteLocal => {
                validate_and_scan_inputs(
                    &remote_local_paths,
                    &guard.settings.approved_input_roots,
                    &self.cfg.along_homes,
                    self.cfg.real_user_home.as_deref(),
                    &*self.cfg.leak_detector,
                )?;
            }
        }

        let today = today_utc_key();
        let daily_limit = guard.settings.daily_limit_per_vendor;
        let count = guard
            .daily_counts
            .entry((today, recipe.vendor))
            .or_insert(0);
        if *count >= daily_limit {
            return Err(format!(
                "daily_limit_reached: vendor {:?} reached daily cap on worker",
                recipe.vendor.as_str()
            ));
        }
        *count += 1;

        let mut allowed_hosts = recipe.allowed_hosts.clone();
        for h in &req.allowed_hosts {
            let norm = normalize_host(h);
            if !norm.is_empty() && !allowed_hosts.contains(&norm) {
                allowed_hosts.push(norm);
            }
        }

        let created_at_ms = now_ms();
        let display_brief = escape_untrusted_display_text(&req.brief);

        let (resolved_project_id, resolved_task_id, host_dirty_warning) = match req
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_pid) => {
                let pid = validate_project_id(raw_pid)?;
                let root = guard.settings.contractor_root.clone();
                let approved_inputs = guard.settings.approved_input_roots.clone();
                let proj = guard.projects.get_mut(&pid).ok_or_else(|| {
                    format!("project_not_found: project {pid:?} not found on worker")
                })?;
                let requested_tid = match req
                    .task_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(t) => Some(validate_task_id(t)?),
                    None => None,
                };
                if let Some(ref tid) = requested_tid {
                    if let Some(existing) = proj.tasks.get_mut(tid) {
                        if existing.state != ContractorProjectTaskState::Active {
                            return Err(format!(
                                "task_not_active: task {tid:?} is already {} on worker",
                                existing.state.as_str()
                            ));
                        }
                        existing.job_ids.push(req.job_id.clone());
                        existing.updated_at_ms = created_at_ms;
                        let dirty = proj.host_repo_path.as_deref().is_some_and(|hp| {
                            is_host_repo_dirty(self.cfg.process_policy, &root, hp)
                        });
                        save_stored_projects(&root, &guard.projects)?;
                        (Some(pid), Some(tid.clone()), dirty)
                    } else {
                        // First execution of Primary-minted `task_id` on this Worker!
                        let dirty = sync_project_base_from_host(
                            self.cfg.process_policy,
                            &root,
                            proj,
                            &approved_inputs,
                            &self.cfg.along_homes,
                            self.cfg.real_user_home.as_deref(),
                            &*self.cfg.leak_detector,
                        )?;
                        let base_oid = build_project_view(self.cfg.process_policy, &root, proj)
                            .base_head_oid
                            .ok_or_else(|| format!("project_branch_missing: {pid}"))?;
                        let title: String = display_brief
                            .lines()
                            .next()
                            .unwrap_or("Project task")
                            .chars()
                            .take(72)
                            .collect();
                        proj.tasks.insert(
                            tid.clone(),
                            StoredProjectTaskRecord {
                                task_id: tid.clone(),
                                project_id: pid.clone(),
                                title,
                                state: ContractorProjectTaskState::Active,
                                base_commit_oid: base_oid,
                                head_commit_oid: None,
                                merged_commit_oid: None,
                                job_ids: vec![req.job_id.clone()],
                                changed_file_count: 0,
                                created_at_ms,
                                updated_at_ms: created_at_ms,
                            },
                        );
                        proj.updated_at_ms = created_at_ms;
                        save_stored_projects(&root, &guard.projects)?;
                        (Some(pid), Some(tid.clone()), dirty)
                    }
                } else {
                    let dirty = sync_project_base_from_host(
                        self.cfg.process_policy,
                        &root,
                        proj,
                        &approved_inputs,
                        &self.cfg.along_homes,
                        self.cfg.real_user_home.as_deref(),
                        &*self.cfg.leak_detector,
                    )?;
                    let base_oid = build_project_view(self.cfg.process_policy, &root, proj)
                        .base_head_oid
                        .ok_or_else(|| format!("project_branch_missing: {pid}"))?;
                    let tid = format!("task_{}", &Uuid::new_v4().simple().to_string()[..12]);
                    let title: String = display_brief
                        .lines()
                        .next()
                        .unwrap_or("Project task")
                        .chars()
                        .take(72)
                        .collect();
                    proj.tasks.insert(
                        tid.clone(),
                        StoredProjectTaskRecord {
                            task_id: tid.clone(),
                            project_id: pid.clone(),
                            title,
                            state: ContractorProjectTaskState::Active,
                            base_commit_oid: base_oid,
                            head_commit_oid: None,
                            merged_commit_oid: None,
                            job_ids: vec![req.job_id.clone()],
                            changed_file_count: 0,
                            created_at_ms,
                            updated_at_ms: created_at_ms,
                        },
                    );
                    proj.updated_at_ms = created_at_ms;
                    save_stored_projects(&root, &guard.projects)?;
                    (Some(pid), Some(tid), dirty)
                }
            }
            None => (None, None, false),
        };
        let task_state = resolved_task_id
            .as_ref()
            .map(|_| ContractorProjectTaskState::Active);

        let clean_worker_params = req.run_params.sanitize()?;
        let vendor_def = guard
            .settings
            .vendor_defaults
            .get(&recipe.id)
            .or_else(|| guard.settings.vendor_defaults.get(recipe.vendor.as_str()))
            .cloned()
            .unwrap_or_default();
        let effective_worker_params = clean_worker_params.merged_over(&vendor_def);

        let summary = ContractorJobSummary {
            job_id: req.job_id.clone(),
            recipe_id: recipe.id.clone(),
            commissioning_agent: req.commissioning_agent.clone(),
            state: ContractorJobState::Running,
            network_mode: effective_network,
            brief_sha256: computed_brief_sha.clone(),
            created_at_ms,
            finished_at_ms: None,
            staged_file_count: 0,
            error: None,
            synced_session: None,
            target_device_id: None,
            target_device_name: None,
            input_mode: req.input_mode,
            project_id: resolved_project_id.clone(),
            task_id: resolved_task_id.clone(),
            task_state,
            host_dirty_warning,
            run_params: effective_worker_params.clone(),
        };
        let record = StoredJobRecord {
            detail: ContractorJobDetail {
                summary: summary.clone(),
                display_brief: display_brief.clone(),
                allowed_hosts: allowed_hosts.clone(),
                events: vec![JobEventView {
                    seq: 1,
                    timestamp_ms: created_at_ms,
                    kind: "approved".into(),
                    text: "approved on primary vault and dispatched to mesh worker".into(),
                }],
                final_answer_plain: None,
                staged_files: Vec::new(),
                rule_set_sha256: None,
                changed_files: Vec::new(),
            },
            raw_final_answer: None,
            mark_id: None,
            staging_dev_ino: None,
        };
        persist_job_record(&guard.settings.contractor_root, &record)?;
        guard.jobs.insert(req.job_id.clone(), record);
        drop(guard);

        self.notify.notify_waiters();

        let entry = PendingApprovalEntry {
            view: PendingCommissionView {
                approval_id: format!("worker_{}", req.job_id),
                job_id: req.job_id.clone(),
                kind: ApprovalKind::Commission,
                commissioning_agent: req.commissioning_agent,
                recipe_id: recipe.id,
                display_brief,
                brief_sha256: computed_brief_sha,
                network_mode: effective_network,
                allowed_hosts,
                input_files: Vec::new(),
                created_at_ms,
                target_device_id: None,
                target_device_name: None,
                input_mode: req.input_mode,
                project_id: resolved_project_id,
                task_id: resolved_task_id,
                host_dirty_warning,
                run_params: effective_worker_params,
            },
            raw_brief: req.brief,
            input_paths: remote_local_paths,
            prior_job_id: req.prior_job_id,
        };
        let cas_inputs = req.cas_inputs;
        let this = Arc::clone(self);
        if let Some(handle) = tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.rt_handle.clone())
        {
            handle.spawn(async move {
                this.run_worker_job(entry, cas_inputs).await;
            });
        } else {
            std::thread::spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    rt.block_on(this.run_worker_job(entry, cas_inputs));
                }
            });
        }

        Ok(summary)
    }

    async fn run_remote_approved_job(self: Arc<Self>, entry: PendingApprovalEntry) {
        let job_id = entry.view.job_id.clone();
        let target_device_id = entry.view.target_device_id.clone().unwrap_or_default();
        let target_device_name = entry
            .view
            .target_device_name
            .clone()
            .unwrap_or_else(|| target_device_id.clone());

        let Some(dispatcher) = self.remote_dispatcher.get().cloned() else {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let root = guard.settings.contractor_root.clone();
            if let Some(rec) = guard.jobs.get_mut(&job_id) {
                rec.detail.summary.state = ContractorJobState::Failed;
                rec.detail.summary.finished_at_ms = Some(now_ms());
                rec.detail.summary.error =
                    Some("remote_dispatcher_unavailable: mesh dispatcher not attached".into());
                push_job_event(
                    &mut rec.detail,
                    "failed",
                    "remote_dispatcher_unavailable: mesh dispatcher not attached",
                );
                let _ = persist_job_record(&root, rec);
            }
            self.notify.notify_waiters();
            return;
        };

        let req = RemoteApprovedCommission {
            job_id: job_id.clone(),
            commissioning_agent: entry.view.commissioning_agent.clone(),
            target_device_id,
            target_device_name,
            recipe_id: entry.view.recipe_id.clone(),
            brief: entry.raw_brief.clone(),
            brief_sha256: entry.view.brief_sha256.clone(),
            network_mode: entry.view.network_mode,
            allowed_hosts: entry.view.allowed_hosts.clone(),
            input_mode: entry.view.input_mode,
            input_paths: entry.input_paths.clone(),
            project_id: entry.view.project_id.clone(),
            task_id: entry.view.task_id.clone(),
            prior_job_id: entry.prior_job_id.clone(),
            run_params: entry.view.run_params.clone(),
        };

        let mgr_for_ev = Arc::clone(&self);
        let jid_for_ev = job_id.clone();
        let on_event: Arc<dyn Fn(&str, &str) + Send + Sync> = Arc::new(move |kind, text| {
            let mut guard = mgr_for_ev.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rec) = guard.jobs.get_mut(&jid_for_ev) {
                push_job_event(&mut rec.detail, kind, text);
            }
            mgr_for_ev.notify.notify_waiters();
        });

        let res = dispatcher.dispatch_approved_job(req, on_event).await;
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let root = guard.settings.contractor_root.clone();
            if let Some(rec) = guard.jobs.get_mut(&job_id) {
                if rec.detail.summary.state != ContractorJobState::Cancelled {
                    match res {
                        Ok(done) => {
                            let mut normalized_staged = done.staged_files;
                            for f in &mut normalized_staged {
                                let (ok, reason) = classify_vault_deliverable_eligibility(&f.name);
                                f.vault_importable = ok;
                                f.vault_skip_reason = reason;
                                f.imported = false;
                            }
                            rec.detail.summary.state = done.state;
                            rec.detail.summary.finished_at_ms = Some(now_ms());
                            rec.detail.summary.staged_file_count = normalized_staged.len();
                            rec.detail.summary.error =
                                done.error.as_deref().map(escape_untrusted_display_text);
                            rec.detail.summary.synced_session = done.synced_session;
                            if done.project_id.is_some() {
                                rec.detail.summary.project_id = done.project_id;
                            }
                            if done.task_id.is_some() {
                                rec.detail.summary.task_id = done.task_id;
                            }
                            if done.task_state.is_some() {
                                rec.detail.summary.task_state = done.task_state;
                            }
                            if done.host_dirty_warning {
                                rec.detail.summary.host_dirty_warning = true;
                            }
                            rec.detail.changed_files = done.changed_files;
                            rec.detail.final_answer_plain = done
                                .final_answer
                                .as_deref()
                                .map(escape_untrusted_display_text);
                            rec.raw_final_answer = done.final_answer;
                            rec.detail.staged_files = normalized_staged;
                            rec.detail.rule_set_sha256 = done.rule_set_sha256;
                            for ev in done.events {
                                if !rec
                                    .detail
                                    .events
                                    .iter()
                                    .any(|e| e.kind == ev.kind && e.text == ev.text)
                                {
                                    push_job_event(&mut rec.detail, &ev.kind, &ev.text);
                                }
                            }
                        }
                        Err(err) => {
                            rec.detail.summary.state = ContractorJobState::Failed;
                            rec.detail.summary.finished_at_ms = Some(now_ms());
                            rec.detail.summary.error = Some(escape_untrusted_display_text(&err));
                            push_job_event(&mut rec.detail, "failed", &err);
                        }
                    }
                    let _ = persist_job_record(&root, rec);
                }
            }
        }
        self.emit_event(
            "contractors.job_completed",
            &entry.view.commissioning_agent,
            json!({ "job_id": job_id }),
        );
        self.notify.notify_waiters();
    }

    fn ensure_remote_selected_deliverables_staged(
        &self,
        job_id: &str,
        target_device_id: &str,
        contractor_root: &Path,
        existing_staging_id: Option<(u64, u64)>,
        expected_files: &[StagedDeliverableFile],
        selected_names: Option<&[String]>,
    ) -> Result<(u64, u64), String> {
        let disp = self.remote_dispatcher.get().ok_or_else(|| {
            "remote_dispatcher_unavailable: mesh contractor dispatcher is not attached".to_owned()
        })?;
        let staging_dir = contractor_root.join("staging").join(job_id);
        fs::create_dir_all(&staging_dir).map_err(|e| e.to_string())?;
        set_mode_0700(&staging_dir);
        let live_id = staging_dir_dev_ino(&staging_dir)?;
        if let Some(prev_id) = existing_staging_id {
            if prev_id != live_id {
                return Err(
                    "import_staging_folder_swapped: staging directory identity mismatch".into(),
                );
            }
        }

        let matched: Vec<&StagedDeliverableFile> = match selected_names {
            Some(patterns) => {
                let mut picked = Vec::new();
                let mut seen = BTreeSet::new();
                for raw_pat in patterns {
                    let pat = raw_pat.trim().trim_matches('/');
                    if pat.is_empty() {
                        continue;
                    }
                    let folder_pfx = format!("{pat}/");
                    for f in expected_files {
                        if (f.name == pat || f.name.starts_with(&folder_pfx))
                            && seen.insert(f.name.clone())
                        {
                            picked.push(f);
                        }
                    }
                }
                picked
            }
            None => expected_files.iter().collect(),
        };

        const REMOTE_PULL_CHUNK_BYTES: usize = 256 * 1024;
        for item in matched {
            if !item.vault_importable {
                continue;
            }
            validate_deliverable_filename(&item.name)?;
            let dst_path = staging_dir.join(&item.name);
            if let Ok(meta) = fs::symlink_metadata(&dst_path) {
                if !meta.file_type().is_symlink() && meta.is_file() && meta.len() == item.size_bytes
                {
                    continue;
                }
            }
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let tmp_path = staging_dir.join(format!(".pull-{}.tmp", Uuid::new_v4().simple()));
            let mut tmp_file = create_nofollow_0600(&tmp_path)?;
            let mut hasher = Sha256::new();
            let mut offset = 0u64;
            while offset < item.size_bytes || (item.size_bytes == 0 && offset == 0) {
                let slice = disp.read_remote_deliverable_slice(
                    target_device_id,
                    job_id,
                    &item.name,
                    offset,
                    REMOTE_PULL_CHUNK_BYTES,
                )?;
                let chunk = base64::engine::general_purpose::STANDARD
                    .decode(slice.base64.trim())
                    .map_err(|_| {
                        let _ = fs::remove_file(&tmp_path);
                        format!(
                            "import_integrity_mismatch: invalid base64 for {:?}",
                            item.name
                        )
                    })?;
                hasher.update(&chunk);
                if !chunk.is_empty() {
                    tmp_file.write_all(&chunk).map_err(|e| {
                        let _ = fs::remove_file(&tmp_path);
                        e.to_string()
                    })?;
                }
                offset = offset.saturating_add(chunk.len() as u64);
                if slice.eof || item.size_bytes == 0 || chunk.is_empty() {
                    break;
                }
            }
            tmp_file.flush().map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                e.to_string()
            })?;
            drop(tmp_file);

            if offset != item.size_bytes {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "import_integrity_mismatch: remote deliverable {:?} pulled {offset} bytes, expected {}",
                    item.name, item.size_bytes
                ));
            }
            let actual_sha = hex::encode(hasher.finalize());
            if !actual_sha.eq_ignore_ascii_case(&item.sha256) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "import_integrity_mismatch: remote deliverable {:?} SHA-256 mismatch (expected {}, got {actual_sha})",
                    item.name, item.sha256
                ));
            }
            fs::rename(&tmp_path, &dst_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                e.to_string()
            })?;
        }

        Ok(live_id)
    }

    async fn run_worker_job(
        self: Arc<Self>,
        entry: PendingApprovalEntry,
        cas_inputs: Vec<CasInputEntry>,
    ) {
        if entry.view.input_mode == ContractorInputMode::Staged && !cas_inputs.is_empty() {
            let (contractor_root, proj_opt) = {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let p = entry
                    .view
                    .project_id
                    .as_deref()
                    .and_then(|pid| guard.projects.get(pid).cloned());
                (guard.settings.contractor_root.clone(), p)
            };
            let workspace = match (&proj_opt, entry.view.task_id.as_deref()) {
                (Some(p), Some(tid)) => {
                    ensure_task_workspace_ready(self.cfg.process_policy, &contractor_root, p, tid)
                        .map(|(ws, _)| ws)
                        .unwrap_or_else(|_| {
                            contractor_root
                                .join("jobs")
                                .join(&entry.view.job_id)
                                .join("workspace")
                        })
                }
                _ => contractor_root
                    .join("jobs")
                    .join(&entry.view.job_id)
                    .join("workspace"),
            };
            if let Err(err) =
                materialize_cas_inputs_into_workspace(&contractor_root, &cas_inputs, &workspace)
            {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let root = guard.settings.contractor_root.clone();
                if let Some(rec) = guard.jobs.get_mut(&entry.view.job_id) {
                    rec.detail.summary.state = ContractorJobState::Failed;
                    rec.detail.summary.finished_at_ms = Some(now_ms());
                    rec.detail.summary.error = Some(escape_untrusted_display_text(&err));
                    push_job_event(&mut rec.detail, "failed", &err);
                    let _ = persist_job_record(&root, rec);
                }
                self.notify.notify_waiters();
                return;
            }
        }
        self.run_approved_job(entry).await;
    }

    async fn run_approved_job(self: Arc<Self>, entry: PendingApprovalEntry) {
        let job_id = entry.view.job_id.clone();
        let mark = SandboxMark::new_random();

        let outcome = self.execute_job_inner(&entry, &mark).await;

        // Unconditionally sweep the 4-part mark before reading `outbox/` (`D8 step 4`, `D10`).
        // Give child language servers (e.g. `agy acp`, `codex app-server`) 650ms on SIGTERM to
        // flush & checkpoint SQLite session history cleanly before any SIGKILL fallback.
        let _ = kill_marked_tree(&mark, Duration::from_millis(650));

        let (
            contractor_root,
            sync_history_enabled,
            recipe_vendor,
            project_base_opt,
            preferred_host_cwd,
        ) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let vendor = find_recipe(&guard.settings, &entry.view.recipe_id)
                .map(|r| r.vendor)
                .unwrap_or(ContractorVendor::CustomAcp);
            let pbase = match (&entry.view.project_id, &entry.view.task_id) {
                (Some(pid), Some(tid)) => guard
                    .projects
                    .get(pid)
                    .and_then(|p| p.tasks.get(tid))
                    .map(|t| (pid.clone(), tid.clone(), t.base_commit_oid.clone())),
                _ => None,
            };
            let host_cwd = entry
                .view
                .project_id
                .as_deref()
                .and_then(|pid| guard.projects.get(pid))
                .and_then(|p| p.host_repo_path.as_ref().map(PathBuf::from));
            (
                guard.settings.contractor_root.clone(),
                guard.settings.sync_session_history,
                vendor,
                pbase,
                host_cwd,
            )
        };
        let job_dir = contractor_root.join("jobs").join(&job_id);
        let workspace = match &project_base_opt {
            Some((pid, tid, _)) => {
                crate::projects::project_task_workspace_dir(&contractor_root, pid, tid)
            }
            None => job_dir.join("workspace"),
        };
        let job_home = job_dir.join("home");
        let staging_dir = contractor_root.join("staging").join(&job_id);
        let zero_lingering = count_marked_processes(&mark) == 0;

        let hint_sid = match &outcome {
            Ok((_, sid)) => sid.clone(),
            Err(_) => None,
        };
        let (synced_history, sync_warning): (
            Option<crate::model::SyncedSessionHistoryView>,
            Option<String>,
        ) = if zero_lingering && sync_history_enabled {
            if let Some(real_home) = self.cfg.real_user_home.clone() {
                let jh = job_home.clone();
                let ws = workspace.clone();
                let homes = self.cfg.along_homes.clone();
                let brief_disp = entry.view.display_brief.clone();
                match tokio::task::spawn_blocking(move || {
                    export_post_exit_session_history_with_cwd(
                        recipe_vendor,
                        &jh,
                        &ws,
                        preferred_host_cwd.as_deref(),
                        &real_home,
                        &homes,
                        &brief_disp,
                        hint_sid.as_deref(),
                    )
                })
                .await
                {
                    Ok(Ok(opt)) => (opt, None),
                    Ok(Err(e)) => (None, Some(e)),
                    Err(e) => (None, Some(format!("history_sync_join: {e}"))),
                }
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        // Clean `job_home` immediately after process exit & clean-room transcript export so
        // credential symlinks & scratch never linger.
        let _ = fs::remove_dir_all(&job_home);

        match outcome {
            Ok((final_answer, _)) => {
                let mut round_changed_files: Vec<ProjectChangedFileView> = Vec::new();
                let mut round_head_oid: Option<String> = None;

                let staged_res = if !zero_lingering {
                    Err("lingering_marked_process: refused post-exit outbox intake".into())
                } else if let Some((ref pid, ref tid, ref base_oid)) = project_base_opt {
                    match finalize_task_round_after_exit(
                        self.cfg.process_policy,
                        &contractor_root,
                        pid,
                        tid,
                        base_oid,
                        &job_id,
                        &entry.view.recipe_id,
                        &*self.cfg.leak_detector,
                    ) {
                        Ok(fin) => {
                            let changed_rel: Vec<String> = fin
                                .changed_files
                                .iter()
                                .filter(|cf| cf.kind != ProjectFileChangeKind::Deleted)
                                .map(|cf| cf.path.clone())
                                .collect();
                            round_head_oid = Some(fin.head_commit_oid);
                            round_changed_files = fin.changed_files;
                            stage_project_task_deliverables(&workspace, &changed_rel, &staging_dir)
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    stage_outbox_deliverables(&workspace, &staging_dir)
                };

                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let root = guard.settings.contractor_root.clone();
                if let (Some((ref pid, ref tid, _)), Some(ref h_oid)) =
                    (&project_base_opt, &round_head_oid)
                {
                    if let Some(proj) = guard.projects.get_mut(pid) {
                        if let Some(task) = proj.tasks.get_mut(tid) {
                            task.head_commit_oid = Some(h_oid.clone());
                            task.changed_file_count = round_changed_files.len();
                            task.updated_at_ms = now_ms();
                        }
                        proj.updated_at_ms = now_ms();
                        let _ = save_stored_projects(&root, &guard.projects);
                    }
                }
                if let Some(rec) = guard.jobs.get_mut(&job_id) {
                    if let Some(synced) = synced_history {
                        push_job_event(
                            &mut rec.detail,
                            "history_synced",
                            &format!(
                                "session {} archived to {}",
                                synced.session_id, synced.target_label
                            ),
                        );
                        rec.detail.summary.synced_session = Some(synced);
                    } else if let Some(ref warn) = sync_warning {
                        push_job_event(&mut rec.detail, "history_sync_skipped", warn);
                    }
                    if rec.detail.summary.state == ContractorJobState::Cancelled {
                        // Keep cancelled state set by `cancel_job`.
                    } else {
                        match staged_res {
                            Ok((staged_files, staging_id)) => {
                                rec.detail.summary.state = ContractorJobState::Finished;
                                rec.detail.summary.finished_at_ms = Some(now_ms());
                                rec.detail.summary.staged_file_count = staged_files.len();
                                rec.detail.final_answer_plain =
                                    Some(escape_untrusted_display_text(&final_answer));
                                rec.detail.staged_files = staged_files;
                                rec.detail.changed_files = round_changed_files;
                                rec.raw_final_answer = Some(final_answer);
                                rec.staging_dev_ino = Some(staging_id);
                            }
                            Err(stage_err) => {
                                rec.detail.summary.state = ContractorJobState::Failed;
                                rec.detail.summary.finished_at_ms = Some(now_ms());
                                rec.detail.summary.error =
                                    Some(escape_untrusted_display_text(&stage_err));
                                push_job_event(&mut rec.detail, "failed", &stage_err);
                            }
                        }
                    }
                    let _ = persist_job_record(&root, rec);
                }
            }
            Err(err_msg) => {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let root = guard.settings.contractor_root.clone();
                if let Some(rec) = guard.jobs.get_mut(&job_id) {
                    if let Some(synced) = synced_history {
                        push_job_event(
                            &mut rec.detail,
                            "history_synced",
                            &format!(
                                "session {} archived to {}",
                                synced.session_id, synced.target_label
                            ),
                        );
                        rec.detail.summary.synced_session = Some(synced);
                    }
                    if rec.detail.summary.state != ContractorJobState::Cancelled {
                        rec.detail.summary.state = ContractorJobState::Failed;
                        rec.detail.summary.finished_at_ms = Some(now_ms());
                        let escaped_err = escape_untrusted_display_text(&err_msg);
                        let already_logged = rec
                            .detail
                            .events
                            .last()
                            .is_some_and(|ev| ev.kind == "failed" && ev.text == escaped_err);
                        rec.detail.summary.error = Some(escaped_err);
                        if !already_logged {
                            push_job_event(&mut rec.detail, "failed", &err_msg);
                        }
                    }
                    let _ = persist_job_record(&root, rec);
                }
            }
        }

        self.emit_event(
            "contractors.job_completed",
            &entry.view.commissioning_agent,
            json!({ "job_id": job_id }),
        );
        self.notify.notify_waiters();
    }

    async fn execute_job_inner(
        &self,
        entry: &PendingApprovalEntry,
        mark: &SandboxMark,
    ) -> Result<(String, Option<String>), String> {
        let job_id = &entry.view.job_id;
        let relay = self.current_relay_report(true);
        if relay.detected && entry.view.network_mode != ContractorNetworkMode::Pinned {
            return Err(
                "relay_requires_pinned: local relay detected at launch time; job refused".into(),
            );
        }

        scan_homes_for_multi_hardlinks(&self.cfg.along_homes).map_err(|e| e.to_string())?;

        let (recipe, contractor_root, toolchains, deadline_secs, project_snapshot) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let r = find_recipe(&guard.settings, &entry.view.recipe_id)?;
            let psnap = match (&entry.view.project_id, &entry.view.task_id) {
                (Some(pid), Some(tid)) => {
                    let p = guard
                        .projects
                        .get(pid)
                        .cloned()
                        .ok_or_else(|| format!("project_not_found: {pid}"))?;
                    Some((p, tid.clone()))
                }
                _ => None,
            };
            (
                r,
                guard.settings.contractor_root.clone(),
                guard.settings.approved_toolchain_roots.clone(),
                guard.settings.job_deadline_secs,
                psnap,
            )
        };

        if recipe.uses_isolated_keychain
            && !check_vendor_sign_in_status(&contractor_root, &recipe).signed_in
        {
            return Err(format!(
                "vendor_auth_required: {} is not signed in inside this device's contractor sandbox — open Settings › External Contractors and click Sign in",
                recipe.display_name
            ));
        }

        let mut roots_to_check = vec![contractor_root.clone()];
        roots_to_check.extend(toolchains.iter().cloned());
        check_mounts_under_roots(&roots_to_check).map_err(|e| e.to_string())?;
        check_volume_free_space(&contractor_root, DEFAULT_FREE_SPACE_FLOOR_BYTES)?;

        let binary =
            resolve_recipe_binary(&recipe, self.cfg.real_user_home.as_deref(), &toolchains)
                .ok_or_else(|| {
                    format!(
                        "binary_not_found: executable for recipe {:?} is not installed",
                        recipe.id
                    )
                })?;

        let job_dir = contractor_root.join("jobs").join(job_id);
        let workspace = if let Some((ref proj, ref tid)) = project_snapshot {
            let (ws, _) =
                ensure_task_workspace_ready(self.cfg.process_policy, &contractor_root, proj, tid)?;
            ws
        } else {
            let ws = job_dir.join("workspace");
            fs::create_dir_all(ws.join("outbox")).map_err(|e| e.to_string())?;
            if let Some(ref prev_id) = entry.prior_job_id {
                let prev_ws = contractor_root.join("jobs").join(prev_id).join("workspace");
                let _ = copy_prior_ephemeral_workspace(&prev_ws, &ws);
            }
            ws
        };
        let job_home = job_dir.join("home");
        fs::create_dir_all(workspace.join("outbox")).map_err(|e| e.to_string())?;
        fs::create_dir_all(&job_home).map_err(|e| e.to_string())?;

        let sign_in_targets = prepare_job_home_and_symlinks(&contractor_root, &job_home, &recipe)
            .map_err(|e| e.to_string())?;
        copy_inputs_into_workspace(&entry.input_paths, &workspace)?;
        if recipe.vendor == ContractorVendor::Zcode {
            let brief_path = workspace.join(ZCODE_BRIEF_FILENAME);
            fs::write(&brief_path, entry.raw_brief.as_bytes()).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&brief_path, fs::Permissions::from_mode(0o600));
            }
        }

        let mut proxy_guard = None;
        let network_rule = match entry.view.network_mode {
            ContractorNetworkMode::Direct => SandboxNetworkRule::Direct,
            ContractorNetworkMode::Proxied => {
                let local_ips = Arc::new(collect_local_interface_ips());
                let proxy = start_forward_proxy(ProxyPolicy::Proxied { local_ips })
                    .await
                    .map_err(|e| format!("failed to bind proxied forwarder: {e}"))?;
                let port = proxy.port;
                proxy_guard = Some(proxy);
                SandboxNetworkRule::LoopbackProxy {
                    proxy_port: port,
                    service_port: None,
                }
            }
            ContractorNetworkMode::Pinned => {
                let local_ips = Arc::new(collect_local_interface_ips());
                let allowed: BTreeSet<String> = entry
                    .view
                    .allowed_hosts
                    .iter()
                    .map(|h| normalize_host(h))
                    .filter(|h| !h.is_empty())
                    .collect();
                let proxy = start_forward_proxy(ProxyPolicy::Pinned {
                    allowed_hosts: Arc::new(allowed),
                    local_ips,
                })
                .await
                .map_err(|e| format!("failed to bind pinned forwarder: {e}"))?;
                let port = proxy.port;
                proxy_guard = Some(proxy);
                SandboxNetworkRule::LoopbackProxy {
                    proxy_port: port,
                    service_port: None,
                }
            }
        };

        let proxy_port = proxy_guard.as_ref().map(|p| p.port);
        let job_ports = allocate_ephemeral_port_pair();

        let mut ro_roots = toolchains.clone();
        for br in collect_binary_read_roots_with_extras(
            &binary,
            &self.cfg.along_homes,
            self.cfg.real_user_home.as_deref(),
            &toolchains,
        ) {
            if !ro_roots.contains(&br) {
                ro_roots.push(br);
            }
        }

        let profile = generate_profile(
            &SandboxKind::Job {
                workspace: workspace.clone(),
                job_home: job_home.clone(),
                read_only_roots: ro_roots,
                sign_in_files: sign_in_targets.clone(),
                network: network_rule,
                job_ports,
                isolated_keychain: recipe.uses_isolated_keychain,
            },
            &self.cfg.along_homes,
            mark.clone(),
        )
        .map_err(|e| e.to_string())?;

        // Persist `mark_id` and `rule_set_sha256` BEFORE starting any process (`D3`).
        {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let root = guard.settings.contractor_root.clone();
            if let Some(rec) = guard.jobs.get_mut(job_id) {
                rec.mark_id = Some(mark.id.clone());
                rec.detail.rule_set_sha256 = Some(profile.sha256.clone());
                let _ = persist_job_record(&root, rec);
            }
        }

        // Pre-start sandbox probe (`D2`): refuses to launch contractor if any wall invariant fails.
        let policy = self.cfg.process_policy;
        let probe_homes = self.cfg.along_homes.clone();
        let probe_workspace = workspace.clone();
        let probe_signins = sign_in_targets.clone();
        let probe_real_home = self.cfg.real_user_home.clone();
        let probe_profile = profile.clone();
        tokio::task::spawn_blocking(move || {
            run_start_probe(
                policy,
                &probe_profile,
                &ProbeSpec {
                    along_homes: &probe_homes,
                    writable_dir: &probe_workspace,
                    readonly_signin_files: &probe_signins,
                    real_user_home: probe_real_home.as_deref(),
                },
            )
        })
        .await
        .map_err(|e| format!("start probe join error: {e}"))?
        .map_err(|e| e.to_string())?;

        let mut env_map = build_contractor_env(&recipe, &job_home, &toolchains, proxy_port);
        {
            let mut prepend: Vec<String> =
                collect_binary_path_dirs(&binary, self.cfg.real_user_home.as_deref(), &toolchains)
                    .into_iter()
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
            if !prepend.is_empty() {
                if let Some(existing_path) = env_map.get("PATH").cloned() {
                    prepend.push(existing_path);
                    env_map.insert("PATH".into(), prepend.join(":"));
                }
            }
        }
        if recipe.uses_isolated_keychain {
            unlock_isolated_keychain(
                self.cfg.process_policy,
                &profile,
                &job_home,
                &env_map,
                &workspace,
            );
        }
        if recipe.vendor == ContractorVendor::Antigravity {
            verify_antigravity_cli_version(
                self.cfg.process_policy,
                &profile,
                &binary,
                &env_map,
                &workspace,
            )?;
        }

        // Spawn out-of-wall `keeper` watchdog (`D10`).
        let keeper = spawn_keeper(
            self.cfg.process_policy,
            mark,
            Duration::from_secs(deadline_secs),
        )
        .map_err(|e| e.to_string())?;

        let effective_job_args = build_job_args_with_params(&recipe, &entry.view.run_params);
        let mut child = spawn_sandboxed(
            self.cfg.process_policy,
            &profile,
            &binary,
            &effective_job_args,
            &env_map,
            &workspace,
            StdioMode::Piped,
            StdioMode::Piped,
            StdioMode::Piped,
        )
        .map_err(|e| e.to_string())?;

        let turn_res = tokio::time::timeout(
            Duration::from_secs(deadline_secs),
            drive_channel_turn_with_params(
                recipe.channel,
                &mut child,
                &workspace,
                &entry.raw_brief,
                &entry.view.run_params,
                |kind, text| {
                    let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(rec) = guard.jobs.get_mut(job_id) {
                        push_job_event(&mut rec.detail, kind, &text);
                    }
                    self.notify.notify_waiters();
                },
            ),
        )
        .await;

        if let Some(mut proxy) = proxy_guard {
            proxy.stop();
        }
        let _ = kill_marked_tree(mark, Duration::from_millis(120));
        keeper.stop();
        if recipe.vendor == ContractorVendor::Zcode {
            let _ = fs::remove_file(workspace.join(ZCODE_BRIEF_FILENAME));
        }

        match turn_res {
            Ok(Ok(turn)) => Ok((turn.final_answer, turn.vendor_session_id)),
            Ok(Err(e)) => {
                if e.contains("Authentication required") || e.contains("\"code\":-32000") {
                    Err(format!(
                        "vendor_auth_required: {} is not signed in inside this device's contractor sandbox — open Settings › External Contractors and click Sign in ({e})",
                        recipe.display_name
                    ))
                } else {
                    Err(e)
                }
            }
            Err(_) => Err(format!(
                "job_timeout: exceeded {deadline_secs}s wall-clock deadline"
            )),
        }
    }

    fn emit_event(&self, event_type: &str, agent_id: &str, payload: serde_json::Value) {
        let Some(bus) = &self.cfg.events else {
            return;
        };
        bus.emit(Event {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            agent_id: agent_id.to_owned(),
            task_id: None,
            run_id: None,
            execution_id: None,
            trace_id: Uuid::new_v4().to_string(),
            span_id: Uuid::new_v4().to_string(),
            parent_span_id: None,
            event_type: event_type.to_owned(),
            payload,
            duration_ms: None,
        });
    }
}

impl Drop for ContractorsManager {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

fn build_settings_view(
    settings: &ContractorSettings,
    relay: &RelayReport,
) -> ContractorSettingsView {
    let effective = if relay.detected {
        ContractorNetworkMode::Pinned
    } else {
        settings.default_network
    };
    let signs = relay
        .signs
        .iter()
        .map(|s| format!("{s:?}"))
        .collect::<Vec<_>>();
    ContractorSettingsView {
        enabled: settings.enabled,
        consent_accepted: settings.consent_accepted,
        contractor_root: settings.contractor_root.to_string_lossy().into_owned(),
        approved_toolchain_roots: settings
            .approved_toolchain_roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        approved_input_roots: settings
            .approved_input_roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        default_network: settings.default_network,
        effective_network: effective,
        relay_detected: relay.detected,
        relay_signs: signs,
        daily_limit_per_vendor: settings.daily_limit_per_vendor,
        job_deadline_secs: settings.job_deadline_secs,
        vendor_plans: settings.vendor_plans.clone(),
        vendor_defaults: settings.vendor_defaults.clone(),
        sync_session_history: settings.sync_session_history,
    }
}

fn combined_recipes(settings: &ContractorSettings) -> Vec<ContractorRecipe> {
    let mut list = builtin_recipes();
    for custom in &settings.custom_recipes {
        if let Some(pos) = list.iter().position(|r| r.id == custom.id) {
            list[pos] = custom.clone();
        } else {
            list.push(custom.clone());
        }
    }
    list
}

fn find_recipe(settings: &ContractorSettings, recipe_id: &str) -> Result<ContractorRecipe, String> {
    let all = combined_recipes(settings);
    if let Some(r) = all.iter().find(|r| r.id == recipe_id) {
        return Ok(r.clone());
    }
    if let Some(v) = ContractorVendor::parse(recipe_id) {
        if let Some(r) = all.into_iter().find(|r| r.vendor == v) {
            return Ok(r);
        }
    }
    Err(format!("unknown_recipe: {recipe_id:?}"))
}

fn find_recipe_by_id_or_vendor(
    settings: &ContractorSettings,
    token: &str,
) -> Result<ContractorRecipe, String> {
    let all = combined_recipes(settings);
    if let Some(r) = all.iter().find(|r| r.id == token) {
        return Ok(r.clone());
    }
    if let Some(v) = ContractorVendor::parse(token) {
        if let Some(r) = all.into_iter().find(|r| r.vendor == v) {
            return Ok(r);
        }
    }
    Err(format!("unknown_vendor_or_recipe: {token:?}"))
}

fn prepare_contractor_root_dirs(
    root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
) -> Result<(), String> {
    fs::create_dir_all(root)
        .map_err(|e| format!("create contractor_root {}: {e}", root.display()))?;
    validate_root_disjoint_from_homes("contractor_root", root, along_homes, real_user_home)
        .map_err(|e| e.to_string())?;
    for sub in ["jobs", "staging", "records", "sign-ins", "cas"] {
        let dir = root.join(sub);
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        set_mode_0700(&dir);
    }
    set_mode_0700(root);
    let _ = fs::write(root.join(".metadata_never_index"), b"");
    exclude_from_time_machine(root);
    Ok(())
}

fn set_mode_0700(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
}

fn exclude_from_time_machine(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // Standard macOS binary plist header/payload for `com.apple.backupd` exclusion (`D4`).
        const BPLIST_BACKUPD: &[u8] = b"bplist00_\x10\x11com.apple.backupd\x08\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1c";
        if let (Ok(c_path), Ok(c_attr)) = (
            CString::new(path.as_os_str().as_bytes()),
            CString::new("com.apple.metadata:com_apple_backup_excludeItem"),
        ) {
            unsafe {
                let _ = libc::setxattr(
                    c_path.as_ptr(),
                    c_attr.as_ptr(),
                    BPLIST_BACKUPD.as_ptr().cast(),
                    BPLIST_BACKUPD.len(),
                    0,
                    libc::XATTR_NOFOLLOW,
                );
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
}

fn load_or_init_settings(root: &Path) -> Result<ContractorSettings, String> {
    let path = root.join("settings.json");
    if path.exists() {
        let bytes = fs::read(&path).map_err(|e| e.to_string())?;
        if let Ok(loaded) = serde_json::from_slice::<ContractorSettings>(&bytes) {
            return Ok(loaded);
        }
    }
    let defaults = ContractorSettings {
        enabled: false,
        consent_accepted: false,
        contractor_root: root.to_path_buf(),
        approved_toolchain_roots: Vec::new(),
        approved_input_roots: Vec::new(),
        default_network: ContractorNetworkMode::Pinned,
        daily_limit_per_vendor: DEFAULT_DAILY_LIMIT_PER_VENDOR,
        job_deadline_secs: DEFAULT_JOB_DEADLINE_SECS,
        custom_recipes: Vec::new(),
        vendor_plans: BTreeMap::new(),
        vendor_defaults: BTreeMap::new(),
        sync_session_history: true,
    };
    save_settings(root, &defaults)?;
    Ok(defaults)
}

fn load_usage_cache(root: &Path) -> BTreeMap<String, ContractorUsageView> {
    let path = root.join("usage-cache.json");
    let Ok(bytes) = fs::read(path) else {
        return BTreeMap::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_usage_cache(
    root: &Path,
    cache: &BTreeMap<String, ContractorUsageView>,
) -> Result<(), String> {
    let path = root.join("usage-cache.json");
    let tmp = root.join("usage-cache.json.tmp");
    let bytes = serde_json::to_vec_pretty(cache).map_err(|e| e.to_string())?;
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn save_settings(root: &Path, settings: &ContractorSettings) -> Result<(), String> {
    let path = root.join("settings.json");
    let tmp = root.join("settings.json.tmp");
    let bytes = serde_json::to_vec_pretty(settings).map_err(|e| e.to_string())?;
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn persist_job_record(root: &Path, rec: &StoredJobRecord) -> Result<(), String> {
    let dir = root.join("records");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let job_id = &rec.detail.summary.job_id;
    let path = dir.join(format!("{job_id}.json"));
    let tmp = dir.join(format!("{job_id}.json.tmp"));
    let bytes = serde_json::to_vec_pretty(rec).map_err(|e| e.to_string())?;
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

fn load_stored_jobs(root: &Path) -> BTreeMap<String, StoredJobRecord> {
    let mut map = BTreeMap::new();
    let dir = root.join("records");
    let Ok(entries) = fs::read_dir(dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(bytes) = fs::read(&p) {
            if let Ok(mut rec) = serde_json::from_slice::<StoredJobRecord>(&bytes) {
                for f in &mut rec.detail.staged_files {
                    let (ok, reason) = classify_vault_deliverable_eligibility(&f.name);
                    f.vault_importable = ok;
                    f.vault_skip_reason = reason;
                }
                map.insert(rec.detail.summary.job_id.clone(), rec);
            }
        }
    }
    map
}

fn sweep_orphans_on_boot(root: &Path, jobs: &mut BTreeMap<String, StoredJobRecord>) {
    for (job_id, rec) in jobs.iter_mut() {
        if matches!(
            rec.detail.summary.state,
            ContractorJobState::Running | ContractorJobState::PendingApproval
        ) {
            if let Some(mark_id) = &rec.mark_id {
                let mark = SandboxMark::from_id(mark_id);
                let _ = kill_marked_tree(&mark, Duration::from_millis(100));
            }
            let _ = fs::remove_dir_all(root.join("jobs").join(job_id).join("home"));
            rec.detail.summary.state = ContractorJobState::Interrupted;
            rec.detail.summary.finished_at_ms = Some(now_ms());
            rec.detail.summary.error = Some("interrupted by prior daemon exit".into());
            push_job_event(&mut rec.detail, "interrupted", "swept on daemon startup");
            let _ = persist_job_record(root, rec);
        }
    }
}

fn push_job_event(detail: &mut ContractorJobDetail, kind: &str, text: &str) {
    let escaped = escape_untrusted_display_text(text);
    // Coalesce consecutive streaming `message` token chunks so the event log renders coherent
    // message blocks instead of splitting mid-word / mid-path across hundreds of tiny rows.
    if kind == "message" {
        if let Some(last) = detail.events.last_mut() {
            if last.kind == "message" && last.text.len() + escaped.len() <= 16 * 1024 {
                last.text.push_str(&escaped);
                last.timestamp_ms = now_ms();
                return;
            }
        }
    }
    let seq = detail.events.len() as u64 + 1;
    detail.events.push(JobEventView {
        seq,
        timestamp_ms: now_ms(),
        kind: kind.to_owned(),
        text: escaped,
    });
}

fn validate_remote_local_input_hints(
    paths: &[PathBuf],
    leak: &dyn LeakDetector,
) -> Result<Vec<InputFilePreview>, String> {
    if paths.len() > 256 {
        return Err("input_limit_exceeded: too many remote_local input paths".into());
    }
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let s = p.to_str().ok_or_else(|| {
            "invalid_remote_input: remote_local input path must be valid UTF-8".to_owned()
        })?;
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(|c| c.is_control()) {
            return Err("invalid_remote_input: empty or control-bearing path".into());
        }
        if matches!(
            leak.scan(trimmed, ScanContext::HttpOutbound),
            ScanResult::Blocked { .. } | ScanResult::Redacted { .. }
        ) {
            return Err("egress_leak_blocked: remote_local input path contains secret".into());
        }
        out.push(InputFilePreview {
            path: trimmed.to_owned(),
            size_bytes: 0,
            scanned_as_text: false,
        });
    }
    Ok(out)
}

fn normalize_sha256_hex(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.len() != 64 || !norm.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!(
            "cas_integrity_mismatch: invalid SHA-256 digest {raw:?}"
        ));
    }
    Ok(norm)
}

fn validate_worker_job_id(job_id: &str) -> Result<(), String> {
    if job_id.len() < 4
        || job_id.len() > 64
        || !job_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!("invalid_job_id: {job_id:?}"));
    }
    Ok(())
}

fn create_nofollow_0600(path: &Path) -> Result<fs::File, String> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
        .map_err(|e| format!("create {}: {e}", path.display()))
}

fn write_atomic_cas_blob(tmp_path: &Path, final_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = create_nofollow_0600(tmp_path)?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.flush()) {
        let _ = fs::remove_file(tmp_path);
        return Err(format!("write CAS blob {}: {e}", tmp_path.display()));
    }
    drop(f);
    fs::rename(tmp_path, final_path).map_err(|e| {
        let _ = fs::remove_file(tmp_path);
        format!("commit CAS blob {}: {e}", final_path.display())
    })
}

fn validate_cas_inputs_present_and_clean(
    contractor_root: &Path,
    cas_inputs: &[CasInputEntry],
    leak: &dyn LeakDetector,
) -> Result<(), String> {
    if cas_inputs.len() > 256 {
        return Err("input_limit_exceeded: CAS input manifest exceeds 256 files".into());
    }
    let cas_dir = contractor_root.join("cas");
    for entry in cas_inputs {
        validate_deliverable_filename(&entry.rel_path)?;
        let sha = normalize_sha256_hex(&entry.sha256)?;
        let blob_path = cas_dir.join(&sha);
        let meta = fs::symlink_metadata(&blob_path)
            .map_err(|_| format!("cas_blob_missing: blob {sha} is not present in worker CAS"))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "cas_blob_missing: blob {sha} is not a regular file"
            ));
        }
        if meta.len() != entry.size_bytes {
            return Err(format!(
                "cas_integrity_mismatch: blob {sha} size {} != expected {}",
                meta.len(),
                entry.size_bytes
            ));
        }
        if entry.size_bytes <= 512 * 1024 {
            if let Ok(bytes) = fs::read(&blob_path) {
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    if matches!(
                        leak.scan(text, ScanContext::HttpOutbound),
                        ScanResult::Blocked { .. } | ScanResult::Redacted { .. }
                    ) {
                        return Err(format!(
                            "egress_leak_blocked: CAS input {:?} contains secret material",
                            entry.rel_path
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn materialize_cas_inputs_into_workspace(
    contractor_root: &Path,
    cas_inputs: &[CasInputEntry],
    workspace: &Path,
) -> Result<(), String> {
    let cas_dir = contractor_root.join("cas");
    let inputs_root = workspace.join("inputs");
    fs::create_dir_all(&inputs_root).map_err(|e| e.to_string())?;
    for entry in cas_inputs {
        validate_deliverable_filename(&entry.rel_path)?;
        let sha = normalize_sha256_hex(&entry.sha256)?;
        let blob_path = cas_dir.join(&sha);
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut src = opts.open(&blob_path).map_err(|_| {
            format!("cas_blob_missing: blob {sha} missing during workspace staging")
        })?;
        let dst_path = inputs_root.join(&entry.rel_path);
        if let Some(parent) = dst_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut dst_opts = fs::OpenOptions::new();
        dst_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            dst_opts.mode(0o644);
            dst_opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut dst = dst_opts
            .open(&dst_path)
            .map_err(|e| format!("create workspace input {}: {e}", dst_path.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut copied = 0u64;
        loop {
            let n = src.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            copied += n as u64;
            hasher.update(&buf[..n]);
            dst.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        dst.flush().map_err(|e| e.to_string())?;
        let actual_sha = hex::encode(hasher.finalize());
        if copied != entry.size_bytes || !constant_time_eq(actual_sha.as_bytes(), sha.as_bytes()) {
            let _ = fs::remove_file(&dst_path);
            return Err(format!(
                "cas_integrity_mismatch: CAS blob {sha} failed SHA-256 verification during staging"
            ));
        }
    }
    Ok(())
}

fn staging_dir_dev_ino(dir: &Path) -> Result<(u64, u64), String> {
    let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!("{} is not a real directory", dir.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        Ok((0, 0))
    }
}

fn parse_loopback_oauth_callback_url(raw: &str) -> Result<(u16, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 4096
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid_oauth_callback: malformed callback URL".into());
    }
    let rest = trimmed
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| trimmed.strip_prefix("http://localhost:"))
        .ok_or_else(|| {
            "invalid_oauth_callback: callback URL must target http://127.0.0.1:<port> or http://localhost:<port>"
                .to_owned()
        })?;
    let (port_str, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => match rest.find('?') {
            Some(q_idx) => (&rest[..q_idx], &rest[q_idx..]),
            None => (rest, "/"),
        },
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| "invalid_oauth_callback: invalid loopback port".to_owned())?;
    if port < 1024 {
        return Err(
            "invalid_oauth_callback: privileged loopback ports (< 1024) are forbidden".into(),
        );
    }
    let normalized_path = if path_part.starts_with('/') {
        path_part.to_owned()
    } else {
        format!("/{path_part}")
    };
    Ok((port, normalized_path))
}

fn parse_http_response_status(bytes: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(bytes).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn allocate_ephemeral_port_pair() -> Option<std::ops::RangeInclusive<u16>> {
    use std::sync::atomic::{AtomicU16, Ordering};
    // Allocate outside macOS's ephemeral `49152..=65535` range (`MODULE-028 §2.7`) so the job's
    // own local dev-server port pair never collides with kernel-assigned ephemeral listeners
    // (such as Client API or `run_start_probe`).
    static CURSOR: AtomicU16 = AtomicU16::new(33_100);
    for _ in 0..200 {
        let base = CURSOR.fetch_add(2, Ordering::Relaxed);
        let p = 33_100 + ((base.wrapping_sub(33_100)) % 11_000);
        if TcpListener::bind(("127.0.0.1", p)).is_ok()
            && TcpListener::bind(("127.0.0.1", p + 1)).is_ok()
        {
            return Some(p..=(p + 1));
        }
    }
    None
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn today_utc_key() -> String {
    Utc::now().format("%Y-%m-%d").to_string()
}

pub fn check_volume_free_space(path: &Path, floor_bytes: u64) -> Result<u64, String> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
        if rc != 0 {
            return Err(format!(
                "free_space_stat_failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let avail = (st.f_bavail as u64).saturating_mul(st.f_frsize as u64);
        if avail < floor_bytes {
            return Err(format!(
                "free_space_below_floor: available {avail} bytes < required {floor_bytes} bytes"
            ));
        }
        Ok(avail)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, floor_bytes);
        Ok(u64::MAX)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn vendor_brand_display_name(vendor: ContractorVendor) -> &'static str {
    match vendor {
        ContractorVendor::Claude => "Claude Code",
        ContractorVendor::Codex => "Codex",
        ContractorVendor::Grok => "Grok",
        ContractorVendor::Antigravity => "Gemini (Antigravity)",
        ContractorVendor::Kimi => "Kimi Code",
        ContractorVendor::Minimax => "MiniMax Code",
        ContractorVendor::Deepseek => "DeepSeek",
        ContractorVendor::Qwen => "Qwen Code",
        ContractorVendor::Zcode => "GLM (ZCode)",
        ContractorVendor::CustomAcp => "Custom ACP",
    }
}

fn build_portable_node_npm_install_script(
    pkg_spec: &str,
    bin_name: &str,
    brand_label: &str,
) -> String {
    [
        "set -eo pipefail",
        "ALONG_NODE_TMP=\"\"",
        "trap '[ -n \"$ALONG_NODE_TMP\" ] && /bin/rm -rf \"$ALONG_NODE_TMP\"' EXIT",
        "/bin/mkdir -p \"$HOME/.local/bin\" \"$HOME/.local/share/along-npm\"",
        "",
        "ensure_along_portable_node() {",
        "  local node_root=\"$HOME/.local/share/along-node\"",
        "  if [ -x \"$node_root/bin/node\" ] && [ -x \"$node_root/bin/npm\" ]; then",
        "    export PATH=\"$node_root/bin:$PATH\"",
        "    return 0",
        "  fi",
        "  local os_name arch plat_suffix dist_base shasums_txt line expected_sha tarball_name actual_sha stage_dir extracted",
        "  os_name=\"$(uname -s)\"",
        "  arch=\"$(uname -m)\"",
        "  if [ \"$os_name\" = \"Darwin\" ] && [ \"$arch\" = \"x86_64\" ] && [ \"$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || echo 0)\" = \"1\" ]; then",
        "    arch=\"arm64\"",
        "  fi",
        "  case \"${os_name}:${arch}\" in",
        "    Darwin:arm64|Darwin:aarch64) plat_suffix=\"darwin-arm64\" ;;",
        "    Darwin:x86_64)               plat_suffix=\"darwin-x64\" ;;",
        "    Linux:aarch64|Linux:arm64)   plat_suffix=\"linux-arm64\" ;;",
        "    Linux:x86_64)                plat_suffix=\"linux-x64\" ;;",
        "    *) echo \"Unsupported OS/CPU architecture: ${os_name}/${arch}\" >&2; return 1 ;;",
        "  esac",
        "  dist_base=\"${ALONG_NODEJS_DIST_BASE_URL:-https://nodejs.org/dist/latest-v22.x}\"",
        "  echo \"Node.js not found — bootstrapping isolated portable Node.js 22 LTS ($plat_suffix)…\"",
        "  shasums_txt=\"$(/usr/bin/curl -fsSL \"${dist_base}/SHASUMS256.txt\")\"",
        "  line=\"$(printf '%s\\n' \"$shasums_txt\" | /usr/bin/grep -E \"node-v22\\.[0-9.]+-${plat_suffix}\\.tar\\.gz$\" | /usr/bin/head -n 1)\"",
        "  expected_sha=\"$(printf '%s' \"$line\" | /usr/bin/awk '{print $1}')\"",
        "  tarball_name=\"$(printf '%s' \"$line\" | /usr/bin/awk '{print $2}')\"",
        "  if [ -z \"$expected_sha\" ] || [ -z \"$tarball_name\" ]; then",
        "    echo \"Failed to resolve Node.js 22 LTS tarball for $plat_suffix\" >&2",
        "    return 1",
        "  fi",
        "  ALONG_NODE_TMP=\"$(/usr/bin/mktemp -d \"${TMPDIR:-/tmp}/along-node-install.XXXXXX\")\"",
        "  echo \"Downloading $tarball_name…\"",
        "  /usr/bin/curl -fL --progress-bar -o \"$ALONG_NODE_TMP/node.tar.gz\" \"${dist_base}/${tarball_name}\"",
        "  echo \"Verifying SHA-256 checksum…\"",
        "  actual_sha=\"$(/usr/bin/openssl dgst -sha256 -r \"$ALONG_NODE_TMP/node.tar.gz\" | /usr/bin/awk '{print $1}')\"",
        "  if [ \"$actual_sha\" != \"$expected_sha\" ]; then",
        "    echo \"SHA-256 mismatch for $tarball_name (expected $expected_sha, got $actual_sha)\" >&2",
        "    return 1",
        "  fi",
        "  stage_dir=\"$HOME/.local/share/.along-node-stage-$$\"",
        "  /bin/rm -rf \"$stage_dir\"",
        "  /bin/mkdir -p \"$stage_dir\"",
        "  /usr/bin/tar -xzf \"$ALONG_NODE_TMP/node.tar.gz\" -C \"$stage_dir\"",
        "  extracted=\"$(/usr/bin/find \"$stage_dir\" -mindepth 1 -maxdepth 1 -type d | /usr/bin/head -n 1)\"",
        "  if [ -z \"$extracted\" ] || [ ! -x \"$extracted/bin/node\" ]; then",
        "    /bin/rm -rf \"$stage_dir\"",
        "    echo \"Unexpected Node.js archive layout\" >&2",
        "    return 1",
        "  fi",
        "  /usr/bin/xattr -dr com.apple.quarantine \"$extracted\" 2>/dev/null || true",
        "  /bin/rm -rf \"$node_root\"",
        "  /bin/mv \"$extracted\" \"$node_root\"",
        "  /bin/rm -rf \"$stage_dir\"",
        "  export PATH=\"$node_root/bin:$PATH\"",
        "}",
        "",
        "link_installed_bin() {",
        "  local candidate=\"$1\"",
        "  if [ -x \"$candidate\" ]; then",
        "    /bin/ln -sf \"$candidate\" \"$HOME/.local/bin/.along-bin.tmp.$$\"",
        &format!("    /bin/mv -f \"$HOME/.local/bin/.along-bin.tmp.$$\" \"$HOME/.local/bin/{bin_name}\""),
        "  fi",
        "}",
        "",
        "if command -v npm >/dev/null 2>&1; then",
        "  npm_prefix=\"$(npm prefix -g 2>/dev/null || true)\"",
        "  if [ -z \"$npm_prefix\" ] || { [ ! -w \"$npm_prefix\" ] && [ ! -w \"$npm_prefix/lib\" ]; }; then",
        "    export NPM_CONFIG_PREFIX=\"$HOME/.local/share/along-npm\"",
        "    echo \"Using user-writable npm prefix: $NPM_CONFIG_PREFIX\"",
        "  fi",
        &format!("  echo 'Installing {brand_label} ({pkg_spec}) via npm…'"),
        &format!("  npm install -g {pkg_spec}"),
        &format!("  link_installed_bin \"${{NPM_CONFIG_PREFIX:-$npm_prefix}}/bin/{bin_name}\""),
        "elif command -v bun >/dev/null 2>&1; then",
        &format!("  echo 'Installing {brand_label} ({pkg_spec}) via bun…'"),
        &format!("  bun install -g {pkg_spec}"),
        &format!("  link_installed_bin \"$HOME/.bun/bin/{bin_name}\""),
        "else",
        "  ensure_along_portable_node",
        "  export NPM_CONFIG_PREFIX=\"$HOME/.local/share/along-npm\"",
        &format!("  echo 'Installing {brand_label} ({pkg_spec}) into isolated prefix…'"),
        &format!("  \"$HOME/.local/share/along-node/bin/npm\" install -g --prefix \"$HOME/.local/share/along-npm\" {pkg_spec}"),
        &format!("  link_installed_bin \"$HOME/.local/share/along-npm/bin/{bin_name}\""),
        "fi",
    ]
    .join("\n")
}

/// Official vetted macOS CLI installer script for `vendor`.
///
/// For `ContractorVendor::Codex`, installs via `npm` or `bun` when present and writable, and
/// automatically falls back (or installs directly when Node.js/Bun are absent on the Mac) to
/// OpenAI's official standalone native macOS `@openai/codex` tarball verified against `dist.shasum`
/// and `dist.integrity` using only Apple base-system Mach-O tools (`curl`, `plutil`, `openssl`,
/// `tar`, `uname`, `xattr`) — zero Node.js, Homebrew, or Xcode Command Line Tools required.
pub fn build_vetted_vendor_install_script(vendor: ContractorVendor) -> String {
    match vendor {
        ContractorVendor::Claude => [
            "set -eo pipefail",
            "mkdir -p \"$HOME/.local/bin\"",
            "echo 'Downloading official Claude Code installer from claude.ai…'",
            "curl -fsSL https://claude.ai/install.sh | bash",
        ]
        .join("\n"),
        ContractorVendor::Codex => [
            "set -eo pipefail",
            "CODEX_INSTALL_TMP=\"\"",
            "trap '[ -n \"$CODEX_INSTALL_TMP\" ] && /bin/rm -rf \"$CODEX_INSTALL_TMP\"' EXIT",
            "",
            "install_codex_standalone() {",
            "  local os_name arch plat_suffix triple registry gh_base latest_json ver opt_key opt_spec",
            "  local npm_rest aliased_pkg aliased_ver pkg_meta_url pkg_json tarball_url",
            "  local expected_shasum actual_shasum expected_integrity actual_b64",
            "  local install_base stage_dir dest_dir bin_target",
            "",
            "  os_name=\"$(uname -s)\"",
            "  arch=\"$(uname -m)\"",
            "  if [ \"$os_name\" = \"Darwin\" ] && [ \"$arch\" = \"x86_64\" ] && [ \"$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || echo 0)\" = \"1\" ]; then",
            "    arch=\"arm64\"",
            "  fi",
            "  case \"${os_name}:${arch}\" in",
            "    Darwin:arm64|Darwin:aarch64)",
            "      plat_suffix=\"darwin-arm64\"",
            "      triple=\"aarch64-apple-darwin\"",
            "      ;;",
            "    Darwin:x86_64)",
            "      plat_suffix=\"darwin-x64\"",
            "      triple=\"x86_64-apple-darwin\"",
            "      ;;",
            "    Linux:aarch64|Linux:arm64)",
            "      plat_suffix=\"linux-arm64\"",
            "      triple=\"aarch64-unknown-linux-musl\"",
            "      ;;",
            "    Linux:x86_64)",
            "      plat_suffix=\"linux-x64\"",
            "      triple=\"x86_64-unknown-linux-musl\"",
            "      ;;",
            "    *)",
            "      echo \"Unsupported OS/CPU architecture: ${os_name}/${arch}\" >&2",
            "      return 1",
            "      ;;",
            "  esac",
            "",
            "  registry=\"${CODEX_NPM_REGISTRY_URL:-https://registry.npmjs.org}\"",
            "  gh_base=\"${CODEX_GITHUB_RELEASE_BASE_URL:-https://github.com/openai/codex/releases/latest/download}\"",
            "  install_base=\"$HOME/.local/share/codex\"",
            "  /bin/mkdir -p \"$install_base/versions\" \"$HOME/.local/bin\"",
            "  CODEX_INSTALL_TMP=\"$(/usr/bin/mktemp -d \"${TMPDIR:-/tmp}/along-codex-install.XXXXXX\")\"",
            "",
            "  echo \"Fetching standalone native OpenAI Codex CLI ($triple, no Node.js required)…\"",
            "  if latest_json=\"$(/usr/bin/curl -fsSL \"${registry}/@openai/codex/latest\" 2>/dev/null)\" && [ -n \"$latest_json\" ]; then",
            "    ver=\"$(printf '%s' \"$latest_json\" | /usr/bin/plutil -extract version raw -o - - 2>/dev/null || true)\"",
            "    opt_key=\"optionalDependencies.@openai/codex-${plat_suffix}\"",
            "    opt_spec=\"$(printf '%s' \"$latest_json\" | /usr/bin/plutil -extract \"$opt_key\" raw -o - - 2>/dev/null || true)\"",
            "    if [[ \"$opt_spec\" == npm:*@* ]]; then",
            "      npm_rest=\"${opt_spec#npm:}\"",
            "      aliased_pkg=\"${npm_rest%@*}\"",
            "      aliased_ver=\"${npm_rest##*@}\"",
            "      pkg_meta_url=\"${registry}/${aliased_pkg}/${aliased_ver}\"",
            "    elif [ -n \"$ver\" ]; then",
            "      pkg_meta_url=\"${registry}/@openai/codex/${ver}-${plat_suffix}\"",
            "    else",
            "      pkg_meta_url=\"\"",
            "    fi",
            "",
            "    if [ -n \"$pkg_meta_url\" ] && pkg_json=\"$(/usr/bin/curl -fsSL \"$pkg_meta_url\" 2>/dev/null)\" && [ -n \"$pkg_json\" ]; then",
            "      tarball_url=\"$(printf '%s' \"$pkg_json\" | /usr/bin/plutil -extract dist.tarball raw -o - - 2>/dev/null || true)\"",
            "      expected_shasum=\"$(printf '%s' \"$pkg_json\" | /usr/bin/plutil -extract dist.shasum raw -o - - 2>/dev/null || true)\"",
            "      expected_integrity=\"$(printf '%s' \"$pkg_json\" | /usr/bin/plutil -extract dist.integrity raw -o - - 2>/dev/null || true)\"",
            "      if [ -n \"$tarball_url\" ] && [ -n \"$expected_shasum\" ]; then",
            "        echo \"Downloading Codex ${ver:-latest} ($plat_suffix)…\"",
            "        if /usr/bin/curl -fL --progress-bar -o \"$CODEX_INSTALL_TMP/codex.tgz\" \"$tarball_url\"; then",
            "          echo \"Verifying checksum integrity…\"",
            "          actual_shasum=\"$(/usr/bin/openssl dgst -sha1 -r \"$CODEX_INSTALL_TMP/codex.tgz\" | /usr/bin/awk '{print $1}')\"",
            "          if [ \"$actual_shasum\" != \"$expected_shasum\" ]; then",
            "            echo \"Checksum verification failed for Codex package (expected $expected_shasum, got $actual_shasum)\" >&2",
            "            return 1",
            "          fi",
            "          if [[ \"$expected_integrity\" == sha512-* ]]; then",
            "            actual_b64=\"$(/usr/bin/openssl dgst -sha512 -binary \"$CODEX_INSTALL_TMP/codex.tgz\" | /usr/bin/base64 | /usr/bin/tr -d '\\r\\n')\"",
            "            if [ \"sha512-${actual_b64}\" != \"$expected_integrity\" ]; then",
            "              echo \"SHA-512 integrity verification failed for Codex package\" >&2",
            "              return 1",
            "            fi",
            "          fi",
            "          echo \"Extracting Codex native bundle…\"",
            "          stage_dir=\"$install_base/.stage-$$\"",
            "          dest_dir=\"$install_base/versions/${ver:-latest}\"",
            "          /bin/rm -rf \"$stage_dir\"",
            "          /bin/mkdir -p \"$stage_dir\"",
            "          /usr/bin/tar -xzf \"$CODEX_INSTALL_TMP/codex.tgz\" -C \"$stage_dir\"",
            "          bin_target=\"$stage_dir/package/vendor/$triple/bin/codex\"",
            "          if [ ! -f \"$bin_target\" ]; then",
            "            /bin/rm -rf \"$stage_dir\"",
            "            echo \"Unexpected Codex archive layout (missing vendor/$triple/bin/codex)\" >&2",
            "            return 1",
            "          fi",
            "          /usr/bin/xattr -dr com.apple.quarantine \"$stage_dir\" 2>/dev/null || true",
            "          /usr/bin/find \"$stage_dir/package/vendor/$triple/bin\" -maxdepth 1 -type f -exec /bin/chmod 755 {} +",
            "          if [ -d \"$stage_dir/package/vendor/$triple/codex-path\" ]; then",
            "            /usr/bin/find \"$stage_dir/package/vendor/$triple/codex-path\" -maxdepth 1 -type f -exec /bin/chmod 755 {} +",
            "          fi",
            "          /bin/rm -rf \"$dest_dir\"",
            "          /bin/mv \"$stage_dir\" \"$dest_dir\"",
            "          bin_target=\"$dest_dir/package/vendor/$triple/bin/codex\"",
            "          /bin/ln -sf \"$bin_target\" \"$HOME/.local/bin/.codex.tmp.$$\"",
            "          /bin/mv -f \"$HOME/.local/bin/.codex.tmp.$$\" \"$HOME/.local/bin/codex\"",
            "          echo \"Installed Codex CLI to $HOME/.local/bin/codex\"",
            "          return 0",
            "        fi",
            "      fi",
            "    fi",
            "  fi",
            "",
            "  if [ \"${CODEX_DISABLE_GITHUB_FALLBACK:-0}\" = \"1\" ]; then",
            "    echo \"Failed to download Codex standalone package from registry\" >&2",
            "    return 1",
            "  fi",
            "",
            "  echo \"Downloading standalone Codex binary from GitHub Releases ($triple)…\"",
            "  /usr/bin/curl -fL --progress-bar -o \"$CODEX_INSTALL_TMP/codex-gh.tar.gz\" \"${gh_base}/codex-${triple}.tar.gz\"",
            "  echo \"Extracting Codex binary…\"",
            "  stage_dir=\"$install_base/.stage-gh-$$\"",
            "  dest_dir=\"$install_base/versions/github-latest\"",
            "  /bin/rm -rf \"$stage_dir\"",
            "  /bin/mkdir -p \"$stage_dir/bin\"",
            "  /usr/bin/tar -xzf \"$CODEX_INSTALL_TMP/codex-gh.tar.gz\" -C \"$CODEX_INSTALL_TMP\"",
            "  if [ -f \"$CODEX_INSTALL_TMP/codex-${triple}\" ]; then",
            "    /bin/mv \"$CODEX_INSTALL_TMP/codex-${triple}\" \"$stage_dir/bin/codex\"",
            "  elif [ -f \"$CODEX_INSTALL_TMP/codex\" ]; then",
            "    /bin/mv \"$CODEX_INSTALL_TMP/codex\" \"$stage_dir/bin/codex\"",
            "  else",
            "    /bin/rm -rf \"$stage_dir\"",
            "    echo \"Unexpected GitHub Codex archive layout\" >&2",
            "    return 1",
            "  fi",
            "  /usr/bin/xattr -dr com.apple.quarantine \"$stage_dir\" 2>/dev/null || true",
            "  /bin/chmod 755 \"$stage_dir/bin/codex\"",
            "  /bin/rm -rf \"$dest_dir\"",
            "  /bin/mv \"$stage_dir\" \"$dest_dir\"",
            "  /bin/ln -sf \"$dest_dir/bin/codex\" \"$HOME/.local/bin/.codex.tmp.$$\"",
            "  /bin/mv -f \"$HOME/.local/bin/.codex.tmp.$$\" \"$HOME/.local/bin/codex\"",
            "  echo \"Installed Codex CLI to $HOME/.local/bin/codex\"",
            "}",
            "",
            "if command -v npm >/dev/null 2>&1; then",
            "  npm_prefix=\"$(npm prefix -g 2>/dev/null || true)\"",
            "  if [ -n \"$npm_prefix\" ] && [ ! -w \"$npm_prefix\" ] && [ ! -w \"$npm_prefix/lib\" ]; then",
            "    /bin/mkdir -p \"$HOME/.npm-global\"",
            "    export NPM_CONFIG_PREFIX=\"$HOME/.npm-global\"",
            "    echo \"Using user-writable npm prefix: $NPM_CONFIG_PREFIX\"",
            "  fi",
            "  echo 'Installing @openai/codex via npm…'",
            "  if ! npm install -g @openai/codex; then",
            "    echo 'npm install failed; falling back to standalone native Codex bundle…'",
            "    install_codex_standalone",
            "  fi",
            "elif command -v bun >/dev/null 2>&1; then",
            "  echo 'Installing @openai/codex via bun…'",
            "  if ! bun install -g @openai/codex; then",
            "    echo 'bun install failed; falling back to standalone native Codex bundle…'",
            "    install_codex_standalone",
            "  fi",
            "else",
            "  install_codex_standalone",
            "fi",
        ]
        .join("\n"),
        ContractorVendor::Grok => [
            "set -eo pipefail",
            "mkdir -p \"$HOME/.local/bin\"",
            "echo 'Downloading official Grok CLI installer from x.ai…'",
            "curl -fsSL https://x.ai/cli/install.sh | bash",
        ]
        .join("\n"),
        ContractorVendor::Antigravity => [
            "set -eo pipefail",
            "mkdir -p \"$HOME/.local/bin\"",
            "echo 'Downloading official Antigravity CLI (agy) installer from antigravity.google…'",
            "curl -fsSL https://antigravity.google/install.sh | sh",
        ]
        .join("\n"),
        ContractorVendor::Kimi => [
            "set -eo pipefail",
            "mkdir -p \"$HOME/.local/bin\"",
            "echo 'Downloading official standalone Kimi Code CLI installer…'",
            "if ! curl -fsSL https://code.kimi.com/kimi-code/install.sh | KIMI_NO_MODIFY_PATH=1 bash; then",
            "  echo 'Retrying Kimi Code CLI installer via Global mirror (code.kimi.ai)…'",
            "  curl -fsSL https://code.kimi.ai/kimi-code/install.sh | KIMI_NO_MODIFY_PATH=1 bash",
            "fi",
            "if [ -x \"$HOME/.kimi-code/bin/kimi\" ] && [ ! -e \"$HOME/.local/bin/kimi\" ]; then",
            "  ln -sf \"$HOME/.kimi-code/bin/kimi\" \"$HOME/.local/bin/kimi\"",
            "fi",
        ]
        .join("\n"),
        ContractorVendor::Minimax => [
            "set -eo pipefail",
            "mkdir -p \"$HOME/.local/bin\"",
            "echo 'Downloading official self-contained MiniMax Code CLI installer…'",
            "curl -fsSL https://filecdn.minimax.chat/public/install.sh | MCODE_NO_MODIFY_PATH=1 bash",
            "if [ -x \"$HOME/.minimax-code/bin/mcode\" ] && [ ! -e \"$HOME/.local/bin/mcode\" ]; then",
            "  ln -sf \"$HOME/.minimax-code/bin/mcode\" \"$HOME/.local/bin/mcode\"",
            "fi",
        ]
        .join("\n"),
        ContractorVendor::Deepseek => {
            build_portable_node_npm_install_script("@deepseek-ai/dsh", "dsh", "DeepSeek CLI")
        }
        ContractorVendor::Qwen => {
            build_portable_node_npm_install_script("@qwen-code/qwen-code", "qwen", "Qwen Code CLI")
        }
        ContractorVendor::Zcode => {
            build_portable_node_npm_install_script("zcode-app-cli", "zcode", "GLM (ZCode) CLI")
        }
        ContractorVendor::CustomAcp => "echo 'Unsupported custom ACP installer' >&2; exit 1".into(),
    }
}

fn strip_ansi_and_sanitize_install_line(raw: &str) -> String {
    let mut stripped = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else {
            stripped.push(ch);
        }
    }
    escape_untrusted_display_text(stripped.trim())
}

fn extract_percent_hint(line: &str) -> Option<u8> {
    let bytes = line.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'%' && idx > 0 {
            let mut start = idx;
            let mut saw_digit = false;
            while start > 0 {
                let prev = bytes[start - 1];
                if prev.is_ascii_digit() {
                    saw_digit = true;
                    start -= 1;
                } else if prev == b'.' && !saw_digit {
                    break;
                } else if prev == b'.' {
                    start -= 1;
                } else {
                    break;
                }
            }
            if saw_digit {
                if let Ok(val) = line[start..idx].parse::<f64>() {
                    if (0.0..=100.0).contains(&val) {
                        return Some(val.round() as u8);
                    }
                }
            }
        }
    }
    None
}

fn infer_install_phase_label(vendor: ContractorVendor, line: &str) -> Option<String> {
    let brand = vendor_brand_display_name(vendor);
    let lower = line.to_ascii_lowercase();
    if lower.contains("verifying")
        || lower.contains("checksum")
        || lower.contains("sha256")
        || lower.contains("shasum")
        || lower.contains("integrity")
    {
        Some(format!("Verifying {brand} package…"))
    } else if lower.contains("extract")
        || lower.contains("unpack")
        || lower.contains("added ")
        || lower.contains("linking")
        || lower.contains("installing")
    {
        Some(format!("Installing {brand} CLI…"))
    } else if lower.contains("download") || lower.contains("fetch") {
        Some(format!("Downloading {brand} CLI…"))
    } else {
        None
    }
}

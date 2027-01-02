//! `cap-contractors` — CONTRACT-253 / CONTRACT-254 / CONTRACT-255 out-of-tree sandboxed external
//! agent contractors (`claude`, `codex`, `grok`, `antigravity`, and custom ACP harnesses).

pub mod callables;
pub mod channels;
pub mod history_sync;
pub mod intake;
pub mod manager;
pub mod model;
pub mod projects;
pub mod proxy;
pub mod recipes;
pub mod usage;

pub use callables::{
    register_contractors_callables, ContractorsCallableDeps, ContractorsFamily,
    DELIVERABLE_BLOCKED_TEXT, VERBS,
};
pub use channels::{drive_channel_turn, drive_channel_turn_with_params, ChannelTurnResult};
pub use history_sync::{
    along_history_title, export_post_exit_session_history,
    export_post_exit_session_history_with_cwd,
};
pub use intake::{
    classify_vault_deliverable_eligibility, copy_inputs_into_workspace,
    import_staged_deliverables_to_vault, import_staged_deliverables_with_options,
    infer_deliverable_content_type, read_staged_deliverable_slice, stage_outbox_deliverables,
    stage_project_task_deliverables, validate_and_scan_inputs, validate_deliverable_filename,
};
pub use manager::{
    build_vetted_vendor_install_script, check_volume_free_space, CommissionRequest,
    ContractorsManager, ContractorsManagerConfig, RemoteApprovedCommission, RemoteCompletedJob,
    RemoteContractorDispatcher, RemoteContractorEventSink,
};
pub use model::{
    canonical_prompt_recipe_label, clamp_reasoning_effort_to_allowed,
    context_holds_contractor_output, escape_untrusted_display_text, wrap_contractor_deliverable,
    ApprovalDecisionView, ApprovalKind, CasInputEntry, CasManifestCheckView, ChannelKind,
    ContractorComputeNodeView, ContractorInputMode, ContractorJobDetail, ContractorJobDiffView,
    ContractorJobState, ContractorJobSummary, ContractorModelOption, ContractorNetworkMode,
    ContractorProjectCreateRequest, ContractorProjectTaskState, ContractorProjectTaskView,
    ContractorProjectView, ContractorRecipe, ContractorRecipeView, ContractorRegionOption,
    ContractorRunParams, ContractorSettings, ContractorSettingsPatch, ContractorSettingsView,
    ContractorUsageView, ContractorVendor, DeliverableConflictPolicy, DeliverableImportOptions,
    DeliverableImportReceipt, InputFilePreview, JobEventView, OAuthCallbackRelayView,
    PendingCommissionView, PersistedContractorRecord, ProjectChangedFileView,
    ProjectFileChangeKind, ProjectTaskDiscardReceipt, ProjectTaskMergeReceipt,
    SkippedDeliverableFile, StagedDeliverableFile, StagedDeliverableSliceView,
    SyncedSessionHistoryView, VendorInstallState, VendorInstallStatusView,
    VendorParameterCatalogView, VendorPlanOverride, VendorSignInOptions, VendorSignInSessionView,
    VendorSignInStatusView, WorkerApprovedJobRequest, CONTRACTORS_CAPABILITY, CONTRACTORS_NS,
    CONTRACTOR_OUTPUT_BEGIN, CONTRACTOR_OUTPUT_END,
};
pub use proxy::{
    collect_local_interface_ips, host_matches_allowlist, is_forbidden_local_or_special_ip,
    normalize_host, start_forward_proxy, ProxyPolicy, RunningForwardProxy,
};
pub use recipes::{
    build_contractor_env, build_job_args_with_params, builtin_recipes, check_vendor_sign_in_status,
    clear_vendor_sign_in, collect_binary_read_roots, configure_vendor_credential_key,
    detect_active_vendor_region, extract_verified_https_url, has_fresh_probed_capabilities_cache,
    prepare_job_home_and_symlinks, probe_live_vendor_parameter_catalog_blocking,
    recipe_status_note, resolve_recipe_binary, start_sandboxed_vendor_sign_in,
    vendor_available_regions, vendor_parameter_catalog, vendor_parameter_catalog_for_recipe,
    vendor_sign_in_dir,
};

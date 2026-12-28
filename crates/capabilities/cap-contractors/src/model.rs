//! CONTRACT-253 / CONTRACT-254 / CONTRACT-255 — Data models, untrusted-output delimiters, and
//! hostile-byte plain-text escaping (`D3`, `D8`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const CONTRACTORS_CAPABILITY: &str = "contractors";
pub const CONTRACTORS_NS: &str = "contractors";

pub const CONTRACTOR_OUTPUT_BEGIN: &str = "<contractor_output";
pub const CONTRACTOR_OUTPUT_END: &str = "</contractor_output>";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractorVendor {
    Claude,
    Codex,
    Grok,
    Antigravity,
    Kimi,
    Minimax,
    Deepseek,
    Qwen,
    Zcode,
    CustomAcp,
}

impl ContractorVendor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Grok => "grok",
            Self::Antigravity => "antigravity",
            Self::Kimi => "kimi",
            Self::Minimax => "minimax",
            Self::Deepseek => "deepseek",
            Self::Qwen => "qwen",
            Self::Zcode => "zcode",
            Self::CustomAcp => "custom-acp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(Self::Claude),
            "codex" | "openai-codex" | "chatgpt" | "codex-chatgpt" => Some(Self::Codex),
            "grok" => Some(Self::Grok),
            "antigravity" | "agy" | "gemini" | "gemini-antigravity" => Some(Self::Antigravity),
            "kimi" | "kimi-code" | "moonshot" => Some(Self::Kimi),
            "minimax" | "minimax-code" | "mcode" => Some(Self::Minimax),
            "deepseek" | "dsh" | "deepseek-harness" => Some(Self::Deepseek),
            "qwen" | "qwen-code" | "tongyi" => Some(Self::Qwen),
            "zcode" | "glm" | "zhipu" | "zai" | "glm-zcode" => Some(Self::Zcode),
            "custom-acp" => Some(Self::CustomAcp),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChannelKind {
    AcpStdio,
    CodexAppServer,
    ClaudeStreamJson,
    HeadlessOneShot,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractorNetworkMode {
    Direct,
    #[default]
    Proxied,
    Pinned,
}

impl ContractorNetworkMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxied => "proxied",
            Self::Pinned => "pinned",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "direct" => Some(Self::Direct),
            "proxied" => Some(Self::Proxied),
            "pinned" => Some(Self::Pinned),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorRecipe {
    pub id: String,
    pub display_name: String,
    pub vendor: ContractorVendor,
    pub channel: ChannelKind,
    /// Candidate binary paths or basename resolved across standard toolchain dirs.
    pub binary_candidates: Vec<String>,
    /// Fixed launch arguments for a job run.
    pub job_args: Vec<String>,
    /// Fixed launch arguments for an interactive browser sign-in inside `VendorSignIn` wall.
    pub sign_in_args: Vec<String>,
    /// Relative paths inside `<contractor_root>/sign-ins/<vendor>/` containing credential data
    /// to symlink read-only into each job home.
    pub sign_in_files: Vec<String>,
    /// Allowed HTTPS hostnames for the vendor's browser OAuth/login URL (`D6`).
    pub sign_in_hosts: Vec<String>,
    /// Default outbound hostnames permitted under `pinned` (`D7`).
    pub allowed_hosts: Vec<String>,
    pub default_network: ContractorNetworkMode,
    /// When true (`O13`, e.g. Antigravity `agy acp`), provisions an isolated per-vendor keychain
    /// file `<sign_in_dir>/Library/Keychains/login.keychain-db` while keeping host/iCloud keychains closed.
    #[serde(default)]
    pub uses_isolated_keychain: bool,
    /// Optional ACP JSON-RPC `authenticate` method ID (e.g. `"oauth-personal"`) when vendor login
    /// runs over the recipe's ACP stdio server instead of a standalone CLI login subcommand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_auth_method: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VendorPlanOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_price_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_or_renews_at: Option<String>,
}

impl VendorPlanOverride {
    pub fn is_empty(&self) -> bool {
        self.plan_tier
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && self.monthly_price_usd.is_none()
            && self
                .expires_or_renews_at
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ContractorUsageView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub five_hour_used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub five_hour_resets_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekly_used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekly_resets_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_group_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_price_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_or_renews_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_note: Option<String>,
}

impl ContractorUsageView {
    pub fn is_empty(&self) -> bool {
        self.five_hour_used_percent.is_none()
            && self.five_hour_resets_at.is_none()
            && self.weekly_used_percent.is_none()
            && self.weekly_resets_at.is_none()
            && self.secondary_group_note.is_none()
            && self.plan_tier.is_none()
            && self.monthly_price_usd.is_none()
            && self.expires_or_renews_at.is_none()
            && self.fetched_at_ms.is_none()
            && self.fetch_note.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorRegionOption {
    pub id: String,
    pub label: String,
    pub endpoint_note: String,
    #[serde(default)]
    pub supports_oauth: bool,
    #[serde(default)]
    pub supports_api_key: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorSignInOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorRecipeView {
    pub id: String,
    pub display_name: String,
    pub vendor: ContractorVendor,
    pub channel: ChannelKind,
    pub resolved_binary: Option<String>,
    pub signed_in: bool,
    pub default_network: ContractorNetworkMode,
    pub allowed_hosts: Vec<String>,
    pub jobs_today: u32,
    pub daily_limit: u32,
    #[serde(default)]
    pub uses_isolated_keychain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ContractorUsageView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_regions: Vec<ContractorRegionOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_region: Option<String>,
}

fn default_sync_session_history() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedSessionHistoryView {
    /// Escaped plain-text vendor session / conversation / thread identifier.
    pub session_id: String,
    /// Human-readable destination label (e.g. `Antigravity.app & agy CLI`, `Claude Code TUI`).
    pub target_label: String,
    /// Ready-to-copy terminal command to review the archived session in its native TUI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_command: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorSettings {
    pub enabled: bool,
    pub consent_accepted: bool,
    pub contractor_root: PathBuf,
    pub approved_toolchain_roots: Vec<PathBuf>,
    pub approved_input_roots: Vec<PathBuf>,
    pub default_network: ContractorNetworkMode,
    pub daily_limit_per_vendor: u32,
    pub job_deadline_secs: u64,
    pub custom_recipes: Vec<ContractorRecipe>,
    #[serde(default)]
    pub vendor_plans: BTreeMap<String, VendorPlanOverride>,
    #[serde(default = "default_sync_session_history")]
    pub sync_session_history: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ContractorSettingsPatch {
    pub enabled: Option<bool>,
    pub consent_accepted: Option<bool>,
    pub contractor_root: Option<PathBuf>,
    pub approved_toolchain_roots: Option<Vec<PathBuf>>,
    pub approved_input_roots: Option<Vec<PathBuf>>,
    pub default_network: Option<ContractorNetworkMode>,
    pub daily_limit_per_vendor: Option<u32>,
    pub job_deadline_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_plans: Option<BTreeMap<String, VendorPlanOverride>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_session_history: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorSettingsView {
    pub enabled: bool,
    pub consent_accepted: bool,
    pub contractor_root: String,
    pub approved_toolchain_roots: Vec<String>,
    pub approved_input_roots: Vec<String>,
    pub default_network: ContractorNetworkMode,
    pub effective_network: ContractorNetworkMode,
    pub relay_detected: bool,
    pub relay_signs: Vec<String>,
    pub daily_limit_per_vendor: u32,
    pub job_deadline_secs: u64,
    #[serde(default)]
    pub vendor_plans: BTreeMap<String, VendorPlanOverride>,
    #[serde(default = "default_sync_session_history")]
    pub sync_session_history: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VendorSignInSessionView {
    pub vendor: String,
    pub signed_in: bool,
    pub auth_url: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_region: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VendorSignInStatusView {
    pub vendor: String,
    pub signed_in: bool,
    pub credential_files_present: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ContractorUsageView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_region: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VendorInstallState {
    #[default]
    Idle,
    Running,
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorInstallStatusView {
    pub vendor: String,
    pub state: VendorInstallState,
    pub progress_percent: u8,
    pub phase_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default)]
    pub log_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractorInputMode {
    #[default]
    Staged,
    RemoteLocal,
}

impl ContractorInputMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "staged" | "push" | "cross-device" => Some(Self::Staged),
            "remote_local" | "remote-local" | "local" | "worker_local" => Some(Self::RemoteLocal),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::RemoteLocal => "remote_local",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasInputEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasManifestCheckView {
    pub missing_sha256: Vec<String>,
    pub present_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthCallbackRelayView {
    pub vendor: String,
    pub status_code: u16,
    pub signed_in: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerApprovedJobRequest {
    pub job_id: String,
    pub commissioning_agent: String,
    pub recipe_id: String,
    pub brief: String,
    pub brief_sha256: String,
    pub network_mode: ContractorNetworkMode,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub input_mode: ContractorInputMode,
    #[serde(default)]
    pub cas_inputs: Vec<CasInputEntry>,
    #[serde(default)]
    pub remote_local_inputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_job_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalKind {
    Commission,
    FollowUp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InputFilePreview {
    pub path: String,
    pub size_bytes: u64,
    pub scanned_as_text: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingCommissionView {
    pub approval_id: String,
    pub job_id: String,
    pub kind: ApprovalKind,
    pub commissioning_agent: String,
    pub recipe_id: String,
    /// Escaped plain-text brief safe to render directly without bidi/control spoofing.
    pub display_brief: String,
    pub brief_sha256: String,
    pub network_mode: ContractorNetworkMode,
    pub allowed_hosts: Vec<String>,
    pub input_files: Vec<InputFilePreview>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_name: Option<String>,
    #[serde(default)]
    pub input_mode: ContractorInputMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default)]
    pub host_dirty_warning: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalDecisionView {
    pub approval_id: String,
    pub job_id: String,
    pub approved: bool,
    pub state: ContractorJobState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractorJobState {
    PendingApproval,
    Running,
    Finished,
    Failed,
    Cancelled,
    Interrupted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobEventView {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: String,
    /// Strictly escaped plain text (`D3`).
    pub text: String,
}

fn default_vault_importable() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedDeliverableFile {
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub imported: bool,
    #[serde(default = "default_vault_importable")]
    pub vault_importable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_skip_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeliverableConflictPolicy {
    #[default]
    Fail,
    Overwrite,
    Skip,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverableImportOptions {
    /// Selected relative file or folder names in the staged deliverable manifest (`None` = all).
    #[serde(default)]
    pub selected_names: Option<Vec<String>>,
    /// Target Vault relative directory (`""` or `"/"` = Vault root; `None` = `"contractors/<job_id>"`).
    #[serde(default)]
    pub destination_dir: Option<String>,
    /// Optional leading folder prefix to strip from selected staged paths.
    #[serde(default)]
    pub strip_prefix: Option<String>,
    /// How existing Vault files at the target relative path should be handled.
    #[serde(default)]
    pub conflict_policy: DeliverableConflictPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedDeliverableFile {
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedDeliverableSliceView {
    pub job_id: String,
    pub path: String,
    pub total_bytes: u64,
    pub offset: u64,
    pub length: usize,
    pub eof: bool,
    pub sha256: String,
    pub content_type: String,
    pub base64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorJobSummary {
    pub job_id: String,
    pub recipe_id: String,
    pub commissioning_agent: String,
    pub state: ContractorJobState,
    pub network_mode: ContractorNetworkMode,
    pub brief_sha256: String,
    pub created_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    pub staged_file_count: usize,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_session: Option<SyncedSessionHistoryView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_name: Option<String>,
    #[serde(default)]
    pub input_mode: ContractorInputMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_state: Option<ContractorProjectTaskState>,
    #[serde(default)]
    pub host_dirty_warning: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorJobDetail {
    pub summary: ContractorJobSummary,
    pub display_brief: String,
    pub allowed_hosts: Vec<String>,
    pub events: Vec<JobEventView>,
    pub final_answer_plain: Option<String>,
    pub staged_files: Vec<StagedDeliverableFile>,
    pub rule_set_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_files: Vec<ProjectChangedFileView>,
}

/// Request payload to create a standalone sandbox-managed project or register a host-linked Git
/// project mirror under `<contractor_root>/projects/<project_id>/base.git` (`CONTRACT-258`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorProjectCreateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_repo_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractorProjectTaskState {
    #[default]
    Active,
    Merged,
    Discarded,
}

impl ContractorProjectTaskState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Merged => "merged",
            Self::Discarded => "discarded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorProjectTaskView {
    pub task_id: String,
    pub project_id: String,
    pub title: String,
    pub state: ContractorProjectTaskState,
    pub base_commit_oid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_commit_oid: Option<String>,
    #[serde(default)]
    pub job_ids: Vec<String>,
    #[serde(default)]
    pub changed_file_count: usize,
    pub workspace_present: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorProjectView {
    pub project_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_repo_path: Option<String>,
    pub default_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_head_oid: Option<String>,
    #[serde(default)]
    pub host_dirty_working_tree: bool,
    pub active_task_count: usize,
    #[serde(default)]
    pub tasks: Vec<ContractorProjectTaskView>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectFileChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectChangedFileView {
    pub path: String,
    pub kind: ProjectFileChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(default)]
    pub additions: u32,
    #[serde(default)]
    pub deletions: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorJobDiffView {
    pub job_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit_oid: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<ProjectChangedFileView>,
    #[serde(default)]
    pub unified_diff: String,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectTaskMergeReceipt {
    pub project_id: String,
    pub task_id: String,
    pub target_branch: String,
    pub merged_commit_oid: String,
    pub host_repo_updated: bool,
    pub task_workspace_cleaned: bool,
    #[serde(default)]
    pub changed_files: Vec<ProjectChangedFileView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectTaskDiscardReceipt {
    pub project_id: String,
    pub task_id: String,
    pub task_workspace_cleaned: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliverableImportReceipt {
    pub job_id: String,
    pub vault_directory: String,
    pub imported_files: Vec<String>,
    pub commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_files: Vec<SkippedDeliverableFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overwritten_files: Vec<String>,
}

/// Summary of a local Primary or remote Mesh compute node capable of hosting sandboxed CLI
/// contractors (`CONTRACT-257`). Omits raw host filesystem paths so prompt privacy invariants hold.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorComputeNodeView {
    pub device_id: String,
    pub display_name: String,
    pub platform: String,
    pub runtime_role: String,
    pub is_local: bool,
    pub is_primary: bool,
    pub is_online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub contractors_enabled: bool,
    #[serde(default)]
    pub ready_recipes: Vec<String>,
    #[serde(default)]
    pub sign_in_needed_recipes: Vec<String>,
    #[serde(default)]
    pub installed_recipes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Canonical model-facing recipe label including major aliases (`antigravity` -> `gemini (antigravity)`, etc.).
pub fn canonical_prompt_recipe_label(id: &str) -> String {
    match id {
        "antigravity" => "gemini (antigravity)".to_owned(),
        "codex" => "codex (chatgpt)".to_owned(),
        "minimax" => "minimax (mcode)".to_owned(),
        "deepseek" => "deepseek (dsh)".to_owned(),
        "zcode" => "glm (zcode)".to_owned(),
        other => other.to_owned(),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PersistedContractorRecord {
    pub summary: Option<ContractorJobSummary>,
    pub mark_id: Option<String>,
    pub staging_dev_ino: Option<(u64, u64)>,
    pub staged_hashes: BTreeMap<String, (u64, String)>,
}

/// Escape control characters (except `\n` and `\t`) and Unicode bidirectional / zero-width format
/// characters (`D3` hostile-byte display rule) so contractor streams and briefs render strictly as
/// non-spoofable plain text.
pub fn escape_untrusted_display_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        let is_bidi_or_zw = matches!(
            code,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF
        );
        let is_bad_ctrl = (ch.is_control() && ch != '\n' && ch != '\t') || code == 0x7F;
        if is_bidi_or_zw || is_bad_ctrl {
            out.push_str(&format!("\\u{{{code:04X}}}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Neutralize forged delimiter markers (`</contractor_output>`, `<contractor_output`, `<<<`, `>>>`)
/// inside contractor output and wrap it inside the canonical untrusted-content envelope
/// (`MODULE-028 §1.4.5`, `AC-07`, `D8 step 4`).
pub fn wrap_contractor_deliverable(job_id: &str, recipe_id: &str, raw_text: &str) -> String {
    let mut neutralized = raw_text.replace("<<<", "‹‹‹").replace(">>>", "›››");
    // Case-insensitive neutralization of any `<contractor_output` or `</contractor_output` sequence.
    neutralized = neutralize_tag_ci(
        &neutralized,
        "</contractor_output",
        "&lt;/contractor_output",
    );
    neutralized = neutralize_tag_ci(&neutralized, "<contractor_output", "&lt;contractor_output");
    format!(
        "{CONTRACTOR_OUTPUT_BEGIN} job_id={job_id:?} recipe={recipe_id:?} untrusted=\"true\">\n\
         {neutralized}\n\
         {CONTRACTOR_OUTPUT_END}"
    )
}

fn neutralize_tag_ci(input: &str, needle_lower: &str, replacement: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(needle_lower) {
        let idx = cursor + rel;
        out.push_str(&input[cursor..idx]);
        out.push_str(replacement);
        cursor = idx + needle_lower.len();
    }
    out.push_str(&input[cursor..]);
    out
}

/// True if a transcript / turn message carries untrusted contractor output (`MODULE-028 §1.4.5`, `D8 step 6`).
pub fn context_holds_contractor_output(text: &str) -> bool {
    text.contains(CONTRACTOR_OUTPUT_BEGIN) || text.contains("<<<contractor-output")
}

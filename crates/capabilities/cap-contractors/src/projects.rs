//! CONTRACT-258 — Pure-sandbox persistent project mirrors (`<contractor_root>/projects/<id>/base.git`),
//! per-task isolated working trees (`tasks/<task_id>/workspace/`), multi-round reuse across
//! `commission` / `follow_up`, cumulative Git diff inspection, and human-reviewed object-only
//! merge to `main` with automatic `Plan A` task workspace cleanup (`ADR 2026-12-28`).
//!
//! Security invariants:
//! 1. Zero sandbox relaxation: `SandboxKind::Job` only ever mounts `tasks/<task_id>/workspace/`
//!    inside `<contractor_root>`. Neither `host_repo_path` nor `base.git` is ever mounted or
//!    referenced inside the contractor sandbox.
//! 2. Physical inode & credential isolation: every clone into `base.git` and `tasks/<task_id>/workspace`
//!    uses `--no-hardlinks`, strips `remote.*` URLs/tokens, clears `hooks/*`, and rewrites `.git/config`
//!    to a minimal static `[core]` block before any host-brokered `git` command touches it.
//! 3. Zero host-hook execution: every host-side `git` invocation disables hooks and fsmonitor
//!    explicitly via `-c core.hooksPath=/dev/null -c core.fsmonitor=false` with a clean environment.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use advance_shared_types::process_policy::{ProcessPolicy, SpawnSite};
use advance_shared_types::security_validator::{LeakDetector, ScanContext, ScanResult};
use cap_sandbox::validate_root_disjoint_from_homes;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{
    escape_untrusted_display_text, ContractorJobDiffView, ContractorProjectCreateRequest,
    ContractorProjectTaskState, ContractorProjectTaskView, ContractorProjectView,
    ProjectChangedFileView, ProjectFileChangeKind, ProjectTaskDiscardReceipt,
    ProjectTaskMergeReceipt,
};

const MAX_DIFF_PREVIEW_BYTES: usize = 256 * 1024;
const MAX_SINGLE_HEAD_TEXT_SCAN_BYTES: usize = 128 * 1024;
const MAX_TOTAL_HEAD_TEXT_SCAN_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredProjectTaskRecord {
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
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredProjectRecord {
    pub project_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_repo_path: Option<PathBuf>,
    pub default_branch: String,
    #[serde(default)]
    pub tasks: BTreeMap<String, StoredProjectTaskRecord>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub struct TaskRoundFinalizeResult {
    pub base_commit_oid: String,
    pub head_commit_oid: String,
    pub changed_files: Vec<ProjectChangedFileView>,
    pub diff_view: ContractorJobDiffView,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn set_mode_0700(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn set_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub fn projects_root_dir(contractor_root: &Path) -> PathBuf {
    contractor_root.join("projects")
}

pub fn project_dir(contractor_root: &Path, project_id: &str) -> PathBuf {
    projects_root_dir(contractor_root).join(project_id)
}

pub fn project_base_git_dir(contractor_root: &Path, project_id: &str) -> PathBuf {
    project_dir(contractor_root, project_id).join("base.git")
}

pub fn project_task_dir(contractor_root: &Path, project_id: &str, task_id: &str) -> PathBuf {
    project_dir(contractor_root, project_id)
        .join("tasks")
        .join(task_id)
}

pub fn project_task_workspace_dir(
    contractor_root: &Path,
    project_id: &str,
    task_id: &str,
) -> PathBuf {
    project_task_dir(contractor_root, project_id, task_id).join("workspace")
}

pub fn job_persisted_diff_path(contractor_root: &Path, job_id: &str) -> PathBuf {
    contractor_root
        .join("records")
        .join(format!("{job_id}.diff.json"))
}

pub fn validate_project_id(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 48 {
        return Err("invalid_project_id: project id must be 1..=48 characters".into());
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err("invalid_project_id: empty project id".into());
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(
            "invalid_project_id: project id must start with lowercase ASCII letter or digit".into(),
        );
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        return Err(
            "invalid_project_id: project id may only contain lowercase ASCII letters, digits, '-', and '_'"
                .into(),
        );
    }
    Ok(s.to_owned())
}

pub fn validate_task_id(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 48 {
        return Err("invalid_task_id: task id must be 1..=48 characters".into());
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return Err("invalid_task_id: empty task id".into());
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return Err(
            "invalid_task_id: task id must start with lowercase ASCII letter or digit".into(),
        );
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        return Err(
            "invalid_task_id: task id may only contain lowercase ASCII letters, digits, '-', and '_'"
                .into(),
        );
    }
    Ok(s.to_owned())
}

pub fn validate_branch_name(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 64
        || s.starts_with('-')
        || s.starts_with('.')
        || s.ends_with('.')
        || s.ends_with(".lock")
        || s.contains("..")
        || s.contains("//")
        || s.contains("@{")
        || s.contains('\\')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'))
    {
        return Err(format!("invalid_branch_name: {raw:?}"));
    }
    Ok(s.to_owned())
}

pub fn slugify_project_id(seed: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in seed.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace() || ch == '.')
            && !out.is_empty()
            && !last_dash
        {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches(['-', '_']).to_owned();
    if trimmed.is_empty() {
        format!("proj_{}", &Uuid::new_v4().simple().to_string()[..8])
    } else {
        trimmed
    }
}

pub fn load_stored_projects(contractor_root: &Path) -> BTreeMap<String, StoredProjectRecord> {
    let reg_path = projects_root_dir(contractor_root).join("registry.json");
    let Ok(bytes) = fs::read(&reg_path) else {
        return BTreeMap::new();
    };
    serde_json::from_slice::<BTreeMap<String, StoredProjectRecord>>(&bytes).unwrap_or_default()
}

pub fn save_stored_projects(
    contractor_root: &Path,
    projects: &BTreeMap<String, StoredProjectRecord>,
) -> Result<(), String> {
    let root = projects_root_dir(contractor_root);
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    set_mode_0700(&root);
    let reg_path = root.join("registry.json");
    let tmp_path = root.join(format!(".registry.json.tmp.{}", Uuid::new_v4().simple()));
    let bytes = serde_json::to_vec_pretty(projects).map_err(|e| e.to_string())?;
    fs::write(&tmp_path, &bytes).map_err(|e| e.to_string())?;
    set_mode_0600(&tmp_path);
    fs::rename(&tmp_path, &reg_path).map_err(|e| e.to_string())?;
    set_mode_0600(&reg_path);
    Ok(())
}

pub fn save_persisted_job_diff(
    contractor_root: &Path,
    diff: &ContractorJobDiffView,
) -> Result<(), String> {
    let rec_dir = contractor_root.join("records");
    fs::create_dir_all(&rec_dir).map_err(|e| e.to_string())?;
    set_mode_0700(&rec_dir);
    let dst = job_persisted_diff_path(contractor_root, &diff.job_id);
    let tmp = rec_dir.join(format!(
        ".{}.diff.tmp.{}",
        diff.job_id,
        Uuid::new_v4().simple()
    ));
    let bytes = serde_json::to_vec(diff).map_err(|e| e.to_string())?;
    fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    set_mode_0600(&tmp);
    fs::rename(&tmp, &dst).map_err(|e| e.to_string())?;
    set_mode_0600(&dst);
    Ok(())
}

pub fn load_persisted_job_diff(
    contractor_root: &Path,
    job_id: &str,
) -> Option<ContractorJobDiffView> {
    let p = job_persisted_diff_path(contractor_root, job_id);
    let bytes = fs::read(p).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn resolve_git_binary() -> PathBuf {
    for cand in [
        "/usr/bin/git",
        "/opt/homebrew/bin/git",
        "/usr/local/bin/git",
    ] {
        let p = Path::new(cand);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    PathBuf::from("git")
}

struct GitOutput {
    status: i32,
    stdout: Vec<u8>,
    stderr: String,
}

fn run_clean_git(
    policy: ProcessPolicy,
    contractor_root: &Path,
    cwd: &Path,
    args: &[&str],
) -> Result<GitOutput, String> {
    policy
        .admit(SpawnSite::Contractor)
        .map_err(|e| format!("process_forbidden: {e}"))?;
    let empty_home = projects_root_dir(contractor_root).join(".git-clean-home");
    let _ = fs::create_dir_all(&empty_home);
    set_mode_0700(&empty_home);

    let git_bin = resolve_git_binary();
    let mut cmd = Command::new(git_bin);
    cmd.current_dir(cwd)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin")
        .env("HOME", &empty_home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LANG", "en_US.UTF-8")
        .env("LC_ALL", "en_US.UTF-8")
        .args([
            "-c",
            "protocol.file.allow=always",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "gc.auto=0",
            "-c",
            "user.name=Along Contractor",
            "-c",
            "user.email=contractor@along.local",
        ])
        .args(args);

    let out = cmd
        .output()
        .map_err(|e| format!("git_exec_failed: failed to run git {:?}: {e}", args))?;
    Ok(GitOutput {
        status: out.status.code().unwrap_or(1),
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
    })
}

fn run_clean_git_ok(
    policy: ProcessPolicy,
    contractor_root: &Path,
    cwd: &Path,
    args: &[&str],
) -> Result<Vec<u8>, String> {
    let out = run_clean_git(policy, contractor_root, cwd, args)?;
    if out.status != 0 {
        return Err(format!(
            "git_command_failed: git {} exited {}: {}",
            args.first().copied().unwrap_or(""),
            out.status,
            out.stderr
        ));
    }
    Ok(out.stdout)
}

fn git_rev_parse(
    policy: ProcessPolicy,
    contractor_root: &Path,
    repo: &Path,
    rev: &str,
) -> Option<String> {
    let out = run_clean_git(
        policy,
        contractor_root,
        repo,
        &["rev-parse", "--verify", rev],
    )
    .ok()?;
    if out.status != 0 {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if s.len() >= 40 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(s)
    } else {
        None
    }
}

/// Reject any symlink anywhere inside a `.git` metadata tree and overwrite `.git/config` + clear
/// `.git/hooks/*` so neither host-repo tokens nor contractor-written `core.worktree` / `filter.*` /
/// `hooks/*` directives can ever survive inside `base.git` or `tasks/<task_id>/workspace/.git`.
pub fn scrub_sandbox_git_dir(git_dir: &Path, is_bare: bool) -> Result<(), String> {
    let meta = fs::symlink_metadata(git_dir)
        .map_err(|e| format!("invalid_git_dir: {}: {e}", git_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "git_dir_symlink_refused: {} is not a regular directory",
            git_dir.display()
        ));
    }
    verify_no_symlinks_recursive(git_dir, 0)?;

    let hooks_dir = git_dir.join("hooks");
    if hooks_dir.exists() {
        fs::remove_dir_all(&hooks_dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&hooks_dir).map_err(|e| e.to_string())?;
    set_mode_0700(&hooks_dir);

    let bare_val = if is_bare { "true" } else { "false" };
    let clean_cfg = format!(
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = {bare_val}\n\tlogallrefupdates = true\n"
    );
    let cfg_path = git_dir.join("config");
    if let Ok(m) = fs::symlink_metadata(&cfg_path) {
        if m.file_type().is_symlink() {
            let _ = fs::remove_file(&cfg_path);
        }
    }
    fs::write(&cfg_path, clean_cfg.as_bytes()).map_err(|e| e.to_string())?;
    set_mode_0600(&cfg_path);
    Ok(())
}

fn verify_no_symlinks_recursive(dir: &Path, depth: usize) -> Result<(), String> {
    if depth > 24 {
        return Err("git_dir_depth_exceeded: metadata tree too deep".into());
    }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        let m = fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if m.file_type().is_symlink() {
            return Err(format!(
                "git_dir_symlink_refused: symbolic link detected inside git metadata: {}",
                p.display()
            ));
        }
        if m.is_dir() {
            verify_no_symlinks_recursive(&p, depth + 1)?;
        }
    }
    Ok(())
}

fn remove_escaping_symlinks_in_worktree(
    root: &Path,
    cur: &Path,
    depth: usize,
) -> Result<(), String> {
    if depth > 32 {
        return Ok(());
    }
    let canon_root = root.canonicalize().map_err(|e| e.to_string())?;
    for entry in fs::read_dir(cur).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        if name.to_str() == Some(".git") {
            continue;
        }
        let p = entry.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_symlink() {
            let escapes = match fs::read_link(&p) {
                Ok(target) => {
                    if target.is_absolute() {
                        true
                    } else {
                        match p.canonicalize() {
                            Ok(resolved) => !resolved.starts_with(&canon_root),
                            Err(_) => true,
                        }
                    }
                }
                Err(_) => true,
            };
            if escapes {
                let _ = fs::remove_file(&p);
            }
        } else if m.is_dir() {
            remove_escaping_symlinks_in_worktree(root, &p, depth + 1)?;
        }
    }
    Ok(())
}

pub fn validate_approved_host_repo(
    raw_host_repo: &Path,
    approved_input_roots: &[PathBuf],
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Ok(meta) = fs::symlink_metadata(raw_host_repo) {
        if meta.file_type().is_symlink() {
            return Err("input_symlink_refused: host project root must not be a symlink".into());
        }
    }
    let canon = validate_root_disjoint_from_homes(
        "approved_input_root",
        raw_host_repo,
        along_homes,
        real_user_home,
    )
    .map_err(|e| e.to_string())?;

    let canon_approved: Vec<PathBuf> = approved_input_roots
        .iter()
        .filter_map(|r| r.canonicalize().ok())
        .collect();
    if !canon_approved.iter().any(|ar| canon.starts_with(ar)) {
        return Err(format!(
            "input_not_in_approved_roots: host project directory {:?} must be added under Approved External Folders first",
            raw_host_repo.display()
        ));
    }

    let dot_git = canon.join(".git");
    let git_meta = fs::symlink_metadata(&dot_git).map_err(|_| {
        format!(
            "project_not_git_repo: {:?} is not a Git repository (missing .git)",
            canon.display()
        )
    })?;
    if git_meta.file_type().is_symlink() || !git_meta.is_dir() {
        return Err(
            "project_not_git_repo: host project must be a standalone Git repository (.git directory)"
                .into(),
        );
    }
    Ok(canon)
}

pub fn is_host_repo_dirty(policy: ProcessPolicy, contractor_root: &Path, host_repo: &Path) -> bool {
    let Ok(out) = run_clean_git(
        policy,
        contractor_root,
        host_repo,
        &["status", "--porcelain", "--untracked-files=normal"],
    ) else {
        return false;
    };
    out.status == 0 && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
}

fn scan_repo_tree_at_ref_for_secrets(
    policy: ProcessPolicy,
    contractor_root: &Path,
    repo: &Path,
    git_ref: &str,
    leak_detector: &dyn LeakDetector,
) -> Result<(), String> {
    let ls = run_clean_git_ok(
        policy,
        contractor_root,
        repo,
        &["ls-tree", "-r", "-z", git_ref],
    )?;
    let mut total_scanned = 0usize;
    for entry_bytes in ls.split(|&b| b == 0) {
        if entry_bytes.is_empty() || total_scanned >= MAX_TOTAL_HEAD_TEXT_SCAN_BYTES {
            break;
        }
        let Ok(line) = std::str::from_utf8(entry_bytes) else {
            continue;
        };
        let Some((meta, rel_path)) = line.split_once('\t') else {
            continue;
        };
        // Skip submodules (`160000`) and symlinks (`120000`).
        if meta.starts_with("160000") || meta.starts_with("120000") {
            continue;
        }
        let spec = format!("{git_ref}:{rel_path}");
        let Ok(blob) = run_clean_git(policy, contractor_root, repo, &["cat-file", "-s", &spec])
        else {
            continue;
        };
        if blob.status != 0 {
            continue;
        }
        let sz: usize = String::from_utf8_lossy(&blob.stdout)
            .trim()
            .parse()
            .unwrap_or(usize::MAX);
        if sz == 0 || sz > MAX_SINGLE_HEAD_TEXT_SCAN_BYTES {
            continue;
        }
        let Ok(raw) = run_clean_git_ok(policy, contractor_root, repo, &["show", &spec]) else {
            continue;
        };
        if raw.contains(&0) {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(&raw) {
            total_scanned = total_scanned.saturating_add(text.len());
            if matches!(
                leak_detector.scan(text, ScanContext::HttpOutbound),
                ScanResult::Blocked { .. } | ScanResult::Redacted { .. }
            ) {
                return Err(format!(
                    "egress_leak_blocked: committed file {rel_path:?} contains secret or credential material"
                ));
            }
        }
    }
    Ok(())
}

pub fn build_project_view(
    policy: ProcessPolicy,
    contractor_root: &Path,
    rec: &StoredProjectRecord,
) -> ContractorProjectView {
    let base_git = project_base_git_dir(contractor_root, &rec.project_id);
    let branch_ref = format!("refs/heads/{}", rec.default_branch);
    let base_head_oid = git_rev_parse(policy, contractor_root, &base_git, &branch_ref)
        .or_else(|| git_rev_parse(policy, contractor_root, &base_git, "HEAD"));
    let host_dirty = rec
        .host_repo_path
        .as_deref()
        .is_some_and(|hp| hp.is_dir() && is_host_repo_dirty(policy, contractor_root, hp));

    let mut tasks: Vec<ContractorProjectTaskView> = rec
        .tasks
        .values()
        .map(|t| {
            let ws = project_task_workspace_dir(contractor_root, &rec.project_id, &t.task_id);
            ContractorProjectTaskView {
                task_id: t.task_id.clone(),
                project_id: t.project_id.clone(),
                title: t.title.clone(),
                state: t.state,
                base_commit_oid: t.base_commit_oid.clone(),
                head_commit_oid: t.head_commit_oid.clone(),
                merged_commit_oid: t.merged_commit_oid.clone(),
                job_ids: t.job_ids.clone(),
                changed_file_count: t.changed_file_count,
                workspace_present: ws.is_dir(),
                created_at_ms: t.created_at_ms,
                updated_at_ms: t.updated_at_ms,
            }
        })
        .collect();
    tasks.sort_by(|a, b| b.updated_at_ms.cmp(&a.updated_at_ms));
    let active_task_count = tasks
        .iter()
        .filter(|t| t.state == ContractorProjectTaskState::Active)
        .count();

    ContractorProjectView {
        project_id: rec.project_id.clone(),
        name: rec.name.clone(),
        host_repo_path: rec
            .host_repo_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
        default_branch: rec.default_branch.clone(),
        base_head_oid,
        host_dirty_working_tree: host_dirty,
        active_task_count,
        tasks,
        created_at_ms: rec.created_at_ms,
        updated_at_ms: rec.updated_at_ms,
    }
}

pub fn create_project_mirror(
    policy: ProcessPolicy,
    contractor_root: &Path,
    existing_projects: &BTreeMap<String, StoredProjectRecord>,
    req: &ContractorProjectCreateRequest,
    approved_input_roots: &[PathBuf],
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    leak_detector: &dyn LeakDetector,
) -> Result<StoredProjectRecord, String> {
    let canon_host: Option<PathBuf> = match req
        .host_repo_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_p) => Some(validate_approved_host_repo(
            Path::new(raw_p),
            approved_input_roots,
            along_homes,
            real_user_home,
        )?),
        None => None,
    };

    let derived_name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            canon_host
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(str::to_owned)
        })
        .or_else(|| req.id.as_deref().map(str::trim).map(str::to_owned))
        .ok_or_else(|| {
            "invalid_project_name: provide `name`, `id`, or `host_repo_path`".to_owned()
        })?;
    let clean_name = escape_untrusted_display_text(&derived_name);

    let project_id = match req.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => validate_project_id(explicit)?,
        None => {
            let base_slug = slugify_project_id(&derived_name);
            if !existing_projects.contains_key(&base_slug) {
                base_slug
            } else {
                format!(
                    "{}-{}",
                    &base_slug[..base_slug.len().min(38)],
                    &Uuid::new_v4().simple().to_string()[..6]
                )
            }
        }
    };

    if existing_projects.contains_key(&project_id) {
        return Err(format!(
            "project_already_exists: project {project_id:?} already exists"
        ));
    }

    let proj_dir = project_dir(contractor_root, &project_id);
    let base_git = project_base_git_dir(contractor_root, &project_id);
    if proj_dir.exists() {
        fs::remove_dir_all(&proj_dir).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&proj_dir).map_err(|e| e.to_string())?;
    set_mode_0700(&proj_dir);

    let default_branch = if let Some(ref host_repo) = canon_host {
        let detected_branch = match req
            .default_branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(b) => validate_branch_name(b)?,
            None => {
                let sym = run_clean_git(
                    policy,
                    contractor_root,
                    host_repo,
                    &["symbolic-ref", "--short", "HEAD"],
                )?;
                let b = if sym.status == 0 {
                    String::from_utf8_lossy(&sym.stdout).trim().to_owned()
                } else {
                    "main".to_owned()
                };
                validate_branch_name(&b)?
            }
        };

        let branch_ref = format!("refs/heads/{detected_branch}");
        if git_rev_parse(policy, contractor_root, host_repo, &branch_ref).is_none() {
            let _ = fs::remove_dir_all(&proj_dir);
            return Err(format!(
                "project_repo_empty_commits: branch {detected_branch:?} has no committed HEAD in {:?} (run `git commit` first)",
                host_repo.display()
            ));
        }
        if let Err(e) = scan_repo_tree_at_ref_for_secrets(
            policy,
            contractor_root,
            host_repo,
            &branch_ref,
            leak_detector,
        ) {
            let _ = fs::remove_dir_all(&proj_dir);
            return Err(e);
        }

        let host_str = host_repo.to_string_lossy().into_owned();
        let base_str = base_git.to_string_lossy().into_owned();
        if let Err(e) = run_clean_git_ok(
            policy,
            contractor_root,
            &proj_dir,
            &[
                "clone",
                "--bare",
                "--no-hardlinks",
                "--branch",
                &detected_branch,
                "--single-branch",
                &host_str,
                &base_str,
            ],
        ) {
            let _ = fs::remove_dir_all(&proj_dir);
            return Err(e);
        }
        scrub_sandbox_git_dir(&base_git, true)?;
        let _ = run_clean_git(
            policy,
            contractor_root,
            &base_git,
            &["symbolic-ref", "HEAD", &branch_ref],
        );
        detected_branch
    } else {
        let branch = match req
            .default_branch
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(b) => validate_branch_name(b)?,
            None => "main".to_owned(),
        };
        let base_str = base_git.to_string_lossy().into_owned();
        run_clean_git_ok(
            policy,
            contractor_root,
            &proj_dir,
            &[
                "init",
                "--bare",
                &format!("--initial-branch={branch}"),
                &base_str,
            ],
        )?;
        let seed_dir = proj_dir.join(".seed-init");
        fs::create_dir_all(&seed_dir).map_err(|e| e.to_string())?;
        set_mode_0700(&seed_dir);
        run_clean_git_ok(
            policy,
            contractor_root,
            &seed_dir,
            &["init", &format!("--initial-branch={branch}")],
        )?;
        fs::write(
            seed_dir.join("README.md"),
            format!("# {clean_name}\n").as_bytes(),
        )
        .map_err(|e| e.to_string())?;
        run_clean_git_ok(policy, contractor_root, &seed_dir, &["add", "README.md"])?;
        run_clean_git_ok(
            policy,
            contractor_root,
            &seed_dir,
            &["commit", "-m", "Initialize project"],
        )?;
        let push_spec = format!("HEAD:refs/heads/{branch}");
        run_clean_git_ok(
            policy,
            contractor_root,
            &seed_dir,
            &["push", &base_str, &push_spec],
        )?;
        let _ = fs::remove_dir_all(&seed_dir);
        scrub_sandbox_git_dir(&base_git, true)?;
        let _ = run_clean_git(
            policy,
            contractor_root,
            &base_git,
            &["symbolic-ref", "HEAD", &format!("refs/heads/{branch}")],
        );
        branch
    };

    let ts = now_ms();
    Ok(StoredProjectRecord {
        project_id,
        name: clean_name,
        host_repo_path: canon_host,
        default_branch,
        tasks: BTreeMap::new(),
        created_at_ms: ts,
        updated_at_ms: ts,
    })
}

/// Incrementally fetch committed `HEAD` of `rec.default_branch` from `host_repo_path` into
/// `base.git` (`Owner Decision 1 — Option 1`: uncommitted dirty changes are NOT copied; returns
/// `Ok(host_dirty_working_tree)`).
pub fn sync_project_base_from_host(
    policy: ProcessPolicy,
    contractor_root: &Path,
    rec: &mut StoredProjectRecord,
    approved_input_roots: &[PathBuf],
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    leak_detector: &dyn LeakDetector,
) -> Result<bool, String> {
    let Some(ref raw_host) = rec.host_repo_path else {
        return Ok(false);
    };
    let canon_host =
        validate_approved_host_repo(raw_host, approved_input_roots, along_homes, real_user_home)?;
    let base_git = project_base_git_dir(contractor_root, &rec.project_id);
    scrub_sandbox_git_dir(&base_git, true)?;

    let branch_ref = format!("refs/heads/{}", rec.default_branch);
    let old_oid = git_rev_parse(policy, contractor_root, &base_git, &branch_ref);
    let host_oid =
        git_rev_parse(policy, contractor_root, &canon_host, &branch_ref).ok_or_else(|| {
            format!(
                "project_branch_missing: branch {:?} not found in host repository",
                rec.default_branch
            )
        })?;

    if old_oid.as_deref() != Some(host_oid.as_str()) {
        scan_repo_tree_at_ref_for_secrets(
            policy,
            contractor_root,
            &canon_host,
            &branch_ref,
            leak_detector,
        )?;
        let host_str = canon_host.to_string_lossy().into_owned();
        let refspec = format!("+{branch_ref}:{branch_ref}");
        run_clean_git_ok(
            policy,
            contractor_root,
            &base_git,
            &["fetch", "--no-tags", &host_str, &refspec],
        )?;
        scrub_sandbox_git_dir(&base_git, true)?;
        rec.updated_at_ms = now_ms();
    }

    Ok(is_host_repo_dirty(policy, contractor_root, &canon_host))
}

/// Ensure `<contractor_root>/projects/<project_id>/tasks/<task_id>/workspace` exists and is
/// scrubbed clean before launching a sandboxed contractor round (`Plan A`).
pub fn ensure_task_workspace_ready(
    policy: ProcessPolicy,
    contractor_root: &Path,
    project: &StoredProjectRecord,
    task_id: &str,
) -> Result<(PathBuf, String), String> {
    let task = project.tasks.get(task_id).ok_or_else(|| {
        format!(
            "task_not_found: task {task_id:?} not found in project {:?}",
            project.project_id
        )
    })?;
    if task.state != ContractorProjectTaskState::Active {
        return Err(format!(
            "task_not_active: task {task_id:?} is already {} and its sandbox workspace was cleaned up",
            task.state.as_str()
        ));
    }

    let base_git = project_base_git_dir(contractor_root, &project.project_id);
    scrub_sandbox_git_dir(&base_git, true)?;

    let task_dir = project_task_dir(contractor_root, &project.project_id, task_id);
    let ws_dir = project_task_workspace_dir(contractor_root, &project.project_id, task_id);

    if ws_dir.exists() {
        let meta = fs::symlink_metadata(&ws_dir).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(
                "task_workspace_symlink_refused: task workspace is not a regular directory".into(),
            );
        }
        scrub_sandbox_git_dir(&ws_dir.join(".git"), false)?;
        fs::create_dir_all(ws_dir.join("outbox")).map_err(|e| e.to_string())?;
        return Ok((ws_dir, task.base_commit_oid.clone()));
    }

    fs::create_dir_all(&task_dir).map_err(|e| e.to_string())?;
    set_mode_0700(&task_dir);
    let base_str = base_git.to_string_lossy().into_owned();
    let ws_str = ws_dir.to_string_lossy().into_owned();
    run_clean_git_ok(
        policy,
        contractor_root,
        &task_dir,
        &[
            "clone",
            "--no-hardlinks",
            "--branch",
            &project.default_branch,
            &base_str,
            &ws_str,
        ],
    )?;
    scrub_sandbox_git_dir(&ws_dir.join(".git"), false)?;
    fs::create_dir_all(ws_dir.join("outbox")).map_err(|e| e.to_string())?;

    let head_oid = git_rev_parse(policy, contractor_root, &ws_dir, "HEAD")
        .unwrap_or_else(|| task.base_commit_oid.clone());
    Ok((ws_dir, head_oid))
}

/// Scrub `.git` metadata & escaping symlinks after a sandboxed contractor round finishes, commit
/// any uncommitted working-tree changes inside the task workspace, and compute cumulative
/// `changed_files` + bounded `unified_diff` relative to `base_commit_oid`.
pub fn finalize_task_round_after_exit(
    policy: ProcessPolicy,
    contractor_root: &Path,
    project_id: &str,
    task_id: &str,
    base_commit_oid: &str,
    job_id: &str,
    recipe_id: &str,
    leak_detector: &dyn LeakDetector,
) -> Result<TaskRoundFinalizeResult, String> {
    let ws_dir = project_task_workspace_dir(contractor_root, project_id, task_id);
    let ws_meta = fs::symlink_metadata(&ws_dir).map_err(|e| e.to_string())?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return Err("task_workspace_symlink_refused: task workspace was swapped".into());
    }
    scrub_sandbox_git_dir(&ws_dir.join(".git"), false)?;
    remove_escaping_symlinks_in_worktree(&ws_dir, &ws_dir, 0)?;

    // Stage all working-tree edits except `outbox/` and `.DS_Store`.
    run_clean_git_ok(
        policy,
        contractor_root,
        &ws_dir,
        &[
            "add",
            "-A",
            "--",
            ".",
            ":!outbox",
            ":!.DS_Store",
            ":!**/.DS_Store",
        ],
    )?;

    let status_out =
        run_clean_git_ok(policy, contractor_root, &ws_dir, &["status", "--porcelain"])?;
    if !String::from_utf8_lossy(&status_out).trim().is_empty() {
        let msg = format!("Along contractor round ({recipe_id} · {job_id})");
        run_clean_git_ok(policy, contractor_root, &ws_dir, &["commit", "-m", &msg])?;
    }

    let head_oid = git_rev_parse(policy, contractor_root, &ws_dir, "HEAD")
        .unwrap_or_else(|| base_commit_oid.to_owned());
    let changed_files =
        compute_changed_files(policy, contractor_root, &ws_dir, base_commit_oid, &head_oid)?;
    let (unified_diff, truncated) = compute_bounded_unified_diff(
        policy,
        contractor_root,
        &ws_dir,
        base_commit_oid,
        &head_oid,
        leak_detector,
    )?;

    let diff_view = ContractorJobDiffView {
        job_id: job_id.to_owned(),
        project_id: Some(project_id.to_owned()),
        task_id: Some(task_id.to_owned()),
        base_commit_oid: Some(base_commit_oid.to_owned()),
        head_commit_oid: Some(head_oid.clone()),
        changed_files: changed_files.clone(),
        unified_diff,
        truncated,
    };
    let _ = save_persisted_job_diff(contractor_root, &diff_view);

    Ok(TaskRoundFinalizeResult {
        base_commit_oid: base_commit_oid.to_owned(),
        head_commit_oid: head_oid,
        changed_files,
        diff_view,
    })
}

fn compute_changed_files(
    policy: ProcessPolicy,
    contractor_root: &Path,
    repo: &Path,
    base_oid: &str,
    head_oid: &str,
) -> Result<Vec<ProjectChangedFileView>, String> {
    if base_oid == head_oid {
        return Ok(Vec::new());
    }
    let range = format!("{base_oid}..{head_oid}");
    let ns_raw = run_clean_git_ok(
        policy,
        contractor_root,
        repo,
        &["diff", "--find-renames", "--name-status", &range],
    )?;
    let num_raw = run_clean_git_ok(
        policy,
        contractor_root,
        repo,
        &["diff", "--find-renames", "--numstat", &range],
    )?;

    let mut stats_by_path: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    for ln in String::from_utf8_lossy(&num_raw).lines() {
        let parts: Vec<&str> = ln.split('\t').collect();
        if parts.len() >= 3 {
            let adds = parts[0].parse::<u32>().unwrap_or(0);
            let dels = parts[1].parse::<u32>().unwrap_or(0);
            let p = parts.last().copied().unwrap_or("").to_owned();
            stats_by_path.insert(p, (adds, dels));
        }
    }

    let mut out = Vec::new();
    for ln in String::from_utf8_lossy(&ns_raw).lines() {
        let parts: Vec<&str> = ln.split('\t').collect();
        if parts.len() < 2 {
            continue;
        }
        let code = parts[0];
        if code.starts_with('R') && parts.len() >= 3 {
            let old_p = escape_untrusted_display_text(parts[1]);
            let new_p = escape_untrusted_display_text(parts[2]);
            let (adds, dels) = stats_by_path
                .get(parts[2])
                .or_else(|| stats_by_path.get(&format!("{} => {}", parts[1], parts[2])))
                .copied()
                .unwrap_or((0, 0));
            out.push(ProjectChangedFileView {
                path: new_p,
                kind: ProjectFileChangeKind::Renamed,
                old_path: Some(old_p),
                additions: adds,
                deletions: dels,
            });
        } else {
            let kind = match code.chars().next().unwrap_or('M') {
                'A' => ProjectFileChangeKind::Added,
                'D' => ProjectFileChangeKind::Deleted,
                _ => ProjectFileChangeKind::Modified,
            };
            let raw_p = parts[1];
            let (adds, dels) = stats_by_path.get(raw_p).copied().unwrap_or((0, 0));
            out.push(ProjectChangedFileView {
                path: escape_untrusted_display_text(raw_p),
                kind,
                old_path: None,
                additions: adds,
                deletions: dels,
            });
        }
    }
    Ok(out)
}

fn compute_bounded_unified_diff(
    policy: ProcessPolicy,
    contractor_root: &Path,
    repo: &Path,
    base_oid: &str,
    head_oid: &str,
    leak_detector: &dyn LeakDetector,
) -> Result<(String, bool), String> {
    if base_oid == head_oid {
        return Ok((String::new(), false));
    }
    let range = format!("{base_oid}..{head_oid}");
    let raw = run_clean_git_ok(
        policy,
        contractor_root,
        repo,
        &["diff", "--find-renames", "--no-color", &range],
    )?;
    let truncated = raw.len() > MAX_DIFF_PREVIEW_BYTES;
    let slice = if truncated {
        &raw[..MAX_DIFF_PREVIEW_BYTES]
    } else {
        &raw[..]
    };
    let text = String::from_utf8_lossy(slice).into_owned();
    let scanned = match leak_detector.scan(&text, ScanContext::ToolOutput) {
        ScanResult::Clean | ScanResult::Warned { .. } => text,
        ScanResult::Redacted { redacted, .. } => redacted,
        ScanResult::Blocked { .. } => {
            "[diff preview withheld: content scan detected secret material]".to_owned()
        }
    };
    Ok((escape_untrusted_display_text(&scanned), truncated))
}

/// Merge an active project task's commits into `default_branch` (`main`) of both `host_repo_path`
/// (when host-linked) and `base.git`, then delete `projects/<project_id>/tasks/<task_id>/`
/// automatically per `Owner Decision 2 — Plan A`.
pub fn merge_task_to_main_and_cleanup(
    policy: ProcessPolicy,
    contractor_root: &Path,
    project: &mut StoredProjectRecord,
    task_id: &str,
    approved_input_roots: &[PathBuf],
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    leak_detector: &dyn LeakDetector,
) -> Result<ProjectTaskMergeReceipt, String> {
    let task_snapshot = project.tasks.get(task_id).cloned().ok_or_else(|| {
        format!(
            "task_not_found: task {task_id:?} not found in project {:?}",
            project.project_id
        )
    })?;
    if task_snapshot.state != ContractorProjectTaskState::Active {
        return Err(format!(
            "task_not_active: task {task_id:?} is already {}",
            task_snapshot.state.as_str()
        ));
    }

    let ws_dir = project_task_workspace_dir(contractor_root, &project.project_id, task_id);
    if !ws_dir.is_dir() {
        return Err(format!(
            "task_workspace_missing: workspace for task {task_id:?} is no longer on disk"
        ));
    }
    scrub_sandbox_git_dir(&ws_dir.join(".git"), false)?;

    let head_oid = git_rev_parse(policy, contractor_root, &ws_dir, "HEAD")
        .ok_or_else(|| "task_invalid_head: missing HEAD in task workspace".to_owned())?;
    if head_oid == task_snapshot.base_commit_oid {
        return Err(
            "merge_nothing_to_merge: task workspace has no committed changes relative to base main"
                .into(),
        );
    }

    let changed_files = compute_changed_files(
        policy,
        contractor_root,
        &ws_dir,
        &task_snapshot.base_commit_oid,
        &head_oid,
    )?;
    if changed_files.is_empty() {
        return Err("merge_nothing_to_merge: task diff contains zero file modifications".into());
    }

    let range = format!("{}..{head_oid}", task_snapshot.base_commit_oid);
    let raw_patch = run_clean_git_ok(
        policy,
        contractor_root,
        &ws_dir,
        &["diff", "--no-color", &range],
    )?;
    if let Ok(patch_str) = std::str::from_utf8(&raw_patch) {
        if matches!(
            leak_detector.scan(patch_str, ScanContext::ToolOutput),
            ScanResult::Blocked { .. }
        ) {
            return Err(
                "egress_leak_blocked: task diff contains blocked secret material and cannot be merged"
                    .into(),
            );
        }
    }

    let base_git = project_base_git_dir(contractor_root, &project.project_id);
    scrub_sandbox_git_dir(&base_git, true)?;
    let ws_str = ws_dir.to_string_lossy().into_owned();
    let merge_msg = format!(
        "Merge Along contractor task {} ({})",
        task_snapshot.task_id, task_snapshot.title
    );

    let (merged_oid, host_updated) = if let Some(ref raw_host) = project.host_repo_path {
        let canon_host = validate_approved_host_repo(
            raw_host,
            approved_input_roots,
            along_homes,
            real_user_home,
        )?;
        let sym = run_clean_git(
            policy,
            contractor_root,
            &canon_host,
            &["symbolic-ref", "--short", "HEAD"],
        )?;
        let cur_branch = if sym.status == 0 {
            String::from_utf8_lossy(&sym.stdout).trim().to_owned()
        } else {
            String::new()
        };
        if cur_branch != project.default_branch {
            return Err(format!(
                "merge_branch_mismatch: host repository is currently on branch {:?}, expected {:?}",
                cur_branch, project.default_branch
            ));
        }
        let tracked_dirty = run_clean_git_ok(
            policy,
            contractor_root,
            &canon_host,
            &["status", "--porcelain", "--untracked-files=no"],
        )?;
        if !String::from_utf8_lossy(&tracked_dirty).trim().is_empty() {
            return Err(
                "merge_host_dirty: host repository has uncommitted local edits; commit or stash them first so merging into main never overwrites your work"
                    .into(),
            );
        }
        for cf in &changed_files {
            if cf.kind != ProjectFileChangeKind::Deleted && canon_host.join(&cf.path).exists() {
                // If an untracked file exists at `cf.path` (not tracked in HEAD), refuse clobbering it.
                let tracked_chk = run_clean_git(
                    policy,
                    contractor_root,
                    &canon_host,
                    &["ls-files", "--error-unmatch", "--", &cf.path],
                )?;
                if tracked_chk.status != 0 {
                    return Err(format!(
                        "merge_untracked_collision: untracked file {:?} in host repository would be overwritten by merge",
                        cf.path
                    ));
                }
            }
        }

        // Fetch ONLY Git objects from `ws_dir` into `canon_host` (hooks & config never cross!).
        run_clean_git_ok(
            policy,
            contractor_root,
            &canon_host,
            &["fetch", "--no-tags", &ws_str, "HEAD"],
        )?;
        let merge_out = run_clean_git(
            policy,
            contractor_root,
            &canon_host,
            &["merge", "--no-edit", "-m", &merge_msg, "FETCH_HEAD"],
        )?;
        if merge_out.status != 0 {
            let _ = run_clean_git(policy, contractor_root, &canon_host, &["merge", "--abort"]);
            return Err(format!(
                "merge_conflict: could not automatically merge task into {:?} ({}); host repository was left untouched",
                project.default_branch, merge_out.stderr
            ));
        }

        let new_host_oid = git_rev_parse(policy, contractor_root, &canon_host, "HEAD")
            .ok_or_else(|| "merge_failed: missing HEAD after merge".to_owned())?;
        let host_str = canon_host.to_string_lossy().into_owned();
        let branch_ref = format!("refs/heads/{}", project.default_branch);
        let refspec = format!("+{branch_ref}:{branch_ref}");
        run_clean_git_ok(
            policy,
            contractor_root,
            &base_git,
            &["fetch", "--no-tags", &host_str, &refspec],
        )?;
        scrub_sandbox_git_dir(&base_git, true)?;
        (new_host_oid, true)
    } else {
        // Standalone sandbox-managed project: merge into `base.git` via a clean ephemeral merge clone.
        let proj_dir = project_dir(contractor_root, &project.project_id);
        let tmp_merge = proj_dir.join(format!(".merge-{}", Uuid::new_v4().simple()));
        let base_str = base_git.to_string_lossy().into_owned();
        let tmp_str = tmp_merge.to_string_lossy().into_owned();
        run_clean_git_ok(
            policy,
            contractor_root,
            &proj_dir,
            &[
                "clone",
                "--no-hardlinks",
                "--branch",
                &project.default_branch,
                &base_str,
                &tmp_str,
            ],
        )?;
        let step_res = (|| -> Result<String, String> {
            run_clean_git_ok(
                policy,
                contractor_root,
                &tmp_merge,
                &["fetch", "--no-tags", &ws_str, "HEAD"],
            )?;
            let m_out = run_clean_git(
                policy,
                contractor_root,
                &tmp_merge,
                &["merge", "--no-edit", "-m", &merge_msg, "FETCH_HEAD"],
            )?;
            if m_out.status != 0 {
                return Err(format!(
                    "merge_conflict: could not automatically merge task into {:?} ({})",
                    project.default_branch, m_out.stderr
                ));
            }
            let push_spec = format!("HEAD:refs/heads/{}", project.default_branch);
            run_clean_git_ok(
                policy,
                contractor_root,
                &tmp_merge,
                &["push", &base_str, &push_spec],
            )?;
            git_rev_parse(policy, contractor_root, &tmp_merge, "HEAD")
                .ok_or_else(|| "merge_failed: missing HEAD after standalone merge".to_owned())
        })();
        let _ = fs::remove_dir_all(&tmp_merge);
        let new_base_oid = step_res?;
        scrub_sandbox_git_dir(&base_git, true)?;
        (new_base_oid, false)
    };

    // Plan A automatic cleanup: delete `projects/<project_id>/tasks/<task_id>/` immediately!
    let task_dir = project_task_dir(contractor_root, &project.project_id, task_id);
    if task_dir.exists() {
        let _ = fs::remove_dir_all(&task_dir);
    }
    let cleaned = !task_dir.exists();
    let ts = now_ms();
    if let Some(t) = project.tasks.get_mut(task_id) {
        t.state = ContractorProjectTaskState::Merged;
        t.head_commit_oid = Some(head_oid);
        t.merged_commit_oid = Some(merged_oid.clone());
        t.changed_file_count = changed_files.len();
        t.updated_at_ms = ts;
    }
    project.updated_at_ms = ts;

    Ok(ProjectTaskMergeReceipt {
        project_id: project.project_id.clone(),
        task_id: task_id.to_owned(),
        target_branch: project.default_branch.clone(),
        merged_commit_oid: merged_oid,
        host_repo_updated: host_updated,
        task_workspace_cleaned: cleaned,
        changed_files,
    })
}

/// Discard an active task without modifying `main` or `host_repo_path` and delete
/// `projects/<project_id>/tasks/<task_id>/` per `Plan A`.
pub fn discard_task_and_cleanup(
    contractor_root: &Path,
    project: &mut StoredProjectRecord,
    task_id: &str,
) -> Result<ProjectTaskDiscardReceipt, String> {
    let task = project.tasks.get_mut(task_id).ok_or_else(|| {
        format!(
            "task_not_found: task {task_id:?} not found in project {:?}",
            project.project_id
        )
    })?;
    if task.state == ContractorProjectTaskState::Merged {
        return Err(format!(
            "task_not_active: task {task_id:?} was already merged into main"
        ));
    }

    let task_dir = project_task_dir(contractor_root, &project.project_id, task_id);
    if task_dir.exists() {
        let _ = fs::remove_dir_all(&task_dir);
    }
    let cleaned = !task_dir.exists();
    let ts = now_ms();
    task.state = ContractorProjectTaskState::Discarded;
    task.updated_at_ms = ts;
    project.updated_at_ms = ts;

    Ok(ProjectTaskDiscardReceipt {
        project_id: project.project_id.clone(),
        task_id: task_id.to_owned(),
        task_workspace_cleaned: cleaned,
    })
}

/// Seed a non-project follow-up workspace from the prior job's surviving workspace directory
/// (`<contractor_root>/jobs/<prior_job_id>/workspace`) so multi-turn `follow_up` preserves files
/// even for ad-hoc tasks outside registered projects.
pub fn copy_prior_ephemeral_workspace(src_ws: &Path, dst_ws: &Path) -> Result<(), String> {
    if !src_ws.is_dir() || src_ws == dst_ws {
        return Ok(());
    }
    copy_dir_regular_files_recursive(src_ws, dst_ws, 0)
}

fn copy_dir_regular_files_recursive(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
    if depth > 16 {
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == ".DS_Store" {
            continue;
        }
        let sp = entry.path();
        let Ok(m) = fs::symlink_metadata(&sp) else {
            continue;
        };
        if m.file_type().is_symlink() {
            continue;
        }
        let dp = dst.join(name_str);
        if m.is_dir() {
            copy_dir_regular_files_recursive(&sp, &dp, depth + 1)?;
        } else if m.is_file() && m.len() <= 64 * 1024 * 1024 {
            let _ = fs::copy(&sp, &dp);
        }
    }
    Ok(())
}

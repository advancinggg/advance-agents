//! Clean-room post-exit one-way session history archive (`MODULE-028`).
//!
//! Preserves 100% of the runtime Seatbelt wall (`SandboxKind::Job` keeps zero read/write access to
//! host `~/.gemini`, `~/.claude`, `~/.codex`, `~/.grok`, and Along Vaults during execution) while
//! allowing operators to review completed session transcripts in standard host GUIs and TUIs
//! (`Antigravity.app`, `agy --resume`, `claude --resume`, `codex resume`, `grok dashboard`).
//!
//! Security invariants:
//! 1. Invoked strictly **after** `kill_marked_tree` and `count_marked_processes(&mark) == 0`.
//! 2. Reads inside `<job_home>` enforce `O_NOFOLLOW`, regular-file `S_IFREG`, `st_nlink == 1`,
//!    bounded byte caps (`<= 32 MiB` per file), and format validation (UTF-8 JSONL or trigger-free
//!    SQLite trajectory tables copied into an isolated temp directory before opening).
//! 3. Exports **only** pure conversation transcript artifacts — never `settings.json`,
//!    `config.toml`, `mcp_config.json`, hooks, plugins, skills, `.rhai` scripts, or symlinks.
//! 4. Enforces **append-only NO-CLOBBER** on the host (`persist_noclobber` with `0600` permissions
//!    and SQLite `INSERT OR IGNORE`, never `INSERT OR REPLACE`), so a compromised sandbox job can
//!    never overwrite or mutate any pre-existing conversation on the host Mac.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use rusqlite::{params, params_from_iter, types::Value as SqlValue, Connection, OpenFlags};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempDir};

use crate::model::{escape_untrusted_display_text, ContractorVendor, SyncedSessionHistoryView};

const MAX_HISTORY_FILE_BYTES: usize = 32 * 1024 * 1024;
const MAX_BRAIN_MD_FILES: usize = 16;

/// Export sanitized post-exit conversation history from `job_home` into `real_user_home`'s
/// standard vendor history store so native GUIs and TUIs can display the historical transcript.
pub fn export_post_exit_session_history(
    vendor: ContractorVendor,
    job_home: &Path,
    workspace: &Path,
    real_user_home: &Path,
    along_homes: &[PathBuf],
    display_brief: &str,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    export_post_exit_session_history_with_cwd(
        vendor,
        job_home,
        workspace,
        None,
        real_user_home,
        along_homes,
        display_brief,
        hint_session_id,
    )
}

/// Export sanitized post-exit conversation history with an optional host-linked project directory
/// (`preferred_host_cwd`, e.g. a linked Git repository under `approved_input_roots`) so project
/// tasks group directly under that repository in desktop apps (`Antigravity.app`, `Gemini.app`,
/// `ChatGPT.app` / `Codex`, `Claude Code`, `Grok`, `Kimi Code`, `MiniMax Code`, `DeepSeek`, `Qwen`, `ZCode`).
#[allow(clippy::too_many_arguments)]
pub fn export_post_exit_session_history_with_cwd(
    vendor: ContractorVendor,
    job_home: &Path,
    workspace: &Path,
    preferred_host_cwd: Option<&Path>,
    real_user_home: &Path,
    along_homes: &[PathBuf],
    display_brief: &str,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    if matches!(vendor, ContractorVendor::CustomAcp) {
        return Ok(None);
    }
    if !job_home.exists() {
        return Ok(None);
    }
    verify_not_symlink(real_user_home)?;
    verify_disjoint_from_along_homes(real_user_home, along_homes)?;

    let title = along_history_title(display_brief);
    let clean_hint = hint_session_id
        .map(str::trim)
        .filter(|s| is_safe_id_token(s));
    let valid_preferred = preferred_host_cwd
        .filter(|p| is_real_dir(p) && verify_disjoint_from_along_homes(p, along_homes).is_ok());
    let export_cwd = resolve_persistent_export_cwd(workspace, valid_preferred, along_homes);

    match vendor {
        ContractorVendor::Antigravity => sync_antigravity_history(
            job_home,
            &export_cwd,
            valid_preferred,
            real_user_home,
            &title,
            clean_hint,
        ),
        ContractorVendor::Claude => {
            sync_claude_history(job_home, workspace, &export_cwd, real_user_home, clean_hint)
        }
        ContractorVendor::Codex => {
            sync_codex_history(job_home, &export_cwd, real_user_home, &title, clean_hint)
        }
        ContractorVendor::Grok => sync_grok_history(
            job_home,
            workspace,
            &export_cwd,
            real_user_home,
            &title,
            clean_hint,
        ),
        ContractorVendor::Kimi => {
            sync_kimi_history(job_home, &export_cwd, real_user_home, &title, clean_hint)
        }
        ContractorVendor::Minimax => {
            sync_minimax_history(job_home, &export_cwd, real_user_home, &title, clean_hint)
        }
        ContractorVendor::Deepseek => {
            sync_deepseek_history(job_home, &export_cwd, real_user_home, clean_hint)
        }
        ContractorVendor::Qwen => {
            sync_qwen_history(job_home, workspace, &export_cwd, real_user_home, clean_hint)
        }
        ContractorVendor::Zcode => {
            sync_zcode_history(job_home, &export_cwd, real_user_home, &title, clean_hint)
        }
        ContractorVendor::CustomAcp => Ok(None),
    }
}

/// Resolve a stable, persistent directory outside Along Vaults for exported session `cwd` metadata.
///
/// Recognizes both ephemeral job workspaces (`<contractor_root>/jobs/<job_id>/workspace`) and
/// sandbox project task workspaces (`<contractor_root>/projects/<project_id>/tasks/<task_id>/workspace`,
/// which are auto-cleaned on Merge/Discard), mapping them to `preferred_host_cwd` (when linked to a
/// real host Git repository) or `<contractor_root>/staging` so exported GUI/TUI history never points
/// to a deleted sandbox folder.
fn resolve_persistent_export_cwd(
    workspace: &Path,
    preferred_host_cwd: Option<&Path>,
    along_homes: &[PathBuf],
) -> PathBuf {
    if let Some(pref) = preferred_host_cwd {
        return pref.to_path_buf();
    }
    let is_ws_leaf = workspace.file_name().and_then(|n| n.to_str()) == Some("workspace");
    let ephemeral_contractor_root = if is_ws_leaf {
        let p2 = workspace.parent().and_then(|p| p.parent());
        if p2.and_then(|p| p.file_name()).and_then(|n| n.to_str()) == Some("jobs") {
            p2.and_then(|p| p.parent())
        } else if p2.and_then(|p| p.file_name()).and_then(|n| n.to_str()) == Some("tasks")
            && p2
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("projects")
        {
            p2.and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
        } else {
            None
        }
    } else {
        None
    };

    if let Some(contractor_root) = ephemeral_contractor_root {
        if verify_not_symlink(contractor_root).is_ok() {
            let staging = contractor_root.join("staging");
            if !staging.exists() {
                let _ = fs::create_dir(&staging);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&staging, fs::Permissions::from_mode(0o700));
                }
            }
            if is_real_dir(&staging)
                && verify_disjoint_from_along_homes(&staging, along_homes).is_ok()
            {
                return staging;
            }
        }
    }
    workspace.to_path_buf()
}

// MARK: - 1. Antigravity (`Antigravity.app` Desktop GUI + `agy` CLI)

fn sync_antigravity_history(
    job_home: &Path,
    workspace: &Path,
    preferred_host_cwd: Option<&Path>,
    real_user_home: &Path,
    title: &str,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let gemini_src = job_home.join(".gemini");
    if fs::symlink_metadata(&gemini_src)
        .map(|m| m.file_type().is_symlink() || !m.is_dir())
        .unwrap_or(true)
    {
        return Ok(None);
    }

    let mut chosen: Option<(PathBuf, String, PathBuf, SystemTime)> = None;
    for app_sub in ["antigravity-cli", "antigravity"] {
        let src_root = gemini_src.join(app_sub);
        let conv_dir = src_root.join("conversations");
        if !is_real_dir(&src_root) || !is_real_dir(&conv_dir) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&conv_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = fname.strip_suffix(".db") else {
                continue;
            };
            if !is_safe_id_token(stem) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            if hint_session_id == Some(stem) {
                chosen = Some((src_root.clone(), stem.to_owned(), path, mtime));
                break;
            }
            if chosen
                .as_ref()
                .is_none_or(|(_, _, _, prev_t)| mtime >= *prev_t)
            {
                chosen = Some((src_root.clone(), stem.to_owned(), path, mtime));
            }
        }
        if chosen
            .as_ref()
            .is_some_and(|(_, s, _, _)| Some(s.as_str()) == hint_session_id)
        {
            break;
        }
    }

    let Some((src_agy_root, conv_id, src_db_path, _)) = chosen else {
        return Ok(None);
    };

    let matched_host_project = preferred_host_cwd.and_then(|host_cwd| {
        let host_uri = path_to_file_uri(host_cwd);
        lookup_antigravity_project_id_for_uri(real_user_home, &host_uri).map(|pid| (pid, host_uri))
    });
    let resolved_project_id = matched_host_project
        .as_ref()
        .map(|(pid, _)| pid.clone())
        .unwrap_or_else(|| "outside-of-project".to_owned());
    let linked_host_uri = matched_host_project.as_ref().map(|(_, u)| u.as_str());

    let (clean_db_bytes, step_count) = sanitize_and_checkpoint_antigravity_db(
        &src_db_path,
        &resolved_project_id,
        linked_host_uri,
    )?;
    let pbtxt_bytes =
        format!("title:\"{}\" tags:\"along\"\n", escape_pbtxt_string(title)).into_bytes();
    let workspace_uris_json = serde_json::to_string(&vec![path_to_file_uri(workspace)])
        .unwrap_or_else(|_| "[]".to_owned());

    // Optional sanitized transcript.jsonl + top-level markdown artifacts from `brain/<conv_id>/`.
    let mut transcript_bytes: Option<Vec<u8>> = None;
    let mut brain_mds: Vec<(String, Vec<u8>)> = Vec::new();
    let src_brain = src_agy_root.join("brain").join(&conv_id);
    if is_real_dir(&src_brain) {
        let sys_gen = src_brain.join(".system_generated");
        let logs_dir = sys_gen.join("logs");
        let tr_path = logs_dir.join("transcript.jsonl");
        if is_real_dir(&sys_gen) && is_real_dir(&logs_dir) && tr_path.exists() {
            if let Ok(bytes) = read_regular_nofollow_bounded(&tr_path, MAX_HISTORY_FILE_BYTES) {
                if validate_jsonl_bytes(&bytes).is_ok() {
                    transcript_bytes = Some(bytes);
                }
            }
        }
        if let Ok(entries) = fs::read_dir(&src_brain) {
            for entry in entries.flatten() {
                if brain_mds.len() >= MAX_BRAIN_MD_FILES {
                    break;
                }
                let p = entry.path();
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !name.ends_with(".md") || !is_safe_dir_slug(name) {
                    continue;
                }
                if let Ok(bytes) = read_regular_nofollow_bounded(&p, 2 * 1024 * 1024) {
                    if std::str::from_utf8(&bytes).is_ok() {
                        brain_mds.push((name.to_owned(), bytes));
                    }
                }
            }
        }
    }

    // Export to BOTH `~/.gemini/antigravity` (`Gemini.app` embedded Antigravity view &
    // `Antigravity.app` Desktop GUI) and `~/.gemini/antigravity-cli` (`agy conversations list` /
    // `agy --conversation`).
    let mut wrote_any = false;
    for dst_sub in ["antigravity", "antigravity-cli"] {
        let dst_conv_dir = ensure_dir_chain_not_symlink(
            real_user_home,
            Path::new(".gemini")
                .join(dst_sub)
                .join("conversations")
                .as_path(),
        )?;
        let dst_ann_dir = ensure_dir_chain_not_symlink(
            real_user_home,
            Path::new(".gemini")
                .join(dst_sub)
                .join("annotations")
                .as_path(),
        )?;

        // Write annotation first so when Desktop GUI reads `<conv_id>.db`, the
        // `[Along]` title & `along` tag annotation file is already present on disk.
        let _ =
            write_atomic_noclobber_0600(&dst_ann_dir, &format!("{conv_id}.pbtxt"), &pbtxt_bytes)?;

        if let Some(ref tr) = transcript_bytes {
            let dst_logs = ensure_dir_chain_not_symlink(
                real_user_home,
                Path::new(".gemini")
                    .join(dst_sub)
                    .join("brain")
                    .join(&conv_id)
                    .join(".system_generated/logs")
                    .as_path(),
            )?;
            let _ = write_atomic_noclobber_0600(&dst_logs, "transcript.jsonl", tr)?;
        }
        if !brain_mds.is_empty() {
            let dst_brain = ensure_dir_chain_not_symlink(
                real_user_home,
                Path::new(".gemini")
                    .join(dst_sub)
                    .join("brain")
                    .join(&conv_id)
                    .as_path(),
            )?;
            for (md_name, md_bytes) in &brain_mds {
                let _ = write_atomic_noclobber_0600(&dst_brain, md_name, md_bytes)?;
            }
        }

        if write_atomic_noclobber_0600(&dst_conv_dir, &format!("{conv_id}.db"), &clean_db_bytes)?
            .is_some()
        {
            wrote_any = true;
        }
    }

    // `Gemini.app` (`agy --hub --app_data_dir=antigravity`), `Antigravity.app`, and `agy` CLI read
    // their sidebar conversation lists from `conversation_summaries.db` and do not index newly
    // dropped `conversations/<conv_id>.db` files via FSEvents until cold-boot reconciliation.
    // Sync the summary row into BOTH `antigravity/conversation_summaries.db` and
    // `antigravity-cli/conversation_summaries.db` via WAL-safe `busy_timeout` + `INSERT OR IGNORE`,
    // rewriting `workspace_uris` to persistent `workspace` (`<contractor_root>/staging`) and
    // clearing `raw_summary` so no stale ephemeral sandbox path or unprefixed title leaks.
    let src_sum_db = src_agy_root.join("conversation_summaries.db");
    for dst_sub in ["antigravity", "antigravity-cli"] {
        let dst_sum_db = real_user_home
            .join(".gemini")
            .join(dst_sub)
            .join("conversation_summaries.db");
        if is_real_regular_file(&dst_sum_db) {
            let mut copied = false;
            if src_sum_db.exists() {
                let mut overrides = BTreeMap::new();
                overrides.insert("title".to_owned(), SqlValue::Text(title.to_owned()));
                overrides.insert("preview".to_owned(), SqlValue::Text(title.to_owned()));
                overrides.insert(
                    "workspace_uris".to_owned(),
                    SqlValue::Text(workspace_uris_json.clone()),
                );
                overrides.insert("source".to_owned(), SqlValue::Text(String::new()));
                overrides.insert(
                    "project_id".to_owned(),
                    SqlValue::Text(resolved_project_id.clone()),
                );
                overrides.insert(
                    "app_data_dir".to_owned(),
                    SqlValue::Text(dst_sub.to_owned()),
                );
                overrides.insert("raw_summary".to_owned(), SqlValue::Null);
                if let Ok(true) = copy_sqlite_row_noclobber(
                    &src_sum_db,
                    &dst_sum_db,
                    "conversation_summaries",
                    "conversation_id",
                    &conv_id,
                    &overrides,
                ) {
                    copied = true;
                }
            }
            if !copied {
                let _ = insert_fallback_antigravity_summary_row_noclobber(
                    &dst_sum_db,
                    &conv_id,
                    title,
                    &workspace_uris_json,
                    &resolved_project_id,
                    dst_sub,
                    step_count,
                );
            }
        }
    }

    if !wrote_any {
        return Ok(None);
    }

    // Best-effort hot notification to any live running `Antigravity.app` / `Gemini.app` hub daemons
    // (`~/.gemini/antigravity/daemon/hub_*.json`) so the archived session appears in the open
    // desktop GUI sidebar immediately without requiring an app restart.
    notify_live_antigravity_hubs_best_effort(real_user_home, &conv_id, title, &resolved_project_id);

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&conv_id),
        target_label: "Gemini.app (Antigravity), Antigravity.app & agy CLI".into(),
        resume_command: Some(format!(
            "cd {} && agy --conversation {}",
            shell_single_quote(workspace),
            conv_id
        )),
    }))
}

fn lookup_antigravity_project_id_for_uri(
    real_user_home: &Path,
    target_uri: &str,
) -> Option<String> {
    let sum_db = real_user_home.join(".gemini/antigravity/conversation_summaries.db");
    if !is_real_regular_file(&sum_db) {
        return None;
    }
    let conn = Connection::open_with_flags(
        &sum_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let _ = conn.busy_timeout(Duration::from_millis(500));
    let cols: BTreeSet<String> = table_column_names(&conn, "conversation_summaries")
        .ok()?
        .into_iter()
        .collect();
    if !cols.contains("project_id") || !cols.contains("workspace_uris") {
        return None;
    }
    let order_col = if cols.contains("last_modified_time") {
        "last_modified_time"
    } else if cols.contains("updated_at") {
        "updated_at"
    } else {
        "rowid"
    };
    let sql = format!(
        "SELECT project_id, workspace_uris FROM conversation_summaries
         WHERE project_id != '' AND project_id != 'outside-of-project' AND project_id != 'default-cli-project'
         ORDER BY {order_col} DESC LIMIT 200"
    );
    let mut stmt = conn.prepare(&sql).ok()?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .ok()?;
    for (pid, uris_raw) in rows.flatten() {
        if !is_safe_id_token(&pid) {
            continue;
        }
        if let Ok(uris) = serde_json::from_str::<Vec<String>>(&uris_raw) {
            if uris.iter().any(|u| {
                u == target_uri
                    || u.strip_suffix('/').unwrap_or(u)
                        == target_uri.strip_suffix('/').unwrap_or(target_uri)
            }) {
                return Some(pid);
            }
        }
    }
    None
}

fn encode_proto_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn encode_proto_bytes_field(field_num: u64, payload: &[u8], out: &mut Vec<u8>) {
    encode_proto_varint((field_num << 3) | 2, out);
    encode_proto_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

fn rewrite_antigravity_trajectory_metadata_blob(
    raw: &[u8],
    project_id: &str,
    linked_host_uri: Option<&str>,
) -> Vec<u8> {
    // Strip ephemeral sandbox workspace fields:
    //   1 = workspaces (`WorkspaceInfo`), 7 = workspace_uris, 18 = project_id, 19 = environment_id
    let drop_fields = [1u64, 7, 18, 19];
    let mut out = Vec::with_capacity(raw.len() + 128);
    let mut i = 0usize;
    let n = raw.len();
    let mut parse_ok = true;
    while i < n {
        let start = i;
        let mut tag = 0u64;
        let mut shift = 0u32;
        loop {
            if i >= n || shift >= 64 {
                parse_ok = false;
                break;
            }
            let b = raw[i];
            i += 1;
            tag |= u64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                break;
            }
            shift += 7;
        }
        if !parse_ok {
            break;
        }
        let field_num = tag >> 3;
        let wire_type = tag & 0x7;
        match wire_type {
            0 => {
                while i < n && (raw[i] & 0x80) != 0 {
                    i += 1;
                }
                if i >= n {
                    parse_ok = false;
                    break;
                }
                i += 1;
            }
            1 => {
                if i + 8 > n {
                    parse_ok = false;
                    break;
                }
                i += 8;
            }
            2 => {
                let mut len = 0u64;
                let mut lshift = 0u32;
                loop {
                    if i >= n || lshift >= 64 {
                        parse_ok = false;
                        break;
                    }
                    let b = raw[i];
                    i += 1;
                    len |= u64::from(b & 0x7F) << lshift;
                    if (b & 0x80) == 0 {
                        break;
                    }
                    lshift += 7;
                }
                if !parse_ok {
                    break;
                }
                let Ok(ulen) = usize::try_from(len) else {
                    parse_ok = false;
                    break;
                };
                if i.saturating_add(ulen) > n {
                    parse_ok = false;
                    break;
                }
                i += ulen;
            }
            5 => {
                if i + 4 > n {
                    parse_ok = false;
                    break;
                }
                i += 4;
            }
            _ => {
                parse_ok = false;
                break;
            }
        }
        if !drop_fields.contains(&field_num) {
            out.extend_from_slice(&raw[start..i]);
        }
    }
    if !parse_ok {
        return raw.to_vec();
    }
    if let Some(uri) = linked_host_uri {
        let mut ws_msg = Vec::new();
        encode_proto_bytes_field(1, uri.as_bytes(), &mut ws_msg);
        encode_proto_bytes_field(1, &ws_msg, &mut out);
        encode_proto_bytes_field(7, uri.as_bytes(), &mut out);
    }
    if !project_id.is_empty() {
        encode_proto_bytes_field(18, project_id.as_bytes(), &mut out);
    }
    out
}

fn notify_live_antigravity_hubs_best_effort(
    real_user_home: &Path,
    conv_id: &str,
    title: &str,
    project_id: &str,
) {
    let daemon_dir = real_user_home.join(".gemini/antigravity/daemon");
    if !is_real_dir(&daemon_dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(&daemon_dir) else {
        return;
    };
    for ent in entries.flatten().take(16) {
        let p = ent.path();
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.starts_with("hub_") || !fname.ends_with(".json") {
            continue;
        }
        let Ok(raw) = read_regular_nofollow_bounded(&p, 4096) else {
            continue;
        };
        let Ok(info) = serde_json::from_slice::<Value>(&raw) else {
            continue;
        };
        let Some(pid) = info.get("pid").and_then(Value::as_i64) else {
            continue;
        };
        let Some(port) = info
            .get("httpPort")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&pt| pt >= 1024)
        else {
            continue;
        };
        let Some(csrf) = info
            .get("csrfToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256 && !s.contains('\r') && !s.contains('\n'))
        else {
            continue;
        };
        #[cfg(unix)]
        {
            if pid <= 1 || unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
                continue;
            }
        }
        for (rpc_method, body_val) in [
            ("LoadTrajectory", json!({ "cascadeId": conv_id })),
            (
                "UpdateConversationAnnotations",
                json!({
                    "cascadeId": conv_id,
                    "annotations": { "title": title, "tags": ["along"] },
                    "mergeAnnotations": true
                }),
            ),
            (
                "JetboxWriteSummary",
                json!({ "cascadeId": conv_id, "projectId": project_id }),
            ),
        ] {
            let _ = post_loopback_connect_json(
                port,
                &format!("/exa.language_server_pb.LanguageServerService/{rpc_method}"),
                csrf,
                &body_val,
            );
        }
    }
}

fn post_loopback_connect_json(
    port: u16,
    path: &str,
    csrf_token: &str,
    payload: &Value,
) -> Result<(), String> {
    use std::io::Read;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};

    let body = serde_json::to_vec(payload).map_err(|e| e.to_string())?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_millis(400)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(600)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
    let mut pkt = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Content-Type: application/json\r\n\
         Connect-Protocol-Version: 1\r\n\
         x-codeium-csrf-token: {csrf_token}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    pkt.extend_from_slice(&body);
    stream.write_all(&pkt).map_err(|e| e.to_string())?;
    let mut resp_head = [0u8; 256];
    let _ = stream.read(&mut resp_head);
    Ok(())
}

fn sanitize_and_checkpoint_antigravity_db(
    src_db_path: &Path,
    project_id: &str,
    linked_host_uri: Option<&str>,
) -> Result<(Vec<u8>, i64), String> {
    let raw_db = read_regular_nofollow_bounded(src_db_path, MAX_HISTORY_FILE_BYTES)?;
    if raw_db.len() < 16 || &raw_db[..16] != b"SQLite format 3\0" {
        return Err("antigravity_history_invalid_sqlite_header".into());
    }

    let tmp_dir = TempDir::new().map_err(|e| format!("tempdir: {e}"))?;
    let staged_src = tmp_dir.path().join("src.db");
    fs::write(&staged_src, &raw_db).map_err(|e| e.to_string())?;

    // Antigravity's Go SQLite driver enables `SQLITE_FCNTL_PERSIST_WAL`, leaving a 0-byte `-wal`
    // file on disk after clean checkpoint/shutdown. Only stage `-wal` when non-empty.
    let wal_path = PathBuf::from(format!("{}-wal", src_db_path.to_string_lossy()));
    if let Some(raw_wal) = read_optional_wal_nofollow_bounded(&wal_path, MAX_HISTORY_FILE_BYTES)? {
        fs::write(tmp_dir.path().join("src.db-wal"), &raw_wal).map_err(|e| e.to_string())?;
    }

    let clean_dst = tmp_dir.path().join("clean.db");
    let step_count: i64;
    {
        let src_conn = Connection::open(&staged_src)
            .map_err(|e| format!("open staged antigravity sqlite: {e}"))?;
        let trigger_count: i64 = src_conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'trigger'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("inspect sqlite_master triggers: {e}"))?;
        if trigger_count != 0 {
            return Err("antigravity_history_refused_sqlite_triggers".into());
        }
        let table_count: i64 = src_conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('trajectory_meta', 'steps')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("inspect trajectory tables: {e}"))?;
        if table_count < 2 {
            return Err("antigravity_history_missing_trajectory_tables".into());
        }

        step_count = src_conn
            .query_row("SELECT count(*) FROM steps", [], |r| r.get(0))
            .unwrap_or(1)
            .max(1);

        // Normalize `trajectory_meta.source = 1` (GUI trajectory source rather than CLI `17`)
        // and strip ephemeral sandbox workspace URIs from `trajectory_metadata_blob` while
        // stamping `project_id` (`"outside-of-project"` or linked host project UUID) so
        // `Antigravity.app` and `Gemini.app` display the archived conversation in their sidebars.
        if let Ok(meta_cols) = table_column_names(&src_conn, "trajectory_meta") {
            if meta_cols.iter().any(|c| c == "source") {
                let _ = src_conn.execute("UPDATE trajectory_meta SET source = 1", []);
            }
        }
        let has_blob_table: i64 = src_conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'trajectory_metadata_blob'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if has_blob_table > 0 {
            if let Ok(raw_blob) = src_conn.query_row(
                "SELECT data FROM trajectory_metadata_blob WHERE id = 'main' LIMIT 1",
                [],
                |r| r.get::<_, Vec<u8>>(0),
            ) {
                let rewritten = rewrite_antigravity_trajectory_metadata_blob(
                    &raw_blob,
                    project_id,
                    linked_host_uri,
                );
                let _ = src_conn.execute(
                    "UPDATE trajectory_metadata_blob SET data = ?1 WHERE id = 'main'",
                    params![rewritten],
                );
            }
        }

        src_conn
            .execute(
                "VACUUM INTO ?1",
                params![clean_dst.to_string_lossy().as_ref()],
            )
            .map_err(|e| format!("sqlite vacuum into clean db: {e}"))?;
    }

    let bytes =
        fs::read(&clean_dst).map_err(|e| format!("read checkpointed antigravity db: {e}"))?;
    Ok((bytes, step_count))
}

fn path_to_file_uri(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut encoded = String::with_capacity(raw.len() + 16);
    for b in raw.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                encoded.push(*b as char)
            }
            other => encoded.push_str(&format!("%{other:02X}")),
        }
    }
    if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else {
        format!("file:///{encoded}")
    }
}

fn insert_fallback_antigravity_summary_row_noclobber(
    dst_db_path: &Path,
    conv_id: &str,
    title: &str,
    workspace_uris_json: &str,
    project_id: &str,
    app_data_dir: &str,
    step_count: i64,
) -> Result<bool, String> {
    let dst_conn = Connection::open(dst_db_path).map_err(|e| e.to_string())?;
    dst_conn
        .busy_timeout(Duration::from_millis(3000))
        .map_err(|e| e.to_string())?;
    let dst_cols: BTreeSet<String> = table_column_names(&dst_conn, "conversation_summaries")?
        .into_iter()
        .collect();
    if !dst_cols.contains("conversation_id") {
        return Ok(false);
    }

    let now_iso = Utc::now().format("%Y-%m-%d %H:%M:%S+00:00").to_string();
    let candidate_pairs: Vec<(&str, SqlValue)> = vec![
        ("conversation_id", SqlValue::Text(conv_id.to_owned())),
        ("title", SqlValue::Text(title.to_owned())),
        ("preview", SqlValue::Text(title.to_owned())),
        ("step_count", SqlValue::Integer(step_count)),
        ("last_modified_time", SqlValue::Text(now_iso.clone())),
        (
            "workspace_uris",
            SqlValue::Text(workspace_uris_json.to_owned()),
        ),
        (
            "status",
            SqlValue::Text("CASCADE_RUN_STATUS_IDLE".to_owned()),
        ),
        ("source", SqlValue::Text(String::new())),
        ("project_id", SqlValue::Text(project_id.to_owned())),
        ("agent_name", SqlValue::Text(String::new())),
        ("parent_conversation_id", SqlValue::Text(String::new())),
        ("nesting_depth", SqlValue::Integer(0)),
        ("battle_id", SqlValue::Text(String::new())),
        ("winning_conversation_id", SqlValue::Text(String::new())),
        ("not_fully_idle", SqlValue::Integer(0)),
        ("killed", SqlValue::Integer(0)),
        ("last_user_input_time", SqlValue::Text(now_iso)),
        ("last_user_input_step_index", SqlValue::Integer(0)),
        ("app_data_dir", SqlValue::Text(app_data_dir.to_owned())),
        ("raw_summary", SqlValue::Null),
        ("group_id", SqlValue::Text(String::new())),
    ];

    let mut cols = Vec::new();
    let mut vals = Vec::new();
    for (col, val) in candidate_pairs {
        if dst_cols.contains(col) {
            cols.push(format!("\"{col}\""));
            vals.push(val);
        }
    }
    let placeholders = (1..=cols.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "INSERT OR IGNORE INTO \"conversation_summaries\" ({}) VALUES ({placeholders})",
        cols.join(", ")
    );
    let changed = dst_conn
        .execute(&sql, params_from_iter(vals))
        .map_err(|e| e.to_string())?;
    Ok(changed > 0)
}

// MARK: - 2. Claude Code (`~/.claude/projects/<project-slug>/<session-id>.jsonl`)

fn sync_claude_history(
    job_home: &Path,
    raw_workspace: &Path,
    export_cwd: &Path,
    real_user_home: &Path,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let claude_dir = job_home.join(".claude");
    let projects_dir = claude_dir.join("projects");
    if !is_real_dir(&claude_dir) || !is_real_dir(&projects_dir) {
        return Ok(None);
    }

    let mut chosen: Option<(String, String, PathBuf, SystemTime)> = None;
    let entries = fs::read_dir(&projects_dir).map_err(|e| e.to_string())?;
    for proj_entry in entries.flatten() {
        let proj_path = proj_entry.path();
        let Some(proj_slug) = proj_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_dir_slug(proj_slug) || !is_real_dir(&proj_path) {
            continue;
        }
        let Ok(files) = fs::read_dir(&proj_path) else {
            continue;
        };
        for file_entry in files.flatten() {
            let fpath = file_entry.path();
            let Some(fname) = fpath.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(sid) = fname.strip_suffix(".jsonl") else {
                continue;
            };
            if !is_safe_id_token(sid) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&fpath) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            if hint_session_id == Some(sid) {
                chosen = Some((proj_slug.to_owned(), sid.to_owned(), fpath, mtime));
                break;
            }
            if chosen
                .as_ref()
                .is_none_or(|(_, _, _, prev_t)| mtime >= *prev_t)
            {
                chosen = Some((proj_slug.to_owned(), sid.to_owned(), fpath, mtime));
            }
        }
    }

    let Some((proj_slug, session_id, src_jsonl, _)) = chosen else {
        return Ok(None);
    };

    let raw_bytes = read_regular_nofollow_bounded(&src_jsonl, MAX_HISTORY_FILE_BYTES)?;
    validate_jsonl_bytes(&raw_bytes)?;
    let bytes = rewrite_jsonl_workspace_cwd(&raw_bytes, raw_workspace, export_cwd);

    let mut target_slugs = Vec::new();
    if let Some(exp_slug) = claude_project_slug(export_cwd) {
        target_slugs.push(exp_slug);
    }
    if let Some(home_slug) = claude_project_slug(real_user_home) {
        if !target_slugs.contains(&home_slug) {
            target_slugs.push(home_slug);
        }
    }
    if !target_slugs.contains(&proj_slug) {
        target_slugs.push(proj_slug);
    }

    let mut wrote = false;
    for slug in &target_slugs {
        if let Ok(dst_dir) = ensure_dir_chain_not_symlink(
            real_user_home,
            Path::new(".claude/projects").join(slug).as_path(),
        ) {
            if let Ok(Some(_)) =
                write_atomic_noclobber_0600(&dst_dir, &format!("{session_id}.jsonl"), &bytes)
            {
                wrote = true;
            }
        }
    }

    if !wrote {
        return Ok(None);
    }

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&session_id),
        target_label: "Claude Code TUI".into(),
        resume_command: Some(format!(
            "cd {} && claude --resume {}",
            shell_single_quote(export_cwd),
            session_id
        )),
    }))
}

fn claude_project_slug(path: &Path) -> Option<String> {
    let raw = path.to_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    let slug: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    is_safe_dir_slug(&slug).then_some(slug)
}

// MARK: - 3. Codex (`~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl` + `state_5.sqlite` + `session_index.jsonl`)

fn sync_codex_history(
    job_home: &Path,
    workspace: &Path,
    real_user_home: &Path,
    title: &str,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let codex_dir = job_home.join(".codex");
    let sessions_dir = codex_dir.join("sessions");
    if !is_real_dir(&codex_dir) || !is_real_dir(&sessions_dir) {
        return Ok(None);
    }

    let mut chosen: Option<(PathBuf, String, PathBuf, SystemTime)> = None;
    for y_ent in fs::read_dir(&sessions_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let y_path = y_ent.path();
        let Some(yyyy) = y_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if yyyy.len() != 4 || !yyyy.chars().all(|c| c.is_ascii_digit()) || !is_real_dir(&y_path) {
            continue;
        }
        let Ok(m_dir) = fs::read_dir(&y_path) else {
            continue;
        };
        for m_ent in m_dir.flatten() {
            let m_path = m_ent.path();
            let Some(mm) = m_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if mm.len() != 2 || !mm.chars().all(|c| c.is_ascii_digit()) || !is_real_dir(&m_path) {
                continue;
            }
            let Ok(d_dir) = fs::read_dir(&m_path) else {
                continue;
            };
            for d_ent in d_dir.flatten() {
                let d_path = d_ent.path();
                let Some(dd) = d_path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if dd.len() != 2 || !dd.chars().all(|c| c.is_ascii_digit()) || !is_real_dir(&d_path)
                {
                    continue;
                }
                let Ok(f_dir) = fs::read_dir(&d_path) else {
                    continue;
                };
                for f_ent in f_dir.flatten() {
                    let fpath = f_ent.path();
                    let Some(fname) = fpath.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if !fname.ends_with(".jsonl") || !is_safe_dir_slug(fname) {
                        continue;
                    }
                    let Ok(meta) = fs::symlink_metadata(&fpath) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        continue;
                    }
                    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                    let rel_dir = PathBuf::from(yyyy).join(mm).join(dd);
                    if let Some(hint) = hint_session_id {
                        if fname.contains(hint) {
                            chosen = Some((rel_dir, fname.to_owned(), fpath, mtime));
                            break;
                        }
                    }
                    if chosen
                        .as_ref()
                        .is_none_or(|(_, _, _, prev_t)| mtime >= *prev_t)
                    {
                        chosen = Some((rel_dir, fname.to_owned(), fpath, mtime));
                    }
                }
            }
        }
    }

    let Some((rel_date_dir, fname, src_rollout, _)) = chosen else {
        return Ok(None);
    };

    let raw_bytes = read_regular_nofollow_bounded(&src_rollout, MAX_HISTORY_FILE_BYTES)?;
    validate_jsonl_bytes(&raw_bytes)?;

    let thread_id = hint_session_id
        .map(str::to_owned)
        .or_else(|| extract_codex_thread_id_from_jsonl(&raw_bytes))
        .or_else(|| extract_codex_thread_id_from_filename(&fname))
        .ok_or_else(|| "codex_history_missing_thread_id".to_owned())?;

    let export_cwd_str = workspace.to_string_lossy().into_owned();
    let bytes = rewrite_codex_rollout_cwd(&raw_bytes, &export_cwd_str);

    let dst_day_dir = ensure_dir_chain_not_symlink(
        real_user_home,
        Path::new(".codex/sessions").join(&rel_date_dir).as_path(),
    )?;
    let Some(dst_rollout_path) = write_atomic_noclobber_0600(&dst_day_dir, &fname, &bytes)? else {
        return Ok(None);
    };

    // Sync paginated `thread_history_1.sqlite` rows when present; otherwise mark `history_mode = 'legacy'`
    // so Codex Desktop App reads and renders messages directly from `rollout_path`.
    let has_paginated_items =
        sync_codex_thread_history_noclobber(&codex_dir, real_user_home, &thread_id);
    let effective_history_mode = if has_paginated_items {
        "paginated"
    } else {
        "legacy"
    };

    // Index sync into `~/.codex/state_5.sqlite` (`projects`, `project_roots`, and `threads`) and `session_index.jsonl`.
    let dst_state_db = real_user_home.join(".codex/state_5.sqlite");
    if is_real_regular_file(&dst_state_db) {
        let along_project_id = ensure_codex_along_project(&dst_state_db, &export_cwd_str);
        let src_state_db = codex_dir.join("state_5.sqlite");
        let dst_rollout_str = dst_rollout_path.to_string_lossy().into_owned();
        let now_secs = Utc::now().timestamp();
        let now_ms = Utc::now().timestamp_millis();
        let mut copied_from_src = false;
        if src_state_db.exists() {
            let mut overrides = BTreeMap::new();
            overrides.insert(
                "rollout_path".into(),
                SqlValue::Text(dst_rollout_str.clone()),
            );
            overrides.insert("cwd".into(), SqlValue::Text(export_cwd_str.clone()));
            overrides.insert("source".into(), SqlValue::Text("vscode".into()));
            overrides.insert("thread_source".into(), SqlValue::Text("user".into()));
            overrides.insert("originator".into(), SqlValue::Text("Codex Desktop".into()));
            overrides.insert("title".into(), SqlValue::Text(title.to_owned()));
            overrides.insert("preview".into(), SqlValue::Text(title.to_owned()));
            overrides.insert("name".into(), SqlValue::Text(title.to_owned()));
            overrides.insert(
                "first_user_message".into(),
                SqlValue::Text(title.to_owned()),
            );
            overrides.insert("archived".into(), SqlValue::Integer(0));
            overrides.insert("memory_mode".into(), SqlValue::Text("enabled".into()));
            overrides.insert(
                "history_mode".into(),
                SqlValue::Text(effective_history_mode.into()),
            );
            overrides.insert("updated_at".into(), SqlValue::Integer(now_secs));
            overrides.insert("updated_at_ms".into(), SqlValue::Integer(now_ms));
            overrides.insert("recency_at".into(), SqlValue::Integer(now_secs));
            overrides.insert("recency_at_ms".into(), SqlValue::Integer(now_ms));
            if let Some(ref pid) = along_project_id {
                overrides.insert("project_id".into(), SqlValue::Text(pid.clone()));
            }
            if copy_sqlite_row_noclobber(
                &src_state_db,
                &dst_state_db,
                "threads",
                "id",
                &thread_id,
                &overrides,
            )
            .unwrap_or(false)
            {
                copied_from_src = true;
            }
        }
        if !copied_from_src {
            let _ = insert_fallback_codex_thread_row(
                &dst_state_db,
                &thread_id,
                &dst_rollout_str,
                workspace,
                title,
                effective_history_mode,
                along_project_id.as_deref(),
            );
        }
    }

    let _ = append_codex_session_index_noclobber(real_user_home, &thread_id, title);
    let _ = sync_codex_desktop_global_state_noclobber(real_user_home, &thread_id, &export_cwd_str);

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&thread_id),
        target_label: "ChatGPT.app (Codex) & codex CLI".into(),
        resume_command: Some(format!("codex resume {thread_id}")),
    }))
}

fn extract_codex_thread_id_from_jsonl(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    for line in text.lines().take(12) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        for ptr in ["/payload/id", "/id", "/thread_id", "/session_id"] {
            if let Some(s) = v.pointer(ptr).and_then(Value::as_str) {
                if is_safe_id_token(s) {
                    return Some(s.to_owned());
                }
            }
        }
    }
    None
}

fn is_uuid_36(s: &str) -> bool {
    s.len() == 36
        && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
        && s.matches('-').count() == 4
}

fn extract_codex_thread_id_from_filename(fname: &str) -> Option<String> {
    let stem = fname.strip_suffix(".jsonl")?;
    // Modern Codex names rollouts `rollout-YYYY-MM-DDTHH-MM-SS-<thread_id>_<session_id>.jsonl`.
    if stem.len() >= 73 {
        let dual = &stem[stem.len() - 73..];
        if dual.as_bytes().get(36) == Some(&b'_')
            && is_uuid_36(&dual[..36])
            && is_uuid_36(&dual[37..])
        {
            return Some(dual[..36].to_owned());
        }
    }
    if stem.len() >= 36 {
        let tail = &stem[stem.len() - 36..];
        if is_uuid_36(tail) {
            return Some(tail.to_owned());
        }
    }
    let clean = stem.strip_prefix("rollout-").unwrap_or(stem);
    is_safe_id_token(clean).then(|| clean.to_owned())
}

/// Rewrite `session_meta.payload.cwd` (and `runtime_workspace_roots`) on the opening line of a
/// Codex rollout JSONL file so opening/resuming in Codex Desktop or `codex resume` points to the
/// persistent `export_cwd` rather than an ephemeral sandbox job workspace.
fn rewrite_codex_rollout_cwd(bytes: &[u8], export_cwd: &str) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    let mut out = Vec::with_capacity(bytes.len() + 128);
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 {
            if let Ok(mut v) = serde_json::from_str::<Value>(line) {
                if v.get("type").and_then(Value::as_str) == Some("session_meta") {
                    if let Some(payload) = v.get_mut("payload").and_then(Value::as_object_mut) {
                        payload.insert("cwd".to_owned(), Value::String(export_cwd.to_owned()));
                        if payload
                            .get("originator")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .unwrap_or("")
                            .is_empty()
                        {
                            payload.insert(
                                "originator".to_owned(),
                                Value::String("Codex Desktop".to_owned()),
                            );
                        }
                        if payload.contains_key("runtime_workspace_roots") {
                            payload
                                .insert("runtime_workspace_roots".to_owned(), json!([export_cwd]));
                        }
                        if let Ok(rewritten) = serde_json::to_vec(&v) {
                            out.extend_from_slice(&rewritten);
                            out.push(b'\n');
                            continue;
                        }
                    }
                }
            }
        }
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out
}

const CODEX_ALONG_PROJECT_ID: &str = "019a10ec-c0de-7000-8000-a10e6c0de001";

/// Register (or look up) an `"Along Contractors"` project root in `~/.codex/state_5.sqlite` so
/// Codex Desktop App's project-scoped sidebar (`threads.cwd IN (...)` over `project_roots`)
/// renders all `[Along]` contractor runs cleanly under one project group.
fn ensure_codex_along_project(dst_state_db: &Path, export_cwd: &str) -> Option<String> {
    let conn = Connection::open(dst_state_db).ok()?;
    let _ = conn.busy_timeout(Duration::from_millis(3000));
    let tables_present: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('projects', 'project_roots')",
            [],
            |r| r.get(0),
        )
        .ok()?;
    if tables_present < 2 {
        return None;
    }

    if let Ok(existing_id) = conn.query_row(
        "SELECT project_id FROM project_roots WHERE path = ?1 LIMIT 1",
        params![export_cwd],
        |r| r.get::<_, String>(0),
    ) {
        return Some(existing_id);
    }

    let now_ms = Utc::now().timestamp_millis();
    let next_pos: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(position) + 1, 0) FROM projects",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);

    let _ = conn.execute(
        "INSERT OR IGNORE INTO projects (id, name, metadata, position, created_at_ms, updated_at_ms) VALUES (?1, ?2, '{}', ?3, ?4, ?4)",
        params![CODEX_ALONG_PROJECT_ID, "Along Contractors", next_pos, now_ms],
    );
    let _ = conn.execute(
        "INSERT OR IGNORE INTO project_roots (project_id, position, path) VALUES (?1, 0, ?2)",
        params![CODEX_ALONG_PROJECT_ID, export_cwd],
    );

    conn.query_row(
        "SELECT project_id FROM project_roots WHERE path = ?1 LIMIT 1",
        params![export_cwd],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

/// Best-effort copy of paginated turn/item rows for `thread_id` from `<job_home>/.codex/thread_history_1.sqlite`
/// into host `~/.codex/thread_history_1.sqlite`. Returns `true` when at least one `thread_items` row
/// exists in the destination database for `thread_id`.
fn sync_codex_thread_history_noclobber(
    src_codex_dir: &Path,
    real_user_home: &Path,
    thread_id: &str,
) -> bool {
    let src_th_db = src_codex_dir.join("thread_history_1.sqlite");
    let dst_th_db = real_user_home.join(".codex/thread_history_1.sqlite");
    if !src_th_db.exists() || !is_real_regular_file(&dst_th_db) {
        return false;
    }
    let Ok(raw_src) = read_regular_nofollow_bounded(&src_th_db, MAX_HISTORY_FILE_BYTES) else {
        return false;
    };
    if raw_src.len() < 16 || &raw_src[..16] != b"SQLite format 3\0" {
        return false;
    }
    let Ok(tmp_dir) = TempDir::new() else {
        return false;
    };
    let staged_src = tmp_dir.path().join("src_th.sqlite");
    if fs::write(&staged_src, &raw_src).is_err() {
        return false;
    }
    let wal_path = PathBuf::from(format!("{}-wal", src_th_db.to_string_lossy()));
    if let Ok(Some(raw_wal)) = read_optional_wal_nofollow_bounded(&wal_path, MAX_HISTORY_FILE_BYTES)
    {
        let _ = fs::write(tmp_dir.path().join("src_th.sqlite-wal"), &raw_wal);
    }

    let Ok(src_conn) = Connection::open_with_flags(
        &staged_src,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) else {
        return false;
    };
    let Ok(dst_conn) = Connection::open(&dst_th_db) else {
        return false;
    };
    let _ = dst_conn.busy_timeout(Duration::from_millis(3000));

    for table in [
        "thread_turns",
        "thread_items",
        "thread_history_projection_state",
    ] {
        let _ = copy_all_sqlite_rows_by_col_noclobber(
            &src_conn,
            &dst_conn,
            table,
            "thread_id",
            thread_id,
        );
    }

    dst_conn
        .query_row(
            "SELECT count(*) FROM thread_items WHERE thread_id = ?1",
            params![thread_id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0
}

fn insert_fallback_codex_thread_row(
    dst_state_db: &Path,
    thread_id: &str,
    rollout_path: &str,
    workspace: &Path,
    title: &str,
    history_mode: &str,
    project_id: Option<&str>,
) -> Result<(), String> {
    let conn = Connection::open(dst_state_db).map_err(|e| e.to_string())?;
    conn.busy_timeout(Duration::from_millis(3000))
        .map_err(|e| e.to_string())?;

    let mut stmt = conn
        .prepare("PRAGMA table_info(threads)")
        .map_err(|e| e.to_string())?;
    let cols_res = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)? != 0,
                r.get::<_, Option<String>>(4)?.is_some(),
            ))
        })
        .map_err(|e| e.to_string())?;

    let now_secs = Utc::now().timestamp();
    let now_ms = Utc::now().timestamp_millis();
    let cwd_str = workspace.to_string_lossy().into_owned();

    let mut col_names: Vec<String> = Vec::new();
    let mut values: Vec<SqlValue> = Vec::new();

    for col in cols_res.flatten() {
        let (name, col_type, not_null, has_default) = col;
        let known: Option<SqlValue> = match name.as_str() {
            "id" => Some(SqlValue::Text(thread_id.to_owned())),
            "rollout_path" => Some(SqlValue::Text(rollout_path.to_owned())),
            "created_at" | "updated_at" | "recency_at" => Some(SqlValue::Integer(now_secs)),
            "created_at_ms" | "updated_at_ms" | "recency_at_ms" => Some(SqlValue::Integer(now_ms)),
            "source" => Some(SqlValue::Text("vscode".into())),
            "thread_source" => Some(SqlValue::Text("user".into())),
            "originator" => Some(SqlValue::Text("Codex Desktop".into())),
            "model_provider" => Some(SqlValue::Text("openai".into())),
            "cwd" => Some(SqlValue::Text(cwd_str.clone())),
            "title" | "preview" | "first_user_message" | "name" => {
                Some(SqlValue::Text(title.to_owned()))
            }
            "sandbox_policy" => Some(SqlValue::Text("workspace-write".into())),
            "approval_mode" => Some(SqlValue::Text("on-request".into())),
            "memory_mode" => Some(SqlValue::Text("enabled".into())),
            "history_mode" => Some(SqlValue::Text(history_mode.to_owned())),
            "project_id" => project_id.map(|p| SqlValue::Text(p.to_owned())),
            "has_user_event" => Some(SqlValue::Integer(1)),
            "archived" => Some(SqlValue::Integer(0)),
            _ => None,
        };
        if let Some(val) = known {
            col_names.push(name);
            values.push(val);
        } else if not_null && !has_default {
            let upper = col_type.to_ascii_uppercase();
            let fallback = if upper.contains("INT") || upper.contains("BOOL") {
                SqlValue::Integer(0)
            } else if upper.contains("BLOB") {
                SqlValue::Blob(Vec::new())
            } else {
                SqlValue::Text(String::new())
            };
            col_names.push(name);
            values.push(fallback);
        }
    }

    if col_names.is_empty() {
        return Ok(());
    }
    let quoted_cols = col_names
        .iter()
        .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(", ");
    let placeholders = (1..=col_names.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("INSERT OR IGNORE INTO threads ({quoted_cols}) VALUES ({placeholders})");
    let _ = conn.execute(&sql, params_from_iter(values));
    Ok(())
}

fn append_codex_session_index_noclobber(
    real_user_home: &Path,
    thread_id: &str,
    title: &str,
) -> Result<(), String> {
    let codex_host = ensure_dir_chain_not_symlink(real_user_home, Path::new(".codex"))?;
    let idx_path = codex_host.join("session_index.jsonl");
    if let Ok(meta) = fs::symlink_metadata(&idx_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Ok(());
        }
        if let Ok(existing) = fs::read_to_string(&idx_path) {
            if existing.contains(thread_id) {
                return Ok(());
            }
        }
    }
    let mut line = serde_json::to_vec(&json!({
        "id": thread_id,
        "thread_name": title,
        "updated_at": Utc::now().to_rfc3339(),
    }))
    .map_err(|e| e.to_string())?;
    line.push(b'\n');

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&idx_path)
            .map_err(|e| e.to_string())?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&idx_path)
        .map_err(|e| e.to_string())?;

    file.write_all(&line).map_err(|e| e.to_string())?;
    Ok(())
}

/// Register the `"Along Contractors"` local project root (and assign `thread_id` to it when not
/// already assigned) in `~/.codex/.codex-global-state.json` so `ChatGPT.app` / Codex Desktop
/// surfaces Along contractor sessions directly in its project-grouped left sidebar.
fn sync_codex_desktop_global_state_noclobber(
    real_user_home: &Path,
    thread_id: &str,
    export_cwd: &str,
) -> Result<(), String> {
    let gs_path = real_user_home.join(".codex/.codex-global-state.json");
    if !is_real_regular_file(&gs_path) {
        return Ok(());
    }
    let raw = read_regular_nofollow_bounded(&gs_path, 16 * 1024 * 1024)?;
    let Ok(mut root) = serde_json::from_slice::<Value>(&raw) else {
        return Ok(());
    };
    let Some(obj) = root.as_object_mut() else {
        return Ok(());
    };

    const LOCAL_ALONG_PROJ_ID: &str = "local-a10e6c0de001a10e6c0de001a10e6c01";
    let now_ms = Utc::now().timestamp_millis();
    let mut target_proj_id = LOCAL_ALONG_PROJ_ID.to_owned();
    let mut dirty = false;

    let local_projects = obj
        .entry("local-projects".to_owned())
        .or_insert_with(|| json!({}));
    if let Some(lp_map) = local_projects.as_object_mut() {
        let existing_match = lp_map.iter().find_map(|(pid, pval)| {
            pval.get("rootPaths")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some(export_cwd)))
                .then(|| pid.clone())
        });
        if let Some(found_id) = existing_match {
            target_proj_id = found_id;
        } else if !lp_map.contains_key(LOCAL_ALONG_PROJ_ID) {
            lp_map.insert(
                LOCAL_ALONG_PROJ_ID.to_owned(),
                json!({
                    "id": LOCAL_ALONG_PROJ_ID,
                    "name": "Along Contractors",
                    "rootPaths": [export_cwd],
                    "createdAt": now_ms,
                    "updatedAt": now_ms,
                }),
            );
            dirty = true;
        }
    }

    let proj_order = obj
        .entry("project-order".to_owned())
        .or_insert_with(|| json!([]));
    if let Some(order_arr) = proj_order.as_array_mut() {
        if !order_arr
            .iter()
            .any(|v| v.as_str() == Some(target_proj_id.as_str()))
        {
            order_arr.push(Value::String(target_proj_id.clone()));
            dirty = true;
        }
    }

    let assignments = obj
        .entry("thread-project-assignments".to_owned())
        .or_insert_with(|| json!({}));
    if let Some(assign_map) = assignments.as_object_mut() {
        if !assign_map.contains_key(thread_id) {
            assign_map.insert(
                thread_id.to_owned(),
                json!({
                    "projectKind": "local",
                    "projectId": target_proj_id,
                }),
            );
            dirty = true;
        }
    }

    if !dirty {
        return Ok(());
    }

    let codex_dir = real_user_home.join(".codex");
    if !is_real_dir(&codex_dir) {
        return Ok(());
    }
    let serialized = serde_json::to_vec(&root).map_err(|e| e.to_string())?;
    let mut tmp = NamedTempFile::new_in(&codex_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = tmp
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600));
    }
    tmp.write_all(&serialized).map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    let _ = tmp.persist(&gs_path);
    Ok(())
}

// MARK: - 4. Grok (`~/.grok/sessions/<project-slug>/<session-id>/` + `session_search.sqlite`)

fn is_safe_grok_project_slug(s: &str) -> bool {
    (1..=240).contains(&s.len())
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '%'))
}

fn grok_percent_encode_cwd(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() + 16);
    for b in raw.as_bytes() {
        match *b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => out.push(*b as char),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn sync_grok_history(
    job_home: &Path,
    raw_workspace: &Path,
    workspace: &Path,
    real_user_home: &Path,
    title: &str,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let grok_dir = job_home.join(".grok");
    let sessions_dir = grok_dir.join("sessions");
    if !is_real_dir(&grok_dir) || !is_real_dir(&sessions_dir) {
        return Ok(None);
    }

    // Grok uses `.grok/sessions/<percent_encoded_cwd_or_hash>/<session_uuid>/*` (2-level),
    // `.grok/sessions/<percent_encoded_cwd>/<session_uuid>.jsonl` (flat file in encoded project dir),
    // or `.grok/sessions/<session_uuid>/*` (1-level).
    let mut candidates: Vec<(Option<String>, String, PathBuf, bool, SystemTime)> = Vec::new();
    for l1_ent in fs::read_dir(&sessions_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let l1_path = l1_ent.path();
        let Some(l1_name) = l1_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_grok_project_slug(l1_name) || !is_real_dir(&l1_path) {
            continue;
        }
        let mut saw_nested = false;
        if let Ok(l2_iter) = fs::read_dir(&l1_path) {
            for l2_ent in l2_iter.flatten() {
                let l2_path = l2_ent.path();
                let Some(l2_name) = l2_path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if is_safe_id_token(l2_name) && is_real_dir(&l2_path) {
                    saw_nested = true;
                    let mtime = fs::symlink_metadata(&l2_path)
                        .and_then(|m| m.modified())
                        .unwrap_or(UNIX_EPOCH);
                    candidates.push((
                        Some(l1_name.to_owned()),
                        l2_name.to_owned(),
                        l2_path,
                        true,
                        mtime,
                    ));
                } else if l2_name != "prompt_history.jsonl"
                    && is_safe_dir_slug(l2_name)
                    && is_allowed_grok_data_file(l2_name)
                    && is_real_regular_file(&l2_path)
                {
                    let stem = l2_name
                        .strip_suffix(".jsonl")
                        .or_else(|| l2_name.strip_suffix(".json"))
                        .unwrap_or(l2_name);
                    if is_safe_id_token(stem) {
                        saw_nested = true;
                        let mtime = fs::symlink_metadata(&l2_path)
                            .and_then(|m| m.modified())
                            .unwrap_or(UNIX_EPOCH);
                        candidates.push((
                            Some(l1_name.to_owned()),
                            stem.to_owned(),
                            l2_path,
                            false,
                            mtime,
                        ));
                    }
                }
            }
        }
        if !saw_nested && is_safe_id_token(l1_name) {
            let mtime = fs::symlink_metadata(&l1_path)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            candidates.push((None, l1_name.to_owned(), l1_path, true, mtime));
        }
    }

    candidates.sort_by(|a, b| {
        let a_hint = Some(a.1.as_str()) == hint_session_id;
        let b_hint = Some(b.1.as_str()) == hint_session_id;
        b_hint.cmp(&a_hint).then_with(|| b.4.cmp(&a.4))
    });

    let Some((opt_proj_slug, session_id, src_sess_entry, is_dir_entry, _)) =
        candidates.into_iter().next()
    else {
        return Ok(None);
    };

    let export_grok_slug = grok_percent_encode_cwd(workspace);
    let mut dst_proj_slugs: Vec<Option<String>> = Vec::new();
    match &opt_proj_slug {
        Some(orig_slug) => {
            if orig_slug.starts_with("%2F") || orig_slug.starts_with("%2f") {
                if is_safe_grok_project_slug(&export_grok_slug) {
                    dst_proj_slugs.push(Some(export_grok_slug.clone()));
                }
                let home_slug = grok_percent_encode_cwd(real_user_home);
                if is_safe_grok_project_slug(&home_slug) && home_slug != export_grok_slug {
                    dst_proj_slugs.push(Some(home_slug));
                }
            } else {
                dst_proj_slugs.push(Some(orig_slug.clone()));
                if is_safe_grok_project_slug(&export_grok_slug) {
                    dst_proj_slugs.push(Some(export_grok_slug.clone()));
                }
            }
        }
        None => dst_proj_slugs.push(None),
    }

    let mut wrote_files = 0usize;
    let mut search_excerpt = String::new();

    if is_dir_entry {
        let mut collected: Vec<(String, Vec<u8>)> = Vec::new();
        for f_ent in fs::read_dir(&src_sess_entry)
            .map_err(|e| e.to_string())?
            .flatten()
        {
            let fpath = f_ent.path();
            let Some(fname) = fpath.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_safe_dir_slug(fname) || !is_allowed_grok_data_file(fname) {
                continue;
            }
            let Ok(raw_bytes) = read_regular_nofollow_bounded(&fpath, MAX_HISTORY_FILE_BYTES)
            else {
                continue;
            };
            let Ok(text_utf8) = std::str::from_utf8(&raw_bytes) else {
                continue;
            };
            if fname.ends_with(".jsonl") && validate_jsonl_bytes(&raw_bytes).is_err() {
                continue;
            }
            if fname.ends_with(".json") && serde_json::from_slice::<Value>(&raw_bytes).is_err() {
                continue;
            }
            if search_excerpt.len() < 4096 {
                let take: String = text_utf8.chars().take(1024).collect();
                search_excerpt.push_str(&take);
                search_excerpt.push('\n');
            }
            let bytes = if fname.ends_with(".jsonl") {
                rewrite_jsonl_workspace_cwd(&raw_bytes, raw_workspace, workspace)
            } else {
                raw_bytes
            };
            collected.push((fname.to_owned(), bytes));
        }

        for slug_opt in &dst_proj_slugs {
            let rel_dst = match slug_opt {
                Some(proj) => Path::new(".grok/sessions").join(proj).join(&session_id),
                None => Path::new(".grok/sessions").join(&session_id),
            };
            let dst_sess_dir = ensure_dir_chain_not_symlink(real_user_home, &rel_dst)?;
            for (fname, bytes) in &collected {
                if write_atomic_noclobber_0600(&dst_sess_dir, fname, bytes)?.is_some() {
                    wrote_files += 1;
                }
            }
        }
    } else {
        let fname = src_sess_entry
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_owned();
        let raw_bytes = read_regular_nofollow_bounded(&src_sess_entry, MAX_HISTORY_FILE_BYTES)?;
        if !validate_text_transcript_file(&fname, &raw_bytes) {
            return Ok(None);
        }
        if let Ok(text_utf8) = std::str::from_utf8(&raw_bytes) {
            let take: String = text_utf8.chars().take(1024).collect();
            search_excerpt.push_str(&take);
        }
        let bytes = if fname.ends_with(".jsonl") {
            rewrite_jsonl_workspace_cwd(&raw_bytes, raw_workspace, workspace)
        } else {
            raw_bytes
        };
        for slug_opt in &dst_proj_slugs {
            let rel_dst = match slug_opt {
                Some(proj) => Path::new(".grok/sessions").join(proj),
                None => Path::new(".grok/sessions").to_path_buf(),
            };
            let dst_dir = ensure_dir_chain_not_symlink(real_user_home, &rel_dst)?;
            if write_atomic_noclobber_0600(&dst_dir, &fname, &bytes)?.is_some() {
                wrote_files += 1;
            }
        }
    }

    // Also copy sibling `<project_slug>/*.jsonl` index files (non-clobber) if present.
    if let Some(ref proj) = opt_proj_slug {
        let src_proj_dir = sessions_dir.join(proj);
        for slug_opt in &dst_proj_slugs {
            let Some(dst_slug) = slug_opt.as_deref() else {
                continue;
            };
            let dst_proj_dir = ensure_dir_chain_not_symlink(
                real_user_home,
                Path::new(".grok/sessions").join(dst_slug).as_path(),
            )?;
            if let Ok(p_iter) = fs::read_dir(&src_proj_dir) {
                for p_ent in p_iter.flatten() {
                    let p_path = p_ent.path();
                    let Some(pname) = p_path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if pname.ends_with(".jsonl") && is_safe_dir_slug(pname) {
                        if let Ok(bytes) = read_regular_nofollow_bounded(&p_path, 4 * 1024 * 1024) {
                            if validate_jsonl_bytes(&bytes).is_ok() {
                                let _ = write_atomic_noclobber_0600(&dst_proj_dir, pname, &bytes)?;
                            }
                        }
                    }
                }
            }
        }
    }

    if wrote_files == 0 {
        return Ok(None);
    }

    // Best-effort FTS search index entry in `~/.grok/sessions/session_search.sqlite`.
    let dst_search_db = real_user_home.join(".grok/sessions/session_search.sqlite");
    if is_real_regular_file(&dst_search_db) {
        let _ = insert_grok_search_doc_noclobber(
            &dst_search_db,
            &session_id,
            workspace,
            title,
            &search_excerpt,
        );
    }

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&session_id),
        target_label: "Grok Dashboard & TUI".into(),
        resume_command: Some(format!(
            "cd {} && grok --resume {}",
            shell_single_quote(workspace),
            session_id
        )),
    }))
}

fn is_allowed_grok_data_file(fname: &str) -> bool {
    (fname.ends_with(".json")
        || fname.ends_with(".jsonl")
        || fname.ends_with(".md")
        || fname.ends_with(".txt"))
        && !fname.ends_with(".lock")
        && !fname.ends_with(".tmp")
}

fn insert_grok_search_doc_noclobber(
    dst_search_db: &Path,
    session_id: &str,
    workspace: &Path,
    title: &str,
    content_excerpt: &str,
) -> Result<(), String> {
    let conn = Connection::open(dst_search_db).map_err(|e| e.to_string())?;
    conn.busy_timeout(Duration::from_millis(3000))
        .map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(content_excerpt.as_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    let now_secs = Utc::now().timestamp();
    let cwd_str = workspace.to_string_lossy().into_owned();
    let _ = conn.execute(
        "INSERT OR IGNORE INTO session_docs (session_id, cwd, updated_at, title, content, content_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![session_id, cwd_str, now_secs, title, content_excerpt, hash_hex],
    );
    Ok(())
}

// MARK: - 5. Kimi Code (`~/.kimi-code/sessions/...` + `database/session-index-v5.sqlite` + `session_index.jsonl`)

fn sync_kimi_history(
    job_home: &Path,
    export_cwd: &Path,
    real_user_home: &Path,
    title: &str,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let kimi_dir = job_home.join(".kimi-code");
    let sessions_dir = kimi_dir.join("sessions");
    if !is_real_dir(&kimi_dir) || !is_real_dir(&sessions_dir) {
        return Ok(None);
    }

    // Kimi Code stores sessions under `.kimi-code/sessions/<workspace_id>/<session_dir>/*`
    // or 1-level `.kimi-code/sessions/<session_dir>/*`.
    let mut candidates: Vec<(Option<String>, String, PathBuf, SystemTime)> = Vec::new();
    for l1_ent in fs::read_dir(&sessions_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let l1_path = l1_ent.path();
        let Some(l1_name) = l1_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if l1_name.starts_with('.') || !is_safe_dir_slug(l1_name) || !is_real_dir(&l1_path) {
            continue;
        }
        let mut saw_nested = false;
        if let Ok(l2_iter) = fs::read_dir(&l1_path) {
            for l2_ent in l2_iter.flatten() {
                let l2_path = l2_ent.path();
                let Some(l2_name) = l2_path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !l2_name.starts_with('.') && is_safe_id_token(l2_name) && is_real_dir(&l2_path) {
                    saw_nested = true;
                    let mtime = fs::symlink_metadata(&l2_path)
                        .and_then(|m| m.modified())
                        .unwrap_or(UNIX_EPOCH);
                    candidates.push((Some(l1_name.to_owned()), l2_name.to_owned(), l2_path, mtime));
                }
            }
        }
        if !saw_nested && is_safe_id_token(l1_name) {
            let mtime = fs::symlink_metadata(&l1_path)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            candidates.push((None, l1_name.to_owned(), l1_path, mtime));
        }
    }

    candidates.sort_by(|a, b| {
        let a_clean = a.1.strip_prefix("session_").unwrap_or(a.1.as_str());
        let b_clean = b.1.strip_prefix("session_").unwrap_or(b.1.as_str());
        let a_hint = hint_session_id.is_some_and(|h| h == a.1 || h == a_clean);
        let b_hint = hint_session_id.is_some_and(|h| h == b.1 || h == b_clean);
        b_hint.cmp(&a_hint).then_with(|| b.3.cmp(&a.3))
    });

    let Some((opt_ws_id, raw_sess_dir_name, src_sess_dir, _)) = candidates.into_iter().next()
    else {
        return Ok(None);
    };

    let rel_dst = match &opt_ws_id {
        Some(ws_id) => Path::new(".kimi-code/sessions")
            .join(ws_id)
            .join(&raw_sess_dir_name),
        None => Path::new(".kimi-code/sessions").join(&raw_sess_dir_name),
    };
    let wrote = copy_sanitized_session_tree_noclobber(real_user_home, &src_sess_dir, &rel_dst, 0)?;
    if wrote == 0 {
        return Ok(None);
    }

    let clean_session_id = raw_sess_dir_name
        .strip_prefix("session_")
        .unwrap_or(&raw_sess_dir_name)
        .to_owned();
    let export_cwd_str = export_cwd.to_string_lossy().into_owned();

    // Sync into `~/.kimi-code/database/session-index-v5.sqlite` when `Kimi Code.app` DB exists.
    let dst_idx_db = real_user_home.join(".kimi-code/database/session-index-v5.sqlite");
    if is_real_regular_file(&dst_idx_db) {
        let src_idx_db = kimi_dir.join("database/session-index-v5.sqlite");
        let now_ms = Utc::now().timestamp_millis();
        let mut copied = false;
        if src_idx_db.exists() {
            let mut ov = BTreeMap::new();
            ov.insert("cwd".into(), SqlValue::Text(export_cwd_str.clone()));
            ov.insert("title".into(), SqlValue::Text(title.to_owned()));
            ov.insert("archived".into(), SqlValue::Integer(0));
            ov.insert("visibility_mask".into(), SqlValue::Integer(0));
            ov.insert("updated_at".into(), SqlValue::Integer(now_ms));
            for cand_pk in [&clean_session_id, &raw_sess_dir_name] {
                if copy_sqlite_row_noclobber(
                    &src_idx_db,
                    &dst_idx_db,
                    "session_summary",
                    "id",
                    cand_pk,
                    &ov,
                )
                .unwrap_or(false)
                {
                    copied = true;
                    break;
                }
            }
        }
        if !copied {
            if let Ok(conn) = Connection::open(&dst_idx_db) {
                let _ = conn.busy_timeout(Duration::from_millis(3000));
                let _ = conn.execute(
                    "INSERT OR IGNORE INTO session_summary (id, created_at, updated_at, archived, cwd, title, last_prompt, client_kind, visibility_mask, extra) VALUES (?1, ?2, ?2, 0, ?3, ?4, ?4, 'desktop', 0, '{}')",
                    params![clean_session_id, now_ms, export_cwd_str, title],
                );
            }
        }
    }

    // Touch `.kimi-code/sessions/.index-dirty` on every sync so `Kimi Code.app` rescans session folders.
    let host_sessions = real_user_home.join(".kimi-code/sessions");
    if is_real_dir(&host_sessions) {
        let dirty = host_sessions.join(".index-dirty");
        if fs::symlink_metadata(&dirty).is_err() {
            let _ = write_atomic_noclobber_0600(&host_sessions, ".index-dirty", b"1\n");
        } else if is_real_regular_file(&dirty) {
            let ts_payload = format!("{}\n", Utc::now().timestamp_millis()).into_bytes();
            if let Ok(mut tmp) = NamedTempFile::new_in(&host_sessions) {
                let _ = tmp.write_all(&ts_payload);
                let _ = tmp.persist(&dirty);
            }
        }
    }

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&clean_session_id),
        target_label: "Kimi Code.app & kimi CLI".into(),
        resume_command: Some(format!(
            "cd {} && kimi --session {}",
            shell_single_quote(export_cwd),
            clean_session_id
        )),
    }))
}

// MARK: - 6. MiniMax Code (`~/.minimax/v2/sessions/...` + `v2/sqlite/runtime-state.sqlite`)

fn sync_minimax_history(
    job_home: &Path,
    export_cwd: &Path,
    real_user_home: &Path,
    title: &str,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let mm_dir = job_home.join(".minimax");
    if !is_real_dir(&mm_dir) {
        return Ok(None);
    }

    let mut chosen: Option<(&str, String, PathBuf, bool, SystemTime)> = None;
    for rel_sub in ["v2/sessions", "sessions"] {
        let s_root = mm_dir.join(rel_sub);
        if !is_real_dir(&s_root) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&s_root) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            if meta.is_dir() && is_safe_id_token(name) {
                if hint_session_id == Some(name) {
                    chosen = Some((rel_sub, name.to_owned(), p, true, mtime));
                    break;
                }
                if chosen.as_ref().is_none_or(|c| mtime >= c.4) {
                    chosen = Some((rel_sub, name.to_owned(), p, true, mtime));
                }
            } else if meta.is_file() && is_safe_dir_slug(name) && is_allowed_grok_data_file(name) {
                let stem = name
                    .strip_suffix(".jsonl")
                    .or_else(|| name.strip_suffix(".json"))
                    .unwrap_or(name);
                if !is_safe_id_token(stem) {
                    continue;
                }
                if hint_session_id == Some(stem) {
                    chosen = Some((rel_sub, stem.to_owned(), p, false, mtime));
                    break;
                }
                if chosen.as_ref().is_none_or(|c| mtime >= c.4) {
                    chosen = Some((rel_sub, stem.to_owned(), p, false, mtime));
                }
            }
        }
    }

    let export_cwd_str = export_cwd.to_string_lossy().into_owned();
    let mut synced_id: Option<String> = None;

    if let Some((rel_sub, sid, src_path, is_dir, _)) = chosen {
        let base_rel = Path::new(".minimax").join(rel_sub);
        if is_dir {
            let rel_dst = base_rel.join(&sid);
            if copy_sanitized_session_tree_noclobber(real_user_home, &src_path, &rel_dst, 0)? > 0 {
                synced_id = Some(sid);
            }
        } else {
            let fname = src_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let bytes = read_regular_nofollow_bounded(&src_path, MAX_HISTORY_FILE_BYTES)?;
            if validate_text_transcript_file(fname, &bytes) {
                let dst_dir = ensure_dir_chain_not_symlink(real_user_home, &base_rel)?;
                if write_atomic_noclobber_0600(&dst_dir, fname, &bytes)?.is_some() {
                    synced_id = Some(sid);
                }
            }
        }
    }

    // Also sync `v2/sqlite/runtime-state.sqlite` (`local_runtime_sessions`) when `MiniMax Code.app` DB exists.
    let src_rt_db = mm_dir.join("v2/sqlite/runtime-state.sqlite");
    let dst_rt_db = real_user_home.join(".minimax/v2/sqlite/runtime-state.sqlite");
    if is_real_regular_file(&dst_rt_db) {
        let now_ms = Utc::now().timestamp_millis();
        if synced_id.is_none() && src_rt_db.exists() {
            if let Ok(raw_src) = read_regular_nofollow_bounded(&src_rt_db, MAX_HISTORY_FILE_BYTES) {
                if raw_src.len() >= 16 && &raw_src[..16] == b"SQLite format 3\0" {
                    if let Ok(tmp_dir) = TempDir::new() {
                        let staged = tmp_dir.path().join("mm.sqlite");
                        if fs::write(&staged, &raw_src).is_ok() {
                            if let Ok(conn) = Connection::open(&staged) {
                                if let Ok(found_sid) = conn.query_row(
                                    "SELECT session_id FROM local_runtime_sessions ORDER BY updated_at_ms DESC LIMIT 1",
                                    [],
                                    |r| r.get::<_, String>(0),
                                ) {
                                    if is_safe_id_token(&found_sid) {
                                        synced_id = Some(found_sid);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if let Some(ref sid) = synced_id {
            let mut copied = false;
            if src_rt_db.exists() {
                let mut ov = BTreeMap::new();
                ov.insert("title".into(), SqlValue::Text(title.to_owned()));
                ov.insert(
                    "workspace_dir".into(),
                    SqlValue::Text(export_cwd_str.clone()),
                );
                ov.insert(
                    "project_workspace_dir".into(),
                    SqlValue::Text(export_cwd_str.clone()),
                );
                ov.insert("visibility".into(), SqlValue::Text("visible".into()));
                ov.insert("archived".into(), SqlValue::Integer(0));
                ov.insert("updated_at_ms".into(), SqlValue::Integer(now_ms));
                if copy_sqlite_row_noclobber(
                    &src_rt_db,
                    &dst_rt_db,
                    "local_runtime_sessions",
                    "session_id",
                    sid,
                    &ov,
                )
                .unwrap_or(false)
                {
                    copied = true;
                }
            }
            if !copied {
                if let Ok(conn) = Connection::open(&dst_rt_db) {
                    let _ = conn.busy_timeout(Duration::from_millis(3000));
                    let rec_json = serde_json::to_string(&json!({
                        "sessionId": sid,
                        "title": title,
                        "workspaceDir": export_cwd_str,
                        "updatedAtMs": now_ms,
                    }))
                    .unwrap_or_else(|_| "{}".into());
                    let _ = conn.execute(
                        "INSERT OR IGNORE INTO local_runtime_sessions (session_id, record_json, updated_at_ms, created_at_ms, title, workspace_dir, project_workspace_dir, visibility, archived) VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?5, 'visible', 0)",
                        params![sid, rec_json, now_ms, title, export_cwd_str],
                    );
                }
            }
        }
    }

    let Some(session_id) = synced_id else {
        return Ok(None);
    };

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&session_id),
        target_label: "MiniMax Code.app & mcode CLI".into(),
        resume_command: Some(format!(
            "cd {} && mcode --resume {}",
            shell_single_quote(export_cwd),
            session_id
        )),
    }))
}

// MARK: - 7. DeepSeek (`~/.dsh/sessions/<project-slug>/<session-id>/session.v4.jsonl.zstd`)

fn sync_deepseek_history(
    job_home: &Path,
    export_cwd: &Path,
    real_user_home: &Path,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let dsh_dir = job_home.join(".dsh");
    let sessions_dir = dsh_dir.join("sessions");
    if !is_real_dir(&dsh_dir) || !is_real_dir(&sessions_dir) {
        return Ok(None);
    }

    let mut chosen: Option<(String, String, PathBuf, SystemTime)> = None;
    for proj_ent in fs::read_dir(&sessions_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let proj_path = proj_ent.path();
        let Some(proj_slug) = proj_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_dir_slug(proj_slug) || !is_real_dir(&proj_path) {
            continue;
        }
        let Ok(sess_iter) = fs::read_dir(&proj_path) else {
            continue;
        };
        for s_ent in sess_iter.flatten() {
            let s_path = s_ent.path();
            let Some(sid) = s_path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !is_safe_id_token(sid) || !is_real_dir(&s_path) {
                continue;
            }
            let mtime = fs::symlink_metadata(&s_path)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            if hint_session_id == Some(sid) {
                chosen = Some((proj_slug.to_owned(), sid.to_owned(), s_path, mtime));
                break;
            }
            if chosen.as_ref().is_none_or(|c| mtime >= c.3) {
                chosen = Some((proj_slug.to_owned(), sid.to_owned(), s_path, mtime));
            }
        }
    }

    let Some((src_slug, session_id, src_sess_dir, _)) = chosen else {
        return Ok(None);
    };

    let mut validated_files: Vec<(String, Vec<u8>)> = Vec::new();
    for f_ent in fs::read_dir(&src_sess_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let fpath = f_ent.path();
        let Some(fname) = fpath.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_dir_slug(fname) || fname.ends_with(".lock") || fname.ends_with(".tmp") {
            continue;
        }
        let Ok(bytes) = read_regular_nofollow_bounded(&fpath, MAX_HISTORY_FILE_BYTES) else {
            continue;
        };
        let valid = if fname.ends_with(".jsonl.zstd") || fname.ends_with(".zst") {
            // Standard RFC 8878 Zstandard frame magic header `0xFD2FB528` (little-endian).
            bytes.len() >= 8 && bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD]
        } else {
            validate_text_transcript_file(fname, &bytes)
        };
        if valid {
            validated_files.push((fname.to_owned(), bytes));
        }
    }

    if validated_files.is_empty() {
        return Ok(None);
    }

    let mut target_slugs = vec![src_slug];
    if let Some(exp_slug) = dsh_workspace_slug(export_cwd) {
        if !target_slugs.contains(&exp_slug) {
            target_slugs.push(exp_slug);
        }
    }

    let mut wrote = false;
    for slug in &target_slugs {
        let dst_dir = ensure_dir_chain_not_symlink(
            real_user_home,
            Path::new(".dsh/sessions")
                .join(slug)
                .join(&session_id)
                .as_path(),
        )?;
        for (fname, bytes) in &validated_files {
            if write_atomic_noclobber_0600(&dst_dir, fname, bytes)?.is_some() {
                wrote = true;
            }
        }
    }

    if !wrote {
        return Ok(None);
    }

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&session_id),
        target_label: "DeepSeek Harness.app & dsh CLI".into(),
        resume_command: Some(format!(
            "cd {} && dsh tui --resume {}",
            shell_single_quote(export_cwd),
            session_id
        )),
    }))
}

fn dsh_workspace_slug(path: &Path) -> Option<String> {
    let raw = path.to_str()?.trim().trim_matches('/');
    if raw.is_empty() {
        return None;
    }
    let body: String = raw
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let slug = format!("--{body}--");
    is_safe_dir_slug(&slug).then_some(slug)
}

// MARK: - 8. Qwen Code (`~/.qwen/projects/<project-slug>/chats/<session-id>.jsonl`)

fn sync_qwen_history(
    job_home: &Path,
    raw_workspace: &Path,
    export_cwd: &Path,
    real_user_home: &Path,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let qwen_dir = job_home.join(".qwen");
    let projects_dir = qwen_dir.join("projects");
    if !is_real_dir(&qwen_dir) || !is_real_dir(&projects_dir) {
        return Ok(None);
    }

    let mut chosen: Option<(String, String, String, PathBuf, SystemTime)> = None;
    for proj_ent in fs::read_dir(&projects_dir)
        .map_err(|e| e.to_string())?
        .flatten()
    {
        let proj_path = proj_ent.path();
        let Some(proj_slug) = proj_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_safe_dir_slug(proj_slug) || !is_real_dir(&proj_path) {
            continue;
        }
        let chats_dir = proj_path.join("chats");
        let scan_dir = if is_real_dir(&chats_dir) {
            chats_dir
        } else {
            proj_path.clone()
        };
        let Ok(files) = fs::read_dir(&scan_dir) else {
            continue;
        };
        for f_ent in files.flatten() {
            let fpath = f_ent.path();
            let Some(fname) = fpath.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if fname.ends_with(".runtime.json") || !is_safe_dir_slug(fname) {
                continue;
            }
            let Some(sid) = fname
                .strip_suffix(".jsonl")
                .or_else(|| fname.strip_suffix(".json"))
            else {
                continue;
            };
            if !is_safe_id_token(sid) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&fpath) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            if hint_session_id == Some(sid) {
                chosen = Some((
                    proj_slug.to_owned(),
                    sid.to_owned(),
                    fname.to_owned(),
                    fpath,
                    mtime,
                ));
                break;
            }
            if chosen.as_ref().is_none_or(|c| mtime >= c.4) {
                chosen = Some((
                    proj_slug.to_owned(),
                    sid.to_owned(),
                    fname.to_owned(),
                    fpath,
                    mtime,
                ));
            }
        }
    }

    let Some((src_slug, session_id, fname, src_file, _)) = chosen else {
        return Ok(None);
    };

    let raw_bytes = read_regular_nofollow_bounded(&src_file, MAX_HISTORY_FILE_BYTES)?;
    if !validate_text_transcript_file(&fname, &raw_bytes) {
        return Err("qwen_history_invalid_transcript".into());
    }
    let bytes = if fname.ends_with(".jsonl") {
        rewrite_jsonl_workspace_cwd(&raw_bytes, raw_workspace, export_cwd)
    } else {
        raw_bytes
    };

    let mut target_slugs = Vec::new();
    if let Some(exp_slug) = claude_project_slug(export_cwd) {
        target_slugs.push(exp_slug);
    }
    if !target_slugs.contains(&src_slug) {
        target_slugs.push(src_slug);
    }

    let mut wrote = false;
    for slug in &target_slugs {
        let dst_dir = ensure_dir_chain_not_symlink(
            real_user_home,
            Path::new(".qwen/projects")
                .join(slug)
                .join("chats")
                .as_path(),
        )?;
        if write_atomic_noclobber_0600(&dst_dir, &fname, &bytes)?.is_some() {
            wrote = true;
        }
    }

    if !wrote {
        return Ok(None);
    }

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&session_id),
        target_label: "Qwen Code TUI".into(),
        resume_command: Some(format!(
            "cd {} && qwen --resume {}",
            shell_single_quote(export_cwd),
            session_id
        )),
    }))
}

// MARK: - 9. GLM / ZCode (`~/.zcode/cli/db/db.sqlite` & `~/.zcode/v2/...`)

fn sync_zcode_history(
    job_home: &Path,
    export_cwd: &Path,
    real_user_home: &Path,
    title: &str,
    hint_session_id: Option<&str>,
) -> Result<Option<SyncedSessionHistoryView>, String> {
    let zcode_dir = job_home.join(".zcode");
    if !is_real_dir(&zcode_dir) {
        return Ok(None);
    }

    let src_db = zcode_dir.join("cli/db/db.sqlite");
    if !src_db.exists() {
        return Ok(None);
    }
    let raw_db = read_regular_nofollow_bounded(&src_db, MAX_HISTORY_FILE_BYTES)?;
    if raw_db.len() < 16 || &raw_db[..16] != b"SQLite format 3\0" {
        return Err("zcode_history_invalid_sqlite_header".into());
    }

    let tmp_dir = TempDir::new().map_err(|e| e.to_string())?;
    let staged_src = tmp_dir.path().join("zcode_src.sqlite");
    fs::write(&staged_src, &raw_db).map_err(|e| e.to_string())?;
    let wal_path = PathBuf::from(format!("{}-wal", src_db.to_string_lossy()));
    if let Some(raw_wal) = read_optional_wal_nofollow_bounded(&wal_path, MAX_HISTORY_FILE_BYTES)? {
        fs::write(tmp_dir.path().join("zcode_src.sqlite-wal"), &raw_wal)
            .map_err(|e| e.to_string())?;
    }

    let src_conn = Connection::open(&staged_src).map_err(|e| e.to_string())?;
    let trigger_count: i64 = src_conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'trigger'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())?;
    if trigger_count != 0 {
        return Err("zcode_history_refused_sqlite_triggers".into());
    }

    let tables: Vec<String> = {
        let mut stmt = src_conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        rows.flatten().collect()
    };

    let export_cwd_str = export_cwd.to_string_lossy().into_owned();
    let mut detected_sid: Option<String> = hint_session_id.map(str::to_owned);
    for sess_tbl in ["sessions", "session", "conversations"] {
        if tables.iter().any(|t| t == sess_tbl) {
            let cols = table_column_names(&src_conn, sess_tbl).unwrap_or_default();
            let id_col = ["id", "session_id"]
                .into_iter()
                .find(|c| cols.iter().any(|ec| ec == c));
            if let Some(idc) = id_col {
                if detected_sid.is_none() {
                    let q = format!("SELECT \"{idc}\" FROM \"{sess_tbl}\" LIMIT 1");
                    if let Ok(found) = src_conn.query_row(&q, [], |r| r.get::<_, String>(0)) {
                        if is_safe_id_token(&found) {
                            detected_sid = Some(found);
                        }
                    }
                }
                if cols.iter().any(|c| c == "title") {
                    let _ = src_conn.execute(
                        &format!("UPDATE \"{sess_tbl}\" SET \"title\" = ?1"),
                        params![title],
                    );
                }
                for cwd_col in ["cwd", "workspace", "working_directory", "project_dir"] {
                    if cols.iter().any(|c| c == cwd_col) {
                        let _ = src_conn.execute(
                            &format!("UPDATE \"{sess_tbl}\" SET \"{cwd_col}\" = ?1"),
                            params![export_cwd_str],
                        );
                    }
                }
            }
        }
    }

    let Some(session_id) = detected_sid else {
        return Ok(None);
    };

    let dst_cli_db_dir = ensure_dir_chain_not_symlink(real_user_home, Path::new(".zcode/cli/db"))?;
    let dst_cli_db = dst_cli_db_dir.join("db.sqlite");
    let mut wrote = false;

    if is_real_regular_file(&dst_cli_db) {
        let dst_conn = Connection::open(&dst_cli_db).map_err(|e| e.to_string())?;
        let _ = dst_conn.busy_timeout(Duration::from_millis(3000));
        for tbl in &tables {
            if copy_all_rows_noclobber(&src_conn, &dst_conn, tbl).unwrap_or(0) > 0 {
                wrote = true;
            }
        }
    } else if fs::symlink_metadata(&dst_cli_db).is_err() {
        let clean_dst = tmp_dir.path().join("zcode_clean.sqlite");
        src_conn
            .execute(
                "VACUUM INTO ?1",
                params![clean_dst.to_string_lossy().as_ref()],
            )
            .map_err(|e| e.to_string())?;
        let clean_bytes = fs::read(&clean_dst).map_err(|e| e.to_string())?;
        if write_atomic_noclobber_0600(&dst_cli_db_dir, "db.sqlite", &clean_bytes)?.is_some() {
            wrote = true;
        }
    }

    let dst_desktop_db = real_user_home.join(".zcode/v2/db/db.sqlite");
    if is_real_regular_file(&dst_desktop_db) {
        if let Ok(dst_conn) = Connection::open(&dst_desktop_db) {
            let _ = dst_conn.busy_timeout(Duration::from_millis(3000));
            for tbl in &tables {
                let _ = copy_all_rows_noclobber(&src_conn, &dst_conn, tbl);
            }
        }
    }

    if !wrote {
        return Ok(None);
    }

    Ok(Some(SyncedSessionHistoryView {
        session_id: escape_untrusted_display_text(&session_id),
        target_label: "ZCode.app & zcode CLI".into(),
        resume_command: Some(format!(
            "cd {} && zcode --resume {}",
            shell_single_quote(export_cwd),
            session_id
        )),
    }))
}

fn rewrite_jsonl_workspace_cwd(bytes: &[u8], raw_workspace: &Path, export_cwd: &Path) -> Vec<u8> {
    if raw_workspace == export_cwd {
        return bytes.to_vec();
    }
    let Some(raw_str) = raw_workspace.to_str().filter(|s| !s.is_empty()) else {
        return bytes.to_vec();
    };
    let Some(exp_str) = export_cwd.to_str().filter(|s| !s.is_empty()) else {
        return bytes.to_vec();
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return bytes.to_vec();
    };
    if !text.contains(raw_str) {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(mut v) = serde_json::from_str::<Value>(trimmed) {
            let mut changed = false;
            if let Some(obj) = v.as_object_mut() {
                for key in ["cwd", "workspace", "workingDirectory", "projectDir"] {
                    if obj.get(key).and_then(Value::as_str) == Some(raw_str) {
                        obj.insert(key.to_owned(), Value::String(exp_str.to_owned()));
                        changed = true;
                    }
                }
            }
            if changed {
                if let Ok(ser) = serde_json::to_vec(&v) {
                    out.extend_from_slice(&ser);
                    out.push(b'\n');
                    continue;
                }
            }
        }
        out.extend_from_slice(trimmed.as_bytes());
        out.push(b'\n');
    }
    out
}

fn validate_text_transcript_file(fname: &str, bytes: &[u8]) -> bool {
    if !is_allowed_grok_data_file(fname) || std::str::from_utf8(bytes).is_err() {
        return false;
    }
    if fname.ends_with(".jsonl") {
        validate_jsonl_bytes(bytes).is_ok()
    } else if fname.ends_with(".json") {
        serde_json::from_slice::<Value>(bytes).is_ok()
    } else {
        true
    }
}

fn copy_sanitized_session_tree_noclobber(
    real_user_home: &Path,
    src_dir: &Path,
    rel_dst_dir: &Path,
    depth: usize,
) -> Result<usize, String> {
    if depth > 3 || !is_real_dir(src_dir) {
        return Ok(0);
    }
    let dst_dir = ensure_dir_chain_not_symlink(real_user_home, rel_dst_dir)?;
    let mut wrote = 0usize;
    for ent in fs::read_dir(src_dir).map_err(|e| e.to_string())?.flatten() {
        let p = ent.path();
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !is_safe_dir_slug(name) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            wrote += copy_sanitized_session_tree_noclobber(
                real_user_home,
                &p,
                &rel_dst_dir.join(name),
                depth + 1,
            )?;
        } else if meta.is_file() {
            let Ok(bytes) = read_regular_nofollow_bounded(&p, MAX_HISTORY_FILE_BYTES) else {
                continue;
            };
            if validate_text_transcript_file(name, &bytes)
                && write_atomic_noclobber_0600(&dst_dir, name, &bytes)?.is_some()
            {
                wrote += 1;
            }
        }
    }
    Ok(wrote)
}

fn copy_all_rows_noclobber(
    src_conn: &Connection,
    dst_conn: &Connection,
    table: &str,
) -> Result<usize, String> {
    let src_cols = table_column_names(src_conn, table)?;
    let dst_cols: BTreeSet<String> = table_column_names(dst_conn, table)?.into_iter().collect();
    let shared_cols: Vec<String> = src_cols
        .into_iter()
        .filter(|c| dst_cols.contains(c))
        .collect();
    if shared_cols.is_empty() {
        return Ok(0);
    }
    let quoted_cols = shared_cols
        .iter()
        .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(", ");
    let quoted_table = format!("\"{}\"", table.replace('"', "\"\""));
    let placeholders = (1..=shared_cols.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let select_sql = format!("SELECT {quoted_cols} FROM {quoted_table} LIMIT 4096");
    let insert_sql =
        format!("INSERT OR IGNORE INTO {quoted_table} ({quoted_cols}) VALUES ({placeholders})");

    let mut sel_stmt = src_conn.prepare(&select_sql).map_err(|e| e.to_string())?;
    let mut rows = sel_stmt.query([]).map_err(|e| e.to_string())?;
    let mut inserted = 0usize;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let mut values: Vec<SqlValue> = Vec::with_capacity(shared_cols.len());
        for idx in 0..shared_cols.len() {
            let v: SqlValue = row.get(idx).map_err(|e| e.to_string())?;
            values.push(v);
        }
        if let Ok(n) = dst_conn.execute(&insert_sql, params_from_iter(values)) {
            inserted += n;
        }
    }
    Ok(inserted)
}

// MARK: - Shared SQLite & Filesystem Clean-Room Primitives

fn copy_sqlite_row_noclobber(
    src_db_path: &Path,
    dst_db_path: &Path,
    table: &str,
    pk_col: &str,
    pk_val: &str,
    overrides: &BTreeMap<String, SqlValue>,
) -> Result<bool, String> {
    let raw_src = read_regular_nofollow_bounded(src_db_path, MAX_HISTORY_FILE_BYTES)?;
    if raw_src.len() < 16 || &raw_src[..16] != b"SQLite format 3\0" {
        return Ok(false);
    }
    let tmp_dir = TempDir::new().map_err(|e| e.to_string())?;
    let staged_src = tmp_dir.path().join("src.sqlite");
    fs::write(&staged_src, &raw_src).map_err(|e| e.to_string())?;
    let wal_path = PathBuf::from(format!("{}-wal", src_db_path.to_string_lossy()));
    if let Ok(Some(raw_wal)) = read_optional_wal_nofollow_bounded(&wal_path, MAX_HISTORY_FILE_BYTES)
    {
        let _ = fs::write(tmp_dir.path().join("src.sqlite-wal"), &raw_wal);
    }

    let src_conn = Connection::open(&staged_src).map_err(|e| e.to_string())?;
    let dst_conn = Connection::open(dst_db_path).map_err(|e| e.to_string())?;
    dst_conn
        .busy_timeout(Duration::from_millis(3000))
        .map_err(|e| e.to_string())?;

    let src_cols = table_column_names(&src_conn, table)?;
    let dst_cols: BTreeSet<String> = table_column_names(&dst_conn, table)?.into_iter().collect();
    let shared_cols: Vec<String> = src_cols
        .into_iter()
        .filter(|c| dst_cols.contains(c))
        .collect();
    if shared_cols.is_empty() || !shared_cols.iter().any(|c| c == pk_col) {
        return Ok(false);
    }

    let quoted_cols = shared_cols
        .iter()
        .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(", ");
    let quoted_table = format!("\"{}\"", table.replace('"', "\"\""));
    let quoted_pk = format!("\"{}\"", pk_col.replace('"', "\"\""));

    let select_sql =
        format!("SELECT {quoted_cols} FROM {quoted_table} WHERE {quoted_pk} = ?1 LIMIT 1");
    let mut sel_stmt = src_conn.prepare(&select_sql).map_err(|e| e.to_string())?;
    let mut rows = sel_stmt.query(params![pk_val]).map_err(|e| e.to_string())?;
    let Some(row) = rows.next().map_err(|e| e.to_string())? else {
        return Ok(false);
    };

    let mut values: Vec<SqlValue> = Vec::with_capacity(shared_cols.len());
    for (idx, col_name) in shared_cols.iter().enumerate() {
        if let Some(ov) = overrides.get(col_name) {
            values.push(ov.clone());
        } else {
            let v: SqlValue = row.get(idx).map_err(|e| e.to_string())?;
            values.push(v);
        }
    }

    let placeholders = (1..=shared_cols.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let insert_sql =
        format!("INSERT OR IGNORE INTO {quoted_table} ({quoted_cols}) VALUES ({placeholders})");
    let changed = dst_conn
        .execute(&insert_sql, params_from_iter(values))
        .map_err(|e| e.to_string())?;
    Ok(changed > 0)
}

fn copy_all_sqlite_rows_by_col_noclobber(
    src_conn: &Connection,
    dst_conn: &Connection,
    table: &str,
    filter_col: &str,
    filter_val: &str,
) -> Result<usize, String> {
    let src_cols = table_column_names(src_conn, table)?;
    let dst_cols: BTreeSet<String> = table_column_names(dst_conn, table)?.into_iter().collect();
    let shared_cols: Vec<String> = src_cols
        .into_iter()
        .filter(|c| dst_cols.contains(c))
        .collect();
    if shared_cols.is_empty() || !shared_cols.iter().any(|c| c == filter_col) {
        return Ok(0);
    }
    let quoted_cols = shared_cols
        .iter()
        .map(|c| format!("\"{}\"", c.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(", ");
    let quoted_table = format!("\"{}\"", table.replace('"', "\"\""));
    let quoted_filter = format!("\"{}\"", filter_col.replace('"', "\"\""));
    let placeholders = (1..=shared_cols.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let select_sql =
        format!("SELECT {quoted_cols} FROM {quoted_table} WHERE {quoted_filter} = ?1 LIMIT 4096");
    let insert_sql =
        format!("INSERT OR IGNORE INTO {quoted_table} ({quoted_cols}) VALUES ({placeholders})");

    let mut sel_stmt = src_conn.prepare(&select_sql).map_err(|e| e.to_string())?;
    let mut rows = sel_stmt
        .query(params![filter_val])
        .map_err(|e| e.to_string())?;
    let mut inserted = 0usize;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let mut values: Vec<SqlValue> = Vec::with_capacity(shared_cols.len());
        for idx in 0..shared_cols.len() {
            let v: SqlValue = row.get(idx).map_err(|e| e.to_string())?;
            values.push(v);
        }
        if let Ok(n) = dst_conn.execute(&insert_sql, params_from_iter(values)) {
            inserted += n;
        }
    }
    Ok(inserted)
}

fn table_column_names(conn: &Connection, table: &str) -> Result<Vec<String>, String> {
    let sql = format!("PRAGMA table_info(\"{}\")", table.replace('"', "\"\""));
    let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
    let iter = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    Ok(iter.flatten().collect())
}

fn verify_not_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("history_sync_symlink_refused: {}", path.display()));
        }
    }
    Ok(())
}

fn verify_disjoint_from_along_homes(
    real_user_home: &Path,
    along_homes: &[PathBuf],
) -> Result<(), String> {
    let Ok(canon_user) = real_user_home.canonicalize() else {
        return Err("history_sync_user_home_missing".into());
    };
    for home in along_homes {
        if let Ok(canon_home) = home.canonicalize() {
            if canon_user == canon_home || canon_user.starts_with(&canon_home) {
                return Err("history_sync_user_home_overlaps_vault".into());
            }
        }
    }
    Ok(())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

fn is_real_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn ensure_dir_chain_not_symlink(base: &Path, rel: &Path) -> Result<PathBuf, String> {
    verify_not_symlink(base)?;
    if !base.exists() {
        return Err(format!("base user home missing: {}", base.display()));
    }
    let mut cursor = base.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return Err(format!("invalid relative history dir: {}", rel.display()));
        };
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "history_sync_non_dir_or_symlink: {}",
                        cursor.display()
                    ));
                }
            }
            Err(_) => {
                fs::create_dir(&cursor).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&cursor, fs::Permissions::from_mode(0o700));
                }
            }
        }
    }
    Ok(cursor)
}

fn read_regular_nofollow_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| format!("open_nofollow {}: {e}", path.display()))?;
        let meta = f.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!("not regular file: {}", path.display()));
        }
        if meta.nlink() != 1 {
            return Err(format!(
                "refused multi-hardlink history file (nlink={}): {}",
                meta.nlink(),
                path.display()
            ));
        }
        let len = usize::try_from(meta.len()).map_err(|_| "history file too large")?;
        if len == 0 || len > max_bytes {
            return Err(format!("history file size {len} out of bounds"));
        }
        let mut buf = Vec::with_capacity(len);
        (&mut f)
            .take((max_bytes as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.len() > max_bytes {
            return Err("history file grew past cap".into());
        }
        Ok(buf)
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("not regular file".into());
        }
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        if bytes.is_empty() || bytes.len() > max_bytes {
            return Err("history file size out of bounds".into());
        }
        Ok(bytes)
    }
}

/// Read an optional SQLite `-wal` companion file with `O_NOFOLLOW` and `st_nlink == 1`.
/// Returns `Ok(None)` when the file does not exist OR when it has been truncated to `0` bytes
/// after checkpointing (`SQLITE_FCNTL_PERSIST_WAL`).
fn read_optional_wal_nofollow_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, String> {
    if fs::symlink_metadata(path).is_err() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut f = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("open_nofollow {}: {e}", path.display())),
        };
        let meta = f.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() {
            return Err(format!("not regular file: {}", path.display()));
        }
        if meta.nlink() != 1 {
            return Err(format!(
                "refused multi-hardlink wal file (nlink={}): {}",
                meta.nlink(),
                path.display()
            ));
        }
        let len = usize::try_from(meta.len()).map_err(|_| "wal file too large")?;
        if len == 0 {
            return Ok(None);
        }
        if len > max_bytes {
            return Err(format!("wal file size {len} exceeds cap"));
        }
        let mut buf = Vec::with_capacity(len);
        (&mut f)
            .take((max_bytes as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.len() > max_bytes {
            return Err("wal file grew past cap".into());
        }
        if buf.is_empty() {
            return Ok(None);
        }
        Ok(Some(buf))
    }
    #[cfg(not(unix))]
    {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("not regular file".into());
        }
        let bytes = fs::read(path).map_err(|e| e.to_string())?;
        if bytes.is_empty() {
            return Ok(None);
        }
        if bytes.len() > max_bytes {
            return Err("wal file size exceeds cap".into());
        }
        Ok(Some(bytes))
    }
}

fn write_atomic_noclobber_0600(
    dest_dir: &Path,
    filename: &str,
    bytes: &[u8],
) -> Result<Option<PathBuf>, String> {
    if !is_safe_dir_slug(filename) {
        return Err(format!("unsafe destination filename: {filename:?}"));
    }
    let dest_path = dest_dir.join(filename);
    if fs::symlink_metadata(&dest_path).is_ok() {
        return Ok(None);
    }
    let mut tmp = NamedTempFile::new_in(dest_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    tmp.write_all(bytes).map_err(|e| e.to_string())?;
    tmp.as_file().sync_all().map_err(|e| e.to_string())?;
    match tmp.persist_noclobber(&dest_path) {
        Ok(_) => Ok(Some(dest_path)),
        Err(err) if err.error.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(err) => Err(format!(
            "persist_noclobber {}: {}",
            dest_path.display(),
            err.error
        )),
    }
}

fn validate_jsonl_bytes(bytes: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8 in JSONL transcript")?;
    let mut non_empty = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        serde_json::from_str::<Value>(trimmed)
            .map_err(|e| format!("invalid JSONL transcript line: {e}"))?;
        non_empty += 1;
    }
    if non_empty == 0 {
        return Err("empty JSONL transcript".into());
    }
    Ok(())
}

fn is_safe_id_token(s: &str) -> bool {
    (4..=96).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_safe_dir_slug(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn along_history_title(display_brief: &str) -> String {
    let escaped = escape_untrusted_display_text(display_brief);
    let collapsed = escaped.split_whitespace().collect::<Vec<_>>().join(" ");
    let body: String = if collapsed.chars().count() > 72 {
        let mut s: String = collapsed.chars().take(72).collect();
        s.push('…');
        s
    } else if collapsed.is_empty() {
        "Sandboxed contractor task".into()
    } else {
        collapsed
    };
    format!("[Along] {body}")
}

fn escape_pbtxt_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn shell_single_quote(path: &Path) -> String {
    let raw = path.to_string_lossy();
    format!("'{}'", raw.replace('\'', "'\\''"))
}

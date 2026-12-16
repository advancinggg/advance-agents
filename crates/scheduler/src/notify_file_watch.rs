//! Real `notify`-backed `NotifyFileWatchSource` confined to `<agent_ws>` (`CONTRACT-260`).
//!
//! Features:
//! - Strict canonical `<agent_ws>` territory confinement (symlinks or paths escaping `<agent_ws>`
//!   are dropped fail-closed).
//! - Mandatory internal-churn exclusions checked BEFORE debounce queuing:
//!   `.git/`, `.runtime/`, `.advance/`, `.triggers/`, `.agent/turns/`, `.agent/memory/`,
//!   `.agent/tasks/`, `.agent/executions.yaml*`, `.DS_Store`, `*.swp`, `*~`.
//! - Optional glob matching (`*`, `**`, `?`, `{a,b}`) + trailing-edge debounce coalescing.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use notify::{Event as NotifyEvent, RecommendedWatcher, RecursiveMode, Watcher};
use regex::Regex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::hook::HookError;
use crate::trigger_source::TriggerFireEvent;
use crate::types::{TriggerContext, MAX_AFFECTED_PATHS};

/// Check whether a workspace-relative path belongs to an excluded internal-churn subtree.
pub fn is_excluded_internal_churn_path(rel_path: &Path) -> bool {
    let mut comps = rel_path.components().filter_map(|c| match c {
        Component::Normal(s) => Some(s.to_string_lossy()),
        _ => None,
    });

    let Some(first) = comps.next() else {
        return true;
    };

    if first.eq_ignore_ascii_case(".git")
        || first.eq_ignore_ascii_case(".runtime")
        || first.eq_ignore_ascii_case(".advance")
        || first.eq_ignore_ascii_case(".triggers")
    {
        return true;
    }

    if first.eq_ignore_ascii_case(".agent") {
        if let Some(second) = comps.next() {
            if second.eq_ignore_ascii_case("turns")
                || second.eq_ignore_ascii_case("memory")
                || second.eq_ignore_ascii_case("tasks")
                || second.starts_with("executions.yaml")
                || second.starts_with(".executions.yaml")
            {
                return true;
            }
        }
    }

    if let Some(file_name) = rel_path.file_name().map(|n| n.to_string_lossy()) {
        if file_name == ".DS_Store"
            || file_name.ends_with(".swp")
            || file_name.ends_with(".swx")
            || file_name.ends_with('~')
            || file_name.starts_with(".executions.yaml.tmp")
        {
            return true;
        }
    }

    false
}

/// Compile a simple file-watch glob (`*`, `**`, `?`) into an anchored [`Regex`].
pub fn compile_watch_glob(glob: &str) -> Result<Regex, String> {
    let mut re = String::from("^");
    // If pattern has no path separator, match either full relative path or basename (`(?:.*/)?`).
    if !glob.contains('/') {
        re.push_str("(?:.*/)?");
    }
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 2;
                    if i < chars.len() && chars[i] == '/' {
                        i += 1;
                        re.push_str("(?:.*/)?");
                    } else {
                        re.push_str(".*");
                    }
                } else {
                    i += 1;
                    re.push_str("[^/]*");
                }
            }
            '?' => {
                i += 1;
                re.push_str("[^/]");
            }
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '[' | ']' | '\\' => {
                re.push('\\');
                re.push(chars[i]);
                i += 1;
            }
            '{' => {
                if let Some(end_offset) = chars[i + 1..].iter().position(|&c| c == '}') {
                    let inner: String = chars[i + 1..i + 1 + end_offset].iter().collect();
                    let alts: Vec<String> = inner.split(',').map(regex::escape).collect();
                    re.push_str("(?:");
                    re.push_str(&alts.join("|"));
                    re.push(')');
                    i += end_offset + 2;
                } else {
                    re.push_str("\\{");
                    i += 1;
                }
            }
            c => {
                re.push(c);
                i += 1;
            }
        }
    }
    re.push('$');
    Regex::new(&re).map_err(|e| format!("invalid glob {glob:?}: {e}"))
}

/// Real `notify::RecommendedWatcher` file-watch driver confined to an owning Agent's `<agent_ws>`.
#[derive(Clone, Debug, Default)]
pub struct NotifyFileWatchSource;

impl NotifyFileWatchSource {
    pub fn new() -> Self {
        Self
    }

    /// Watch `watch_rel_paths` (default `["."]`) inside `agent_workspace`, applying mandatory
    /// internal-churn exclusions, optional `glob`, and trailing-edge `debounce_ms`, emitting
    /// [`TriggerFireEvent`]s until `cancel` fires.
    pub async fn run_for_workspace(
        &self,
        agent_workspace: PathBuf,
        watch_rel_paths: Vec<String>,
        glob: Option<String>,
        debounce_ms: u32,
        tx: mpsc::Sender<TriggerFireEvent>,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        let canon_ws = std::fs::canonicalize(&agent_workspace).map_err(|e| {
            HookError::Failure(format!(
                "NotifyFileWatchSource: canonicalize workspace {} failed: {e}",
                agent_workspace.display()
            ))
        })?;

        let glob_re = match glob.as_deref() {
            Some(g) => Some(compile_watch_glob(g).map_err(HookError::Failure)?),
            None => None,
        };

        let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<NotifyEvent>();
        let mut watcher = RecommendedWatcher::new(
            move |res: Result<NotifyEvent, notify::Error>| {
                if let Ok(ev) = res {
                    let _ = raw_tx.send(ev);
                }
            },
            notify::Config::default(),
        )
        .map_err(|e| HookError::Failure(format!("NotifyFileWatchSource init failed: {e}")))?;

        let rels = if watch_rel_paths.is_empty() {
            vec![".".to_owned()]
        } else {
            watch_rel_paths
        };

        for rel in &rels {
            let candidate = canon_ws.join(rel);
            let target = if candidate.exists() {
                let meta = std::fs::symlink_metadata(&candidate).map_err(|e| {
                    HookError::Failure(format!("FileWatch metadata {rel:?} failed: {e}"))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(HookError::Failure(format!(
                        "FileWatch refuses symlink target {rel:?}"
                    )));
                }
                let canon_target = std::fs::canonicalize(&candidate).map_err(|e| {
                    HookError::Failure(format!("FileWatch canonicalize {rel:?} failed: {e}"))
                })?;
                if !canon_target.starts_with(&canon_ws) {
                    return Err(HookError::Failure(format!(
                        "FileWatch path {rel:?} escapes agent workspace"
                    )));
                }
                canon_target
            } else {
                canon_ws.clone()
            };
            watcher
                .watch(&target, RecursiveMode::Recursive)
                .map_err(|e| {
                    HookError::Failure(format!("FileWatch watch {} failed: {e}", target.display()))
                })?;
        }

        let debounce_dur = Duration::from_millis(u64::from(debounce_ms.max(50)));
        let mut pending_paths: BTreeSet<String> = BTreeSet::new();
        let mut debounce_deadline: Option<tokio::time::Instant> = None;

        loop {
            let sleep_fut = async {
                match debounce_deadline {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    drop(watcher);
                    return Ok(());
                }
                maybe_ev = raw_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        return Ok(());
                    };
                    // Ignore pure access/metadata-read events so reading a file doesn't re-trigger.
                    if matches!(ev.kind, notify::EventKind::Access(_)) {
                        continue;
                    }
                    let mut accepted_any = false;
                    for raw_path in ev.paths {
                        if let Some(rel_str) = accept_workspace_event_path(&canon_ws, &raw_path, glob_re.as_ref()) {
                            if pending_paths.len() < MAX_AFFECTED_PATHS {
                                pending_paths.insert(rel_str);
                            }
                            accepted_any = true;
                        }
                    }
                    if accepted_any {
                        debounce_deadline = Some(tokio::time::Instant::now() + debounce_dur);
                    }
                }
                () = sleep_fut => {
                    debounce_deadline = None;
                    if pending_paths.is_empty() {
                        continue;
                    }
                    let affected: Vec<String> = std::mem::take(&mut pending_paths).into_iter().collect();
                    let now_ms = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis() as u64)
                        .unwrap_or(0);
                    let payload = serde_json::to_vec(&serde_json::json!({
                        "affected_paths": affected,
                    }))
                    .unwrap_or_default();
                    let fire = TriggerFireEvent {
                        trigger_type: "file-watch",
                        trigger_context: Some(TriggerContext {
                            event_type: "file-watch".to_owned(),
                            timestamp: now_ms,
                            payload,
                            trigger_chain_id: String::new(),
                            chain_depth: 0,
                        }),
                    };
                    if tx.send(fire).await.is_err() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

fn accept_workspace_event_path(
    canon_ws: &Path,
    raw_path: &Path,
    glob_re: Option<&Regex>,
) -> Option<String> {
    // Reject symlinks if the path currently exists on disk.
    if let Ok(meta) = std::fs::symlink_metadata(raw_path) {
        if meta.file_type().is_symlink() {
            return None;
        }
    }

    // Normalize `/var` -> `/private/var` on macOS for deleted/created leaf paths by canonicalizing
    // the deepest existing ancestor when full canonicalization fails (e.g. file unlink event).
    let normalized = std::fs::canonicalize(raw_path).unwrap_or_else(|_| {
        if let (Some(parent), Some(name)) = (raw_path.parent(), raw_path.file_name()) {
            if let Ok(cp) = std::fs::canonicalize(parent) {
                return cp.join(name);
            }
        }
        raw_path.to_path_buf()
    });

    let rel = normalized.strip_prefix(canon_ws).ok()?;
    if is_excluded_internal_churn_path(rel) {
        return None;
    }
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if rel_str.is_empty() {
        return None;
    }
    if let Some(re) = glob_re {
        if !re.is_match(&rel_str) {
            return None;
        }
    }
    Some(rel_str)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mandatory_internal_churn_exclusions_filter_all_runtime_paths() {
        for excluded in [
            ".git/HEAD",
            ".git/objects/ab/cd",
            ".runtime/executions.db",
            ".runtime/executions.db-wal",
            ".advance/runtime-config.yaml",
            ".agent/turns/turn-001.json",
            ".agent/memory/facts.md",
            ".agent/tasks/task-1.md",
            ".agent/executions.yaml",
            "notes/.DS_Store",
            "notes/draft.md.swp",
        ] {
            assert!(
                is_excluded_internal_churn_path(Path::new(excluded)),
                "expected {excluded} to be excluded"
            );
        }

        for allowed in [
            "inbox/report.md",
            "src/main.rs",
            ".agent/AGENTS.md",
            "docs/plan.txt",
        ] {
            assert!(
                !is_excluded_internal_churn_path(Path::new(allowed)),
                "expected {allowed} to be allowed"
            );
        }
    }

    #[tokio::test]
    async fn real_notify_file_watch_fires_on_workspace_edit_and_ignores_internal_churn() {
        let ws = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(ws.path().join(".git")).unwrap();
        std::fs::create_dir_all(ws.path().join(".runtime")).unwrap();
        std::fs::create_dir_all(ws.path().join(".agent/turns")).unwrap();
        std::fs::create_dir_all(ws.path().join("notes")).unwrap();

        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancellationToken::new();
        let ws_path = ws.path().to_path_buf();
        let cancel_child = cancel.clone();
        let handle = tokio::spawn(async move {
            NotifyFileWatchSource::new()
                .run_for_workspace(
                    ws_path,
                    vec![".".into()],
                    Some("*.md".into()),
                    120,
                    tx,
                    cancel_child,
                )
                .await
        });

        // Give FSEvents/inotify a brief moment to arm.
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Write internal churn files — MUST NOT fire.
        std::fs::write(ws.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(ws.path().join(".runtime/executions.db"), "sqlite").unwrap();
        std::fs::write(ws.path().join(".agent/turns/t1.md"), "turn").unwrap();
        std::fs::write(ws.path().join("notes/ignored.txt"), "wrong extension").unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(rx.try_recv().is_err(), "internal churn must not fire");

        // Write matching workspace markdown file — MUST fire once with coalesced path.
        std::fs::write(ws.path().join("notes/todo.md"), "# hello\n").unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("file watch event within 3s")
            .expect("channel open");
        assert_eq!(ev.trigger_type, "file-watch");
        let payload: serde_json::Value =
            serde_json::from_slice(&ev.trigger_context.unwrap().payload).unwrap();
        assert_eq!(
            payload["affected_paths"],
            serde_json::json!(["notes/todo.md"])
        );

        cancel.cancel();
        handle.await.unwrap().unwrap();
    }
}

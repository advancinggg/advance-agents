//! `CONTRACT-263` — Production `ConversationProvider` reading `cap-memory` task artifacts
//! (`<agent_ws>/.agent/tasks/active/<task_id>/{llm-turns.jsonl, turn-index.yaml, summary.yaml}`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use advance_client_api::{
    is_safe_topic_task_id, open_conversation_cursor, parse_turn_key, seal_conversation_cursor,
    ClientConversationPage, ClientConversationQueryRequest, ClientConversationReplyRef,
    ClientConversationToolCallDetail, ClientConversationToolPreview, ClientConversationTopic,
    ClientConversationTopicList, ClientConversationTurn, ClientConversationTurnDetail,
    ClientConversationTurnDetailRequest, ClientConversationTurnStep, ClientConversationUsage,
    ClientCursorCodec, ClientRenameTopicRequest, ConversationProvider, ProviderError,
    DEFAULT_CONVERSATION_PAGE_LIMIT, MAX_CONVERSATION_PAGE_LIMIT,
};
use advance_shared_types::agent_tree::AgentKind;
use advance_shared_types::security_validator::{LeakDetector, ScanContext, ScanResult};
use advance_shared_types::traits::AgentTreeSnapshot;
use advance_shared_types::turn_log::{
    truncate_at_char, TurnLogLine, TurnReplyLog, TurnToolPreview, TurnUsageRecord,
    CANCELLED_TURN_NOTE, TURN_LOG_FILENAME,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use cap_memory::summary::{
    fallback_topic_title, is_placeholder_task_title, sanitize_topic_title, Summary, SummaryMeta,
    TitleSource,
};
use cap_memory::task_storage::{
    load_turn_index_archive, TASK_SUMMARY_FILENAME, TASK_TURN_INDEX_ARCHIVE_FILENAME,
    TASK_TURN_INDEX_FILENAME,
};
use cap_memory::turn_index::{TurnEntry, TurnIndex};
use cap_memory::turn_log::FAILED_TURN_NOTE;
use cap_memory::{is_default_task_partition, SqliteIndex, TaskIndexRow};

const MAX_YAML_BYTES: u64 = 2 * 1024 * 1024;
const MAX_TIMELINE_LOG_TAIL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DETAIL_LOG_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SCANNED_TOPICS: usize = 512;
const MAX_EXCERPT_DISPLAY_BYTES: usize = 280;
const REDACTED_MARKER: &str = "[REDACTED]";

struct ResolvedAgent {
    handle: String,
    write_id: String,
    colon_id: String,
    workspace: PathBuf,
}

impl ResolvedAgent {
    fn matches_embedded_id(&self, embedded: &str) -> bool {
        embedded.is_empty()
            || embedded == self.write_id
            || embedded == self.handle
            || embedded == self.colon_id
            || embedded == format!("agent:{}", self.write_id)
    }
}

/// Production [`ConversationProvider`] backed directly by `cap-memory`'s per-agent task storage.
pub struct AgentConversationAdapter {
    root_workspace: PathBuf,
    root_uid: String,
    root_handle: String,
    agent_tree: Option<Arc<dyn AgentTreeSnapshot>>,
    sqlite_index: RwLock<Option<Arc<dyn SqliteIndex + Send + Sync>>>,
    mutation: Mutex<()>,
}

impl AgentConversationAdapter {
    pub fn new(
        root_workspace: PathBuf,
        root_uid: impl Into<String>,
        root_handle: impl Into<String>,
        agent_tree: Option<Arc<dyn AgentTreeSnapshot>>,
    ) -> Self {
        Self {
            root_workspace,
            root_uid: root_uid.into(),
            root_handle: root_handle.into(),
            agent_tree,
            sqlite_index: RwLock::new(None),
            mutation: Mutex::new(()),
        }
    }

    pub fn with_sqlite_index(self, index: Arc<dyn SqliteIndex + Send + Sync>) -> Self {
        *self.sqlite_index.write().unwrap_or_else(|e| e.into_inner()) = Some(index);
        self
    }

    pub fn set_sqlite_index(&self, index: Arc<dyn SqliteIndex + Send + Sync>) {
        *self.sqlite_index.write().unwrap_or_else(|e| e.into_inner()) = Some(index);
    }

    fn resolve_agent(&self, agent_id: &str) -> Result<ResolvedAgent, ProviderError> {
        let bare = agent_id.strip_prefix("agent:").unwrap_or(agent_id);
        if let Some(tree) = self.agent_tree.as_ref() {
            let snap = tree.snapshot();
            let node = snap
                .nodes
                .iter()
                .find(|n| snap.handle_of(&n.id) == bare || n.id.0 == bare)
                .ok_or_else(|| ProviderError::NotFound("agent".into()))?;
            if node.kind == AgentKind::Sub {
                return Err(ProviderError::InvalidRequest(
                    "sub_agent_not_conversational".into(),
                ));
            }
            let handle = snap.handle_of(&node.id);
            return Ok(ResolvedAgent {
                colon_id: format!("agent:{handle}"),
                handle,
                write_id: node.id.0.clone(),
                workspace: node.workspace_path.clone(),
            });
        }
        if bare == self.root_handle || bare == self.root_uid || bare == "root" {
            Ok(ResolvedAgent {
                colon_id: format!("agent:{}", self.root_handle),
                handle: self.root_handle.clone(),
                write_id: self.root_uid.clone(),
                workspace: self.root_workspace.clone(),
            })
        } else {
            Err(ProviderError::NotFound("agent".into()))
        }
    }

    fn sync_renamed_task_row(&self, agent: &ResolvedAgent, summary: &Summary) {
        let shared = self
            .sqlite_index
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(idx) = shared {
            upsert_summary_into_sqlite(idx.as_ref(), &agent.write_id, summary);
            return;
        }
        let disk_db = self
            .root_workspace
            .join(".agent")
            .join("memory")
            .join("index.sqlite");
        if std::fs::symlink_metadata(&disk_db).is_ok_and(|m| m.file_type().is_file()) {
            if let Ok(idx) = cap_memory::RusqliteSqliteIndex::open(&disk_db) {
                upsert_summary_into_sqlite(&idx, &agent.write_id, summary);
            }
        }
    }
}

fn upsert_summary_into_sqlite(idx: &dyn SqliteIndex, write_id: &str, summary: &Summary) {
    let prev = idx.get_task(write_id, &summary.meta.task_id);
    let status = if summary.meta.status.is_empty() {
        "active".to_string()
    } else {
        summary.meta.status.clone()
    };
    idx.upsert_task(TaskIndexRow {
        task_id: summary.meta.task_id.clone(),
        agent_id: write_id.to_string(),
        status,
        last_turn_at: summary.meta.last_turn_at.clone(),
        turns_total: summary.meta.turns_total,
        updated_at: summary.meta.last_updated.clone(),
        brief_snapshot: summary.brief.clone(),
        brief_embedding: prev.as_ref().and_then(|r| r.brief_embedding.clone()),
        brief_embedding_model: prev.as_ref().and_then(|r| r.brief_embedding_model.clone()),
        title: summary.meta.title.clone(),
        title_source: summary.meta.title_source.as_str().to_string(),
    });
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

fn read_capped_regular(root: &Path, path: &Path, max_bytes: u64) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon_path = std::fs::canonicalize(path).ok()?;
    if !canon_path.starts_with(&canon_root) {
        return None;
    }
    let file = std::fs::File::open(&canon_path).ok()?;
    let mut buf = String::new();
    file.take(max_bytes).read_to_string(&mut buf).ok()?;
    Some(buf)
}

fn read_log_tail_grouped(
    root: &Path,
    path: &Path,
    max_bytes: u64,
) -> BTreeMap<u32, Vec<TurnLogLine>> {
    let mut grouped: BTreeMap<u32, Vec<TurnLogLine>> = BTreeMap::new();
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return grouped;
    };
    if !meta.file_type().is_file() {
        return grouped;
    }
    let Ok(canon_root) = std::fs::canonicalize(root) else {
        return grouped;
    };
    let Ok(canon_path) = std::fs::canonicalize(path) else {
        return grouped;
    };
    if !canon_path.starts_with(&canon_root) {
        return grouped;
    }
    let Ok(mut file) = std::fs::File::open(&canon_path) else {
        return grouped;
    };
    let len = meta.len();
    let skip_first_partial = len > max_bytes;
    if skip_first_partial && file.seek(SeekFrom::Start(len - max_bytes)).is_err() {
        return grouped;
    }
    let mut reader = std::io::BufReader::new(file.take(max_bytes));
    if skip_first_partial {
        let mut discard = Vec::new();
        let _ = reader.read_until(b'\n', &mut discard);
    }
    for line in reader.split(b'\n') {
        let Ok(bytes) = line else {
            break;
        };
        if bytes.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_slice::<TurnLogLine>(&bytes) {
            if parsed.turn > 0 {
                grouped.entry(parsed.turn).or_default().push(parsed);
            }
        }
    }
    for lines in grouped.values_mut() {
        lines.sort_by_key(|l| l.seq);
    }
    grouped
}

fn parse_rfc3339_ms(ts: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(ts)
        .map(|dt| dt.timestamp_millis())
        .unwrap_or(0)
}

fn strip_cf(text: &str) -> String {
    text.chars()
        .filter(|ch| {
            let cp = *ch as u32;
            !matches!(
                cp,
                0x00AD
                    | 0x061C
                    | 0x06DD
                    | 0x070F
                    | 0x0890..=0x0891
                    | 0x08E2
                    | 0x180E
                    | 0x200B..=0x200F
                    | 0x202A..=0x202E
                    | 0x2060..=0x2064
                    | 0x2066..=0x206F
                    | 0xFEFF
                    | 0xFFF9..=0xFFFB
                    | 0x110BD
                    | 0x110CD
                    | 0x13430..=0x1343F
                    | 0x1BCA0..=0x1BCA3
                    | 0x1D173..=0x1D17A
                    | 0xE0001
                    | 0xE0020..=0xE007F
            )
        })
        .collect()
}

fn sanitize_client_str(raw: &str, detector: Option<&dyn LeakDetector>) -> String {
    let cleaned = strip_cf(raw);
    let Some(detector) = detector else {
        return cleaned;
    };
    match detector.scan(&cleaned, ScanContext::LogOutput) {
        ScanResult::Clean | ScanResult::Warned { .. } => cleaned,
        ScanResult::Redacted { redacted, .. } => redacted,
        ScanResult::Blocked { .. } => REDACTED_MARKER.to_string(),
    }
}

fn resolve_display_topic_title(
    task_id: &str,
    summary: Option<&Summary>,
    first_user_prompt: Option<&str>,
) -> (String, TitleSource) {
    if let Some(s) = summary {
        let raw_title = s.meta.title.trim();
        if !raw_title.is_empty() && !is_placeholder_task_title(raw_title, task_id) {
            if s.meta.title_source == TitleSource::User {
                return (raw_title.to_string(), TitleSource::User);
            }
            if let Some(clean) = sanitize_topic_title(raw_title) {
                return (clean, TitleSource::Auto);
            }
        }
        if !s.brief.trim().is_empty() && !is_placeholder_task_title(&s.brief, task_id) {
            let derived = fallback_topic_title(task_id, &s.brief, first_user_prompt.unwrap_or(""));
            if !derived.is_empty() {
                return (derived, s.meta.title_source);
            }
        }
    }
    let derived = fallback_topic_title(task_id, "", first_user_prompt.unwrap_or(""));
    (derived, TitleSource::Auto)
}

fn list_agent_task_dirs(tasks_root: &Path, filter_task: Option<&str>) -> Vec<(String, PathBuf)> {
    if !is_real_dir(tasks_root) {
        return Vec::new();
    }
    let Ok(canon_root) = std::fs::canonicalize(tasks_root) else {
        return Vec::new();
    };
    if let Some(tid) = filter_task {
        if !is_safe_topic_task_id(tid) {
            return Vec::new();
        }
        let dir = tasks_root.join(tid);
        if is_real_dir(&dir)
            && std::fs::canonicalize(&dir).is_ok_and(|canon| canon.starts_with(&canon_root))
        {
            return vec![(tid.to_string(), dir)];
        }
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(tasks_root) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        if dirs.len() >= MAX_SCANNED_TOPICS {
            break;
        }
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !is_safe_topic_task_id(&name) {
            continue;
        }
        let dir = entry.path();
        if std::fs::canonicalize(&dir).is_ok_and(|canon| canon.starts_with(&canon_root)) {
            dirs.push((name, dir));
        }
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    dirs
}

fn load_task_summary(tasks_root: &Path, task_dir: &Path, agent: &ResolvedAgent) -> Option<Summary> {
    let raw = read_capped_regular(
        tasks_root,
        &task_dir.join(TASK_SUMMARY_FILENAME),
        MAX_YAML_BYTES,
    )?;
    let summary = serde_yml::from_str::<Summary>(&raw).ok()?;
    if !agent.matches_embedded_id(&summary.meta.agent_id) {
        return None;
    }
    Some(summary)
}

fn load_task_turn_entries(
    tasks_root: &Path,
    task_id: &str,
    task_dir: &Path,
    agent: &ResolvedAgent,
) -> BTreeMap<u32, TurnEntry> {
    let mut by_turn: BTreeMap<u32, TurnEntry> = BTreeMap::new();
    for archived in load_turn_index_archive(&task_dir.join(TASK_TURN_INDEX_ARCHIVE_FILENAME)) {
        if archived.turn > 0
            && (archived.task_id.is_empty() || archived.task_id == task_id)
            && agent.matches_embedded_id(&archived.agent_id)
        {
            by_turn.insert(archived.turn, archived);
        }
    }
    if let Some(raw) = read_capped_regular(
        tasks_root,
        &task_dir.join(TASK_TURN_INDEX_FILENAME),
        MAX_YAML_BYTES,
    ) {
        if let Ok(index) = serde_yml::from_str::<TurnIndex>(&raw) {
            for entry in index.turns {
                if entry.turn > 0
                    && (entry.task_id.is_empty() || entry.task_id == task_id)
                    && agent.matches_embedded_id(&entry.agent_id)
                {
                    by_turn.insert(entry.turn, entry);
                }
            }
        }
    }
    by_turn
}

struct RawProjectedTurn {
    task_id: String,
    topic_title: String,
    turn: u32,
    message_id: Option<String>,
    user_text: String,
    assistant_text: String,
    timestamp: String,
    timestamp_ms: i64,
    status: String,
    failure_class: Option<String>,
    reply_to: Option<TurnReplyLog>,
    tool_call_count: u32,
    tool_calls: Vec<TurnToolPreview>,
    usage: Option<TurnUsageRecord>,
}

fn collect_task_turns(
    tasks_root: &Path,
    task_id: &str,
    task_dir: &Path,
    agent: &ResolvedAgent,
) -> (Option<Summary>, Vec<RawProjectedTurn>) {
    let summary = load_task_summary(tasks_root, task_dir, agent);
    let entries = load_task_turn_entries(tasks_root, task_id, task_dir, agent);
    let log_path = task_dir.join(TURN_LOG_FILENAME);
    let mut log_groups = read_log_tail_grouped(tasks_root, &log_path, MAX_TIMELINE_LOG_TAIL_BYTES);

    // Ensure every indexed turn whose lines fell before the tail window is still loaded via its log_offset.
    for (turn_num, entry) in &entries {
        if !log_groups.contains_key(turn_num) && entry.log_offset.start_line > 0 {
            let lines = cap_memory::turn_log::read_turn_log(
                &log_path,
                entry.log_offset,
                MAX_DETAIL_LOG_BYTES,
            );
            if !lines.is_empty() {
                log_groups.insert(*turn_num, lines);
            }
        }
    }

    // Cross-agent ownership guard when neither summary nor turn-index exists yet (e.g. a task whose
    // very first turn failed/cancelled): default partition `_agent-<write_id>` or `_agent-<handle>`
    // belongs to this agent; any other directory under `<agent_ws>/.agent/tasks/active` also lives
    // inside this agent's isolated workspace.
    if summary.is_none() && entries.is_empty() && log_groups.is_empty() {
        return (None, Vec::new());
    }

    let mut all_turn_numbers: BTreeSet<u32> = BTreeSet::new();
    all_turn_numbers.extend(entries.keys().copied());
    all_turn_numbers.extend(log_groups.keys().copied());

    let first_user_prompt: Option<String> = all_turn_numbers.iter().find_map(|t| {
        log_groups.get(t).and_then(|lines| {
            lines
                .iter()
                .find(|l| l.message.role == "user" && !l.message.content.trim().is_empty())
                .map(|l| l.message.content.trim().to_string())
        })
    });

    let (topic_title, _) =
        resolve_display_topic_title(task_id, summary.as_ref(), first_user_prompt.as_deref());

    let mut turns = Vec::with_capacity(all_turn_numbers.len());
    for turn_num in all_turn_numbers {
        let entry_opt = entries.get(&turn_num);
        let lines = log_groups.get(&turn_num);

        let user_text = lines
            .and_then(|ls| {
                ls.iter()
                    .find(|l| l.message.role == "user")
                    .map(|l| l.message.content.clone())
            })
            .unwrap_or_default();

        let assistant_text = lines
            .map(|ls| {
                let parts: Vec<&str> = ls
                    .iter()
                    .filter(|l| {
                        l.message.role == "assistant" && !l.message.content.trim().is_empty()
                    })
                    .map(|l| l.message.content.as_str())
                    .collect();
                parts.join("\n\n")
            })
            .or_else(|| entry_opt.map(|e| e.digest.clone()))
            .unwrap_or_default();

        let mut status = "completed".to_string();
        let mut failure_class: Option<String> = None;
        if let Some(ls) = lines {
            for line in ls.iter().rev() {
                if line.message.role == "system" {
                    if line.message.content == FAILED_TURN_NOTE {
                        status = "failed".to_string();
                        failure_class = line.failure_class.clone();
                        break;
                    } else if line.message.content == CANCELLED_TURN_NOTE {
                        status = "cancelled".to_string();
                        break;
                    }
                }
            }
        }

        let timestamp = entry_opt
            .map(|e| e.timestamp.clone())
            .filter(|s| !s.is_empty())
            .or_else(|| lines.and_then(|ls| ls.first().map(|l| l.ts.clone())))
            .unwrap_or_default();
        let timestamp_ms = parse_rfc3339_ms(&timestamp);

        let message_id = entry_opt
            .and_then(|e| e.message_id.clone())
            .or_else(|| lines.and_then(|ls| ls.iter().find_map(|l| l.message_id.clone())));

        let reply_to = entry_opt
            .and_then(|e| e.reply_to.clone())
            .or_else(|| lines.and_then(|ls| ls.iter().find_map(|l| l.reply_to.clone())));

        let (tool_call_count, tool_calls) = match (entry_opt, lines) {
            (_, Some(ls)) => {
                let total_calls: usize = ls
                    .iter()
                    .filter(|l| l.message.role == "assistant")
                    .map(|l| l.message.tool_calls.len())
                    .sum();
                let previews = match entry_opt {
                    Some(e) if !e.tool_calls.is_empty() => e.tool_calls.clone(),
                    _ if total_calls > 0 => {
                        let msgs: Vec<_> = ls.iter().map(|l| l.message.clone()).collect();
                        cap_memory::turn_log::extract_tool_previews(&msgs)
                    }
                    _ => Vec::new(),
                };
                let count = u32::try_from(total_calls.max(previews.len())).unwrap_or(u32::MAX);
                (count, previews)
            }
            (Some(e), None) => (
                u32::try_from(e.tool_calls.len()).unwrap_or(u32::MAX),
                e.tool_calls.clone(),
            ),
            (None, None) => (0, Vec::new()),
        };

        let usage = entry_opt.and_then(|e| e.usage);

        turns.push(RawProjectedTurn {
            task_id: task_id.to_string(),
            topic_title: topic_title.clone(),
            turn: turn_num,
            message_id,
            user_text,
            assistant_text,
            timestamp,
            timestamp_ms,
            status,
            failure_class,
            reply_to,
            tool_call_count,
            tool_calls,
            usage,
        });
    }

    (summary, turns)
}

fn format_cursor_anchor(ts_ms: i64, task_id: &str, turn: u32) -> String {
    format!("{ts_ms}:{task_id}:{turn}")
}

fn parse_cursor_anchor(raw: &str) -> Option<(i64, String, u32)> {
    let (ts_raw, rest) = raw.split_once(':')?;
    let (task_id, turn_raw) = rest.rsplit_once(':')?;
    if !is_safe_topic_task_id(task_id) {
        return None;
    }
    let ts_ms = ts_raw.parse::<i64>().ok()?;
    let turn = turn_raw.parse::<u32>().ok()?;
    if turn == 0 {
        return None;
    }
    Some((ts_ms, task_id.to_string(), turn))
}

fn encode_cursor_token(
    codec: Option<&dyn ClientCursorCodec>,
    agent_handle: &str,
    task_filter: Option<&str>,
    anchor: &str,
) -> Result<String, ProviderError> {
    match codec {
        Some(c) => seal_conversation_cursor(c, agent_handle, task_filter, anchor)
            .map_err(|_| ProviderError::Unavailable("cursor_seal".into())),
        None => {
            let envelope = format!("{agent_handle}|{}|{anchor}", task_filter.unwrap_or("*"));
            Ok(format!(
                "plain.{}",
                URL_SAFE_NO_PAD.encode(envelope.as_bytes())
            ))
        }
    }
}

fn decode_cursor_token(
    codec: Option<&dyn ClientCursorCodec>,
    agent_handle: &str,
    task_filter: Option<&str>,
    token: &str,
) -> Result<(i64, String, u32), ProviderError> {
    let anchor = match codec {
        Some(c) => open_conversation_cursor(c, agent_handle, task_filter, token)
            .map_err(|_| ProviderError::InvalidRequest("invalid before_cursor".into()))?,
        None => {
            let rest = token
                .strip_prefix("plain.")
                .ok_or_else(|| ProviderError::InvalidRequest("invalid before_cursor".into()))?;
            let bytes = URL_SAFE_NO_PAD
                .decode(rest)
                .map_err(|_| ProviderError::InvalidRequest("invalid before_cursor".into()))?;
            let decoded = String::from_utf8(bytes)
                .map_err(|_| ProviderError::InvalidRequest("invalid before_cursor".into()))?;
            let expected_prefix = format!("{agent_handle}|{}|", task_filter.unwrap_or("*"));
            decoded
                .strip_prefix(&expected_prefix)
                .ok_or_else(|| ProviderError::InvalidRequest("cursor mismatch".into()))?
                .to_string()
        }
    };
    parse_cursor_anchor(&anchor)
        .ok_or_else(|| ProviderError::InvalidRequest("invalid before_cursor".into()))
}

fn atomic_write_regular_file(
    dir: &Path,
    filename: &str,
    bytes: &[u8],
) -> Result<(), ProviderError> {
    if !is_real_dir(dir) {
        return Err(ProviderError::Unavailable("task dir".into()));
    }
    let target = dir.join(filename);
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if !meta.file_type().is_file() {
            return Err(ProviderError::InvalidRequest("non-regular summary".into()));
        }
    }
    let tmp = dir.join(format!(".{filename}.tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .map_err(|_| ProviderError::Unavailable("summary write".into()))?;
    if file.write_all(bytes).is_err() || file.sync_all().is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(ProviderError::Unavailable("summary write".into()));
    }
    drop(file);
    if std::fs::rename(&tmp, &target).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(ProviderError::Unavailable("summary rename".into()));
    }
    Ok(())
}

impl ConversationProvider for AgentConversationAdapter {
    fn query_conversation(
        &self,
        agent_id: &str,
        request: &ClientConversationQueryRequest,
        cursor_codec: Option<&dyn ClientCursorCodec>,
        leak_detector: Option<&dyn LeakDetector>,
    ) -> Result<ClientConversationPage, ProviderError> {
        let resolved = self.resolve_agent(agent_id)?;
        cap_memory::turn_log::adopt_legacy_tasks(&resolved.workspace);
        let tasks_root = cap_memory::turn_log::tasks_root(&resolved.workspace);

        let limit = usize::try_from(
            request
                .limit
                .unwrap_or(DEFAULT_CONVERSATION_PAGE_LIMIT)
                .clamp(1, MAX_CONVERSATION_PAGE_LIMIT),
        )
        .unwrap_or(30);

        let before_anchor = match request.before_cursor.as_deref() {
            Some(token) => Some(decode_cursor_token(
                cursor_codec,
                &resolved.handle,
                request.task_id.as_deref(),
                token,
            )?),
            None => None,
        };

        let task_dirs = list_agent_task_dirs(&tasks_root, request.task_id.as_deref());
        let mut all_turns: Vec<RawProjectedTurn> = Vec::new();
        for (task_id, task_dir) in &task_dirs {
            let (_, mut task_turns) = collect_task_turns(&tasks_root, task_id, task_dir, &resolved);
            all_turns.append(&mut task_turns);
        }

        // Strict chronological ordering: Oldest -> Newest (tie-break by task_id, then turn number).
        all_turns.sort_by(|a, b| {
            (a.timestamp_ms, a.task_id.as_str(), a.turn).cmp(&(
                b.timestamp_ms,
                b.task_id.as_str(),
                b.turn,
            ))
        });

        // Lookup map for populating missing `reply_to.excerpt` on historical turns.
        let excerpt_lookup: BTreeMap<(String, u32), (String, String)> = all_turns
            .iter()
            .map(|t| {
                (
                    (t.task_id.clone(), t.turn),
                    (t.user_text.clone(), t.assistant_text.clone()),
                )
            })
            .collect();

        if let Some((anchor_ms, ref anchor_task, anchor_turn)) = before_anchor {
            all_turns.retain(|t| {
                (t.timestamp_ms, t.task_id.as_str(), t.turn)
                    < (anchor_ms, anchor_task.as_str(), anchor_turn)
            });
        }

        let total = all_turns.len();
        let slice_start = total.saturating_sub(limit);
        let has_more = slice_start > 0;
        let page_raw = all_turns.split_off(slice_start);

        let next_cursor = if has_more {
            if let Some(oldest) = page_raw.first() {
                let anchor =
                    format_cursor_anchor(oldest.timestamp_ms, &oldest.task_id, oldest.turn);
                Some(encode_cursor_token(
                    cursor_codec,
                    &resolved.handle,
                    request.task_id.as_deref(),
                    &anchor,
                )?)
            } else {
                None
            }
        } else {
            None
        };

        let turns: Vec<ClientConversationTurn> = page_raw
            .into_iter()
            .map(|raw| {
                let turn_key = format!("{}:{}", raw.task_id, raw.turn);
                let reply_to = raw.reply_to.map(|r| {
                    let mut excerpt = r.excerpt.trim().to_string();
                    if excerpt.is_empty() {
                        if let Some((ref_task, ref_turn)) = parse_turn_key(&r.turn_key) {
                            if let Some((u_txt, a_txt)) =
                                excerpt_lookup.get(&(ref_task.to_string(), ref_turn))
                            {
                                let src = if r.role == "user" {
                                    if !u_txt.trim().is_empty() {
                                        u_txt.as_str()
                                    } else {
                                        a_txt.as_str()
                                    }
                                } else if !a_txt.trim().is_empty() {
                                    a_txt.as_str()
                                } else {
                                    u_txt.as_str()
                                };
                                excerpt = truncate_at_char(src.trim(), MAX_EXCERPT_DISPLAY_BYTES)
                                    .to_string();
                            }
                        }
                    } else {
                        excerpt = truncate_at_char(&excerpt, MAX_EXCERPT_DISPLAY_BYTES).to_string();
                    }
                    ClientConversationReplyRef {
                        turn_key: r.turn_key,
                        message_id: r.message_id,
                        role: r.role,
                        excerpt: sanitize_client_str(&excerpt, leak_detector),
                    }
                });
                let tool_calls = raw
                    .tool_calls
                    .into_iter()
                    .map(|tc| ClientConversationToolPreview {
                        call_id: tc.call_id,
                        name: sanitize_client_str(&tc.name, leak_detector),
                        brief_arg: sanitize_client_str(&tc.brief_arg, leak_detector),
                        is_error: tc.is_error,
                    })
                    .collect();
                let usage = raw.usage.map(|u| ClientConversationUsage {
                    input_tokens: u.input_tokens,
                    output_tokens: u.output_tokens,
                    cost_usd: u.cost_usd,
                });
                ClientConversationTurn {
                    turn_key,
                    task_id: raw.task_id,
                    topic_title: sanitize_client_str(&raw.topic_title, leak_detector),
                    turn: raw.turn,
                    message_id: raw.message_id,
                    user_text: sanitize_client_str(&raw.user_text, leak_detector),
                    assistant_text: sanitize_client_str(&raw.assistant_text, leak_detector),
                    timestamp: raw.timestamp,
                    timestamp_ms: raw.timestamp_ms,
                    status: raw.status,
                    failure_class: raw.failure_class,
                    reply_to,
                    tool_call_count: raw.tool_call_count,
                    tool_calls,
                    usage,
                }
            })
            .collect();

        Ok(ClientConversationPage {
            agent_id: resolved.handle,
            turns,
            has_more,
            next_cursor,
        })
    }

    fn turn_detail(
        &self,
        agent_id: &str,
        request: &ClientConversationTurnDetailRequest,
        leak_detector: Option<&dyn LeakDetector>,
    ) -> Result<ClientConversationTurnDetail, ProviderError> {
        let resolved = self.resolve_agent(agent_id)?;
        let (task_id, turn) = parse_turn_key(request.turn_key.trim())
            .ok_or_else(|| ProviderError::InvalidRequest("invalid turn_key".into()))?;
        cap_memory::turn_log::adopt_legacy_tasks(&resolved.workspace);
        let tasks_root = cap_memory::turn_log::tasks_root(&resolved.workspace);
        let dirs = list_agent_task_dirs(&tasks_root, Some(task_id));
        let Some((_, task_dir)) = dirs.first() else {
            return Err(ProviderError::NotFound("turn".into()));
        };

        let entries = load_task_turn_entries(&tasks_root, task_id, task_dir, &resolved);
        let log_path = task_dir.join(TURN_LOG_FILENAME);
        let mut lines: Vec<TurnLogLine> = entries
            .get(&turn)
            .filter(|e| e.log_offset.start_line > 0)
            .map(|e| {
                cap_memory::turn_log::read_turn_log(&log_path, e.log_offset, MAX_DETAIL_LOG_BYTES)
            })
            .unwrap_or_default();

        if lines.is_empty() {
            let mut grouped = read_log_tail_grouped(&tasks_root, &log_path, MAX_DETAIL_LOG_BYTES);
            lines = grouped.remove(&turn).unwrap_or_default();
        }
        if lines.is_empty() {
            return Err(ProviderError::NotFound("turn".into()));
        }

        let steps: Vec<ClientConversationTurnStep> = lines
            .into_iter()
            .filter(|line| {
                !(line.message.role == "system"
                    && matches!(
                        line.message.content.as_str(),
                        FAILED_TURN_NOTE | CANCELLED_TURN_NOTE
                    ))
            })
            .map(|line| {
                let tool_calls = line
                    .message
                    .tool_calls
                    .into_iter()
                    .map(|tc| ClientConversationToolCallDetail {
                        call_id: tc.id,
                        name: sanitize_client_str(&tc.name, leak_detector),
                        arguments: sanitize_client_str(&tc.arguments, leak_detector),
                    })
                    .collect();
                let tool_call_id = line.message.tool_call_id.filter(|s| !s.is_empty());
                ClientConversationTurnStep {
                    seq: line.seq,
                    role: line.message.role,
                    content: sanitize_client_str(&line.message.content, leak_detector),
                    tool_call_id,
                    tool_calls,
                    is_error: line.message.is_error,
                    truncated: line.truncated,
                }
            })
            .collect();

        Ok(ClientConversationTurnDetail {
            agent_id: resolved.handle,
            turn_key: format!("{task_id}:{turn}"),
            task_id: task_id.to_string(),
            turn,
            steps,
        })
    }

    fn list_topics(
        &self,
        agent_id: &str,
        leak_detector: Option<&dyn LeakDetector>,
    ) -> Result<ClientConversationTopicList, ProviderError> {
        let resolved = self.resolve_agent(agent_id)?;
        cap_memory::turn_log::adopt_legacy_tasks(&resolved.workspace);
        let tasks_root = cap_memory::turn_log::tasks_root(&resolved.workspace);
        let dirs = list_agent_task_dirs(&tasks_root, None);

        let mut topics: Vec<ClientConversationTopic> = Vec::new();
        for (task_id, task_dir) in &dirs {
            let (summary, turns) = collect_task_turns(&tasks_root, task_id, task_dir, &resolved);
            let is_default = is_default_task_partition(task_id);
            let turns_count = u32::try_from(turns.len())
                .unwrap_or(u32::MAX)
                .max(summary.as_ref().map_or(0, |s| s.meta.turns_total));
            if turns_count == 0 {
                continue;
            }
            let first_prompt = turns
                .first()
                .map(|t| t.user_text.as_str())
                .filter(|s| !s.trim().is_empty());
            let (title, title_source) =
                resolve_display_topic_title(task_id, summary.as_ref(), first_prompt);
            let last_turn_at = summary
                .as_ref()
                .map(|s| s.meta.last_turn_at.clone())
                .filter(|s| !s.is_empty())
                .or_else(|| turns.last().map(|t| t.timestamp.clone()))
                .unwrap_or_default();
            let last_turn_at_ms = parse_rfc3339_ms(&last_turn_at);
            let status = summary
                .as_ref()
                .map(|s| s.meta.status.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("active")
                .to_string();
            let brief = summary
                .as_ref()
                .map(|s| s.brief.as_str())
                .unwrap_or("")
                .to_string();

            topics.push(ClientConversationTopic {
                task_id: task_id.clone(),
                title: sanitize_client_str(&title, leak_detector),
                title_source: title_source.as_str().to_string(),
                status,
                turns_total: turns_count,
                last_turn_at,
                last_turn_at_ms,
                brief: sanitize_client_str(&brief, leak_detector),
                is_default_partition: is_default,
            });
        }

        // Most recently active topic first.
        topics.sort_by(|a, b| {
            b.last_turn_at_ms
                .cmp(&a.last_turn_at_ms)
                .then_with(|| a.task_id.cmp(&b.task_id))
        });

        Ok(ClientConversationTopicList {
            agent_id: resolved.handle,
            topics,
        })
    }

    fn rename_topic(
        &self,
        agent_id: &str,
        task_id: &str,
        request: &ClientRenameTopicRequest,
        leak_detector: Option<&dyn LeakDetector>,
    ) -> Result<ClientConversationTopic, ProviderError> {
        let _guard = self.mutation.lock().unwrap_or_else(|e| e.into_inner());
        let resolved = self.resolve_agent(agent_id)?;
        if !is_safe_topic_task_id(task_id) {
            return Err(ProviderError::InvalidRequest("invalid task_id".into()));
        }
        cap_memory::turn_log::adopt_legacy_tasks(&resolved.workspace);
        let tasks_root = cap_memory::turn_log::tasks_root(&resolved.workspace);
        let dirs = list_agent_task_dirs(&tasks_root, Some(task_id));
        let Some((_, task_dir)) = dirs.first() else {
            return Err(ProviderError::NotFound("topic".into()));
        };

        let (existing_summary, turns) =
            collect_task_turns(&tasks_root, task_id, task_dir, &resolved);
        if existing_summary.is_none() && turns.is_empty() {
            return Err(ProviderError::NotFound("topic".into()));
        }

        let now_rfc3339 = chrono::Utc::now().to_rfc3339();
        let turns_count = u32::try_from(turns.len())
            .unwrap_or(u32::MAX)
            .max(existing_summary.as_ref().map_or(0, |s| s.meta.turns_total));
        let last_ts = turns
            .last()
            .map(|t| t.timestamp.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| now_rfc3339.clone());
        let first_prompt = turns
            .first()
            .map(|t| t.user_text.as_str())
            .filter(|s| !s.trim().is_empty());

        let mut summary = existing_summary.unwrap_or_else(|| Summary {
            meta: SummaryMeta {
                task_id: task_id.to_string(),
                agent_id: resolved.write_id.clone(),
                title: String::new(),
                title_source: TitleSource::Auto,
                last_title_update: 0,
                status: "active".to_string(),
                profile: String::new(),
                turns_total: turns_count,
                last_updated: now_rfc3339.clone(),
                last_turn_at: last_ts.clone(),
                last_brief_update: turns_count,
                last_decisions_update: turns_count,
                last_state_update: turns_count,
                completed_at: None,
            },
            brief: first_prompt.unwrap_or("").to_string(),
            current_state: String::new(),
            key_decisions: Vec::new(),
            findings: Vec::new(),
            open_questions: Vec::new(),
            errors_and_corrections: Vec::new(),
            workflow: Default::default(),
        });

        summary.meta.task_id = task_id.to_string();
        summary.meta.agent_id = resolved.write_id.clone();
        if summary.meta.status.is_empty() {
            summary.meta.status = "active".to_string();
        }
        if summary.meta.last_turn_at.is_empty() {
            summary.meta.last_turn_at = last_ts;
        }
        summary.meta.turns_total = summary.meta.turns_total.max(turns_count);
        summary.meta.last_updated = now_rfc3339;

        if request.reset_to_auto {
            summary.meta.title_source = TitleSource::Auto;
            summary.meta.last_title_update = 0;
            let brief_for_title = if !is_placeholder_task_title(&summary.brief, task_id) {
                summary.brief.as_str()
            } else {
                ""
            };
            summary.meta.title =
                fallback_topic_title(task_id, brief_for_title, first_prompt.unwrap_or(""));
        } else {
            let raw_title = request
                .title
                .as_deref()
                .ok_or_else(|| ProviderError::InvalidRequest("missing title".into()))?;
            let clean_title = sanitize_topic_title(raw_title)
                .filter(|t| !is_placeholder_task_title(t, task_id))
                .ok_or_else(|| ProviderError::InvalidRequest("invalid title".into()))?;
            summary.meta.title = clean_title;
            summary.meta.title_source = TitleSource::User;
            summary.meta.last_title_update = summary.meta.turns_total;
        }

        let yaml = serde_yml::to_string(&summary)
            .map_err(|_| ProviderError::Unavailable("summary serialize".into()))?;
        atomic_write_regular_file(task_dir, TASK_SUMMARY_FILENAME, yaml.as_bytes())?;
        self.sync_renamed_task_row(&resolved, &summary);

        let (display_title, title_source) =
            resolve_display_topic_title(task_id, Some(&summary), first_prompt);
        let last_turn_at_ms = parse_rfc3339_ms(&summary.meta.last_turn_at);

        Ok(ClientConversationTopic {
            task_id: task_id.to_string(),
            title: sanitize_client_str(&display_title, leak_detector),
            title_source: title_source.as_str().to_string(),
            status: summary.meta.status,
            turns_total: summary.meta.turns_total,
            last_turn_at: summary.meta.last_turn_at,
            last_turn_at_ms,
            brief: sanitize_client_str(&summary.brief, leak_detector),
            is_default_partition: is_default_task_partition(task_id),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use advance_shared_types::turn_log::{L0Mark, TranscriptMessage, TranscriptToolCall};
    use cap_memory::turn_log::{append_turn_log_known_with_meta, KnownLogs, TurnLogMeta};

    #[test]
    fn timeline_merges_topics_ascending_paginates_and_supports_rename_and_turn_detail() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = std::fs::canonicalize(dir.path()).expect("canon");
        let tasks_root = cap_memory::turn_log::tasks_root(&ws);
        let known = KnownLogs::default();

        // Topic A: turn 1 at 10:00, turn 2 (failed) at 10:04.
        let dir_a = tasks_root.join("task-20261218-aaaaaaaa");
        std::fs::create_dir_all(&dir_a).unwrap();
        let mut tool_msg = TranscriptMessage::new("assistant", "Checking config...");
        tool_msg.tool_calls.push(TranscriptToolCall {
            id: "call-1".into(),
            name: "fs__read".into(),
            arguments: r#"{"path":"src/main.rs"}"#.into(),
        });
        let mut tool_res = TranscriptMessage::new("tool", "fn main() {}");
        tool_res.tool_call_id = Some("call-1".into());
        let msgs_a1 = vec![
            TranscriptMessage::new("user", "帮我排查客户端历史记录消失的问题"),
            tool_msg,
            tool_res,
            TranscriptMessage::new("assistant", "已定位到未拉取会话流接口。"),
        ];
        let marks_a1 = vec![
            L0Mark::default(),
            L0Mark::default(),
            L0Mark::default(),
            L0Mark::default(),
        ];
        let (_, off_a1) = append_turn_log_known_with_meta(
            &known,
            &dir_a.join(TURN_LOG_FILENAME),
            1,
            "2026-12-18T10:00:00Z",
            &msgs_a1,
            &marks_a1,
            &TurnLogMeta {
                message_id: Some("cmsg-a1".into()),
                reply_to: None,
                closing_failure_class: None,
            },
        )
        .unwrap();

        let summary_a = Summary {
            meta: SummaryMeta {
                task_id: "task-20261218-aaaaaaaa".into(),
                agent_id: "root".into(),
                title: "客户端历史记录排查".into(),
                title_source: TitleSource::Auto,
                last_title_update: 1,
                status: "active".into(),
                profile: String::new(),
                turns_total: 1,
                last_updated: "2026-12-18T10:00:00Z".into(),
                last_turn_at: "2026-12-18T10:00:00Z".into(),
                last_brief_update: 1,
                last_decisions_update: 1,
                last_state_update: 1,
                completed_at: None,
            },
            brief: "排查 Along 客户端重启后历史记录丢失".into(),
            current_state: String::new(),
            key_decisions: vec![],
            findings: vec![],
            open_questions: vec![],
            errors_and_corrections: vec![],
            workflow: Default::default(),
        };
        std::fs::write(
            dir_a.join(TASK_SUMMARY_FILENAME),
            serde_yml::to_string(&summary_a).unwrap(),
        )
        .unwrap();

        let index_a = TurnIndex {
            meta: cap_memory::turn_index::TurnIndexMeta {
                last_epoch_turn: 0,
                last_epoch_at: String::new(),
            },
            epochs: vec![],
            turns: vec![TurnEntry {
                turn: 1,
                timestamp: "2026-12-18T10:00:00Z".into(),
                agent_id: "root".into(),
                task_id: "task-20261218-aaaaaaaa".into(),
                log_offset: off_a1,
                digest: "定位历史记录问题".into(),
                message_id: Some("cmsg-a1".into()),
                tool_calls: cap_memory::turn_log::extract_tool_previews(&msgs_a1),
                ..Default::default()
            }],
        };
        std::fs::write(
            dir_a.join(TASK_TURN_INDEX_FILENAME),
            serde_yml::to_string(&index_a).unwrap(),
        )
        .unwrap();

        // Unindexed failed turn 2 in Topic A at 10:04.
        let msgs_a2 = vec![
            TranscriptMessage::new("user", "继续修复"),
            TranscriptMessage::new("system", FAILED_TURN_NOTE),
        ];
        let marks_a2 = vec![L0Mark::default(), L0Mark::default()];
        append_turn_log_known_with_meta(
            &known,
            &dir_a.join(TURN_LOG_FILENAME),
            2,
            "2026-12-18T10:04:00Z",
            &msgs_a2,
            &marks_a2,
            &TurnLogMeta {
                message_id: Some("cmsg-a2".into()),
                reply_to: Some(TurnReplyLog {
                    turn_key: "task-20261218-aaaaaaaa:1".into(),
                    message_id: Some("cmsg-a1".into()),
                    role: "assistant".into(),
                    excerpt: String::new(),
                }),
                closing_failure_class: Some("provider-error".into()),
            },
        )
        .unwrap();

        // Topic B: turn 1 at 10:02 (interleaved between Topic A turn 1 and turn 2!).
        let dir_b = tasks_root.join("task-20261218-bbbbbbbb");
        std::fs::create_dir_all(&dir_b).unwrap();
        let msgs_b1 = vec![
            TranscriptMessage::new("user", "整理发布清单"),
            TranscriptMessage::new("assistant", "发布清单已准备好。"),
        ];
        let marks_b1 = vec![L0Mark::default(), L0Mark::default()];
        append_turn_log_known_with_meta(
            &known,
            &dir_b.join(TURN_LOG_FILENAME),
            1,
            "2026-12-18T10:02:00Z",
            &msgs_b1,
            &marks_b1,
            &TurnLogMeta {
                message_id: Some("cmsg-b1".into()),
                reply_to: None,
                closing_failure_class: None,
            },
        )
        .unwrap();

        let adapter = AgentConversationAdapter::new(ws, "root", "root", None);

        // 1. Unified stream returns ascending chronological order across topics: A:1 (10:00), B:1 (10:02), A:2 (10:04).
        let page_latest = adapter
            .query_conversation(
                "root",
                &ClientConversationQueryRequest {
                    task_id: None,
                    before_cursor: None,
                    limit: Some(2),
                },
                None,
                None,
            )
            .unwrap();
        assert!(page_latest.has_more);
        assert_eq!(page_latest.turns.len(), 2);
        assert_eq!(page_latest.turns[0].turn_key, "task-20261218-bbbbbbbb:1");
        assert_eq!(page_latest.turns[1].turn_key, "task-20261218-aaaaaaaa:2");
        assert_eq!(page_latest.turns[1].status, "failed");
        assert_eq!(
            page_latest.turns[1].failure_class.as_deref(),
            Some("provider-error")
        );
        // Empty persisted excerpt was automatically populated from target turn A:1's assistant answer!
        assert_eq!(
            page_latest.turns[1].reply_to.as_ref().unwrap().excerpt,
            "Checking config...\n\n已定位到未拉取会话流接口。"
        );

        // 2. Upward pagination with `before_cursor` fetches A:1 (10:00).
        let page_older = adapter
            .query_conversation(
                "root",
                &ClientConversationQueryRequest {
                    task_id: None,
                    before_cursor: page_latest.next_cursor,
                    limit: Some(2),
                },
                None,
                None,
            )
            .unwrap();
        assert!(!page_older.has_more);
        assert_eq!(page_older.turns.len(), 1);
        assert_eq!(page_older.turns[0].turn_key, "task-20261218-aaaaaaaa:1");
        assert_eq!(page_older.turns[0].tool_call_count, 1);
        assert_eq!(page_older.turns[0].tool_calls[0].name, "fs__read");

        // 3. Tier-2 `turn_detail` returns step-by-step tool arguments and results.
        let detail = adapter
            .turn_detail(
                "root",
                &ClientConversationTurnDetailRequest {
                    turn_key: "task-20261218-aaaaaaaa:1".into(),
                },
                None,
            )
            .unwrap();
        assert_eq!(detail.steps.len(), 4);
        assert_eq!(detail.steps[1].tool_calls[0].name, "fs__read");
        assert_eq!(detail.steps[2].role, "tool");
        assert_eq!(detail.steps[2].content, "fn main() {}");

        // 4. Rename topic locks `title_source: "user"`, and `reset_to_auto: true` unlocks back to `"auto"`.
        let renamed = adapter
            .rename_topic(
                "root",
                "task-20261218-aaaaaaaa",
                &ClientRenameTopicRequest {
                    title: Some("客户端历史修复".into()),
                    reset_to_auto: false,
                },
                None,
            )
            .unwrap();
        assert_eq!(renamed.title, "客户端历史修复");
        assert_eq!(renamed.title_source, "user");

        let unlocked = adapter
            .rename_topic(
                "root",
                "task-20261218-aaaaaaaa",
                &ClientRenameTopicRequest {
                    title: None,
                    reset_to_auto: true,
                },
                None,
            )
            .unwrap();
        assert_eq!(unlocked.title_source, "auto");
    }
}

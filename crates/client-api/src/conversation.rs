//! `CONTRACT-263` — Agent Conversation Timeline, Semantic Topics, Quote-Reply & Tool Inspection.
//!
//! Routes (under family `agents`):
//! - `POST /client/agents/{agent_id}/conversation:query`       paginated ascending timeline (`ReadMessages`, post-read)
//! - `POST /client/agents/{agent_id}/conversation/turn:detail` step-by-step tool calls & results (`ReadMessages`, post-read)
//! - `GET  /client/agents/{agent_id}/topics`                   list semantic topics for `{agent_id}` (`ReadMessages`)
//! - `POST /client/agents/{agent_id}/topics/{task_id}:rename`  manual topic rename or reset-to-auto (`SendMessages`, mutation)

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::agents::validate_agent_id;
use crate::api::{ClientApi, HandlerSpec};
use crate::cursor::{
    ClientCursorCodec, ExtensionSealDomain, OpenedSeal, SealPurpose, SEAL_TAG_RAW_ID,
};
use crate::envelope::{ClientError, ClientErrorCode};
use crate::provider::{
    provider_or_unavailable, ConversationProviderSlot, CursorCodecSlot, LeakDetectorSlot,
    ProviderError,
};
use crate::request::Method;
use crate::routes;
use crate::session::Scope;

/// Default page size for `conversation:query` when `limit` is omitted.
pub const DEFAULT_CONVERSATION_PAGE_LIMIT: u32 = 30;
/// Hard ceiling on `conversation:query` `limit`.
pub const MAX_CONVERSATION_PAGE_LIMIT: u32 = 100;
/// Maximum raw byte length of a topic rename `title` input before semantic condensation bounds.
pub const MAX_TOPIC_TITLE_INPUT_BYTES: usize = 256;

const CONVERSATION_CURSOR_EXTENSION: &str = "conversation-cursor";

/// Validate a safe single-segment topic `task_id` (`task-...`, `_agent-...`, etc.; never `auto:*`).
pub fn is_safe_topic_task_id(task_id: &str) -> bool {
    !task_id.is_empty()
        && task_id.len() <= 256
        && !task_id.starts_with('.')
        && !task_id.contains("..")
        && !task_id.starts_with("auto:")
        && task_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Validate a `"<task_id>:<turn>"` key where `<turn>` is a 1-based `u32`.
pub fn parse_turn_key(turn_key: &str) -> Option<(&str, u32)> {
    if turn_key.is_empty() || turn_key.len() > 320 {
        return None;
    }
    let (task_id, turn_raw) = turn_key.rsplit_once(':')?;
    if !is_safe_topic_task_id(task_id) {
        return None;
    }
    let turn = turn_raw.parse::<u32>().ok()?;
    if turn == 0 {
        return None;
    }
    Some((task_id, turn))
}

/// Seal a conversation pagination anchor (`raw_anchor` <= 256 UTF-8 bytes) bound to
/// `(agent_id, task_filter)`.
pub fn seal_conversation_cursor(
    codec: &dyn ClientCursorCodec,
    agent_id: &str,
    task_id: Option<&str>,
    raw_anchor: &str,
) -> Result<String, ClientError> {
    let stream_id = format!("conv:{agent_id}:{}", task_id.unwrap_or("*"));
    codec.seal(
        SealPurpose::Extension(ExtensionSealDomain::new(CONVERSATION_CURSOR_EXTENSION)),
        &stream_id,
        SEAL_TAG_RAW_ID,
        raw_anchor.as_bytes(),
    )
}

/// Open a sealed conversation pagination cursor and verify it matches `(agent_id, task_filter)`.
pub fn open_conversation_cursor(
    codec: &dyn ClientCursorCodec,
    agent_id: &str,
    task_id: Option<&str>,
    token: &str,
) -> Result<String, ClientError> {
    let stream_id = format!("conv:{agent_id}:{}", task_id.unwrap_or("*"));
    match codec.open(
        SealPurpose::Extension(ExtensionSealDomain::new(CONVERSATION_CURSOR_EXTENSION)),
        &stream_id,
        token,
    )? {
        OpenedSeal::RawId(anchor) if !anchor.is_empty() => Ok(anchor),
        _ => Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "invalid conversation cursor",
        )),
    }
}

// ── DTOs (CONTRACT-192 / CONTRACT-263 schema components) ─────────────────────────────────────

/// Request body of `POST /client/agents/{agent_id}/conversation:query`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientConversationQueryRequest {
    /// Optional topic `task_id` filter. Omit for the unified chronological stream across all topics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    /// Opaque sealed cursor returned by `next_cursor` to paginate older turns upward.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_cursor: Option<String>,
    /// Page size (`1..=100`, default `30`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Request body of `POST /client/agents/{agent_id}/conversation/turn:detail`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientConversationTurnDetailRequest {
    /// Target turn key (`"<task_id>:<turn>"`).
    pub turn_key: String,
}

/// Request body of `POST /client/agents/{agent_id}/topics/{task_id}:rename`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientRenameTopicRequest {
    /// New user-defined condensed topic title (required unless `reset_to_auto` is `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Unlock `title_source` back to `"auto"` so 3-turn automatic evolution resumes.
    #[serde(default)]
    pub reset_to_auto: bool,
}

/// Quote-reply reference projected on a historical conversation turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationReplyRef {
    pub turn_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    /// `"user" | "assistant"`.
    pub role: String,
    pub excerpt: String,
}

/// Lightweight tool call preview projected on a timeline turn (Tier-1 badge summary).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationToolPreview {
    pub call_id: String,
    pub name: String,
    #[serde(default)]
    pub brief_arg: String,
    #[serde(default)]
    pub is_error: bool,
}

/// Token & USD usage projected on a timeline turn.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
}

/// One user-assistant turn projected in the chronological conversation timeline (`Oldest -> Newest`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationTurn {
    /// Stable turn key `"<task_id>:<turn>"`.
    pub turn_key: String,
    pub task_id: String,
    pub topic_title: String,
    pub turn: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    pub user_text: String,
    pub assistant_text: String,
    pub timestamp: String,
    pub timestamp_ms: i64,
    /// `"completed" | "failed" | "cancelled"`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<ClientConversationReplyRef>,
    #[serde(default)]
    pub tool_call_count: u32,
    #[serde(default)]
    pub tool_calls: Vec<ClientConversationToolPreview>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ClientConversationUsage>,
}

/// Paginated response of `POST /client/agents/{agent_id}/conversation:query`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationPage {
    pub agent_id: String,
    /// Ordered ascending by `(timestamp_ms, task_id, turn)` (`Oldest -> Newest`).
    pub turns: Vec<ClientConversationTurn>,
    pub has_more: bool,
    /// Sealed `before_cursor` to load older turns preceding `turns.first()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Full tool call invocation record inside a `turn:detail` assistant step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationToolCallDetail {
    pub call_id: String,
    pub name: String,
    pub arguments: String,
}

/// One step inside `POST /client/agents/{agent_id}/conversation/turn:detail`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationTurnStep {
    pub seq: u32,
    /// `"user" | "assistant" | "tool" | "system"`.
    pub role: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default)]
    pub tool_calls: Vec<ClientConversationToolCallDetail>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default)]
    pub truncated: bool,
}

/// On-demand full step-by-step tool trace for a single turn (`Tier-2` detail inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationTurnDetail {
    pub agent_id: String,
    pub turn_key: String,
    pub task_id: String,
    pub turn: u32,
    pub steps: Vec<ClientConversationTurnStep>,
}

/// One semantic topic (`task_id` partition) belonging to an Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationTopic {
    pub task_id: String,
    pub title: String,
    /// `"auto" | "user"`.
    pub title_source: String,
    pub status: String,
    pub turns_total: u32,
    pub last_turn_at: String,
    pub last_turn_at_ms: i64,
    #[serde(default)]
    pub brief: String,
    #[serde(default)]
    pub is_default_partition: bool,
}

/// Response of `GET /client/agents/{agent_id}/topics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientConversationTopicList {
    pub agent_id: String,
    /// Ordered descending by `last_turn_at_ms` (most recently active topic first).
    pub topics: Vec<ClientConversationTopic>,
}

fn normalize_agent_param(raw: &str) -> Result<&str, ClientError> {
    let bare = raw.strip_prefix("agent:").unwrap_or(raw);
    validate_agent_id(bare)?;
    Ok(bare)
}

pub(crate) fn register(
    api: &mut ClientApi,
    slot: ConversationProviderSlot,
    codec_slot: CursorCodecSlot,
    detector_slot: LeakDetectorSlot,
) {
    // POST /client/agents/{agent_id}/conversation:query — paginated chronological stream (post-read).
    {
        let s = slot.clone();
        let cs = codec_slot.clone();
        let ds = detector_slot.clone();
        api.register_templated(
            Method::Post,
            routes::TPL_AGENT_CONVERSATION_QUERY,
            HandlerSpec::post_read(true, move |ctx| {
                let raw_agent = ctx.path_param("agent_id")?;
                let agent_id = normalize_agent_param(&raw_agent)?;
                let mut req: ClientConversationQueryRequest = match &ctx.body {
                    Value::Null => ClientConversationQueryRequest::default(),
                    other => serde_json::from_value(other.clone()).map_err(|_| {
                        ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "invalid conversation query",
                        )
                    })?,
                };
                if let Some(ref tid) = req.task_id {
                    let trimmed = tid.trim();
                    if !is_safe_topic_task_id(trimmed) {
                        return Err(ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "invalid task_id",
                        ));
                    }
                    req.task_id = Some(trimmed.to_string());
                }
                if let Some(limit) = req.limit {
                    if limit == 0 || limit > MAX_CONVERSATION_PAGE_LIMIT {
                        return Err(ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "invalid limit",
                        ));
                    }
                }
                if let Some(ref cur) = req.before_cursor {
                    if cur.is_empty() || cur.len() > 2048 {
                        return Err(ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "invalid before_cursor",
                        ));
                    }
                }
                let provider = provider_or_unavailable(&s)?;
                let codec = cs.read().unwrap_or_else(|e| e.into_inner()).clone();
                let detector = ds.read().unwrap_or_else(|e| e.into_inner()).clone();
                let page = provider
                    .query_conversation(agent_id, &req, codec.as_deref(), detector.as_deref())
                    .map_err(ProviderError::into_client_error)?;
                Ok(serde_json::to_value(page).expect("ClientConversationPage serializes"))
            })
            .with_scopes(vec![Scope::ReadMessages]),
        );
    }

    // POST /client/agents/{agent_id}/conversation/turn:detail — Tier-2 tool call detail (post-read).
    {
        let s = slot.clone();
        let ds = detector_slot.clone();
        api.register_templated(
            Method::Post,
            routes::TPL_AGENT_CONVERSATION_TURN_DETAIL,
            HandlerSpec::post_read(true, move |ctx| {
                let raw_agent = ctx.path_param("agent_id")?;
                let agent_id = normalize_agent_param(&raw_agent)?;
                let req: ClientConversationTurnDetailRequest =
                    serde_json::from_value(ctx.body.clone()).map_err(|_| {
                        ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "invalid turn detail request",
                        )
                    })?;
                if parse_turn_key(req.turn_key.trim()).is_none() {
                    return Err(ClientError::new(
                        ClientErrorCode::InvalidRequest,
                        "invalid turn_key",
                    ));
                }
                let provider = provider_or_unavailable(&s)?;
                let detector = ds.read().unwrap_or_else(|e| e.into_inner()).clone();
                let detail = provider
                    .turn_detail(agent_id, &req, detector.as_deref())
                    .map_err(ProviderError::into_client_error)?;
                Ok(serde_json::to_value(detail).expect("ClientConversationTurnDetail serializes"))
            })
            .with_scopes(vec![Scope::ReadMessages]),
        );
    }

    // GET /client/agents/{agent_id}/topics — list semantic topics (templated read).
    {
        let s = slot.clone();
        let ds = detector_slot.clone();
        api.register_templated(
            Method::Get,
            routes::TPL_AGENT_TOPICS,
            HandlerSpec::read(true, move |ctx| {
                let raw_agent = ctx.path_param("agent_id")?;
                let agent_id = normalize_agent_param(&raw_agent)?;
                let provider = provider_or_unavailable(&s)?;
                let detector = ds.read().unwrap_or_else(|e| e.into_inner()).clone();
                let list = provider
                    .list_topics(agent_id, detector.as_deref())
                    .map_err(ProviderError::into_client_error)?;
                Ok(serde_json::to_value(list).expect("ClientConversationTopicList serializes"))
            })
            .with_scopes(vec![Scope::ReadMessages]),
        );
    }

    // POST /client/agents/{agent_id}/topics/{task_id}:rename — manual rename or reset-to-auto (mutation).
    {
        let s = slot;
        let ds = detector_slot;
        api.register_templated(
            Method::Post,
            routes::TPL_AGENT_TOPIC_RENAME,
            HandlerSpec::mutation(true, move |ctx| {
                let raw_agent = ctx.path_param("agent_id")?;
                let agent_id = normalize_agent_param(&raw_agent)?;
                let task_id = ctx.path_param("task_id")?;
                if !is_safe_topic_task_id(&task_id) {
                    return Err(ClientError::new(
                        ClientErrorCode::InvalidRequest,
                        "invalid task_id",
                    ));
                }
                let req: ClientRenameTopicRequest = match &ctx.body {
                    Value::Null => ClientRenameTopicRequest::default(),
                    other => serde_json::from_value(other.clone()).map_err(|_| {
                        ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "invalid topic rename body",
                        )
                    })?,
                };
                if !req.reset_to_auto {
                    let Some(ref raw_title) = req.title else {
                        return Err(ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "title required unless reset_to_auto is true",
                        ));
                    };
                    if raw_title.trim().is_empty() {
                        return Err(ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "title cannot be blank",
                        ));
                    }
                    if raw_title.len() > MAX_TOPIC_TITLE_INPUT_BYTES {
                        return Err(ClientError::new(
                            ClientErrorCode::RequestTooLarge,
                            "title too long",
                        ));
                    }
                }
                let provider = provider_or_unavailable(&s)?;
                let detector = ds.read().unwrap_or_else(|e| e.into_inner()).clone();
                let topic = provider
                    .rename_topic(agent_id, &task_id, &req, detector.as_deref())
                    .map_err(ProviderError::into_client_error)?;
                Ok(serde_json::to_value(topic).expect("ClientConversationTopic serializes"))
            })
            .with_scopes(vec![Scope::SendMessages]),
        );
    }
}

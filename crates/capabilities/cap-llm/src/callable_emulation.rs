//! Prompt-level callable emulation for placements without native structured tool
//! calling (ADR 2026-10-24 D10).
//!
//! When a guest turn opts into Layer 3 `callables` (`ctx.callables_selected`) and
//! the placed provider does not support native structured tool calling (such as
//! `agent-cli`, `chatgpt-oauth` sign-in routes, `local`/`mesh-remote` text ports,
//! or profiles whose `tool_calling` is below `Native`), the gateway:
//! 1. Rewrites any prior `Assistant(tool_calls)` and `Tool` transcript entries into
//!    plain `Assistant` / `User` messages so text-only transports keep full
//!    multi-round tool history without rejecting `role: "tool"`.
//! 2. Moves `params.tools` into a concise system instruction block describing the
//!    callable JSON schemas and instructing the model to emit tool invocations as
//!    `<tool_call>{"name": "...", "arguments": {...}}</tool_call>` blocks.
//! 3. Extracts `<tool_call>...</tool_call>` blocks from the model's reply (both
//!    buffered and live streaming, withholding raw `<tool_call>` markup from
//!    user-visible text deltas) into `ChatResponse.tool_calls` + `parsed_output`.

use advance_runtime::config::{LlmProviderConfig, ProviderAuthSource};
use serde_json::{json, Value};

use crate::capability::{descriptor_for, ToolCallingLevel};
use crate::catalog::ModelProfileCatalog;
use crate::gateway::{ChatMessage, ChatParams, ChatRole, ToolCall, ToolDefinition};

const OPEN_TAG: &str = "<tool_call>";
const CLOSE_TAG: &str = "</tool_call>";
/// Defensive cap on a single streamed `<tool_call>...</tool_call>` payload (64 KiB,
/// matching `host_fn::MAX_ENCODED_PARSED_BYTES`).
const MAX_EMULATED_CALL_BYTES: usize = 64 * 1024;

/// Whether `provider_cfg` supports end-to-end native structured `tools` + `tool_calls`
/// for Layer 3 callables without prompt emulation.
///
/// `InferenceBackendPort` classes (`local`, `mesh-remote`, `agent-cli`) return text-only
/// `InferenceChatResponse` values, and `chatgpt-oauth` sign-in entries restrict outbound
/// `/v1/responses` fields, so those routes always use prompt-level callable emulation.
pub(crate) fn supports_native_callables(
    provider_cfg: &LlmProviderConfig,
    catalog: &ModelProfileCatalog,
) -> bool {
    if provider_cfg.backend_class.uses_inference_port()
        || provider_cfg.auth_source == ProviderAuthSource::ChatGptOAuth
    {
        return false;
    }
    descriptor_for(provider_cfg, catalog)
        .map(|d| d.tool_calling == ToolCallingLevel::Native)
        .unwrap_or(false)
}

/// Normalize a request headed to a non-native placement (`!supports_native_callables`):
/// - Always flattens any prior `Assistant(tool_calls)` and `Tool` transcript entries into plain
///   `Assistant` / `User` messages so text-only transports retain multi-turn tool context even
///   when a follow-up turn omits `callables`.
/// - When `callables_selected` is `true` and `params.tools` is non-empty, moves `params.tools`
///   into a system instruction block for `<tool_call>` emulation and returns `true`.
pub(crate) fn prepare_non_native_request(
    callables_selected: bool,
    messages: &mut Vec<ChatMessage>,
    params: &mut ChatParams,
) -> bool {
    flatten_tool_history(messages);
    if !callables_selected {
        return false;
    }
    let Some(tools) = params.tools.take().filter(|t| !t.is_empty()) else {
        return false;
    };
    let instruction = render_emulation_system_prompt(&tools);
    let insert_at = messages
        .iter()
        .rposition(|m| m.role == ChatRole::System)
        .map(|idx| idx + 1)
        .unwrap_or(0);
    messages.insert(insert_at, ChatMessage::new(ChatRole::System, instruction));
    true
}

/// Convert `Assistant` messages carrying `tool_calls` and `Tool` result messages into
/// plain text `Assistant` / `User` messages so text-only backends preserve full tool
/// call/result context across rounds.
fn flatten_tool_history(messages: &mut [ChatMessage]) {
    for msg in messages.iter_mut() {
        match msg.role {
            ChatRole::Assistant if !msg.tool_calls.is_empty() => {
                let mut parts: Vec<String> = Vec::new();
                if !msg.content.trim().is_empty() {
                    parts.push(msg.content.clone());
                }
                for call in msg.tool_calls.drain(..) {
                    let args: Value =
                        serde_json::from_str(&call.arguments).unwrap_or_else(|_| json!({}));
                    let payload = json!({
                        "name": call.name,
                        "arguments": args,
                    });
                    parts.push(format!("{OPEN_TAG}{payload}{CLOSE_TAG}"));
                }
                msg.content = parts.join("\n");
            }
            ChatRole::Tool => {
                let id = msg.tool_call_id.take().unwrap_or_default();
                let header = if id.is_empty() {
                    "[tool_result]".to_string()
                } else {
                    format!("[tool_result id={id}]")
                };
                msg.role = ChatRole::User;
                msg.content = format!("{header}\n{}", msg.content);
            }
            _ => {}
        }
    }
}

fn render_emulation_system_prompt(tools: &[ToolDefinition]) -> String {
    let mut s = String::from(
        "# Tool Calling Protocol\n\n\
         Native function-calling wire fields are unavailable on this route. When you need to \
         invoke one or more tools from the list below, emit one `<tool_call>` block per call \
         containing strict JSON with `\"name\"` and `\"arguments\"`:\n\n\
         <tool_call>{\"name\": \"<tool_name>\", \"arguments\": {}} </tool_call>\n\n\
         Rules:\n\
         - Emit `<tool_call>...</tool_call>` ONLY when invoking a listed tool, and stop after \
           emitting the tool call(s) so the runtime can execute them and return `[tool_result]`.\n\
         - Do not fabricate `[tool_result]` blocks yourself.\n\
         - When no tool call is needed, reply directly to the user without `<tool_call>` tags.\n\n\
         ## Callable Schemas\n",
    );
    for t in tools {
        s.push_str(&format!("\n- `{}`", t.name));
        if !t.description.trim().is_empty() {
            s.push_str(&format!(": {}", t.description.trim()));
        }
        s.push_str(&format!("\n  parameters: {}\n", t.parameters));
    }
    s
}

/// Parse one JSON body inside `<tool_call>...</tool_call>` into a [`ToolCall`], returning
/// `None` if it is not a JSON object naming a non-empty tool `"name"`.
fn parse_single_tool_call(inner: &str, next_idx: usize) -> Option<ToolCall> {
    let mut trimmed = inner.trim();
    if let Some(rest) = trimmed.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest).trim_start();
        if let Some(stripped) = rest.strip_suffix("```") {
            trimmed = stripped.trim();
        }
    }
    let obj: Value = serde_json::from_str(trimmed).ok()?;
    let map = obj.as_object()?;
    let name = map
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    let id = map
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("emul_call_{next_idx}"));
    let arguments = match map.get("arguments").or_else(|| map.get("input")) {
        None | Some(Value::Null) => "{}".to_string(),
        Some(Value::String(raw)) => {
            let t = raw.trim();
            if t.is_empty() {
                "{}".to_string()
            } else {
                t.to_string()
            }
        }
        Some(other) => other.to_string(),
    };
    Some(ToolCall {
        id,
        name,
        arguments,
    })
}

/// Extract all valid `<tool_call>...</tool_call>` blocks from `text`, returning
/// `(cleaned_visible_text, tool_calls)`. Malformed or unclosed `<tool_call>` spans are
/// preserved in `cleaned_visible_text` so non-tool prose is never silently lost.
pub(crate) fn extract_emulated_tool_calls(text: &str) -> (String, Vec<ToolCall>) {
    if !text.contains(OPEN_TAG) {
        return (text.to_string(), Vec::new());
    }
    let mut cleaned = String::with_capacity(text.len());
    let mut calls: Vec<ToolCall> = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel_open) = text[cursor..].find(OPEN_TAG) {
        let open_at = cursor + rel_open;
        let body_start = open_at + OPEN_TAG.len();
        let Some(rel_close) = text[body_start..].find(CLOSE_TAG) else {
            break;
        };
        let close_at = body_start + rel_close;
        let after_close = close_at + CLOSE_TAG.len();
        let inner = &text[body_start..close_at];
        if inner.len() <= MAX_EMULATED_CALL_BYTES {
            if let Some(call) = parse_single_tool_call(inner, calls.len() + 1) {
                cleaned.push_str(&text[cursor..open_at]);
                calls.push(call);
                cursor = after_close;
                continue;
            }
        }
        cleaned.push_str(&text[cursor..after_close]);
        cursor = after_close;
    }
    cleaned.push_str(&text[cursor..]);
    if !calls.is_empty() {
        let trimmed = cleaned.trim().to_string();
        (trimmed, calls)
    } else {
        (cleaned, calls)
    }
}

/// Incremental stream filter for live streaming (`stream_begin_live`) under callable
/// emulation: withholds `<tool_call>...</tool_call>` spans from user-visible deltas while
/// releasing normal prose immediately (holding only a partial `<tool_call>` tag prefix
/// across chunk boundaries).
#[derive(Debug, Default)]
pub(crate) struct EmulatedStreamFilter {
    buf: String,
    in_tag: bool,
    calls: Vec<ToolCall>,
}

impl EmulatedStreamFilter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed a newly scanned UTF-8 fragment and return the portion safe to release as
    /// user-visible text now.
    pub fn push(&mut self, fragment: &str) -> String {
        if fragment.is_empty() {
            return String::new();
        }
        self.buf.push_str(fragment);
        let mut out = String::new();
        loop {
            if !self.in_tag {
                if let Some(open_at) = self.buf.find(OPEN_TAG) {
                    out.push_str(&self.buf[..open_at]);
                    self.buf.drain(..open_at + OPEN_TAG.len());
                    self.in_tag = true;
                    continue;
                }
                let hold = trailing_prefix_len(&self.buf, OPEN_TAG);
                let safe_end = self.buf.len() - hold;
                if safe_end > 0 {
                    out.push_str(&self.buf[..safe_end]);
                    self.buf.drain(..safe_end);
                }
                break;
            } else {
                if let Some(close_at) = self.buf.find(CLOSE_TAG) {
                    let inner = &self.buf[..close_at];
                    if let Some(call) = parse_single_tool_call(inner, self.calls.len() + 1) {
                        self.calls.push(call);
                    } else {
                        out.push_str(OPEN_TAG);
                        out.push_str(inner);
                        out.push_str(CLOSE_TAG);
                    }
                    self.buf.drain(..close_at + CLOSE_TAG.len());
                    self.in_tag = false;
                    continue;
                }
                if self.buf.len() > MAX_EMULATED_CALL_BYTES {
                    // Oversize unclosed tag: flush as plain text rather than buffering unboundedly.
                    out.push_str(OPEN_TAG);
                    out.push_str(&self.buf);
                    self.buf.clear();
                    self.in_tag = false;
                }
                break;
            }
        }
        out
    }

    /// Flush any remaining buffered bytes at stream EOF and return `(tail_text, tool_calls)`.
    pub fn finish(mut self) -> (String, Vec<ToolCall>) {
        let mut tail = String::new();
        if self.in_tag {
            tail.push_str(OPEN_TAG);
            tail.push_str(&self.buf);
        } else if !self.buf.is_empty() {
            tail.push_str(&self.buf);
        }
        self.buf.clear();
        (tail, self.calls)
    }
}

/// Length of the longest non-empty suffix of `haystack` that is a strict prefix of `tag`.
fn trailing_prefix_len(haystack: &str, tag: &str) -> usize {
    let max_k = haystack.len().min(tag.len().saturating_sub(1));
    for k in (1..=max_k).rev() {
        let start = haystack.len() - k;
        if haystack.is_char_boundary(start) && tag.starts_with(&haystack[start..]) {
            return k;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_single_and_multiple_emulated_tool_calls_and_cleans_text() {
        let raw = "Let me check that file.\n<tool_call>{\"name\": \"fs__read\", \"arguments\": {\"path\": \"README.md\"}}</tool_call>\n<tool_call>```json\n{\"name\": \"fs__list\", \"arguments\": {\"path\": \".\"}}\n```</tool_call>";
        let (cleaned, calls) = extract_emulated_tool_calls(raw);
        assert_eq!(cleaned, "Let me check that file.");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].id, "emul_call_1");
        assert_eq!(calls[0].name, "fs__read");
        assert_eq!(calls[0].arguments, r#"{"path":"README.md"}"#);
        assert_eq!(calls[1].id, "emul_call_2");
        assert_eq!(calls[1].name, "fs__list");
        assert_eq!(calls[1].arguments, r#"{"path":"."}"#);
    }

    #[test]
    fn stream_filter_withholds_tool_call_across_arbitrary_chunk_splits() {
        let full = "Checking now. <tool_call>{\"name\":\"fs__read\",\"arguments\":{\"path\":\"a.rs\"}}</tool_call>";
        for step in [1usize, 2, 3, 5, 7, 13] {
            let mut filter = EmulatedStreamFilter::new();
            let mut visible = String::new();
            let bytes = full.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let end = (i + step).min(bytes.len());
                visible.push_str(&filter.push(std::str::from_utf8(&bytes[i..end]).unwrap()));
                i = end;
            }
            let (tail, calls) = filter.finish();
            visible.push_str(&tail);
            assert_eq!(visible, "Checking now. ", "step={step}");
            assert_eq!(calls.len(), 1, "step={step}");
            assert_eq!(calls[0].name, "fs__read");
            assert_eq!(calls[0].arguments, r#"{"path":"a.rs"}"#);
        }
    }

    #[test]
    fn prepare_emulated_request_flattens_history_and_injects_schema_system_block() {
        let mut messages = vec![
            ChatMessage::new(ChatRole::System, "Base instructions"),
            ChatMessage::new(ChatRole::User, "Read foo.txt"),
            ChatMessage {
                role: ChatRole::Assistant,
                content: String::new(),
                tool_call_id: None,
                tool_calls: vec![ToolCall {
                    id: "c1".into(),
                    name: "fs__read".into(),
                    arguments: r#"{"path":"foo.txt"}"#.into(),
                }],
            },
            ChatMessage::tool("c1", "hello world"),
            ChatMessage::new(ChatRole::User, "Summarize it"),
        ];
        let mut params = ChatParams {
            tools: Some(vec![ToolDefinition {
                name: "fs__read".into(),
                description: "Read a workspace file".into(),
                parameters: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            }]),
            ..Default::default()
        };
        assert!(prepare_non_native_request(true, &mut messages, &mut params));
        assert!(params.tools.is_none(), "wire tools stripped for emulation");
        assert_eq!(messages[1].role, ChatRole::System);
        assert!(messages[1].content.contains("# Tool Calling Protocol"));
        assert!(messages[1].content.contains("`fs__read`"));
        assert_eq!(messages[3].role, ChatRole::Assistant);
        assert!(messages[3].content.contains("<tool_call>"));
        assert!(messages[3].tool_calls.is_empty());
        assert_eq!(messages[4].role, ChatRole::User);
        assert_eq!(messages[4].content, "[tool_result id=c1]\nhello world");
    }
}

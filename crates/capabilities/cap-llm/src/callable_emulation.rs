//! Prompt-level callable emulation and text-stream `<tool_call>` interception
//! (ADR 2026-10-24 D10).
//!
//! - Routes that support native wire `tools` + `tool_calls` (`cloud-http` entries
//!   with `ToolCallingLevel::Native`, plus OpenAI-compatible `local` and
//!   `mesh-remote` `/v1/chat/completions` backends) send structured `tools` on
//!   the wire without injecting a duplicate prompt-emulation schema block.
//! - Routes without wire `tools` (`agent-cli`, `chatgpt-oauth` sign-in entries,
//!   or profiles below `ToolCallingLevel::Native`) flatten prior tool history and
//!   inject `# Tool Calling Protocol` via [`prepare_non_native_request`].
//! - Both [`extract_emulated_tool_calls`] and [`EmulatedStreamFilter`] recognize:
//!   1. `<tool_call>{...}</tool_call>` and unclosed `<tool_call>{...}` blocks
//!      (when a detokenizer strips `</tool_call>` as a special token or a model
//!      emits consecutive `<tool_call>{...}` lines without closing tags), with or
//!      without ```` ```json ```` fences;
//!   2. Qwen3.5 / Qwen4 XML function blocks
//!      (`<tool_call><function=name><parameter=k>v</parameter></function>[</tool_call>]`);
//!   3. GLM `<tool_call>name<arg_key>k</arg_key><arg_value>v</arg_value>[</tool_call>]`
//!      blocks.

use advance_runtime::config::{InferenceBackendClass, LlmProviderConfig, ProviderAuthSource};
use serde_json::{json, Map, Value};

use crate::capability::{descriptor_for, ToolCallingLevel};
use crate::catalog::ModelProfileCatalog;
use crate::gateway::{ChatMessage, ChatParams, ChatRole, ToolCall, ToolDefinition};

const OPEN_TAG: &str = "<tool_call>";
const CLOSE_TAG: &str = "</tool_call>";
const FN_OPEN_PREFIX: &str = "<function=";
const FN_CLOSE_TAG: &str = "</function>";
/// Defensive cap on a single streamed `<tool_call>` payload (64 KiB, matching
/// `host_fn::MAX_ENCODED_PARSED_BYTES`).
const MAX_EMULATED_CALL_BYTES: usize = 64 * 1024;

/// Whether `provider_cfg` supports end-to-end native structured `tools` + `tool_calls`
/// on the wire without prompt-level `# Tool Calling Protocol` injection.
///
/// `agent-cli` drives text-only vendor CLIs and `chatgpt-oauth` sign-in entries restrict
/// outbound `/v1/responses` fields, so those routes always use prompt-level emulation.
/// `local` and `mesh-remote` speak OpenAI `/v1/chat/completions` (`tools` + `tool_calls`)
/// and follow `descriptor_for` alongside `cloud-http`.
pub(crate) fn supports_native_callables(
    provider_cfg: &LlmProviderConfig,
    catalog: &ModelProfileCatalog,
) -> bool {
    if provider_cfg.backend_class == InferenceBackendClass::AgentCli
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
         <tool_call>{\"name\": \"<tool_name>\", \"arguments\": {}}</tool_call>\n\n\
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

/// Parse one JSON body inside `<tool_call>` into a [`ToolCall`], returning `None` if it is
/// not a JSON object naming a non-empty tool `"name"`.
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
    let (name_val, args_val) = if let Some(func) = map.get("function").and_then(Value::as_object) {
        (
            func.get("name").or_else(|| map.get("name")),
            func.get("arguments").or_else(|| func.get("parameters")),
        )
    } else {
        (
            map.get("name"),
            map.get("arguments")
                .or_else(|| map.get("parameters"))
                .or_else(|| map.get("input")),
        )
    };
    let name = name_val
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
    let arguments = match args_val {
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

fn parse_scalar_or_json_param(raw: &str) -> Value {
    let trimmed = raw.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || trimmed == "true"
        || trimmed == "false"
        || trimmed == "null"
        || trimmed.parse::<i64>().is_ok()
        || trimmed.parse::<f64>().is_ok()
    {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            return v;
        }
    }
    Value::String(raw.to_string())
}

fn trim_xml_param_value(raw: &str) -> &str {
    let s = raw
        .strip_prefix("\r\n")
        .or_else(|| raw.strip_prefix('\n'))
        .unwrap_or(raw);
    s.strip_suffix("\r\n")
        .or_else(|| s.strip_suffix('\n'))
        .unwrap_or(s)
}

/// Parse Qwen3-Coder / Qwen3.5 / Qwen4 native XML tool call:
/// `<function=read><parameter=path>.agent/AGENTS.md</parameter></function>`
fn parse_qwen_xml_function(xml: &str, next_idx: usize) -> Option<ToolCall> {
    let rest = xml.trim().strip_prefix(FN_OPEN_PREFIX)?;
    let body = rest.strip_suffix(FN_CLOSE_TAG)?;
    let gt = body.find('>')?;
    let name = body[..gt].trim();
    if name.is_empty() || name.contains(char::is_whitespace) {
        return None;
    }
    let mut params = Map::new();
    let mut cursor = &body[gt + 1..];
    const P_OPEN: &str = "<parameter=";
    const P_CLOSE: &str = "</parameter>";
    while let Some(p_idx) = cursor.find(P_OPEN) {
        let after_p = &cursor[p_idx + P_OPEN.len()..];
        let p_gt = after_p.find('>')?;
        let key = after_p[..p_gt].trim();
        let val_start = &after_p[p_gt + 1..];
        let p_end = val_start.find(P_CLOSE)?;
        if !key.is_empty() {
            let clean_val = trim_xml_param_value(&val_start[..p_end]);
            params.insert(key.to_string(), parse_scalar_or_json_param(clean_val));
        }
        cursor = &val_start[p_end + P_CLOSE.len()..];
    }
    Some(ToolCall {
        id: format!("emul_call_{next_idx}"),
        name: name.to_string(),
        arguments: Value::Object(params).to_string(),
    })
}

/// Parse GLM native `<arg_key>k</arg_key><arg_value>v</arg_value>` body inside `<tool_call>`.
fn parse_glm_tool_call(inner: &str, next_idx: usize) -> Option<ToolCall> {
    const K_OPEN: &str = "<arg_key>";
    const K_CLOSE: &str = "</arg_key>";
    const V_OPEN: &str = "<arg_value>";
    const V_CLOSE: &str = "</arg_value>";
    let trimmed = inner.trim();
    let first_k = trimmed.find(K_OPEN)?;
    let name = trimmed[..first_k].trim();
    if name.is_empty()
        || name.contains(char::is_whitespace)
        || name.contains('<')
        || name.contains('{')
    {
        return None;
    }
    let mut params = Map::new();
    let mut cursor = &trimmed[first_k..];
    while let Some(k_idx) = cursor.find(K_OPEN) {
        let after_k = &cursor[k_idx + K_OPEN.len()..];
        let k_end = after_k.find(K_CLOSE)?;
        let key = after_k[..k_end].trim();
        let after_kc = &after_k[k_end + K_CLOSE.len()..];
        let v_idx = after_kc.find(V_OPEN)?;
        let after_v = &after_kc[v_idx + V_OPEN.len()..];
        let v_end = after_v.find(V_CLOSE)?;
        if !key.is_empty() {
            let val = trim_xml_param_value(&after_v[..v_end]);
            params.insert(key.to_string(), parse_scalar_or_json_param(val));
        }
        cursor = &after_v[v_end + V_CLOSE.len()..];
    }
    if params.is_empty() {
        return None;
    }
    Some(ToolCall {
        id: format!("emul_call_{next_idx}"),
        name: name.to_string(),
        arguments: Value::Object(params).to_string(),
    })
}

/// Return the exclusive end byte offset of a balanced `{...}` JSON object starting at byte 0
/// of `s`, ignoring `{` and `}` inside quoted string literals.
fn find_balanced_json_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Consume optional closing ```` ``` ```` fence and optional whitespace + `</tool_call>` (or
/// inter-call whitespace before a consecutive `<tool_call>`). Returns `None` when `!eof` and
/// `tail` ends in a partial prefix of ```` ``` ````, `</tool_call>`, or `<tool_call>` so
/// streaming waits for the remaining tag bytes instead of leaking them.
fn consume_optional_tail(tail: &str, had_fence: bool, eof: bool) -> Option<usize> {
    let mut pos = 0usize;
    if had_fence {
        let ws = tail[pos..].len() - tail[pos..].trim_start().len();
        let rem = &tail[pos + ws..];
        if rem.starts_with("```") {
            pos += ws + 3;
        } else if !eof && (rem.is_empty() || "```".starts_with(rem)) {
            return None;
        }
    }
    let ws2 = tail[pos..].len() - tail[pos..].trim_start().len();
    let rem2 = &tail[pos + ws2..];
    if rem2.starts_with(CLOSE_TAG) {
        return Some(pos + ws2 + CLOSE_TAG.len());
    }
    if !eof && (rem2.is_empty() || CLOSE_TAG.starts_with(rem2) || OPEN_TAG.starts_with(rem2)) {
        return None;
    }
    if rem2.starts_with(OPEN_TAG) {
        return Some(pos + ws2);
    }
    Some(pos)
}

enum BodyScan {
    NeedMore,
    Matched { call: ToolCall, consumed: usize },
    Invalid { consumed: usize },
}

/// Scan `buf` (positioned immediately after `<tool_call>`) for a complete tool call.
fn scan_tool_call_body(buf: &str, eof: bool, next_idx: usize) -> BodyScan {
    if !eof && buf.len() > MAX_EMULATED_CALL_BYTES {
        return BodyScan::Invalid {
            consumed: buf.len(),
        };
    }
    let ws_len = buf.len() - buf.trim_start().len();
    let after_ws = &buf[ws_len..];
    if after_ws.is_empty() {
        return if eof {
            BodyScan::Invalid {
                consumed: buf.len(),
            }
        } else {
            BodyScan::NeedMore
        };
    }

    // Check optional ```json markdown code fence before `{...}`.
    let (had_fence, candidate_offset) = if let Some(after_ticks) = after_ws.strip_prefix("```") {
        if !eof && after_ticks.len() < 4 && "json".starts_with(after_ticks) {
            return BodyScan::NeedMore;
        }
        let after_lang = after_ticks.strip_prefix("json").unwrap_or(after_ticks);
        let trimmed_lang = after_lang.trim_start();
        if trimmed_lang.is_empty() && !eof {
            return BodyScan::NeedMore;
        }
        let consumed_in_after_ws = after_ws.len() - trimmed_lang.len();
        (true, ws_len + consumed_in_after_ws)
    } else if !eof && ("```".starts_with(after_ws)) {
        return BodyScan::NeedMore;
    } else {
        (false, ws_len)
    };

    let candidate = &buf[candidate_offset..];

    // Branch 1: JSON object `{...}` (closed by `</tool_call>` OR unclosed).
    if candidate.starts_with('{') {
        match find_balanced_json_end(candidate) {
            Some(json_len) => {
                if json_len > MAX_EMULATED_CALL_BYTES {
                    let end = buf[candidate_offset + json_len..]
                        .find(CLOSE_TAG)
                        .map(|c| candidate_offset + json_len + c + CLOSE_TAG.len())
                        .unwrap_or(candidate_offset + json_len);
                    return BodyScan::Invalid { consumed: end };
                }
                let json_slice = &candidate[..json_len];
                let after_json_idx = candidate_offset + json_len;
                if let Some(call) = parse_single_tool_call(json_slice, next_idx) {
                    let Some(tail_consumed) =
                        consume_optional_tail(&buf[after_json_idx..], had_fence, eof)
                    else {
                        return BodyScan::NeedMore;
                    };
                    return BodyScan::Matched {
                        call,
                        consumed: after_json_idx + tail_consumed,
                    };
                }
                // Balanced `{...}` that is not a tool-call JSON object (e.g. non-tool prose).
                if let Some(rel_close) = buf[after_json_idx..].find(CLOSE_TAG) {
                    return BodyScan::Invalid {
                        consumed: after_json_idx + rel_close + CLOSE_TAG.len(),
                    };
                }
                return if eof {
                    BodyScan::Invalid {
                        consumed: buf.len(),
                    }
                } else {
                    BodyScan::NeedMore
                };
            }
            None => {
                if let Some(rel_close) = buf.find(CLOSE_TAG) {
                    return BodyScan::Invalid {
                        consumed: rel_close + CLOSE_TAG.len(),
                    };
                }
                return if eof {
                    BodyScan::Invalid {
                        consumed: buf.len(),
                    }
                } else {
                    BodyScan::NeedMore
                };
            }
        }
    }

    // Branch 2: Qwen3-Coder / Qwen3.5 / Qwen4 XML `<function=name>...</function>`.
    if !had_fence && !eof && FN_OPEN_PREFIX.starts_with(candidate) {
        return BodyScan::NeedMore;
    }
    if !had_fence && candidate.starts_with(FN_OPEN_PREFIX) {
        if let Some(rel_fn_end) = candidate.find(FN_CLOSE_TAG) {
            let xml_len = rel_fn_end + FN_CLOSE_TAG.len();
            if xml_len <= MAX_EMULATED_CALL_BYTES {
                if let Some(call) = parse_qwen_xml_function(&candidate[..xml_len], next_idx) {
                    let after_xml_idx = candidate_offset + xml_len;
                    let Some(tail_consumed) =
                        consume_optional_tail(&buf[after_xml_idx..], false, eof)
                    else {
                        return BodyScan::NeedMore;
                    };
                    return BodyScan::Matched {
                        call,
                        consumed: after_xml_idx + tail_consumed,
                    };
                }
            }
            let after_xml_idx = candidate_offset + xml_len;
            if let Some(rel_close) = buf[after_xml_idx..].find(CLOSE_TAG) {
                return BodyScan::Invalid {
                    consumed: after_xml_idx + rel_close + CLOSE_TAG.len(),
                };
            }
            return if eof {
                BodyScan::Invalid {
                    consumed: buf.len(),
                }
            } else {
                BodyScan::NeedMore
            };
        }
        if let Some(rel_close) = buf.find(CLOSE_TAG) {
            return BodyScan::Invalid {
                consumed: rel_close + CLOSE_TAG.len(),
            };
        }
        return if eof {
            BodyScan::Invalid {
                consumed: buf.len(),
            }
        } else {
            BodyScan::NeedMore
        };
    }

    // Branch 3: GLM `<arg_key>...` or arbitrary non-tool `<tool_call>...</tool_call>`.
    if let Some(close_at) = buf.find(CLOSE_TAG) {
        let inner = &buf[..close_at];
        let consumed = close_at + CLOSE_TAG.len();
        if inner.len() <= MAX_EMULATED_CALL_BYTES {
            if let Some(call) = parse_glm_tool_call(inner, next_idx)
                .or_else(|| parse_single_tool_call(inner, next_idx))
            {
                return BodyScan::Matched { call, consumed };
            }
        }
        return BodyScan::Invalid { consumed };
    }
    if !eof {
        return BodyScan::NeedMore;
    }
    if buf.len() <= MAX_EMULATED_CALL_BYTES {
        if let Some(call) = parse_glm_tool_call(buf, next_idx) {
            return BodyScan::Matched {
                call,
                consumed: buf.len(),
            };
        }
    }
    BodyScan::Invalid {
        consumed: buf.len(),
    }
}

/// Extract all valid `<tool_call>` blocks (closed or unclosed JSON, Qwen XML, or GLM format)
/// from `text`, returning `(cleaned_visible_text, tool_calls)`. Malformed non-tool
/// `<tool_call>` spans are preserved in `cleaned_visible_text` so non-tool prose is never
/// silently lost.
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
        match scan_tool_call_body(&text[body_start..], true, calls.len() + 1) {
            BodyScan::Matched { call, consumed } => {
                cleaned.push_str(&text[cursor..open_at]);
                calls.push(call);
                cursor = body_start + consumed;
            }
            BodyScan::Invalid { consumed } => {
                let end = body_start + consumed.max(1).min(text.len() - body_start);
                cleaned.push_str(&text[cursor..end]);
                cursor = end;
            }
            BodyScan::NeedMore => unreachable!("eof=true never returns NeedMore"),
        }
    }
    cleaned.push_str(&text[cursor..]);
    if !calls.is_empty() {
        (cleaned.trim().to_string(), calls)
    } else {
        (cleaned, calls)
    }
}

/// Incremental stream filter for live streaming (`stream_begin_live`): withholds `<tool_call>`
/// invocations (closed or unclosed JSON, Qwen XML, and GLM blocks) from user-visible deltas
/// while releasing normal prose immediately.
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
        self.drain_step(false)
    }

    /// Flush any remaining buffered bytes at stream EOF and return `(tail_text, tool_calls)`.
    pub fn finish(mut self) -> (String, Vec<ToolCall>) {
        let tail = self.drain_step(true);
        (tail, self.calls)
    }

    fn drain_step(&mut self, eof: bool) -> String {
        let mut out = String::new();
        loop {
            if !self.in_tag {
                if let Some(open_at) = self.buf.find(OPEN_TAG) {
                    out.push_str(&self.buf[..open_at]);
                    self.buf.drain(..open_at + OPEN_TAG.len());
                    self.in_tag = true;
                    continue;
                }
                let hold = if eof {
                    0
                } else {
                    trailing_prefix_len(&self.buf, OPEN_TAG)
                };
                let safe_end = self.buf.len() - hold;
                if safe_end > 0 {
                    out.push_str(&self.buf[..safe_end]);
                    self.buf.drain(..safe_end);
                }
                break;
            } else {
                match scan_tool_call_body(&self.buf, eof, self.calls.len() + 1) {
                    BodyScan::Matched { call, consumed } => {
                        self.calls.push(call);
                        self.buf.drain(..consumed);
                        self.in_tag = false;
                        continue;
                    }
                    BodyScan::Invalid { consumed } => {
                        out.push_str(OPEN_TAG);
                        out.push_str(&self.buf[..consumed]);
                        self.buf.drain(..consumed);
                        self.in_tag = false;
                        continue;
                    }
                    BodyScan::NeedMore => break,
                }
            }
        }
        out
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
    fn extracts_and_streams_unclosed_tool_calls_when_close_tag_is_stripped() {
        let raw = "I'll check my identity file to answer accurately.\n\n<tool_call>{\"name\": \"read\", \"arguments\": {\"path\": \".agent/AGENTS.md\"}}\n<tool_call>{\"name\": \"read\", \"arguments\": {\"path\": \".agent/config.yaml\"}}";
        let (cleaned, calls) = extract_emulated_tool_calls(raw);
        assert_eq!(cleaned, "I'll check my identity file to answer accurately.");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name, "read");
        assert_eq!(calls[0].arguments, r#"{"path":".agent/AGENTS.md"}"#);
        assert_eq!(calls[1].name, "read");
        assert_eq!(calls[1].arguments, r#"{"path":".agent/config.yaml"}"#);

        for step in [1usize, 2, 3, 5, 11] {
            let mut filter = EmulatedStreamFilter::new();
            let mut visible = String::new();
            let bytes = raw.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let end = (i + step).min(bytes.len());
                visible.push_str(&filter.push(std::str::from_utf8(&bytes[i..end]).unwrap()));
                i = end;
            }
            let (tail, streamed_calls) = filter.finish();
            visible.push_str(&tail);
            assert_eq!(
                visible.trim(),
                "I'll check my identity file to answer accurately.",
                "step={step}"
            );
            assert!(!visible.contains("<tool_call>"), "step={step}: {visible:?}");
            assert_eq!(streamed_calls.len(), 2, "step={step}");
            assert_eq!(streamed_calls[0].name, "read");
            assert_eq!(
                streamed_calls[0].arguments,
                r#"{"path":".agent/AGENTS.md"}"#
            );
            assert_eq!(streamed_calls[1].name, "read");
            assert_eq!(
                streamed_calls[1].arguments,
                r#"{"path":".agent/config.yaml"}"#
            );
        }
    }

    #[test]
    fn extracts_and_streams_qwen_xml_function_tool_calls_with_or_without_close_tag() {
        let raw = "Reading now.\n<tool_call>\n<function=read>\n<parameter=path>\n.agent/AGENTS.md\n</parameter>\n</function>\n</tool_call>\n<tool_call>\n<function=read>\n<parameter=path>\n.agent/config.yaml\n</parameter>\n</function>";
        let (cleaned, calls) = extract_emulated_tool_calls(raw);
        assert_eq!(cleaned, "Reading now.");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name, "read");
        assert_eq!(calls[0].arguments, r#"{"path":".agent/AGENTS.md"}"#);
        assert_eq!(calls[1].name, "read");
        assert_eq!(calls[1].arguments, r#"{"path":".agent/config.yaml"}"#);

        for step in [1usize, 4, 9] {
            let mut filter = EmulatedStreamFilter::new();
            let mut visible = String::new();
            let bytes = raw.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let end = (i + step).min(bytes.len());
                visible.push_str(&filter.push(std::str::from_utf8(&bytes[i..end]).unwrap()));
                i = end;
            }
            let (tail, streamed_calls) = filter.finish();
            visible.push_str(&tail);
            assert_eq!(visible.trim(), "Reading now.", "step={step}");
            assert_eq!(streamed_calls.len(), 2, "step={step}");
        }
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

//! OpenAI-compatible REST adapter (covers `openai`, `local-llm`, `mistral`,
//! `together-ai`, etc.). Embedding model is hardcoded to
//! `text-embedding-3-small` per the round-4 W2 accepted limitation
//! (Slice C will add `LlmProviderConfig.embedding_model`).

use advance_shared_types::security_validator::{HttpMethod, HttpRequest};
use serde_json::{json, Value};

use crate::cost::CacheUsage;
use crate::error::LlmError;
use crate::executor::ExecutionOutcome;
use crate::gateway::{ChatMessage, ChatParams, ChatRole, ToolCall, ToolResultImage};
use crate::provider::ResolvedProvider;
use crate::providers::sse::{SseEvent, SseFrame, SseToolCallDelta, SseUsage};
use crate::providers::{auth_header_for, tool_images_for_call, ProviderAdapter};

pub struct OpenAiAdapter;

pub(crate) const OPENAI_EMBED_MODEL: &str = "text-embedding-3-small";

impl OpenAiAdapter {
    /// Shared chat body for the buffered and streaming builders (ADR
    /// 2026-07-22 D4 — the stream variant only ADDS fields).
    fn chat_body_with_tool_images(
        provider: &ResolvedProvider,
        messages: &[ChatMessage],
        params: &ChatParams,
        tool_images: &[(String, Vec<ToolResultImage>)],
    ) -> Value {
        // The entry's `system-messages: merge` sends the system messages as one; otherwise
        // (absent or `separate`) the messages are sent as they stand, byte for byte.
        let mut body = json!({
            "model": provider.model,
            "messages": json_messages_with_tool_images(
                &super::outgoing_messages(provider, messages),
                tool_images,
            ),
        });
        if let Some(t) = params.temperature {
            body["temperature"] = json!(t);
        }
        if let Some(m) = params.max_tokens {
            body["max_tokens"] = json!(m);
        }
        if let Some(stop) = &params.stop_sequences {
            body["stop"] = json!(stop);
        }
        if let Some(tools) = params.tools.as_ref().filter(|t| !t.is_empty()) {
            body["tools"] = json!(tools
                .iter()
                .map(|t| json!({
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    }
                }))
                .collect::<Vec<_>>());
        }
        // When the caller asks not to reason (`params.reasoning_off`) and the entry's model
        // takes a known switch, send that switch and omit the entry's `reasoning_effort` on
        // this call. Otherwise keep the entry's `reasoning_effort` unchanged.
        if let Some(switch) = params
            .reasoning_off
            .then(|| super::reasoning_off_switch(provider))
            .flatten()
        {
            if let (Some(dst), Some(src)) = (body.as_object_mut(), switch.as_object()) {
                for (k, v) in src {
                    dst.insert(k.clone(), v.clone());
                }
            }
        } else if let Some(effort) = provider.reasoning_effort {
            body["reasoning_effort"] = json!(effort.as_str());
        }
        body
    }
}

/// Whether `object` (a chat `message` or a stream `delta`) carries non-empty reasoning output:
/// `reasoning_content` or `reasoning`, the two spellings OpenAI-compatible servers use.
pub(crate) fn has_reasoning(object: &Value) -> bool {
    ["reasoning_content", "reasoning"]
        .iter()
        .any(|key| object[*key].as_str().is_some_and(|s| !s.is_empty()))
}

fn parse_message_tool_calls(message: &Value) -> Vec<ToolCall> {
    let Some(arr) = message.get("tool_calls").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        let name = item["function"]["name"]
            .as_str()
            .or_else(|| item["name"].as_str())
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let arguments = match &item["function"]["arguments"] {
            Value::String(s) => s.clone(),
            Value::Null => item["arguments"].as_str().unwrap_or("{}").to_string(),
            other => other.to_string(),
        };
        let id = item["id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("call_{}", out.len() + 1));
        out.push(ToolCall {
            id,
            name,
            arguments,
        });
    }
    out
}

fn parse_sse_tool_call_deltas(value: &Value) -> Option<Vec<SseToolCallDelta>> {
    let arr = value["choices"][0]["delta"]
        .get("tool_calls")
        .and_then(Value::as_array)?;
    if arr.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for item in arr {
        let index = item["index"].as_u64().unwrap_or(0) as usize;
        let name = item["function"]["name"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let arguments = item["function"]["arguments"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let id = item["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if name.is_none() && arguments.is_none() && id.is_none() {
            continue;
        }
        out.push(SseToolCallDelta {
            index,
            id,
            name,
            arguments,
        });
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn json_messages_with_tool_images(
    messages: &[ChatMessage],
    tool_images: &[(String, Vec<ToolResultImage>)],
) -> Value {
    if tool_images.is_empty() {
        let arr: Vec<Value> = messages.iter().map(chat_message_to_json).collect();
        return Value::Array(arr);
    }
    let mut arr: Vec<Value> = Vec::with_capacity(messages.len() + 1);
    let mut pending_vision: Vec<(&str, &ToolResultImage)> = Vec::new();
    let flush_vision = |dst: &mut Vec<Value>, pending: &mut Vec<(&str, &ToolResultImage)>| {
        if pending.is_empty() {
            return;
        }
        let ids: Vec<&str> = pending.iter().map(|(id, _)| *id).collect();
        let mut parts: Vec<Value> = Vec::with_capacity(pending.len() + 1);
        parts.push(json!({
            "type": "text",
            "text": format!(
                "[Live visual observation frame attached to tool result ({})]",
                ids.join(", ")
            ),
        }));
        for (_, img) in pending.drain(..) {
            parts.push(json!({
                "type": "image_url",
                "image_url": {
                    "url": format!("data:{};base64,{}", img.mime, img.data_base64),
                }
            }));
        }
        dst.push(json!({
            "role": "user",
            "content": parts,
        }));
    };
    for m in messages {
        if m.role != ChatRole::Tool {
            flush_vision(&mut arr, &mut pending_vision);
        }
        arr.push(chat_message_to_json(m));
        if m.role == ChatRole::Tool {
            if let Some(imgs) = tool_images_for_call(tool_images, m.tool_call_id.as_deref()) {
                let cid = m.tool_call_id.as_deref().unwrap_or("tool");
                for img in imgs {
                    pending_vision.push((cid, img));
                }
            }
        }
    }
    flush_vision(&mut arr, &mut pending_vision);
    Value::Array(arr)
}

fn chat_message_to_json(m: &ChatMessage) -> Value {
    match m.role {
        ChatRole::Tool => {
            let mut obj = json!({
                "role": "tool",
                "content": m.content,
            });
            if let Some(id) = &m.tool_call_id {
                obj["tool_call_id"] = json!(id);
            }
            obj
        }
        ChatRole::Assistant if !m.tool_calls.is_empty() => {
            json!({
                "role": "assistant",
                "content": if m.content.is_empty() { Value::Null } else { json!(m.content) },
                "tool_calls": m.tool_calls.iter().map(|c| json!({
                    "id": c.id,
                    "type": "function",
                    "function": {
                        "name": c.name,
                        "arguments": c.arguments,
                    }
                })).collect::<Vec<_>>(),
            })
        }
        _ => json!({ "role": m.role.as_str(), "content": m.content }),
    }
}

impl ProviderAdapter for OpenAiAdapter {
    fn build_chat_request(
        &self,
        provider: &ResolvedProvider,
        messages: &[ChatMessage],
        params: &ChatParams,
    ) -> Result<HttpRequest, LlmError> {
        self.build_chat_request_with_tool_images(provider, messages, params, &[])
    }

    fn build_chat_request_with_tool_images(
        &self,
        provider: &ResolvedProvider,
        messages: &[ChatMessage],
        params: &ChatParams,
        tool_images: &[(String, Vec<ToolResultImage>)],
    ) -> Result<HttpRequest, LlmError> {
        let url = format!(
            "{}/v1/chat/completions",
            provider.endpoint.trim_end_matches('/')
        );
        let body = Self::chat_body_with_tool_images(provider, messages, params, tool_images);
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|e| LlmError::ProviderError(format!("serialize chat body: {e}")))?;
        Ok(HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: vec![
                auth_header_for(provider),
                ("Content-Type".into(), "application/json".into()),
            ],
            body: body_bytes,
        })
    }

    fn build_stream_request(
        &self,
        provider: &ResolvedProvider,
        messages: &[ChatMessage],
        params: &ChatParams,
    ) -> Result<HttpRequest, LlmError> {
        self.build_stream_request_with_tool_images(provider, messages, params, &[])
    }

    fn build_stream_request_with_tool_images(
        &self,
        provider: &ResolvedProvider,
        messages: &[ChatMessage],
        params: &ChatParams,
        tool_images: &[(String, Vec<ToolResultImage>)],
    ) -> Result<HttpRequest, LlmError> {
        let url = format!(
            "{}/v1/chat/completions",
            provider.endpoint.trim_end_matches('/')
        );
        let mut body = Self::chat_body_with_tool_images(provider, messages, params, tool_images);
        body["stream"] = json!(true);
        // Terminal-only usage (MODULE-009-AC-21): the final chunk before
        // [DONE] carries prompt/completion totals only when requested.
        body["stream_options"] = json!({ "include_usage": true });
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|e| LlmError::ProviderError(format!("serialize chat body: {e}")))?;
        Ok(HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: vec![
                auth_header_for(provider),
                ("Content-Type".into(), "application/json".into()),
                ("Accept".into(), "text/event-stream".into()),
            ],
            body: body_bytes,
        })
    }

    fn parse_sse_frame(&self, frame: &SseFrame) -> Result<SseEvent, LlmError> {
        // Chat Completions terminates via the [DONE] sentinel.
        if frame.data == "[DONE]" {
            return Ok(SseEvent {
                terminal: true,
                ..SseEvent::IGNORE
            });
        }
        let value: Value = serde_json::from_str(&frame.data).map_err(|_| {
            // Chat SSE data is strictly JSON-or-[DONE]; anything else is a
            // protocol violation → fail CLOSED with a static reason.
            LlmError::ProviderError("invalid stream frame".into())
        })?;
        // In-band error probe BEFORE typed decode (MODULE-009-AC-21):
        // object form {"error":{...}} and flat form {code, error}.
        if value.get("error").map(Value::is_object) == Some(true)
            || (value.get("code").is_some() && value.get("error").is_some())
        {
            return Err(LlmError::ProviderError("in-band error frame".into()));
        }
        // A model that refuses streams its refusal in `refusal`: it is the answer's text, as
        // in an answer that is not streamed.
        let delta = ["content", "refusal"].into_iter().find_map(|key| {
            value["choices"][0]["delta"][key]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        let finish_reason = value["choices"][0]["finish_reason"]
            .as_str()
            .map(str::to_string);
        let usage = value
            .get("usage")
            .filter(|u| u.is_object())
            .map(|u| SseUsage {
                // `prompt_tokens` is the TOTAL; `cached_tokens` is a subset.
                input_tokens: u["prompt_tokens"].as_u64(),
                output_tokens: u["completion_tokens"].as_u64(),
                cache_read_tokens: u["prompt_tokens_details"]["cached_tokens"].as_u64(),
                cache_write_tokens: None,
                cache_write_1h_tokens: None,
            });
        let tool_call_deltas = parse_sse_tool_call_deltas(&value);
        // Reasoning output is never text, but it is progress: a reasoning model may stream
        // many such chunks before its first content delta.
        let reasoning = has_reasoning(&value["choices"][0]["delta"]);
        if delta.is_none()
            && finish_reason.is_none()
            && usage.is_none()
            && tool_call_deltas.is_none()
        {
            if reasoning {
                return Ok(SseEvent::REASONING);
            }
            // Role-only first chunk / keep-alive → Ignore, never Some("").
            return Ok(SseEvent::IGNORE);
        }
        Ok(SseEvent {
            delta,
            usage,
            finish_reason,
            terminal: false,
            tool_call_deltas,
            reasoning,
        })
    }

    fn parse_chat_response(&self, status: u16, body: &[u8]) -> Result<ExecutionOutcome, LlmError> {
        if status == 200 {
            let value: Value = serde_json::from_slice(body)
                .map_err(|_| LlmError::ProviderError("invalid response shape".into()))?;
            let message = &value["choices"][0]["message"];
            if !message.is_object() {
                return Err(LlmError::ProviderError("invalid response shape".into()));
            }
            let tool_calls = parse_message_tool_calls(message);
            // `content` is JSON null (or absent: `Index` yields `Null` for an absent key) when
            // the model returns only tool_calls, when a reasoning model spends its whole budget
            // reasoning, and when the model has nothing to add (DeepSeek answers so, after tool
            // results, on a call without tools): each is an answer with empty text. A model that
            // refuses says so in `refusal`, which is then its answer; an answer the service
            // filtered out (`finish_reason` `content_filter`) is none, and fails the call, as a
            // null `content` did before. A `content` that is neither a string nor null is
            // malformed, unless tool calls carry the answer.
            let refusal = message["refusal"].as_str().filter(|r| !r.trim().is_empty());
            let filtered = value["choices"][0]["finish_reason"].as_str() == Some("content_filter");
            let text = match (&message["content"], refusal) {
                (Value::String(content), _) => content.clone(),
                (Value::Null, Some(refusal)) => refusal.to_string(),
                (Value::Null, None) if filtered && tool_calls.is_empty() => {
                    return Err(LlmError::ProviderError("content filtered".into()));
                }
                (Value::Null, None) => String::new(),
                _ if !tool_calls.is_empty() => String::new(),
                _ => return Err(LlmError::ProviderError("invalid response shape".into())),
            };
            let model = value["model"].as_str().unwrap_or("").to_string();
            // Round-AUDIT-5 C1 fix: missing usage fields MUST NOT silently
            // coerce to 0. The earlier `unwrap_or(0)` would let a malformed
            // upstream response bypass run-budget accumulation (cost would
            // commit as 0 even though the call succeeded). OpenAI's API
            // contract always returns usage on 200; missing values indicate
            // a malformed proxy or upstream-spec violation.
            let input_tokens = value["usage"]["prompt_tokens"]
                .as_u64()
                .ok_or_else(|| LlmError::ProviderError("invalid response shape".into()))?;
            let output_tokens = value["usage"]["completion_tokens"]
                .as_u64()
                .ok_or_else(|| LlmError::ProviderError("invalid response shape".into()))?;
            // Prompt-cache hits: `prompt_tokens_details.cached_tokens` is a
            // SUBSET of `prompt_tokens` (already counted in the total) and is
            // billed at the cache-read rate. Optional — absent → 0.
            let cache = CacheUsage {
                read_tokens: value["usage"]["prompt_tokens_details"]["cached_tokens"]
                    .as_u64()
                    .unwrap_or(0),
                write_tokens: 0,
                write_1h_tokens: 0,
            }
            .clamped_to(input_tokens);
            let finish_reason = value["choices"][0]["finish_reason"]
                .as_str()
                .unwrap_or("stop")
                .to_string();
            return Ok(ExecutionOutcome {
                text,
                model,
                input_tokens,
                output_tokens,
                cache,
                finish_reason,
                tool_calls,
            });
        }
        Err(map_status_to_llm_err(status, body))
    }

    fn build_embed_request(
        &self,
        provider: &ResolvedProvider,
        text: &str,
    ) -> Result<HttpRequest, LlmError> {
        let url = format!("{}/v1/embeddings", provider.endpoint.trim_end_matches('/'));
        // The caller names the model (the gateway resolves it per entry — see
        // `embedding_model_for`). No default is applied here: a model id is never
        // guessed for an endpoint that may not serve it.
        let model = provider
            .embedding_model
            .as_deref()
            .map(str::trim)
            .filter(|model| !model.is_empty())
            .ok_or_else(|| LlmError::ModelNotAvailable("embedding model unset".into()))?;
        let body = json!({
            "model": model,
            "input": text,
        });
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|e| LlmError::ProviderError(format!("serialize embed body: {e}")))?;
        Ok(HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: vec![
                auth_header_for(provider),
                ("Content-Type".into(), "application/json".into()),
            ],
            body: body_bytes,
        })
    }

    fn parse_embed_response(&self, status: u16, body: &[u8]) -> Result<Vec<f32>, LlmError> {
        if status == 200 {
            let value: Value = serde_json::from_slice(body)
                .map_err(|_| LlmError::ProviderError("invalid response shape".into()))?;
            let arr = value["data"][0]["embedding"]
                .as_array()
                .ok_or_else(|| LlmError::ProviderError("invalid response shape".into()))?;
            // Round-AUDIT-5 W1 fix: non-numeric embedding elements MUST NOT
            // silently coerce to 0.0. A poisoned embedding would degrade
            // MODULE-004/010/011 retrieval quality without surfacing any
            // error. Reject malformed entries with ProviderError.
            // An empty vector, one wider than any embedding model produces, or a
            // value that is not a finite f32 (e.g. `1e39` overflows to infinity) is
            // refused the same way (`validate_embedding`): it would be stored and
            // compared as if it were a real embedding.
            if arr.len() > super::MAX_EMBEDDING_DIMENSIONS {
                return Err(LlmError::ProviderError("invalid response shape".into()));
            }
            let mut embedding: Vec<f32> = Vec::with_capacity(arr.len());
            for v in arr {
                let f = v
                    .as_f64()
                    .map(|f| f as f32)
                    .ok_or_else(|| LlmError::ProviderError("invalid response shape".into()))?;
                embedding.push(f);
            }
            super::validate_embedding(&embedding)?;
            return Ok(embedding);
        }
        Err(map_status_to_llm_err(status, body))
    }

    fn embedding_model(&self) -> Option<&'static str> {
        Some(OPENAI_EMBED_MODEL)
    }
}

/// Shared OpenAI-status → LlmError mapper for THIS adapter's chat + embed
/// paths (module-private). NOTE: this mapper echoes up to 200 upstream body
/// bytes on 400/404 — the OpenAI Responses adapter's CHAT/SSE error path
/// deliberately does NOT use it (that path has its own body-suppressing
/// `map_status_static` for CONTRACT-111 Invariant 7). The Responses EMBED
/// path DOES reach it transitively (via `parse_embed_response` delegation),
/// which is a pre-existing, host-side-only surface (host_fn emits static WIT
/// messages — no guest-visible leak). Do not widen this fn or route the
/// Responses CHAT/SSE error path through it.
fn map_status_to_llm_err(status: u16, body: &[u8]) -> LlmError {
    let body_str = std::str::from_utf8(body).unwrap_or("");
    match status {
        400 => {
            // Try to detect context_length_exceeded. A transient type or code vetoes it,
            // as it does every overflow reading (`is_context_overflow_refusal`).
            if let Ok(v) = serde_json::from_str::<Value>(body_str) {
                if v["error"]["type"].as_str() == Some("context_length_exceeded")
                    && crate::providers::is_context_overflow_refusal(body)
                {
                    let msg = v["error"]["message"].as_str().unwrap_or("context too long");
                    return LlmError::ContextTooLong(msg.to_string());
                }
            }
            // MODULE-010 S6: every other overflow envelope — OpenAI's code, the message of an
            // `invalid_request_error` as NEAR AI and DeepSeek send it — maps to the static
            // reason, so the gateway sends the request once more, smaller.
            if crate::providers::is_context_overflow_refusal(body) {
                return LlmError::ContextTooLong("context too long".into());
            }
            LlmError::ProviderError(format!("http 400: {}", truncate(body_str, 200)))
        }
        401 | 403 => LlmError::ProviderError("auth failed".into()),
        404 => {
            if body_str.to_ascii_lowercase().contains("model") {
                LlmError::ModelNotAvailable("model not found".into())
            } else {
                LlmError::ProviderError(format!("http 404: {}", truncate(body_str, 200)))
            }
        }
        429 => LlmError::RateLimited("rate limited".into()),
        500..=599 => {
            // grok-repass Item 3 (see providers/mod.rs predicates + the
            // anthropic arm's rationale). This arm ADDITIONALLY accepts the
            // `context_length_exceeded` type on 5xx, separator-normalized
            // (any kebab/camel/spaced spelling). The 400 arm above accepts
            // the same signals since MODULE-010 S6, its message probe
            // co-gated by `invalid_request_error`.
            // STATIC reason only — this does not widen the 400/404 body-echo
            // surface the doc above guards, and the Responses CHAT/SSE
            // routing is unchanged (the Responses EMBED path reaches this
            // arm transitively, a disclosed third adapter surface).
            if let Ok(v) = serde_json::from_str::<Value>(body_str) {
                let err_type = v["error"]["type"].as_str().unwrap_or("");
                let err_code = v["error"]["code"].as_str().unwrap_or("");
                let err_msg = v["error"]["message"].as_str().unwrap_or("");
                // Audit round 5: the REAL OpenAI envelope signals overflow as
                // type invalid_request_error + CODE context_length_exceeded,
                // so both structured fields feed both sides of the
                // classifier symmetrically — gate and acceptance alike.
                if !crate::providers::is_transient_error_type_5xx(err_type)
                    && !crate::providers::is_transient_error_type_5xx(err_code)
                    && (crate::providers::normalize_error_type(err_type) == "contextlengthexceeded"
                        || crate::providers::normalize_error_type(err_code)
                            == "contextlengthexceeded"
                        || crate::providers::is_context_overflow_message_5xx(err_msg))
                {
                    return LlmError::ContextTooLong("context too long".into());
                }
            }
            LlmError::ProviderError(format!("upstream {status}"))
        }
        other => LlmError::ProviderError(format!("http {other}")),
    }
}

fn truncate(s: &str, max: usize) -> String {
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) && end > 0 {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{ChatMessage, ChatParams, ChatRole};
    use crate::providers::sse::SseUsageFold;

    // ── grok-repass Item 3: 5xx-disguised context overflow (L3 rows, openai arm) ──

    /// L3-T2 — 5xx + overflow message maps to ContextTooLong with the STATIC
    /// reason; the openai arm ADDITIONALLY accepts the canonical
    /// `context_length_exceeded` type on 5xx.
    #[test]
    fn t_grok3_openai_5xx_overflow_maps_context_too_long_static() {
        let by_message =
            br#"{"error":{"message":"This model's maximum context length is 128000 tokens"}}"#;
        match map_status_to_llm_err(500, by_message) {
            LlmError::ContextTooLong(msg) => {
                assert_eq!(msg, "context too long");
                assert!(!msg.contains("128000"), "no upstream body fragment");
            }
            other => panic!("expected ContextTooLong (message probe), got {other:?}"),
        }
        let by_type = br#"{"error":{"type":"context_length_exceeded","message":"proxied"}}"#;
        match map_status_to_llm_err(502, by_type) {
            LlmError::ContextTooLong(msg) => assert_eq!(msg, "context too long"),
            other => panic!("expected ContextTooLong (type acceptance), got {other:?}"),
        }
        // Audit round 2: the positive acceptance is separator-insensitive,
        // symmetric with the negative gate.
        for body in [
            br#"{"error":{"type":"context-length-exceeded","message":"proxied"}}"#.as_slice(),
            br#"{"error":{"type":"contextLengthExceeded","message":"proxied"}}"#.as_slice(),
        ] {
            match map_status_to_llm_err(502, body) {
                LlmError::ContextTooLong(msg) => assert_eq!(msg, "context too long"),
                other => panic!("expected ContextTooLong (normalized type), got {other:?}"),
            }
        }
    }

    /// Audit round 5 — the REAL OpenAI envelope on the openai arm: overflow
    /// as type invalid_request_error + CODE context_length_exceeded. RED
    /// against the type-only round-4 arm; plus the code-side gate leg.
    #[test]
    fn t_grok3_openai_5xx_code_field_overflow_and_code_side_gate() {
        let overflow = br#"{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"request failed"}}"#;
        match map_status_to_llm_err(500, overflow) {
            LlmError::ContextTooLong(msg) => assert_eq!(msg, "context too long"),
            other => panic!("expected ContextTooLong (code acceptance), got {other:?}"),
        }
        let transient_code = br#"{"error":{"code":"rate_limit_exceeded","message":"request exceeds the maximum context capacity right now, retry"}}"#;
        match map_status_to_llm_err(500, transient_code) {
            LlmError::ProviderError(msg) => assert_eq!(msg, "upstream 500"),
            other => panic!("expected ProviderError (code-side gate), got {other:?}"),
        }
    }

    /// Audit round 6 — the CONFLICT RULE on the openai arm, both directions
    /// (see providers/mod.rs conflict-rule doc): contradictory structured
    /// fields are not an unambiguous overflow signal; stay retryable.
    #[test]
    fn t_grok3_openai_5xx_contradictory_fields_stay_retryable() {
        let overflow_type_transient_code = br#"{"error":{"type":"context_length_exceeded","code":"server_error","message":"request failed"}}"#;
        assert!(matches!(
            map_status_to_llm_err(500, overflow_type_transient_code),
            LlmError::ProviderError(msg) if msg == "upstream 500"
        ));
        let transient_type_overflow_code = br#"{"error":{"type":"overloaded_error","code":"context_length_exceeded","message":"request failed"}}"#;
        assert!(matches!(
            map_status_to_llm_err(500, transient_type_overflow_code),
            LlmError::ProviderError(msg) if msg == "upstream 500"
        ));
    }

    /// MODULE-010 S6 — the 400 arm: the exact literal type keeps the upstream message it
    /// always carried; every other overflow refusal
    /// ([`crate::providers::is_context_overflow_refusal`]) maps to the static reason; any
    /// other 400 keeps the plain mapping.
    #[test]
    fn s6_openai_400_overflow_refusals_map_to_context_too_long() {
        let canonical = br#"{"error":{"type":"context_length_exceeded","message":"too long"}}"#;
        match map_status_to_llm_err(400, canonical) {
            LlmError::ContextTooLong(msg) => assert_eq!(msg, "too long"),
            other => panic!("expected ContextTooLong, got {other:?}"),
        }
        // Witnessed on NEAR AI 2026-11-21.
        let near = br#"{"error":{"message":"This model's maximum context length is 32768 tokens. However, your prompt contains at least 32769 input tokens, which exceeds this limit even without any output tokens. Please reduce the length of the input prompt. (parameter=input_tokens, value=32769)","type":"invalid_request_error","param":null,"code":null}}"#;
        let kebab = br#"{"error":{"type":"context-length-exceeded","message":"too long"}}"#;
        let openai_code = br#"{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"This model's maximum context length is 128000 tokens."}}"#;
        for body in [near.as_slice(), kebab.as_slice(), openai_code.as_slice()] {
            match map_status_to_llm_err(400, body) {
                LlmError::ContextTooLong(msg) => {
                    assert_eq!(msg, "context too long");
                }
                other => panic!("expected ContextTooLong, got {other:?}"),
            }
        }
        // Witnessed on NEAR AI 2026-11-21: a completion budget past the window is a parameter
        // error, not an overflow of the request.
        let max_tokens = br#"{"error":{"message":"Provider failed for model 'deepseek-ai/DeepSeek-V4.1-Flash-1017': max_tokens=2000000 cannot be greater than max_model_len=1048576. Please request fewer output tokens. (parameter=max_tokens, value=2000000)","type":"invalid_request_error","param":null,"code":null}}"#;
        let other = br#"{"error":{"type":"invalid_request_error","message":"unknown parameter"}}"#;
        // A transient code vetoes even the exact literal type, as it vetoes every overflow
        // reading.
        let transient = br#"{"error":{"type":"context_length_exceeded","code":"server_error","message":"too long"}}"#;
        for body in [
            max_tokens.as_slice(),
            other.as_slice(),
            transient.as_slice(),
        ] {
            match map_status_to_llm_err(400, body) {
                LlmError::ProviderError(msg) => assert!(msg.starts_with("http 400"), "{msg}"),
                other => panic!("expected the plain 400 mapping, got {other:?}"),
            }
        }
    }

    /// L3-T5 — CONTROL: adversarial transient bodies at the narrowed edge.
    #[test]
    fn t_grok3_openai_5xx_adversarial_transient_bodies_stay_retryable() {
        let bodies: [&[u8]; 3] = [
            br#"{"error":{"message":"token limit reached, please retry"}}"#,
            br#"{"error":{"message":"context too busy, retry shortly"}}"#,
            br#"{"error":{"message":"capacity exceeded; context too many concurrent requests"}}"#,
        ];
        for body in bodies {
            match map_status_to_llm_err(503, body) {
                LlmError::ProviderError(msg) => {
                    assert_eq!(msg, "upstream 503");
                    assert!(crate::retry::classify_retryable(&LlmError::ProviderError(
                        msg
                    )));
                }
                other => panic!("expected retryable ProviderError, got {other:?}"),
            }
        }
    }

    /// L3-T7 (openai arm) — the six-member type gate, one witness each; every
    /// message trips the phrase probe so a deleted gate fails the row.
    #[test]
    fn t_grok3_openai_5xx_transient_type_gate_wins_over_phrase_probe() {
        let types = [
            "overloaded_error",
            "rate_limit_error",
            "timeout_error",
            "service_unavailable",
            "server_error",
            "internal_error",
        ];
        for err_type in types {
            let body = format!(
                r#"{{"error":{{"type":"{err_type}","message":"request exceeds the maximum context capacity right now, retry"}}}}"#
            );
            match map_status_to_llm_err(500, body.as_bytes()) {
                LlmError::ProviderError(msg) => assert_eq!(msg, "upstream 500"),
                other => panic!("type {err_type}: expected ProviderError, got {other:?}"),
            }
        }
    }

    /// L3-T7b (openai arm) — the pinned residual.
    #[test]
    fn t_grok3_openai_5xx_residual_unknown_type_with_overflow_message() {
        let body = br#"{"error":{"type":"quota_exhausted_error","message":"prompt is too long for this deployment"}}"#;
        match map_status_to_llm_err(500, body) {
            LlmError::ContextTooLong(msg) => assert_eq!(msg, "context too long"),
            other => panic!("expected ContextTooLong (pinned residual), got {other:?}"),
        }
    }

    /// L3-T8 (openai arm) — CONTROL: plain 5xx unchanged.
    #[test]
    fn t_grok3_openai_5xx_plain_error_body_unchanged() {
        match map_status_to_llm_err(502, br#"{"error":{"message":"bad gateway"}}"#) {
            LlmError::ProviderError(msg) => assert_eq!(msg, "upstream 502"),
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    /// Cache billing — `prompt_tokens` is already the TOTAL and
    /// `prompt_tokens_details.cached_tokens` is a SUBSET: the outcome keeps
    /// the total as-is and carries the cached share as a read (never a write).
    #[test]
    fn t_openai_parse_chat_response_cached_tokens_is_subset_read() {
        let body = br#"{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":800}},"model":"gpt-4o"}"#;
        let outcome = OpenAiAdapter.parse_chat_response(200, body).unwrap();
        assert_eq!(
            outcome.input_tokens, 1000,
            "total must NOT be inflated by the subset"
        );
        assert_eq!(
            outcome.cache,
            CacheUsage {
                read_tokens: 800,
                write_tokens: 0,
                write_1h_tokens: 0,
            }
        );
    }

    /// Cache billing — a `cached_tokens` larger than `prompt_tokens` is
    /// malformed; the cached share is clamped to the total.
    #[test]
    fn t_openai_parse_chat_response_cached_tokens_clamped_to_prompt() {
        let body = br#"{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":999}},"model":"gpt-4o"}"#;
        let outcome = OpenAiAdapter.parse_chat_response(200, body).unwrap();
        assert_eq!(outcome.cache.read_tokens, 10);
    }

    /// Cache billing (stream) — the terminal usage chunk's
    /// `prompt_tokens_details.cached_tokens` folds as a cache read.
    #[test]
    fn t_openai_chat_stream_usage_chunk_folds_cached_tokens() {
        let mut fold = SseUsageFold::default();
        let frame = SseFrame {
            event: None,
            data: r#"{"choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":800}}}"#.to_string(),
        };
        fold.apply(&OpenAiAdapter.parse_sse_frame(&frame).unwrap());
        assert_eq!(
            (fold.input_tokens, fold.output_tokens),
            (Some(1000), Some(5))
        );
        assert_eq!(fold.cache_read_tokens, Some(800));
        assert_eq!(fold.cache_write_tokens, None);
    }

    /// Round-AUDIT-5 C1 — chat 200 response without `usage.prompt_tokens`
    /// must reject as ProviderError("invalid response shape"). Prevents
    /// silent zero-token commits to RunBudget on malformed proxies.
    #[test]
    fn t_openai_parse_chat_response_missing_prompt_tokens_rejected() {
        let body = br#"{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"completion_tokens":5},"model":"gpt-4o"}"#;
        let result = OpenAiAdapter.parse_chat_response(200, body);
        match result {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid response shape"),
            other => panic!("expected ProviderError(invalid response shape), got {other:?}"),
        }
    }

    /// Round-AUDIT-5 C1 — chat 200 response without `usage.completion_tokens`
    /// must reject (output_tokens cannot be silently 0).
    #[test]
    fn t_openai_parse_chat_response_missing_completion_tokens_rejected() {
        let body = br#"{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3},"model":"gpt-4o"}"#;
        let result = OpenAiAdapter.parse_chat_response(200, body);
        match result {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid response shape"),
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    /// Round-AUDIT-5 C1 — chat 200 response without `usage` object at all
    /// must reject. Defends against complete usage-stripping proxies.
    #[test]
    fn t_openai_parse_chat_response_missing_usage_object_rejected() {
        let body = br#"{"choices":[{"message":{"content":"hi"},"finish_reason":"stop"}],"model":"gpt-4o"}"#;
        let result = OpenAiAdapter.parse_chat_response(200, body);
        assert!(
            matches!(result, Err(LlmError::ProviderError(_))),
            "expected ProviderError on missing usage, got {result:?}"
        );
    }

    /// Round-AUDIT-5 W1 — embedding response with non-numeric element must
    /// reject (cannot poison vector store with silent 0.0 coercion).
    #[test]
    fn t_openai_parse_embed_response_non_numeric_rejected() {
        let body = br#"{"data":[{"embedding":[0.1, "not-a-number", 0.3]}]}"#;
        let result = OpenAiAdapter.parse_embed_response(200, body);
        match result {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid response shape"),
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    fn provider(endpoint: &str) -> ResolvedProvider {
        ResolvedProvider {
            id: "openai".into(),
            endpoint: endpoint.into(),
            api_key_secret: "openai-api-key".into(),
            model: "gpt-4o".into(),
            cost_per_mtoken_in: 2.5,
            cost_per_mtoken_out: 10.0,
            cache_cost: Default::default(),
            backend: advance_runtime::config::ProviderBackend::OpenAiChat,
            auth_scheme: None,
            backend_class: advance_runtime::config::InferenceBackendClass::CloudHttp,
            embedding_model: None,
            auth_source: advance_runtime::config::ProviderAuthSource::ApiKey,
            generate_timeout: None,
            reasoning_effort: None,
            system_messages: None,
            private: false,
        }
    }

    /// MODULE-009-T69 — OpenAi build_chat_request: Bearer header + content-type + url path.
    #[test]
    fn t69_build_chat_request_shape() {
        let adapter = OpenAiAdapter;
        let p = provider("https://api.openai.com");
        let messages = vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }];
        let params = ChatParams::default();
        let req = adapter.build_chat_request(&p, &messages, &params).unwrap();
        assert_eq!(req.url, "https://api.openai.com/v1/chat/completions");
        assert!(req
            .headers
            .iter()
            .any(|(n, v)| n == "Authorization" && v == "Bearer {openai-api-key}"));
        assert!(req
            .headers
            .iter()
            .any(|(n, v)| n == "Content-Type" && v == "application/json"));
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        assert!(body.get("tools").is_none(), "empty params must omit tools");
    }

    #[test]
    fn t_openai_chat_body_serializes_tools() {
        let adapter = OpenAiAdapter;
        let p = provider("https://api.openai.com");
        let messages = vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }];
        let params = ChatParams {
            tools: Some(vec![crate::gateway::ToolDefinition {
                name: "write".into(),
                description: "Write a file".into(),
                parameters: serde_json::json!({
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }),
            }]),
            ..ChatParams::default()
        };
        let req = adapter.build_chat_request(&p, &messages, &params).unwrap();
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["function"]["name"], "write");
        assert_eq!(body["tools"][0]["function"]["description"], "Write a file");
    }

    #[test]
    fn t_openai_parse_chat_response_tool_calls_null_content() {
        let adapter = OpenAiAdapter;
        let body = br#"{"choices":[{"message":{"content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"write","arguments":"{\"path\":\"roadmap.md\",\"content\":\"hi\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":12,"completion_tokens":8},"model":"deepseek-flash"}"#;
        let outcome = adapter.parse_chat_response(200, body).unwrap();
        assert_eq!(outcome.text, "");
        assert_eq!(outcome.finish_reason, "tool_calls");
        assert_eq!(outcome.tool_calls.len(), 1);
        assert_eq!(outcome.tool_calls[0].name, "write");
        assert!(outcome.tool_calls[0].arguments.contains("roadmap.md"));
    }

    #[test]
    fn t_openai_parse_sse_refusal_is_the_answers_text() {
        let event = OpenAiAdapter
            .parse_sse_frame(&data_frame(
                r#"{"choices":[{"delta":{"content":null,"refusal":"I can't help with that."}}]}"#,
            ))
            .unwrap();
        assert_eq!(event.delta.as_deref(), Some("I can't help with that."));
        // Content comes first when a chunk holds both.
        let both = OpenAiAdapter
            .parse_sse_frame(&data_frame(
                r#"{"choices":[{"delta":{"content":"Sure.","refusal":"No."}}]}"#,
            ))
            .unwrap();
        assert_eq!(both.delta.as_deref(), Some("Sure."));
    }

    #[test]
    fn t_openai_parse_sse_tool_call_deltas() {
        let adapter = OpenAiAdapter;
        let open = adapter
            .parse_sse_frame(&data_frame(
                r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"write","arguments":""}}]}}]}"#,
            ))
            .unwrap();
        assert_eq!(
            open.tool_call_deltas.as_ref().unwrap()[0].name.as_deref(),
            Some("write")
        );
        let args = adapter
            .parse_sse_frame(&data_frame(
                r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"path\":\"a.md\"}"}}]}}]}"#,
            ))
            .unwrap();
        assert_eq!(
            args.tool_call_deltas.as_ref().unwrap()[0]
                .arguments
                .as_deref(),
            Some("{\"path\":\"a.md\"}")
        );
        let mut fold = crate::providers::sse::ToolCallFold::default();
        fold.apply(&open);
        fold.apply(&args);
        let calls = fold.finish();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, "call_1");
        assert_eq!(calls[0].name, "write");
        assert_eq!(calls[0].arguments, "{\"path\":\"a.md\"}");
    }

    /// The 16-token preflight answer of an OpenAI-compatible reasoning model: the whole budget
    /// went to reasoning, so `content` is null and the reasoning field is set.
    const REASONING_ONLY_CONTENT: &[u8] = br#"{"choices":[{"index":0,"message":{"role":"assistant","content":null,"reasoning_content":"The user says ping. I should answer"},"finish_reason":"length"}],"usage":{"prompt_tokens":9,"completion_tokens":16,"completion_tokens_details":{"reasoning_tokens":16}},"model":"reasoner-1"}"#;

    #[test]
    fn t_openai_parse_chat_response_reasoning_content_only_is_an_empty_answer() {
        let outcome = OpenAiAdapter
            .parse_chat_response(200, REASONING_ONLY_CONTENT)
            .expect("a reasoning-only answer is valid");
        assert_eq!(outcome.text, "");
        assert_eq!(outcome.finish_reason, "length");
        assert_eq!((outcome.input_tokens, outcome.output_tokens), (9, 16));
        assert!(outcome.tool_calls.is_empty());
        assert_eq!(outcome.model, "reasoner-1");
    }

    #[test]
    fn t_openai_parse_chat_response_reasoning_only_is_an_empty_answer_for_both_spellings() {
        // `reasoning` instead of `reasoning_content`, and `content` absent instead of null.
        for body in [
            br#"{"choices":[{"message":{"content":null,"reasoning":"thinking"},"finish_reason":"length"}],"usage":{"prompt_tokens":4,"completion_tokens":16}}"#.as_slice(),
            br#"{"choices":[{"message":{"reasoning":"thinking"},"finish_reason":"length"}],"usage":{"prompt_tokens":4,"completion_tokens":16}}"#.as_slice(),
            br#"{"choices":[{"message":{"reasoning_content":"thinking"},"finish_reason":"length"}],"usage":{"prompt_tokens":4,"completion_tokens":16}}"#.as_slice(),
        ] {
            let outcome = OpenAiAdapter
                .parse_chat_response(200, body)
                .unwrap_or_else(|e| panic!("{e:?}: {}", String::from_utf8_lossy(body)));
            assert_eq!(outcome.text, "");
            assert_eq!(outcome.output_tokens, 16);
        }
    }

    #[test]
    fn t_openai_parse_chat_response_null_content_is_an_empty_answer() {
        // A null or absent `content` is an answer with empty text, with or without reasoning
        // beside it (owner decision 2026-11-22: DeepSeek answers so after tool results).
        for body in [
            br#"{"choices":[{"message":{"content":null},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"content":null,"reasoning_content":""},"finish_reason":"length"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"content":null,"reasoning":{"text":"x"}},"finish_reason":"length"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#.as_slice(),
        ] {
            match OpenAiAdapter.parse_chat_response(200, body) {
                Ok(outcome) => {
                    assert_eq!(outcome.text, "", "{}", String::from_utf8_lossy(body));
                    assert!(outcome.tool_calls.is_empty());
                }
                other => panic!("{}: {other:?}", String::from_utf8_lossy(body)),
            }
        }
        // A refusal is the answer.
        let refused = br#"{"choices":[{"message":{"content":null,"refusal":"I can't help with that."},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#;
        assert_eq!(
            OpenAiAdapter
                .parse_chat_response(200, refused)
                .map(|outcome| outcome.text),
            Ok("I can't help with that.".to_string())
        );
        // An answer the service filtered out is none.
        let filtered = br#"{"choices":[{"message":{"content":null},"finish_reason":"content_filter"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#;
        assert_eq!(
            OpenAiAdapter
                .parse_chat_response(200, filtered)
                .map(|outcome| outcome.text),
            Err(LlmError::ProviderError("content filtered".into()))
        );
        // No message, or a `content` that is neither a string nor null, is still malformed.
        for body in [
            br#"{"choices":[],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":"x","finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#.as_slice(),
            br#"{"choices":[{"message":{"content":7,"reasoning_content":"x"},"finish_reason":"length"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}"#.as_slice(),
        ] {
            match OpenAiAdapter.parse_chat_response(200, body) {
                Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid response shape"),
                other => panic!("{}: {other:?}", String::from_utf8_lossy(body)),
            }
        }
    }

    #[test]
    fn t_openai_parse_chat_response_reasoning_answer_still_requires_usage() {
        let body = br#"{"choices":[{"message":{"content":null,"reasoning_content":"thinking"},"finish_reason":"length"}]}"#;
        match OpenAiAdapter.parse_chat_response(200, body) {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid response shape"),
            other => panic!("missing usage must stay an error, got {other:?}"),
        }
    }

    #[test]
    fn t_openai_parse_chat_response_string_content_is_unchanged_beside_reasoning() {
        let body = br#"{"choices":[{"message":{"content":"pong","reasoning_content":"The user says ping."},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":40}}"#;
        let outcome = OpenAiAdapter.parse_chat_response(200, body).unwrap();
        assert_eq!(outcome.text, "pong", "reasoning never joins the text");
        assert_eq!(outcome.finish_reason, "stop");
    }

    #[test]
    fn t_openai_reasoning_stream_frames_are_progress_never_text() {
        let adapter = OpenAiAdapter;
        for data in [
            r#"{"choices":[{"index":0,"delta":{"reasoning_content":"The user"}}]}"#,
            r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":null,"reasoning":" says"}}]}"#,
            r#"{"choices":[{"index":0,"delta":{"content":"","reasoning_content":" ping"}}]}"#,
        ] {
            let ev = adapter.parse_sse_frame(&data_frame(data)).unwrap();
            assert_eq!(ev, SseEvent::REASONING, "{data}");
        }
        // Reasoning beside a usage or finish frame keeps those, flagged as reasoning.
        let ev = adapter
            .parse_sse_frame(&data_frame(
                r#"{"choices":[{"index":0,"delta":{"reasoning_content":"x"},"finish_reason":"length"}]}"#,
            ))
            .unwrap();
        assert!(ev.reasoning);
        assert_eq!(ev.finish_reason.as_deref(), Some("length"));
        assert_eq!(ev.delta, None);
        // Empty reasoning is not reasoning: the frame stays ignorable.
        let ev = adapter
            .parse_sse_frame(&data_frame(
                r#"{"choices":[{"index":0,"delta":{"reasoning_content":""}}]}"#,
            ))
            .unwrap();
        assert!(ev.is_ignore());
        // A content frame is unchanged.
        let ev = adapter
            .parse_sse_frame(&data_frame(
                r#"{"choices":[{"index":0,"delta":{"content":"pong"}}]}"#,
            ))
            .unwrap();
        assert_eq!(ev.delta.as_deref(), Some("pong"));
        assert!(!ev.reasoning);
    }

    #[test]
    fn t_openai_reasoning_effort_is_sent_top_level_on_chat_and_stream_requests() {
        use advance_runtime::config::ReasoningEffort;
        let messages = vec![ChatMessage {
            role: ChatRole::User,
            content: "ping".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }];
        let params = ChatParams {
            max_tokens: Some(16),
            ..ChatParams::default()
        };
        let plain = provider("https://gw.example");
        let buffered = OpenAiAdapter
            .build_chat_request(&plain, &messages, &params)
            .unwrap();
        // Absent: byte-identical to the request of an entry without the key.
        assert_eq!(
            String::from_utf8(buffered.body.clone()).unwrap(),
            r#"{"max_tokens":16,"messages":[{"content":"ping","role":"user"}],"model":"gpt-4o"}"#
        );
        let streamed = OpenAiAdapter
            .build_stream_request(&plain, &messages, &params)
            .unwrap();
        assert_eq!(
            String::from_utf8(streamed.body).unwrap(),
            r#"{"max_tokens":16,"messages":[{"content":"ping","role":"user"}],"model":"gpt-4o","stream":true,"stream_options":{"include_usage":true}}"#
        );

        for effort in ReasoningEffort::ALL {
            let p = ResolvedProvider {
                reasoning_effort: Some(effort),
                ..provider("https://gw.example")
            };
            let buffered = OpenAiAdapter
                .build_chat_request(&p, &messages, &params)
                .unwrap();
            assert_eq!(
                String::from_utf8(buffered.body).unwrap(),
                format!(
                    r#"{{"max_tokens":16,"messages":[{{"content":"ping","role":"user"}}],"model":"gpt-4o","reasoning_effort":"{}"}}"#,
                    effort.as_str()
                )
            );
            let streamed = OpenAiAdapter
                .build_stream_request(&p, &messages, &params)
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&streamed.body).unwrap();
            assert_eq!(body["reasoning_effort"], effort.as_str());
            assert_eq!(body["stream"], true);
        }
        // Never on an embedding request.
        let p = ResolvedProvider {
            reasoning_effort: Some(ReasoningEffort::High),
            embedding_model: Some("embed-small".into()),
            ..provider("https://gw.example")
        };
        let embed = OpenAiAdapter.build_embed_request(&p, "hello").unwrap();
        assert!(!String::from_utf8(embed.body).unwrap().contains("reasoning"));
    }

    /// MODULE-009-T70 — OpenAi parse_chat_response status mapping.
    #[test]
    fn t70_parse_chat_response_200() {
        let adapter = OpenAiAdapter;
        let body = br#"{"choices":[{"message":{"content":"hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":5},"model":"gpt-4o-mini"}"#;
        let outcome = adapter.parse_chat_response(200, body).unwrap();
        assert_eq!(outcome.text, "hello");
        assert_eq!(outcome.input_tokens, 3);
        assert_eq!(outcome.output_tokens, 5);
        assert_eq!(outcome.finish_reason, "stop");
    }

    #[test]
    fn t70_parse_chat_response_400_context_too_long() {
        let adapter = OpenAiAdapter;
        let body = br#"{"error":{"type":"context_length_exceeded","message":"too long"}}"#;
        match adapter.parse_chat_response(400, body) {
            Err(LlmError::ContextTooLong(msg)) => assert!(msg.contains("too long")),
            other => panic!("expected ContextTooLong, got {other:?}"),
        }
    }

    #[test]
    fn t70_parse_chat_response_401_provider_error() {
        let adapter = OpenAiAdapter;
        match adapter.parse_chat_response(401, b"unauthorized") {
            Err(LlmError::ProviderError(_)) => {}
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    #[test]
    fn t70_parse_chat_response_404_model_not_available() {
        let adapter = OpenAiAdapter;
        let body = br#"{"error":{"message":"model not found"}}"#;
        match adapter.parse_chat_response(404, body) {
            Err(LlmError::ModelNotAvailable(_)) => {}
            other => panic!("expected ModelNotAvailable, got {other:?}"),
        }
    }

    #[test]
    fn t70_parse_chat_response_429_rate_limited() {
        let adapter = OpenAiAdapter;
        match adapter.parse_chat_response(429, b"") {
            Err(LlmError::RateLimited(_)) => {}
            other => panic!("expected RateLimited, got {other:?}"),
        }
    }

    #[test]
    fn t70_parse_chat_response_500_provider_error() {
        let adapter = OpenAiAdapter;
        match adapter.parse_chat_response(500, b"") {
            Err(LlmError::ProviderError(msg)) => assert!(msg.contains("500")),
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    #[test]
    fn t70_parse_chat_response_malformed() {
        let adapter = OpenAiAdapter;
        match adapter.parse_chat_response(200, b"not json") {
            Err(LlmError::ProviderError(_)) => {}
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    #[test]
    fn t_openai_build_embed_request_shape() {
        let adapter = OpenAiAdapter;
        let p = ResolvedProvider {
            embedding_model: Some("text-embedding-3-small".into()),
            ..provider("https://api.openai.com")
        };
        let req = adapter.build_embed_request(&p, "hello").unwrap();
        assert_eq!(req.url, "https://api.openai.com/v1/embeddings");
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["model"], "text-embedding-3-small");
        assert_eq!(body["input"], "hello");
    }

    /// The adapter applies no default model: a request is built only for the model the
    /// caller names, on OpenAI's own endpoint as much as anywhere else.
    #[test]
    fn t_openai_build_embed_request_needs_a_named_model() {
        let adapter = OpenAiAdapter;
        for model in [None, Some(String::new()), Some("   ".to_string())] {
            for endpoint in ["https://api.openai.com", "https://gw.example"] {
                let p = ResolvedProvider {
                    embedding_model: model.clone(),
                    ..provider(endpoint)
                };
                assert_eq!(
                    adapter.build_embed_request(&p, "hello").unwrap_err(),
                    LlmError::ModelNotAvailable("embedding model unset".into()),
                    "{model:?} @ {endpoint}"
                );
            }
        }
    }

    #[test]
    fn t_openai_parse_embed_response_200() {
        let adapter = OpenAiAdapter;
        let body = br#"{"data":[{"embedding":[0.1, 0.2, 0.3]}]}"#;
        let v = adapter.parse_embed_response(200, body).unwrap();
        assert_eq!(v.len(), 3);
    }

    /// A vector that could not be compared as an embedding is refused, never returned:
    /// empty, non-numeric, or with a value outside the finite f32 range.
    #[test]
    fn t_openai_parse_embed_response_refuses_unusable_vectors() {
        let adapter = OpenAiAdapter;
        for body in [
            br#"{"data":[{"embedding":[]}]}"#.as_slice(),
            br#"{"data":[{"embedding":[0.1, "x"]}]}"#.as_slice(),
            br#"{"data":[{"embedding":[0.1, null]}]}"#.as_slice(),
            br#"{"data":[{"embedding":[0.1, 1e39]}]}"#.as_slice(),
            br#"{"data":[{"embedding":[-1e39]}]}"#.as_slice(),
            br#"{"data":[]}"#.as_slice(),
        ] {
            assert_eq!(
                adapter.parse_embed_response(200, body).unwrap_err(),
                LlmError::ProviderError("invalid response shape".into()),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// A vector wider than any embedding model produces is refused, so one answer cannot
    /// make every later recall scan arbitrarily expensive; the widest allowed is kept.
    #[test]
    fn t_openai_parse_embed_response_bounds_the_dimension() {
        use crate::providers::MAX_EMBEDDING_DIMENSIONS;
        let adapter = OpenAiAdapter;
        let body_of = |dimensions: usize| {
            serde_json::to_vec(&json!({ "data": [{ "embedding": vec![0.5; dimensions] }] }))
                .unwrap()
        };
        assert_eq!(
            adapter
                .parse_embed_response(200, &body_of(MAX_EMBEDDING_DIMENSIONS))
                .map(|vector| vector.len()),
            Ok(MAX_EMBEDDING_DIMENSIONS)
        );
        assert_eq!(
            adapter.parse_embed_response(200, &body_of(MAX_EMBEDDING_DIMENSIONS + 1)),
            Err(LlmError::ProviderError("invalid response shape".into()))
        );
    }

    /// The check every dialect and the local inference port share.
    #[test]
    fn validate_embedding_refuses_what_cannot_be_an_embedding() {
        use crate::providers::{validate_embedding, MAX_EMBEDDING_DIMENSIONS};
        let refused = Err(LlmError::ProviderError("invalid response shape".into()));
        assert_eq!(validate_embedding(&[0.25, -0.5]), Ok(()));
        // A zero vector is a vector: it compares to nothing (cosine undefined), so it is
        // inert in the index rather than refused.
        assert_eq!(validate_embedding(&[0.0, 0.0]), Ok(()));
        assert_eq!(
            validate_embedding(&vec![0.5; MAX_EMBEDDING_DIMENSIONS]),
            Ok(())
        );
        assert_eq!(validate_embedding(&[]), refused);
        assert_eq!(
            validate_embedding(&vec![0.5; MAX_EMBEDDING_DIMENSIONS + 1]),
            refused
        );
        for value in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert_eq!(validate_embedding(&[0.5, value]), refused, "{value}");
        }
    }

    use crate::providers::sse::SseFrame;

    fn data_frame(data: &str) -> SseFrame {
        SseFrame {
            event: None,
            data: data.to_string(),
        }
    }

    /// MODULE-009-T116 (request leg) — stream request adds stream:true +
    /// stream_options.include_usage + SSE Accept; buffered body unchanged.
    #[test]
    fn t116_build_stream_request_adds_stream_fields() {
        let adapter = OpenAiAdapter;
        let p = provider("https://api.openai.com");
        let messages = vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }];
        let req = adapter
            .build_stream_request(&p, &messages, &ChatParams::default())
            .unwrap();
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["stream"], Value::Bool(true));
        assert_eq!(body["stream_options"]["include_usage"], Value::Bool(true));
        assert!(req
            .headers
            .iter()
            .any(|(n, v)| n == "Accept" && v == "text/event-stream"));
    }

    /// MODULE-009-T117 — chat streaming: terminal-ONLY usage (final chunk
    /// carries totals, [DONE] terminates), delta concat == done text,
    /// role-only first chunk is Ignore (never Some("")).
    #[test]
    fn t117_chat_stream_terminal_only_usage_and_concat() {
        let adapter = OpenAiAdapter;
        let mut acc = String::new();
        let mut fold = crate::providers::sse::SseUsageFold::default();
        let frames = [
            r#"{"choices":[{"delta":{"role":"assistant"},"index":0}]}"#,
            r#"{"choices":[{"delta":{"content":"hel"},"index":0}]}"#,
            r#"{"choices":[{"delta":{"content":"lo"},"index":0}]}"#,
            r#"{"choices":[{"delta":{},"finish_reason":"stop","index":0}]}"#,
            r#"{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":5}}"#,
        ];
        let mut saw_finish = None;
        for f in frames {
            let ev = adapter.parse_sse_frame(&data_frame(f)).unwrap();
            if let Some(d) = &ev.delta {
                assert!(!d.is_empty());
                acc.push_str(d);
            }
            if let Some(fr) = &ev.finish_reason {
                saw_finish = Some(fr.clone());
            }
            fold.apply(&ev);
            assert!(!ev.terminal, "only [DONE] terminates chat streams");
        }
        let done = adapter.parse_sse_frame(&data_frame("[DONE]")).unwrap();
        assert!(done.terminal);
        assert_eq!(acc, "hello");
        assert_eq!(saw_finish.as_deref(), Some("stop"));
        assert_eq!(
            (fold.input_tokens, fold.output_tokens),
            (Some(3), Some(5)),
            "usage arrives ONLY in the terminal-adjacent chunk"
        );
        // Role-only chunk normalizes to Ignore.
        let role_only = adapter
            .parse_sse_frame(&data_frame(
                r#"{"choices":[{"delta":{"role":"assistant"},"index":0}]}"#,
            ))
            .unwrap();
        assert!(role_only.is_ignore());
    }

    /// MODULE-009-T118 — in-band error frames (object + flat forms) fold to
    /// enum-coded static reasons; non-JSON garbage fails CLOSED static.
    #[test]
    fn t118_chat_in_band_error_frames_static() {
        let adapter = OpenAiAdapter;
        for data in [
            r#"{"error":{"message":"LEAK https://api?key=sk-1","type":"server_error"}}"#,
            r#"{"code":500,"error":"LEAK internal text"}"#,
        ] {
            match adapter.parse_sse_frame(&data_frame(data)) {
                Err(LlmError::ProviderError(msg)) => {
                    assert_eq!(msg, "in-band error frame");
                    assert!(!msg.contains("LEAK"));
                }
                other => panic!("expected static in-band error, got {other:?}"),
            }
        }
        match adapter.parse_sse_frame(&data_frame("not json garbage")) {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid stream frame"),
            other => panic!("expected static invalid-frame error, got {other:?}"),
        }
    }

    #[test]
    fn reasoning_off_sends_thinking_false_for_deepseek_v4_cloud_api_key_only() {
        let adapter = OpenAiAdapter;
        let messages = vec![ChatMessage::new(ChatRole::User, "follow-up or new?")];
        let mut ds = provider("https://cloud-api.near.ai");
        ds.model = "deepseek-ai/DeepSeek-V4.1-Flash-1017".into();
        ds.reasoning_effort = Some(advance_runtime::config::ReasoningEffort::Low);

        let off_params = ChatParams {
            max_tokens: Some(256),
            reasoning_off: true,
            ..Default::default()
        };
        let req = adapter
            .build_chat_request(&ds, &messages, &off_params)
            .unwrap();
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(
            body["chat_template_kwargs"],
            json!({"thinking": false}),
            "DeepSeek V4 cloud API-key call with reasoning_off disables thinking: {body}"
        );
        assert!(
            body.get("reasoning_effort").is_none(),
            "entry reasoning_effort is omitted when reasoning_off switch applies: {body}"
        );

        let normal_req = adapter
            .build_chat_request(&ds, &messages, &ChatParams::default())
            .unwrap();
        let normal_body: Value = serde_json::from_slice(&normal_req.body).unwrap();
        assert!(normal_body.get("chat_template_kwargs").is_none());
        assert_eq!(normal_body["reasoning_effort"], "low");

        let gpt = provider("https://api.openai.com");
        let gpt_req = adapter
            .build_chat_request(&gpt, &messages, &off_params)
            .unwrap();
        let gpt_body: Value = serde_json::from_slice(&gpt_req.body).unwrap();
        assert!(gpt_body.get("chat_template_kwargs").is_none());
    }
}

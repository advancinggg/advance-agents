//! Anthropic Messages API adapter. Chat-only; embed returns
//! `LlmError::ModelNotAvailable`, and the gateway's `embedding_model_for` gives an
//! Anthropic Messages entry no embedding route (it reads the entry's backend).

use advance_shared_types::security_validator::{HttpMethod, HttpRequest};
use serde_json::{json, Value};

use crate::cost::CacheUsage;
use crate::error::LlmError;
use crate::executor::ExecutionOutcome;
use crate::gateway::{ChatMessage, ChatParams, ChatRole, ToolCall, ToolResultImage};
use crate::provider::ResolvedProvider;
use crate::providers::sse::{SseEvent, SseFrame, SseToolCallDelta, SseUsage};
use crate::providers::{auth_header_for, tool_images_for_call, ProviderAdapter};

pub struct AnthropicAdapter;

const ANTHROPIC_VERSION: &str = "2023-06-01";
const DEFAULT_MAX_TOKENS: u32 = 4096;

impl AnthropicAdapter {
    /// Build Anthropic `system` field from `messages`:
    /// - Without internal cache-breakpoint markers, concatenates system messages
    ///   with `"\n\n"` as a single string (preserving byte-compatibility).
    /// - When cache-breakpoint markers (`<!-- ctx-cache-breakpoint:... -->`) are
    ///   present, splits consecutive system messages at each marker into structured
    ///   content blocks, attaching `cache_control: {"type": "ephemeral"}` to each
    ///   non-empty segment immediately preceding a breakpoint marker and emitting
    ///   any trailing Tier 3 system segment without `cache_control`.
    fn build_system_field(messages: &[ChatMessage]) -> Option<Value> {
        use advance_shared_types::context::is_cache_breakpoint_marker;

        let has_breakpoint = messages
            .iter()
            .any(|m| m.role == ChatRole::System && is_cache_breakpoint_marker(&m.content));
        if !has_breakpoint {
            let parts: Vec<&str> = messages
                .iter()
                .filter(|m| m.role == ChatRole::System)
                .map(|m| m.content.as_str())
                .collect();
            return (!parts.is_empty()).then(|| Value::String(parts.join("\n\n")));
        }

        let mut blocks: Vec<Value> = Vec::new();
        let mut segment: Vec<&str> = Vec::new();
        for m in messages.iter().filter(|m| m.role == ChatRole::System) {
            if is_cache_breakpoint_marker(&m.content) {
                if !segment.is_empty() {
                    let text = segment.join("\n\n");
                    segment.clear();
                    if !text.is_empty() {
                        blocks.push(json!({
                            "type": "text",
                            "text": text,
                            "cache_control": { "type": "ephemeral" },
                        }));
                    }
                }
            } else {
                segment.push(&m.content);
            }
        }
        if !segment.is_empty() {
            let text = segment.join("\n\n");
            if !text.is_empty() {
                blocks.push(json!({
                    "type": "text",
                    "text": text,
                }));
            }
        }
        (!blocks.is_empty()).then_some(Value::Array(blocks))
    }

    /// Shared chat body for the buffered and streaming builders.
    ///
    /// Round-AUDIT-2 W1: Anthropic's Messages API rejects role=system
    /// entries inside the `messages` array (HTTP 400 invalid_request_error).
    /// System prompts MUST go via the top-level `system` field, so incoming
    /// ChatMessages are partitioned — System messages go into `system` (as a
    /// string or structured `cache_control` blocks); User/Assistant stay in
    /// `messages`.
    fn chat_body_with_tool_images(
        provider: &ResolvedProvider,
        messages: &[ChatMessage],
        params: &ChatParams,
        tool_images: &[(String, Vec<ToolResultImage>)],
    ) -> Value {
        let mut convo: Vec<Value> = Vec::new();
        for m in messages {
            match m.role {
                ChatRole::System => {}
                ChatRole::User => {
                    convo.push(json!({ "role": "user", "content": m.content }));
                }
                ChatRole::Assistant if m.tool_calls.is_empty() => {
                    convo.push(json!({ "role": "assistant", "content": m.content }));
                }
                ChatRole::Assistant => {
                    let mut content: Vec<Value> = Vec::new();
                    if !m.content.is_empty() {
                        content.push(json!({ "type": "text", "text": m.content }));
                    }
                    for c in &m.tool_calls {
                        let input: Value =
                            serde_json::from_str(&c.arguments).unwrap_or_else(|_| json!({}));
                        content.push(json!({
                            "type": "tool_use",
                            "id": c.id,
                            "name": c.name,
                            "input": input,
                        }));
                    }
                    convo.push(json!({ "role": "assistant", "content": content }));
                }
                ChatRole::Tool => {
                    let result_content = if let Some(imgs) =
                        tool_images_for_call(tool_images, m.tool_call_id.as_deref())
                    {
                        let mut blocks: Vec<Value> = Vec::with_capacity(imgs.len() + 1);
                        if !m.content.is_empty() {
                            blocks.push(json!({ "type": "text", "text": m.content }));
                        }
                        for img in imgs {
                            blocks.push(json!({
                                "type": "image",
                                "source": {
                                    "type": "base64",
                                    "media_type": img.mime,
                                    "data": img.data_base64,
                                }
                            }));
                        }
                        Value::Array(blocks)
                    } else {
                        json!(m.content)
                    };
                    convo.push(json!({
                        "role": "user",
                        "content": [{
                            "type": "tool_result",
                            "tool_use_id": m.tool_call_id.as_deref().unwrap_or(""),
                            "content": result_content,
                        }]
                    }));
                }
            }
        }
        let mut body = json!({
            "model": provider.model,
            "messages": convo,
            "max_tokens": params.max_tokens.unwrap_or(DEFAULT_MAX_TOKENS),
        });
        if let Some(system) = Self::build_system_field(messages) {
            body["system"] = system;
        }
        if let Some(t) = params.temperature {
            body["temperature"] = json!(t);
        }
        if let Some(stop) = &params.stop_sequences {
            body["stop_sequences"] = json!(stop);
        }
        if let Some(tools) = params.tools.as_ref().filter(|t| !t.is_empty()) {
            body["tools"] = json!(tools
                .iter()
                .map(|t| {
                    let schema = if t.parameters.is_object() {
                        t.parameters.clone()
                    } else {
                        json!({ "type": "object", "properties": {} })
                    };
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": schema,
                    })
                })
                .collect::<Vec<_>>());
        }
        body
    }

    fn base_headers(provider: &ResolvedProvider) -> Vec<(String, String)> {
        vec![
            auth_header_for(provider),
            ("anthropic-version".into(), ANTHROPIC_VERSION.into()),
            ("content-type".into(), "application/json".into()),
        ]
    }
}

impl ProviderAdapter for AnthropicAdapter {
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
        let url = format!("{}/v1/messages", provider.endpoint.trim_end_matches('/'));
        let body = Self::chat_body_with_tool_images(provider, messages, params, tool_images);
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|e| LlmError::ProviderError(format!("serialize chat body: {e}")))?;
        Ok(HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: Self::base_headers(provider),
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
        let url = format!("{}/v1/messages", provider.endpoint.trim_end_matches('/'));
        let mut body = Self::chat_body_with_tool_images(provider, messages, params, tool_images);
        body["stream"] = json!(true);
        let body_bytes = serde_json::to_vec(&body)
            .map_err(|e| LlmError::ProviderError(format!("serialize chat body: {e}")))?;
        let mut headers = Self::base_headers(provider);
        headers.push(("Accept".into(), "text/event-stream".into()));
        Ok(HttpRequest {
            method: HttpMethod::Post,
            url,
            headers,
            body: body_bytes,
        })
    }

    fn parse_sse_frame(&self, frame: &SseFrame) -> Result<SseEvent, LlmError> {
        // In-band error probe BEFORE typed decode (MODULE-009-AC-21):
        // `event: error` and the `{"type":"error",...}` data shape both
        // fold to an enum-coded STATIC reason.
        if frame.event.as_deref() == Some("error") {
            return Err(LlmError::ProviderError("in-band error frame".into()));
        }
        let value: Value = serde_json::from_str(&frame.data).map_err(|_| {
            // Anthropic SSE data is strictly JSON; anything else is a
            // protocol violation → fail CLOSED with a static reason.
            LlmError::ProviderError("invalid stream frame".into())
        })?;
        let name = frame
            .event
            .clone()
            .or_else(|| value["type"].as_str().map(str::to_string));
        match name.as_deref() {
            Some("error") => Err(LlmError::ProviderError("in-band error frame".into())),
            Some("message_start") => Ok(SseEvent {
                usage: anthropic_input_usage(&value["message"]["usage"]),
                ..SseEvent::IGNORE
            }),
            Some("content_block_start") => {
                let block = &value["content_block"];
                if block["type"].as_str() == Some("tool_use") {
                    let index = value["index"].as_u64().unwrap_or(0) as usize;
                    let id = block["id"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let name = block["name"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let arguments = block
                        .get("input")
                        .and_then(Value::as_object)
                        .filter(|m| !m.is_empty())
                        .map(|m| Value::Object(m.clone()).to_string());
                    if id.is_some() || name.is_some() || arguments.is_some() {
                        return Ok(SseEvent {
                            tool_call_deltas: Some(vec![SseToolCallDelta {
                                index,
                                id,
                                name,
                                arguments,
                            }]),
                            ..SseEvent::IGNORE
                        });
                    }
                }
                Ok(SseEvent::IGNORE)
            }
            Some("content_block_delta") => match value["delta"]["type"].as_str() {
                Some("text_delta") => {
                    let text = value["delta"]["text"].as_str().unwrap_or("");
                    if text.is_empty() {
                        return Ok(SseEvent::IGNORE);
                    }
                    Ok(SseEvent {
                        delta: Some(text.to_string()),
                        ..SseEvent::IGNORE
                    })
                }
                Some("input_json_delta") => {
                    let partial = value["delta"]["partial_json"].as_str().unwrap_or("");
                    if partial.is_empty() {
                        return Ok(SseEvent::IGNORE);
                    }
                    let index = value["index"].as_u64().unwrap_or(0) as usize;
                    Ok(SseEvent {
                        tool_call_deltas: Some(vec![SseToolCallDelta {
                            index,
                            id: None,
                            name: None,
                            arguments: Some(partial.to_string()),
                        }]),
                        ..SseEvent::IGNORE
                    })
                }
                Some("thinking_delta") => Ok(SseEvent::REASONING),
                _ => Ok(SseEvent::IGNORE),
            },
            Some("message_delta") => {
                // CUMULATIVE snapshot (MODULE-009-AC-21): output_tokens is
                // the running total, folded last-write-wins by the caller —
                // NEVER summed.
                // Newer API revisions ALSO repeat the cumulative input/cache
                // counters here; fold them if present (LWW, same as message_start).
                let output = value["usage"]["output_tokens"].as_u64();
                let input = anthropic_input_usage(&value["usage"]);
                let usage = match (input, output) {
                    (None, None) => None,
                    (input, output) => Some(SseUsage {
                        output_tokens: output,
                        ..input.unwrap_or_default()
                    }),
                };
                Ok(SseEvent {
                    usage,
                    finish_reason: value["delta"]["stop_reason"].as_str().map(str::to_string),
                    ..SseEvent::IGNORE
                })
            }
            Some("message_stop") => Ok(SseEvent {
                terminal: true,
                ..SseEvent::IGNORE
            }),
            // ping / content_block_start / content_block_stop / unknown
            // events: Anthropic's SSE contract instructs clients to ignore
            // event types they don't recognize.
            _ => Ok(SseEvent::IGNORE),
        }
    }

    fn parse_chat_response(&self, status: u16, body: &[u8]) -> Result<ExecutionOutcome, LlmError> {
        if status == 200 {
            let value: Value = serde_json::from_slice(body)
                .map_err(|_| LlmError::ProviderError("invalid response shape".into()))?;
            // content is `[{"type":"text", "text": "..."}, ...]`. Round-AUDIT-6 W2
            // fix: concatenate ALL text blocks (joined by newline) instead of
            // returning only the first one. Anthropic occasionally splits long
            // outputs across multiple text blocks (e.g. when interleaved with
            // tool_use blocks); the earlier `find_map(...).map(first)` path
            // silently truncated those completions.
            let arr = value["content"]
                .as_array()
                .ok_or_else(|| LlmError::ProviderError("invalid response shape".into()))?;
            let mut parts: Vec<&str> = Vec::new();
            let mut tool_calls: Vec<ToolCall> = Vec::new();
            for item in arr {
                match item["type"].as_str() {
                    Some("text") => {
                        if let Some(s) = item["text"].as_str() {
                            parts.push(s);
                        }
                    }
                    Some("tool_use") => {
                        let name = item["name"].as_str().unwrap_or("").to_string();
                        if !name.is_empty() {
                            let arguments = match item.get("input") {
                                Some(v) if !v.is_null() => v.to_string(),
                                _ => "{}".to_string(),
                            };
                            tool_calls.push(ToolCall {
                                id: item["id"].as_str().unwrap_or("").to_string(),
                                name,
                                arguments,
                            });
                        }
                    }
                    _ => {}
                }
            }
            if parts.is_empty() && tool_calls.is_empty() {
                return Err(LlmError::ProviderError("invalid response shape".into()));
            }
            let text = parts.join("\n");
            let model = value["model"].as_str().unwrap_or("").to_string();
            // Round-AUDIT-5 C1 fix: missing usage fields MUST NOT silently
            // coerce to 0 — would let a malformed proxy or upstream-spec
            // violation bypass run-budget accumulation. Anthropic's API
            // contract always returns usage on 200.
            // Anthropic's `input_tokens` is only the UNCACHED REMAINDER; the
            // cached share lives in two sibling fields. Total input is the sum
            // of all three — reading `input_tokens` alone drops every cached
            // token (and its cost) from the run budget.
            let (input_tokens, cache) = anthropic_input_total(&value["usage"])
                .ok_or_else(|| LlmError::ProviderError("invalid response shape".into()))?;
            let output_tokens = value["usage"]["output_tokens"]
                .as_u64()
                .ok_or_else(|| LlmError::ProviderError("invalid response shape".into()))?;
            let finish_reason = value["stop_reason"]
                .as_str()
                .unwrap_or("end_turn")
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
        Err(map_anthropic_status(status, body))
    }

    fn build_embed_request(
        &self,
        _provider: &ResolvedProvider,
        _text: &str,
    ) -> Result<HttpRequest, LlmError> {
        Err(LlmError::ModelNotAvailable(
            "anthropic embeddings not supported, use openai-compatible provider".into(),
        ))
    }

    fn parse_embed_response(&self, _status: u16, _body: &[u8]) -> Result<Vec<f32>, LlmError> {
        unreachable!("AnthropicAdapter::build_embed_request errors first; parse never invoked")
    }

    fn supports_embedding(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::{ChatMessage, ChatParams, ChatRole};

    fn provider() -> ResolvedProvider {
        ResolvedProvider {
            id: "anthropic".into(),
            endpoint: "https://api.anthropic.com".into(),
            api_key_secret: "anthropic-api-key".into(),
            model: "claude-sonnet-4-5".into(),
            cost_per_mtoken_in: 3.0,
            cost_per_mtoken_out: 15.0,
            cache_cost: Default::default(),
            backend: advance_runtime::config::ProviderBackend::AnthropicMessages,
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

    /// MODULE-009-T71 — Anthropic build_chat_request: x-api-key (NOT Bearer) +
    /// anthropic-version + url path /v1/messages.
    #[test]
    fn t71_build_chat_request_shape() {
        let adapter = AnthropicAdapter;
        let p = provider();
        let messages = vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }];
        let params = ChatParams {
            max_tokens: Some(100),
            ..Default::default()
        };
        let req = adapter.build_chat_request(&p, &messages, &params).unwrap();
        assert_eq!(req.url, "https://api.anthropic.com/v1/messages");
        assert!(req
            .headers
            .iter()
            .any(|(n, v)| n == "x-api-key" && v == "{anthropic-api-key}"));
        assert!(req
            .headers
            .iter()
            .any(|(n, v)| n == "anthropic-version" && v == ANTHROPIC_VERSION));
        // Should NOT contain Authorization Bearer
        assert!(!req
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("authorization")));
    }

    /// Cache billing — Anthropic `usage.input_tokens` is only the UNCACHED
    /// remainder. The outcome's `input_tokens` must be the TOTAL
    /// (remainder + cache_creation + cache_read) and the cached share must be
    /// carried split by kind. Reading `input_tokens` alone (the old code)
    /// reported 100 here and silently dropped 900 tokens from the run budget.
    #[test]
    fn t_anthropic_parse_chat_response_sums_cache_fields_into_input_total() {
        let body = br#"{"content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":100,"cache_creation_input_tokens":300,"cache_read_input_tokens":600,"cache_creation":{"ephemeral_5m_input_tokens":200,"ephemeral_1h_input_tokens":100},"output_tokens":5},"stop_reason":"end_turn","model":"claude"}"#;
        let outcome = AnthropicAdapter.parse_chat_response(200, body).unwrap();
        assert_eq!(
            outcome.input_tokens, 1000,
            "total = remainder + write + read"
        );
        assert_eq!(
            outcome.cache,
            CacheUsage {
                read_tokens: 600,
                write_tokens: 300,
                write_1h_tokens: 100,
            }
        );
        assert_eq!(outcome.output_tokens, 5);
    }

    /// Cache billing — absent cache fields (no caching used) → total is the
    /// remainder alone and the cached share is zero. Pre-cache payloads are
    /// byte-for-byte unaffected.
    #[test]
    fn t_anthropic_parse_chat_response_without_cache_fields_unchanged() {
        let body = br#"{"content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":3,"output_tokens":5},"stop_reason":"end_turn","model":"claude"}"#;
        let outcome = AnthropicAdapter.parse_chat_response(200, body).unwrap();
        assert_eq!(outcome.input_tokens, 3);
        assert!(outcome.cache.is_none());
    }

    /// Round-AUDIT-5 C1 — Anthropic chat 200 without `usage.input_tokens`
    /// must reject (no silent zero-token RunBudget commit).
    #[test]
    fn t_anthropic_parse_chat_response_missing_input_tokens_rejected() {
        let body = br#"{"content":[{"type":"text","text":"hi"}],"usage":{"output_tokens":5},"stop_reason":"end_turn","model":"claude"}"#;
        let result = AnthropicAdapter.parse_chat_response(200, body);
        match result {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid response shape"),
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    /// Round-AUDIT-5 C1 — Anthropic chat 200 without `usage.output_tokens`
    /// must reject.
    #[test]
    fn t_anthropic_parse_chat_response_missing_output_tokens_rejected() {
        let body = br#"{"content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":3},"stop_reason":"end_turn","model":"claude"}"#;
        let result = AnthropicAdapter.parse_chat_response(200, body);
        match result {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid response shape"),
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    /// Round-AUDIT-6 W2 — multiple text blocks must concatenate (joined by
    /// newline), NOT silently truncate to the first block.
    #[test]
    fn t_anthropic_parse_chat_response_multi_text_blocks_concatenated() {
        let body = br#"{"content":[{"type":"text","text":"first"},{"type":"text","text":"second"},{"type":"text","text":"third"}],"usage":{"input_tokens":3,"output_tokens":5},"stop_reason":"end_turn","model":"claude"}"#;
        let outcome = AnthropicAdapter.parse_chat_response(200, body).unwrap();
        assert_eq!(outcome.text, "first\nsecond\nthird");
    }

    /// Round-AUDIT-6 W2 — text + non-text (e.g. tool_use) blocks: only text
    /// blocks contribute to the concatenated output.
    #[test]
    fn t_anthropic_parse_chat_response_skips_non_text_blocks() {
        let body = br#"{"content":[{"type":"text","text":"intro"},{"type":"tool_use","id":"t1","name":"x"},{"type":"text","text":"outro"}],"usage":{"input_tokens":3,"output_tokens":5},"stop_reason":"end_turn","model":"claude"}"#;
        let outcome = AnthropicAdapter.parse_chat_response(200, body).unwrap();
        assert_eq!(outcome.text, "intro\noutro");
    }

    /// MODULE-009-T72 — Anthropic parse_chat_response: extract content[0].text
    /// + usage.{input_tokens,output_tokens} + stop_reason.
    #[test]
    fn t72_parse_chat_response_200() {
        let adapter = AnthropicAdapter;
        let body = br#"{"content":[{"type":"text","text":"hello"}],"usage":{"input_tokens":3,"output_tokens":5},"stop_reason":"end_turn","model":"claude-sonnet-4-5"}"#;
        let outcome = adapter.parse_chat_response(200, body).unwrap();
        assert_eq!(outcome.text, "hello");
        assert_eq!(outcome.input_tokens, 3);
        assert_eq!(outcome.output_tokens, 5);
        assert_eq!(outcome.finish_reason, "end_turn");
    }

    /// MODULE-009-T73 — Anthropic build_embed_request explicit ModelNotAvailable.
    #[test]
    fn t73_anthropic_embed_not_supported() {
        let adapter = AnthropicAdapter;
        let p = provider();
        match adapter.build_embed_request(&p, "hello") {
            Err(LlmError::ModelNotAvailable(msg)) => {
                assert!(msg.contains("anthropic embeddings not supported"));
            }
            other => panic!("expected ModelNotAvailable, got {other:?}"),
        }
    }

    #[test]
    fn t_anthropic_supports_embedding_false() {
        let adapter = AnthropicAdapter;
        assert!(!adapter.supports_embedding());
    }

    /// Round-AUDIT-2 W1 — System messages must be hoisted to the top-level
    /// `system` field; the `messages` array must contain only User/Assistant.
    #[test]
    fn t_anthropic_system_message_hoisted_to_top_level() {
        let adapter = AnthropicAdapter;
        let p = provider();
        let messages = vec![
            ChatMessage {
                role: ChatRole::System,
                content: "You are a helpful assistant.".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::User,
                content: "Hello".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::System,
                content: "Schema validation failed: foo. Please return valid JSON.".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
        ];
        let req = adapter
            .build_chat_request(&p, &messages, &ChatParams::default())
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        // Top-level system contains both system parts joined with double newlines.
        assert_eq!(
            body["system"].as_str().unwrap(),
            "You are a helpful assistant.\n\nSchema validation failed: foo. Please return valid JSON."
        );
        // messages array contains only the User entry — no role:"system" leaked.
        let arr = body["messages"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["role"].as_str().unwrap(), "user");
        assert_eq!(arr[0]["content"].as_str().unwrap(), "Hello");
    }

    #[test]
    fn t_anthropic_no_system_field_when_no_system_messages() {
        let adapter = AnthropicAdapter;
        let p = provider();
        let messages = vec![ChatMessage {
            role: ChatRole::User,
            content: "Hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }];
        let req = adapter
            .build_chat_request(&p, &messages, &ChatParams::default())
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        // When no System messages exist, the top-level `system` key is absent.
        assert!(
            body.get("system").is_none(),
            "expected no `system` key when no system messages present, got {body:?}"
        );
    }

    /// Round-AUDIT-3 W2 — `map_anthropic_status` 400 + `is_context_overflow_message`
    /// keyword family: context-overflow phrases yield `ContextTooLong` (non-
    /// retryable), unrelated 400 messages yield `ProviderError("http 400")`
    /// (also non-retryable per the round-AUDIT-2 whitelist).
    #[test]
    fn t_anthropic_map_status_400_context_overflow_keywords() {
        let cases_overflow = [
            "prompt is too long for context window",
            "context window exceeded",
            "context length 200000 tokens exceeded",
            "context too long",
            "input exceeds the maximum token limit",
            "token limit exceeded",
        ];
        for msg in cases_overflow {
            let body =
                format!(r#"{{"error":{{"type":"invalid_request_error","message":"{msg}"}}}}"#);
            match map_anthropic_status(400, body.as_bytes()) {
                LlmError::ContextTooLong(detail) => assert_eq!(detail, msg),
                other => panic!("expected ContextTooLong for {msg:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn t_anthropic_map_status_400_max_tokens_not_overflow() {
        // `max_tokens` is NOT in the overflow keyword family (round-AUDIT-3 W2 fix)
        // — bad-parameter errors must NOT be misclassified as ContextTooLong.
        let body = br#"{"error":{"type":"invalid_request_error","message":"max_tokens must be a positive integer"}}"#;
        match map_anthropic_status(400, body) {
            LlmError::ProviderError(detail) => assert_eq!(detail, "http 400"),
            other => {
                panic!("expected ProviderError(\"http 400\") for non-overflow 400, got {other:?}")
            }
        }
    }

    /// Round-AUDIT-4 W1 — standalone `exceeds the maximum` (without `context`)
    /// must NOT classify as ContextTooLong. Anthropic returns this phrase
    /// for many bad-parameter 400 errors that aren't context-related.
    #[test]
    fn t_anthropic_map_status_400_exceeds_maximum_without_context_not_overflow() {
        for msg in [
            "max_tokens exceeds the maximum allowed value",
            "stop_sequences count exceeds the maximum of 4",
            "tool count exceeds the maximum of 64",
        ] {
            let body =
                format!(r#"{{"error":{{"type":"invalid_request_error","message":"{msg}"}}}}"#);
            match map_anthropic_status(400, body.as_bytes()) {
                LlmError::ProviderError(detail) => assert_eq!(
                    detail, "http 400",
                    "non-context 'exceeds the maximum' must NOT be ContextTooLong, got: {msg:?}"
                ),
                other => panic!("expected ProviderError for {msg:?}, got {other:?}"),
            }
        }
        // But the explicit `exceeds the maximum context` IS overflow.
        let body = br#"{"error":{"type":"invalid_request_error","message":"prompt exceeds the maximum context window of 200000 tokens"}}"#;
        match map_anthropic_status(400, body) {
            LlmError::ContextTooLong(_) => {}
            other => {
                panic!("expected ContextTooLong for explicit 'maximum context', got {other:?}")
            }
        }
    }

    /// A transient code beside an overflow message vetoes it, as on every 400 path.
    #[test]
    fn t_anthropic_map_status_400_transient_code_vetoes_the_overflow_message() {
        let body = br#"{"error":{"type":"invalid_request_error","code":"server_error","message":"prompt is too long: 213413 tokens > 200000 maximum"}}"#;
        match map_anthropic_status(400, body) {
            LlmError::ProviderError(detail) => assert_eq!(detail, "http 400"),
            other => panic!("expected ProviderError(\"http 400\"), got {other:?}"),
        }
    }

    #[test]
    fn t_anthropic_map_status_400_unrelated_invalid_request() {
        let body = br#"{"error":{"type":"invalid_request_error","message":"messages array cannot be empty"}}"#;
        match map_anthropic_status(400, body) {
            LlmError::ProviderError(detail) => assert_eq!(detail, "http 400"),
            other => panic!("expected ProviderError(\"http 400\"), got {other:?}"),
        }
    }

    #[test]
    fn t_anthropic_map_status_400_malformed_body_falls_through() {
        // Non-JSON body still maps to ProviderError("http 400") (no panic).
        let body = b"not json at all";
        match map_anthropic_status(400, body) {
            LlmError::ProviderError(detail) => assert_eq!(detail, "http 400"),
            other => {
                panic!("expected ProviderError(\"http 400\") for malformed body, got {other:?}")
            }
        }
    }

    #[test]
    fn t_anthropic_map_status_401_403_auth_failed() {
        for status in [401u16, 403u16] {
            match map_anthropic_status(status, b"") {
                LlmError::ProviderError(msg) => assert_eq!(msg, "auth failed"),
                other => panic!("expected ProviderError(auth failed) for {status}, got {other:?}"),
            }
        }
    }

    #[test]
    fn t_anthropic_map_status_404_with_model_keyword() {
        let body = br#"{"error":{"message":"unknown model claude-x"}}"#;
        match map_anthropic_status(404, body) {
            LlmError::ModelNotAvailable(msg) => assert_eq!(msg, "model not found"),
            other => panic!("expected ModelNotAvailable, got {other:?}"),
        }
    }

    #[test]
    fn t_anthropic_map_status_404_without_model_keyword() {
        let body = br#"{"error":{"message":"endpoint missing"}}"#;
        match map_anthropic_status(404, body) {
            LlmError::ProviderError(msg) => assert_eq!(msg, "http 404"),
            other => panic!("expected ProviderError(http 404), got {other:?}"),
        }
    }

    #[test]
    fn t_anthropic_map_status_429_rate_limited() {
        match map_anthropic_status(429, b"") {
            LlmError::RateLimited(msg) => assert_eq!(msg, "rate limited"),
            other => panic!("expected RateLimited, got {other:?}"),
        }
    }

    #[test]
    fn t_anthropic_map_status_5xx_upstream() {
        for status in [500u16, 502, 503, 504, 599] {
            match map_anthropic_status(status, b"") {
                LlmError::ProviderError(msg) => {
                    assert_eq!(msg, format!("upstream {status}"));
                }
                other => panic!("expected ProviderError upstream for {status}, got {other:?}"),
            }
        }
    }

    #[test]
    fn t_anthropic_map_status_4xx_default_branch() {
        match map_anthropic_status(418, b"") {
            LlmError::ProviderError(msg) => assert_eq!(msg, "http 418"),
            other => panic!("expected ProviderError(http 418), got {other:?}"),
        }
    }

    // ── grok-repass Item 3: 5xx-disguised context overflow (L3 rows, anthropic arm) ──

    /// L3-T1 — a 5xx whose body carries an unambiguous overflow signal maps to
    /// `ContextTooLong` with the STATIC reason (CONTRACT-111 Invariant 7: no
    /// upstream bytes ever echoed on this path).
    #[test]
    fn t_grok3_anthropic_5xx_overflow_maps_context_too_long_static() {
        let body = br#"{"error":{"type":"invalid_request_error","message":"prompt is too long: 213413 tokens exceed the context window"}}"#;
        for status in [500u16, 529] {
            match map_anthropic_status(status, body) {
                LlmError::ContextTooLong(msg) => {
                    assert_eq!(msg, "context too long", "reason must be the static string");
                    assert!(!msg.contains("213413"), "no upstream body fragment");
                }
                other => panic!("expected ContextTooLong for {status}, got {other:?}"),
            }
        }
    }

    /// L3-T4/T5/T6 — CONTROL: adversarial transient bodies at the narrowed
    /// keyword edge stay retryable ProviderError (pins that the 5xx phrase
    /// family did NOT over-reach: `token limit` and the bare `context too`
    /// prefix are excluded).
    #[test]
    fn t_grok3_anthropic_5xx_adversarial_transient_bodies_stay_retryable() {
        let bodies: [&[u8]; 3] = [
            br#"{"error":{"message":"organization token limit reached, please retry"}}"#,
            br#"{"error":{"message":"context too busy, retry shortly"}}"#,
            br#"{"error":{"message":"capacity exceeded; context too many concurrent requests"}}"#,
        ];
        for body in bodies {
            match map_anthropic_status(503, body) {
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

    /// L3-T7 — the negative type gate, exhaustive over the SIX-member
    /// substring family, one witness each. Every message DOES trip the 5xx
    /// phrase list, so the row fails if the gate is deleted (the probe would
    /// classify ContextTooLong) — that is its discriminating power.
    #[test]
    fn t_grok3_anthropic_5xx_transient_type_gate_wins_over_phrase_probe() {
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
            match map_anthropic_status(529, body.as_bytes()) {
                LlmError::ProviderError(msg) => {
                    assert_eq!(msg, "upstream 529", "type {err_type} must stay transient");
                    assert!(crate::retry::classify_retryable(&LlmError::ProviderError(
                        msg
                    )));
                }
                other => panic!("type {err_type}: expected ProviderError, got {other:?}"),
            }
        }
    }

    /// Audit round 7 — the conflict rule on the anthropic arm: a
    /// proxy-stamped transient CODE alongside an overflow-complete message
    /// stays retryable (the code-side gate leg; RED against the
    /// type-and-message-only arm), while a code-free overflow message is
    /// unaffected (covered by the L3-T1 row above).
    #[test]
    fn t_grok3_anthropic_5xx_transient_code_gates_over_phrase_probe() {
        let body = br#"{"error":{"code":"server_error","message":"context window exceeded"}}"#;
        match map_anthropic_status(500, body) {
            LlmError::ProviderError(msg) => {
                assert_eq!(msg, "upstream 500");
                assert!(crate::retry::classify_retryable(&LlmError::ProviderError(
                    msg
                )));
            }
            other => panic!("expected retryable ProviderError (code-side gate), got {other:?}"),
        }
    }

    /// L3-T7b — the STATED RESIDUAL, pinned as a tested boundary: a type
    /// OUTSIDE the transient family + an overflow-complete message classifies
    /// permanent even though the 5xx could in principle be transient.
    #[test]
    fn t_grok3_anthropic_5xx_residual_unknown_type_with_overflow_message() {
        let body = br#"{"error":{"type":"quota_exhausted_error","message":"conversation exceeds the context window for this model"}}"#;
        match map_anthropic_status(500, body) {
            LlmError::ContextTooLong(msg) => assert_eq!(msg, "context too long"),
            other => panic!("expected ContextTooLong (pinned residual), got {other:?}"),
        }
    }

    /// L3-T8 — CONTROL: 5xx with a JSON body that carries no overflow signal
    /// stays retryable (the empty-body case is t_anthropic_map_status_5xx_upstream).
    #[test]
    fn t_grok3_anthropic_5xx_plain_error_body_unchanged() {
        let body = br#"{"error":{"message":"something broke"}}"#;
        match map_anthropic_status(502, body) {
            LlmError::ProviderError(msg) => assert_eq!(msg, "upstream 502"),
            other => panic!("expected ProviderError, got {other:?}"),
        }
    }

    /// L3-T9 — the retry-storm closure, composed through the classifier: a
    /// 5xx-disguised overflow must be non-retryable end to end.
    #[test]
    fn t_grok3_5xx_overflow_is_not_retryable_end_to_end() {
        let body = br#"{"error":{"type":"invalid_request_error","message":"prompt is too long for the context window"}}"#;
        let mapped = map_anthropic_status(529, body);
        assert!(
            !crate::retry::classify_retryable(&mapped),
            "5xx-disguised overflow must not be retried; mapped to {mapped:?}"
        );
    }
}

/// Anthropic Messages usage → (TOTAL input, cached share).
///
/// `input_tokens` is the uncached REMAINDER; `cache_creation_input_tokens`
/// and `cache_read_input_tokens` are parallel counters (absent → 0). The
/// total is the sum of all three. Returns `None` only when `input_tokens`
/// itself is absent (fail-closed, never coerce the remainder to 0).
fn anthropic_input_total(usage: &Value) -> Option<(u64, CacheUsage)> {
    let remainder = usage["input_tokens"].as_u64()?;
    let write = usage["cache_creation_input_tokens"].as_u64().unwrap_or(0);
    let read = usage["cache_read_input_tokens"].as_u64().unwrap_or(0);
    // TTL breakdown of the writes is reported directly by the API; the
    // 1-hour share is priced at 2× (vs 1.25× for 5-minute writes).
    let write_1h = usage["cache_creation"]["ephemeral_1h_input_tokens"]
        .as_u64()
        .unwrap_or(0);
    let total = remainder.saturating_add(write).saturating_add(read);
    Some((
        total,
        CacheUsage {
            read_tokens: read,
            write_tokens: write,
            write_1h_tokens: write_1h,
        }
        .clamped_to(total),
    ))
}

/// Stream-frame form of [`anthropic_input_total`]: `None` when the frame
/// carries no input counter at all.
fn anthropic_input_usage(usage: &Value) -> Option<SseUsage> {
    let (total, cache) = anthropic_input_total(usage)?;
    Some(SseUsage {
        input_tokens: Some(total),
        output_tokens: None,
        cache_read_tokens: Some(cache.read_tokens),
        cache_write_tokens: Some(cache.write_tokens),
        cache_write_1h_tokens: Some(cache.write_1h_tokens),
    })
}

fn map_anthropic_status(status: u16, body: &[u8]) -> LlmError {
    let body_str = std::str::from_utf8(body).unwrap_or("");
    match status {
        400 => {
            // Round-AUDIT-2 W2 fix: tighten context-too-long detection.
            // Anthropic 400 invalid_request_error message must contain a
            // context-window keyword (case-insensitive prefix family) —
            // not a loose substring match against the entire body, which
            // would misfire on unrelated 400 bodies that happen to mention
            // "context" anywhere (e.g. JSON field names).
            if let Ok(v) = serde_json::from_str::<Value>(body_str) {
                let err_type = v["error"]["type"].as_str().unwrap_or("");
                let err_code = v["error"]["code"].as_str().unwrap_or("");
                let err_msg = v["error"]["message"].as_str().unwrap_or("");
                // Under the transient veto, as every 400 path is (MODULE-009). The
                // Anthropic envelope has no code; a proxy's transient code vetoes the message.
                if err_type == "invalid_request_error"
                    && !crate::providers::is_transient_error_type_5xx(err_code)
                    && is_context_overflow_message(err_msg)
                {
                    return LlmError::ContextTooLong(err_msg.to_string());
                }
            }
            LlmError::ProviderError("http 400".into())
        }
        401 | 403 => LlmError::ProviderError("auth failed".into()),
        404 => {
            if body_str.to_ascii_lowercase().contains("model") {
                LlmError::ModelNotAvailable("model not found".into())
            } else {
                LlmError::ProviderError("http 404".into())
            }
        }
        429 => LlmError::RateLimited("rate limited".into()),
        500..=599 => {
            // grok-repass Item 3: some providers/proxies disguise context
            // overflow as a 5xx, which the retry classifier treats as
            // transport-transient ("upstream 5" prefix) — a deterministic
            // same-payload retry storm. Probe the body with the NARROWED 5xx
            // family (see providers/mod.rs): a transient error.type wins over
            // any message text; the reason is STATIC (CONTRACT-111 Inv. 7 —
            // never echo a 5xx body).
            if let Ok(v) = serde_json::from_str::<Value>(body_str) {
                let err_type = v["error"]["type"].as_str().unwrap_or("");
                let err_code = v["error"]["code"].as_str().unwrap_or("");
                let err_msg = v["error"]["message"].as_str().unwrap_or("");
                // Audit round 7: the negative gate reads BOTH structured
                // fields here too, so the conflict rule (providers/mod.rs)
                // holds uniformly across all three 5xx arms. The Anthropic
                // envelope itself carries no code field (err_code is ""
                // on every vendor-shaped body — a no-op), but a proxy that
                // stamps a transient code alongside an overflow-complete
                // message must stay retryable, not fail permanent. The
                // POSITIVE side remains message-only by design: Anthropic
                // signals overflow via invalid_request_error + message,
                // never an overflow type/code literal.
                if !crate::providers::is_transient_error_type_5xx(err_type)
                    && !crate::providers::is_transient_error_type_5xx(err_code)
                    && crate::providers::is_context_overflow_message_5xx(err_msg)
                {
                    return LlmError::ContextTooLong("context too long".into());
                }
            }
            LlmError::ProviderError(format!("upstream {status}"))
        }
        other => LlmError::ProviderError(format!("http {other}")),
    }
}

/// Heuristic for "model returned a context-overflow signal" applied to the
/// Anthropic invalid_request_error.message string (not the whole body). The
/// canonical phrases Anthropic returns for context overflow mention a
/// "context" / "prompt is too long" / "token limit" keyword family. We
/// accept a small keyword family rather than a single magic string so the
/// heuristic tolerates wording drift without misfiring on unrelated 400
/// errors.
///
/// Round-AUDIT-3 W2 fix: `max_tokens` REMOVED from the keyword family —
/// Anthropic also returns `max_tokens` in invalid_request_error messages
/// for ordinary parameter-validation failures (e.g. "max_tokens must be
/// positive"), which would misclassify a bad-parameter caller error as
/// context overflow and route it to the wrong remediation path.
///
/// Round-AUDIT-4 W1 fix: standalone `exceeds the maximum` REMOVED — that
/// phrase appears in many non-context Anthropic 400 errors (e.g.
/// "max_tokens exceeds the maximum allowed", "stop_sequences exceeds the
/// maximum count"), so it would misfire the same way `max_tokens` did.
/// Only the explicit "exceeds the maximum context" sub-phrase is accepted.
fn is_context_overflow_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("context window")
        || lower.contains("context length")
        || lower.contains("context too")
        || lower.contains("prompt is too long")
        || lower.contains("token limit")
        || lower.contains("exceeds the maximum context")
}

#[cfg(test)]
mod stream_tests {
    use super::*;
    use crate::cost::CacheUsage;
    use crate::providers::sse::{SseFrame, SseUsageFold};
    use advance_runtime::config::ProviderBackend;

    /// Cache billing (stream) — `message_start` carries the cache fields; the
    /// folded input must be the TOTAL and the cached share must survive the
    /// later output-only `message_delta` frames (LWW never clears them).
    #[test]
    fn t_anthropic_stream_message_start_folds_cache_fields() {
        let adapter = AnthropicAdapter;
        let mut fold = SseUsageFold::default();
        let frames = vec![
            ev_frame(
                "message_start",
                r#"{"type":"message_start","message":{"usage":{"input_tokens":100,"cache_creation_input_tokens":300,"cache_read_input_tokens":600,"cache_creation":{"ephemeral_5m_input_tokens":250,"ephemeral_1h_input_tokens":50},"output_tokens":1}}}"#,
            ),
            ev_frame(
                "message_delta",
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}"#,
            ),
        ];
        for f in &frames {
            fold.apply(&adapter.parse_sse_frame(f).unwrap());
        }
        assert_eq!(fold.input_tokens, Some(1000));
        assert_eq!(fold.output_tokens, Some(12));
        assert_eq!(
            fold.cache(),
            CacheUsage {
                read_tokens: 600,
                write_tokens: 300,
                write_1h_tokens: 50,
            }
        );
    }

    /// Cache billing (stream) — newer API revisions repeat the cumulative
    /// input + cache counters on `message_delta`; those fold too.
    #[test]
    fn t_anthropic_stream_message_delta_with_input_counters_folds() {
        let adapter = AnthropicAdapter;
        let mut fold = SseUsageFold::default();
        let ev = adapter
            .parse_sse_frame(&ev_frame(
                "message_delta",
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":10,"cache_read_input_tokens":40,"cache_creation_input_tokens":0,"output_tokens":7}}"#,
            ))
            .unwrap();
        fold.apply(&ev);
        assert_eq!((fold.input_tokens, fold.output_tokens), (Some(50), Some(7)));
        assert_eq!(fold.cache_read_tokens, Some(40));
        assert_eq!(fold.cache_write_tokens, Some(0));
    }

    fn provider() -> ResolvedProvider {
        ResolvedProvider {
            id: "anthropic".into(),
            endpoint: "https://api.anthropic.com".into(),
            api_key_secret: "anthropic-api-key".into(),
            model: "claude-sonnet-4-5".into(),
            cost_per_mtoken_in: 3.0,
            cost_per_mtoken_out: 15.0,
            cache_cost: Default::default(),
            backend: ProviderBackend::AnthropicMessages,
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

    fn ev_frame(event: &str, data: &str) -> SseFrame {
        SseFrame {
            event: Some(event.into()),
            data: data.into(),
        }
    }

    /// MODULE-009-T116 (request leg) — stream request adds stream:true +
    /// SSE Accept; x-api-key default credential position preserved.
    #[test]
    fn t116_build_stream_request_shape() {
        let req = AnthropicAdapter
            .build_stream_request(
                &provider(),
                &[ChatMessage {
                    role: ChatRole::User,
                    content: "hi".into(),
                    tool_call_id: None,
                    tool_calls: Vec::new(),
                }],
                &ChatParams::default(),
            )
            .unwrap();
        assert_eq!(req.url, "https://api.anthropic.com/v1/messages");
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["stream"], Value::Bool(true));
        assert!(req
            .headers
            .iter()
            .any(|(n, v)| n == "x-api-key" && v == "{anthropic-api-key}"));
        assert!(req
            .headers
            .iter()
            .any(|(n, v)| n == "Accept" && v == "text/event-stream"));
    }

    /// MODULE-009-T117 — message_start input_tokens + content_block_delta
    /// text + message_delta CUMULATIVE output_tokens (last-write-wins,
    /// NEVER summed: 10 then 12 folds to 12, not 22) + message_stop
    /// terminal; ping and content_block_start/stop are Ignore.
    #[test]
    fn t117_anthropic_stream_cumulative_usage_and_concat() {
        let adapter = AnthropicAdapter;
        let mut acc = String::new();
        let mut fold = SseUsageFold::default();
        let script: Vec<SseFrame> = vec![
            ev_frame(
                "message_start",
                r#"{"type":"message_start","message":{"usage":{"input_tokens":7,"output_tokens":1}}}"#,
            ),
            ev_frame("ping", r#"{"type":"ping"}"#),
            ev_frame(
                "content_block_start",
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
            ),
            ev_frame(
                "content_block_delta",
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hel"}}"#,
            ),
            ev_frame(
                "content_block_delta",
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"lo"}}"#,
            ),
            ev_frame(
                "message_delta",
                r#"{"type":"message_delta","delta":{},"usage":{"output_tokens":10}}"#,
            ),
            ev_frame(
                "message_delta",
                r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}"#,
            ),
        ];
        let mut finish = None;
        for f in &script {
            let ev = adapter.parse_sse_frame(f).unwrap();
            if let Some(d) = &ev.delta {
                assert!(!d.is_empty(), "delta must never be Some(empty)");
                acc.push_str(d);
            }
            if let Some(fr) = &ev.finish_reason {
                finish = Some(fr.clone());
            }
            fold.apply(&ev);
            assert!(!ev.terminal);
        }
        let stop = adapter
            .parse_sse_frame(&ev_frame("message_stop", r#"{"type":"message_stop"}"#))
            .unwrap();
        assert!(stop.terminal);
        assert_eq!(acc, "hello");
        assert_eq!(finish.as_deref(), Some("end_turn"));
        assert_eq!(
            (fold.input_tokens, fold.output_tokens),
            (Some(7), Some(12)),
            "cumulative output_tokens must fold last-write-wins (12), never sum (22)"
        );
        // ping normalizes to Ignore
        let ping = adapter
            .parse_sse_frame(&ev_frame("ping", r#"{"type":"ping"}"#))
            .unwrap();
        assert!(ping.is_ignore());
    }

    /// MODULE-009-T118 — `event: error` and the `{"type":"error"}` data
    /// shape fold to enum-coded STATIC reasons; non-JSON data fails CLOSED.
    #[test]
    fn t118_anthropic_in_band_error_static() {
        let adapter = AnthropicAdapter;
        match adapter.parse_sse_frame(&ev_frame(
            "error",
            r#"{"type":"error","error":{"type":"overloaded_error","message":"LEAK upstream text"}}"#,
        )) {
            Err(LlmError::ProviderError(msg)) => {
                assert_eq!(msg, "in-band error frame");
                assert!(!msg.contains("LEAK"));
            }
            other => panic!("expected static in-band error, got {other:?}"),
        }
        // data-shape error without the event name
        match adapter.parse_sse_frame(&SseFrame {
            event: None,
            data: r#"{"type":"error","error":{"message":"LEAK"}}"#.into(),
        }) {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "in-band error frame"),
            other => panic!("expected static in-band error, got {other:?}"),
        }
        match adapter.parse_sse_frame(&ev_frame("message_delta", "not json")) {
            Err(LlmError::ProviderError(msg)) => assert_eq!(msg, "invalid stream frame"),
            other => panic!("expected static invalid-frame error, got {other:?}"),
        }
    }

    #[test]
    fn cache_breakpoints_translate_to_ephemeral_system_blocks() {
        use advance_shared_types::context::{TIER1B_TIER2_BREAKPOINT, TIER2_TIER3_BREAKPOINT};
        let adapter = AnthropicAdapter;
        let p = provider();
        let params = ChatParams {
            max_tokens: Some(128),
            ..Default::default()
        };

        // 1. No breakpoint markers -> plain string `system` field preserved.
        let plain = vec![
            ChatMessage {
                role: ChatRole::System,
                content: "You are helpful.".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::User,
                content: "hi".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
        ];
        let req = adapter.build_chat_request(&p, &plain, &params).unwrap();
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(body["system"], json!("You are helpful."));

        // 2. Tier 1a/1b -> 1b-2 breakpoint -> Tier 2 -> 2-3 breakpoint -> Tier 3 system note.
        let tiered = vec![
            ChatMessage {
                role: ChatRole::System,
                content: "# Agent Identity\n\nRoot".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::System,
                content: "# Runtime State\n\n- mode: serve".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::System,
                content: TIER1B_TIER2_BREAKPOINT.into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::System,
                content: "# Available Tools\n\n- fs_read".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::System,
                content: TIER2_TIER3_BREAKPOINT.into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::System,
                content: "[runtime warning] check loop".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::User,
                content: "go".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
        ];
        let req = adapter.build_chat_request(&p, &tiered, &params).unwrap();
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(
            body["system"],
            json!([
                {
                    "type": "text",
                    "text": "# Agent Identity\n\nRoot\n\n# Runtime State\n\n- mode: serve",
                    "cache_control": { "type": "ephemeral" }
                },
                {
                    "type": "text",
                    "text": "# Available Tools\n\n- fs_read",
                    "cache_control": { "type": "ephemeral" }
                },
                {
                    "type": "text",
                    "text": "[runtime warning] check loop"
                }
            ])
        );

        // 3. Empty Tier 1a/1b before first breakpoint emits no empty leading block.
        let empty_tier1 = vec![
            ChatMessage {
                role: ChatRole::System,
                content: TIER1B_TIER2_BREAKPOINT.into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::System,
                content: "# Available Delegates\n\nNone".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::System,
                content: TIER2_TIER3_BREAKPOINT.into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
            ChatMessage {
                role: ChatRole::User,
                content: "go".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            },
        ];
        let req = adapter
            .build_chat_request(&p, &empty_tier1, &params)
            .unwrap();
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(
            body["system"],
            json!([
                {
                    "type": "text",
                    "text": "# Available Delegates\n\nNone",
                    "cache_control": { "type": "ephemeral" }
                }
            ])
        );
    }

    #[test]
    fn anthropic_serializes_native_tools_and_parses_buffered_and_streamed_tool_use() {
        use crate::gateway::ToolDefinition;
        use crate::providers::sse::ToolCallFold;

        let adapter = AnthropicAdapter;
        let p = provider();
        let params = ChatParams {
            max_tokens: Some(256),
            tools: Some(vec![ToolDefinition {
                name: "fs__read".into(),
                description: "Read file".into(),
                parameters: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
            }]),
            ..Default::default()
        };
        let messages = vec![ChatMessage {
            role: ChatRole::User,
            content: "read a.rs".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }];
        let req = adapter.build_chat_request(&p, &messages, &params).unwrap();
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(
            body["tools"],
            json!([{
                "name": "fs__read",
                "description": "Read file",
                "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}
            }])
        );

        // Buffered tool-only reply (`parts` empty, `tool_calls` non-empty).
        let resp = br#"{"content":[{"type":"tool_use","id":"toolu_01","name":"fs__read","input":{"path":"a.rs"}}],"usage":{"input_tokens":20,"output_tokens":12},"stop_reason":"tool_use","model":"claude-sonnet-4-5"}"#;
        let outcome = adapter.parse_chat_response(200, resp).unwrap();
        assert_eq!(outcome.text, "");
        assert_eq!(outcome.finish_reason, "tool_use");
        assert_eq!(outcome.tool_calls.len(), 1);
        assert_eq!(outcome.tool_calls[0].id, "toolu_01");
        assert_eq!(outcome.tool_calls[0].name, "fs__read");
        assert_eq!(outcome.tool_calls[0].arguments, r#"{"path":"a.rs"}"#);

        // Streamed `content_block_start` + `input_json_delta`.
        let mut fold = ToolCallFold::default();
        for (ev_name, data) in [
            (
                "content_block_start",
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_02","name":"fs__read","input":{}}}"#,
            ),
            (
                "content_block_delta",
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"path\":"}}"#,
            ),
            (
                "content_block_delta",
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"\"b.rs\"}"}}"#,
            ),
        ] {
            let ev = adapter.parse_sse_frame(&ev_frame(ev_name, data)).unwrap();
            fold.apply(&ev);
        }
        let calls = fold.finish();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id, "toolu_02");
        assert_eq!(calls[0].name, "fs__read");
        assert_eq!(calls[0].arguments, r#"{"path":"b.rs"}"#);
    }
}

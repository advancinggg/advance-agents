#![cfg(test)]

use std::collections::HashMap;
use std::sync::Arc;

use advance_runtime::config::{InferenceBackendClass, LlmProviderConfig, ProviderBackend};
use advance_shared_types::inference::InferenceBackendRegistry;
use cap_http::DefaultLocalInferenceTransport;

use crate::backend_local::{spawn_inprocess_fixture, SidecarClient, StaticHandoffSupervisor};
use crate::gateway::{
    ChatMessage, ChatParams, ChatRole, EmbeddingIncapable, EmbeddingUnavailable, LlmGateway,
};
use crate::test_support::{
    fixture_runtime_config, no_op_repetition_guard, MockEventBusEmit, MockHttpSecurityChain,
    MockRunBudget, MockRuntimeConfigProvider,
};

fn local_cfg() -> LlmProviderConfig {
    let mut aliases = HashMap::new();
    aliases.insert("llama".into(), "llama".into());
    LlmProviderConfig {
        id: "local".into(),
        endpoint: String::new(),
        api_key_secret: "dummy".into(),
        model_aliases: aliases,
        cost_per_mtoken_in: 0.001,
        cost_per_mtoken_out: 0.001,
        cost_per_mtoken_cache_read: None,
        cost_per_mtoken_cache_write: None,
        cost_per_mtoken_cache_write_1h: None,
        rate_limit: None,
        retry_default: None,
        backend: Some(ProviderBackend::OpenAiChat),
        auth_scheme: None,
        backend_class: InferenceBackendClass::Local,
        embedding_model: Some("nomic-embed".into()),
        sidecar: None,
        profile_id: None,
        device_id: None,
        agent_cli: None,
        auth_source: advance_runtime::config::ProviderAuthSource::ApiKey,
        generate_timeout_secs: None,
        reasoning_effort: None,
        system_messages: None,
        model_context_windows: Default::default(),
        private_inference: None,
        embedding_only: false,
    }
}

#[tokio::test]
async fn t128_local_chat_skips_chain() {
    let (handoff, _jh) = spawn_inprocess_fixture(false).await.unwrap();
    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor { handoff }),
        provider_id: "local".into(),
        embedding_model: Some("nomic-embed".into()),
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));

    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let cfg_provider = Arc::new(MockRuntimeConfigProvider::new(cfg));
    let chain = Arc::new(MockHttpSecurityChain::default());
    let budget = Arc::new(MockRunBudget::default());
    let bus = Arc::new(MockEventBusEmit::default());
    let gw = LlmGateway::new(
        cfg_provider,
        chain.clone(),
        budget.clone(),
        bus,
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry);

    let resp = gw
        .chat_for_run(
            vec![ChatMessage {
                role: ChatRole::User,
                content: "hi".into(),
                tool_call_id: None,
                tool_calls: Vec::new(),
            }],
            ChatParams {
                model: Some("llama".into()),
                ..Default::default()
            },
            "run-local-1".into(),
        )
        .await
        .expect("local chat");
    assert_eq!(resp.text, "pong");
    assert!(chain.call_log.lock().unwrap().is_empty());
    let commits = budget.commits.lock().unwrap();
    assert!(
        !commits.is_empty(),
        "local generate must commit run budget, got {commits:?}"
    );
    let (tokens, cost) = (commits[0].1, commits[0].2);
    assert_eq!(tokens, 2, "fixture usage 1+1");
    assert!(
        (cost - 2.0e-9).abs() < 1e-15,
        "cost must be rates × tokens, got {cost}"
    );
}

#[tokio::test]
async fn generate_via_local_tee_live_one_begin() {
    use crate::gateway::LlmRequestContext;
    use advance_shared_types::traits::{LlmDeltaEvent, LlmDeltaFrame, LlmDeltaSink};

    #[derive(Default)]
    struct Rec {
        frames: std::sync::Mutex<Vec<LlmDeltaFrame>>,
    }
    impl LlmDeltaSink for Rec {
        fn publish(&self, event: LlmDeltaEvent) {
            self.frames.lock().unwrap().push(event.frame);
        }
    }

    let (handoff, _jh) = spawn_inprocess_fixture(false).await.unwrap();
    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor { handoff }),
        provider_id: "local".into(),
        embedding_model: Some("nomic-embed".into()),
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let rec = Arc::new(Rec::default());
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        Arc::new(MockHttpSecurityChain::default()),
        Arc::new(MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry)
    .with_delta_sink(rec.clone() as Arc<dyn LlmDeltaSink>);
    let ctx = LlmRequestContext {
        agent_id: "test-agent".into(),
        messages: vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }],
        params: ChatParams {
            model: Some("llama".into()),
            ..Default::default()
        },
        tee_live: true,
        user_constraints: Vec::new(),
        hard_task_class: false,
        placement: None,
        ..Default::default()
    };
    let resp = gw.generate(ctx).await.expect("local generate");
    let frames = rec.frames.lock().unwrap().clone();
    let begins = frames
        .iter()
        .filter(|f| matches!(f, LlmDeltaFrame::Begin { .. }))
        .count();
    assert_eq!(begins, 1, "exactly one Begin, got {frames:?}");
    let concat: String = frames
        .iter()
        .filter_map(|f| match f {
            LlmDeltaFrame::Delta { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(concat, resp.text);
    assert!(matches!(
        frames.last(),
        Some(LlmDeltaFrame::Terminal { .. })
    ));
}

#[tokio::test]
async fn generate_via_local_budget_deny_before_open_is_silent() {
    use crate::gateway::LlmRequestContext;
    use crate::LlmError;
    use advance_shared_types::traits::{LlmDeltaEvent, LlmDeltaFrame, LlmDeltaSink};

    #[derive(Default)]
    struct Rec {
        frames: std::sync::Mutex<Vec<LlmDeltaFrame>>,
    }
    impl LlmDeltaSink for Rec {
        fn publish(&self, event: LlmDeltaEvent) {
            self.frames.lock().unwrap().push(event.frame);
        }
    }

    let (handoff, _jh) = spawn_inprocess_fixture(false).await.unwrap();
    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor { handoff }),
        provider_id: "local".into(),
        embedding_model: Some("nomic-embed".into()),
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let rec = Arc::new(Rec::default());
    let budget = Arc::new(MockRunBudget::default());
    budget.deny("rid-local", "over limit");
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        Arc::new(MockHttpSecurityChain::default()),
        budget,
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry)
    .with_delta_sink(rec.clone() as Arc<dyn LlmDeltaSink>);
    let ctx = LlmRequestContext {
        agent_id: "test-agent".into(),
        run_id: Some("rid-local".into()),
        messages: vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }],
        params: ChatParams {
            model: Some("llama".into()),
            ..Default::default()
        },
        tee_live: true,
        user_constraints: Vec::new(),
        hard_task_class: false,
        placement: None,
        ..Default::default()
    };
    let err = gw.generate(ctx).await;
    assert!(matches!(err, Err(LlmError::BudgetExceeded(_))));
    assert!(
        rec.frames.lock().unwrap().is_empty(),
        "local budget deny before open must not Begin"
    );
}

#[tokio::test]
async fn t131_local_embed_uses_configured_model() {
    let (handoff, _jh) = spawn_inprocess_fixture(false).await.unwrap();
    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor { handoff }),
        provider_id: "local".into(),
        embedding_model: Some("nomic-embed".into()),
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        chain.clone(),
        Arc::new(MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry);
    let embedded = gw
        .embed_for_agent("test-agent", "hello")
        .await
        .expect("embed")
        .expect("the local entry is the agent's chat provider and names a model");
    assert_eq!(embedded.model, "nomic-embed");
    assert_eq!(embedded.provider_id, "local");
    assert_eq!(embedded.vector.len(), 2);
    assert!(
        chain.call_log.lock().unwrap().is_empty(),
        "a local embedding never uses the cloud HTTP chain"
    );
}

/// An agent that chats with a local entry naming no `embedding-model` has no embedding at
/// all. Its text is NOT handed to the cloud entries configured after it: what is typed to a
/// local model never leaves the device for an embedding.
#[tokio::test]
async fn t131_local_without_embedding_model_never_falls_back_to_a_cloud_entry() {
    let mut local = local_cfg();
    local.embedding_model = None;
    let mut cfg = fixture_runtime_config();
    let mut providers = vec![local];
    providers.append(&mut cfg.llm_providers); // [local, openai, anthropic]
    cfg.llm_providers = providers;
    let chain = Arc::new(MockHttpSecurityChain::default());
    let bus = Arc::new(MockEventBusEmit::default());
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        chain.clone(),
        Arc::new(MockRunBudget::default()),
        bus.clone(),
        no_op_repetition_guard(),
        "test-agent".into(),
    );
    // Three entries are admitted and none has served the agent: nothing to follow yet.
    assert_eq!(
        gw.embedding_route_for("test-agent"),
        Err(EmbeddingUnavailable::ChatProviderUnknown)
    );
    assert_eq!(
        gw.embed_for_agent("test-agent", "private text").await,
        Ok(None)
    );
    // The agent chats with the local entry.
    gw.test_agent_chats_on("test-agent", "local");
    assert_eq!(
        gw.embedding_route_for("test-agent"),
        Err(EmbeddingUnavailable::ProviderCannotEmbed {
            provider_id: "local".into(),
            reason: EmbeddingIncapable::NoEmbeddingModel,
        })
    );
    assert_eq!(
        gw.embed_for_agent("test-agent", "private text").await,
        Ok(None)
    );
    assert!(
        chain.call_log.lock().unwrap().is_empty(),
        "the OpenAI entry the agent does not chat with must receive nothing"
    );
    assert!(
        bus.snapshot().is_empty(),
        "no llm.* event without a request"
    );
}

#[tokio::test]
async fn t128_local_live_stream_skips_chain() {
    use std::time::Duration;

    use advance_shared_types::traits::HttpStreamingChain;
    use cap_http::DefaultLeakDetector;

    use crate::gateway::LlmRequestContext;
    use crate::stream::{PollOutcome, StreamRegistry};

    let (handoff, _jh) = spawn_inprocess_fixture(false).await.unwrap();
    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor { handoff }),
        provider_id: "local".into(),
        embedding_model: Some("nomic-embed".into()),
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        chain.clone(),
        Arc::new(MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry)
    .with_live_streaming(
        chain.clone() as Arc<dyn HttpStreamingChain>,
        Arc::new(DefaultLeakDetector::default()),
    );
    let streams = Arc::new(StreamRegistry::new());
    let ctx = LlmRequestContext {
        agent_id: "test-agent".into(),
        messages: vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }],
        params: ChatParams {
            model: Some("llama".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let h = gw
        .stream_begin_live(ctx, &streams)
        .await
        .expect("local live begin");
    let mut text = String::new();
    let done = loop {
        match tokio::time::timeout(Duration::from_secs(5), streams.poll_live(h, "test-agent"))
            .await
            .expect("poll")
        {
            PollOutcome::Delta(d) => text.push_str(&d),
            PollOutcome::Done(ready) => break ready,
            PollOutcome::Failed(e) => panic!("live local failed: {e}"),
            PollOutcome::Unknown => panic!("unknown handle"),
        }
    };
    assert_eq!(done.response.text, "pong");
    assert!(text.contains("pong") || done.response.text == "pong");
    assert!(chain.call_log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn t128_local_buffered_stream_skips_chain() {
    let (handoff, _jh) = spawn_inprocess_fixture(false).await.unwrap();
    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor { handoff }),
        provider_id: "local".into(),
        embedding_model: Some("nomic-embed".into()),
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        chain.clone(),
        Arc::new(MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry);
    let ctx = crate::gateway::LlmRequestContext {
        agent_id: "test-agent".into(),
        messages: vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }],
        params: ChatParams {
            model: Some("llama".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let ready = gw.stream_begin(ctx).await.expect("buffered local");
    assert_eq!(ready.response.text, "pong");
    assert!(chain.call_log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn t132_local_live_stream_blocks_secret() {
    use std::time::Duration;

    use advance_shared_types::traits::HttpStreamingChain;
    use cap_http::DefaultLeakDetector;

    use crate::gateway::LlmRequestContext;
    use crate::stream::{PollOutcome, StreamRegistry};

    let (handoff, _jh) = spawn_inprocess_fixture(true).await.unwrap();
    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor { handoff }),
        provider_id: "local".into(),
        embedding_model: Some("nomic-embed".into()),
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        chain.clone(),
        Arc::new(MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry)
    .with_live_streaming(
        chain.clone() as Arc<dyn HttpStreamingChain>,
        Arc::new(DefaultLeakDetector::default()),
    );
    let streams = Arc::new(StreamRegistry::new());
    let ctx = LlmRequestContext {
        agent_id: "test-agent".into(),
        messages: vec![ChatMessage {
            role: ChatRole::User,
            content: "hi".into(),
            tool_call_id: None,
            tool_calls: Vec::new(),
        }],
        params: ChatParams {
            model: Some("llama".into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let h = gw.stream_begin_live(ctx, &streams).await.expect("begin");
    let mut visible = String::new();
    let terminal = loop {
        match tokio::time::timeout(Duration::from_secs(5), streams.poll_live(h, "test-agent"))
            .await
            .expect("poll")
        {
            PollOutcome::Delta(d) => visible.push_str(&d),
            PollOutcome::Done(ready) => break Ok(ready.response.text),
            PollOutcome::Failed(e) => break Err(e),
            PollOutcome::Unknown => panic!("unknown handle"),
        }
    };
    match terminal {
        Err(e) => {
            let msg = format!("{e}");
            assert!(
                !msg.contains("sk-ant-api"),
                "error must not echo secret: {msg}"
            );
            assert!(
                msg.to_ascii_lowercase().contains("block")
                    || msg.contains("leak")
                    || msg.contains("detector")
                    || msg.contains("ProviderError"),
                "expected detector fail-closed, got {msg}"
            );
        }
        Ok(text) => panic!(
            "expected Failed from DecodedPipeline, got Done text={text:?} visible={visible:?}"
        ),
    }
    assert!(chain.call_log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn t132_ssrf_blocked_not_retryable() {
    use crate::retry::classify_retryable;
    use crate::LlmError;
    assert!(!classify_retryable(&LlmError::ProviderError(
        "ssrf blocked".into()
    )));
}

#[tokio::test]
async fn local_sidecar_streams_native_openai_tool_calls_and_roundtrips_tool_results() {
    use advance_shared_types::inference::SidecarHandoff;
    use advance_shared_types::traits::HttpStreamingChain;
    use cap_http::DefaultLeakDetector;
    use serde_json::{json, Value};
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::gateway::{LlmRequestContext, ToolCall, ToolDefinition};
    use crate::stream::{PollOutcome, StreamRegistry};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_bodies);

    let _server = tokio::spawn(async move {
        for round in 0..2usize {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut raw = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            loop {
                let n = sock.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr.lines() {
                            if let Some(v) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
                if let Some(he) = header_end {
                    if raw.len() >= he + content_len {
                        let parsed: Value =
                            serde_json::from_slice(&raw[he..he + content_len]).unwrap();
                        seen_clone.lock().unwrap().push(parsed);
                        break;
                    }
                }
            }
            let sse = if round == 0 {
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_first\",\"type\":\"function\",\"function\":{\"name\":\"read\",\"arguments\":\"\"}}]}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"{\\\"path\\\":\\\".agent/AGENTS.md\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                    "data: {\"usage\":{\"prompt_tokens\":15,\"completion_tokens\":9}}\n\n",
                    "data: [DONE]\n\n"
                )
            } else {
                concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"Identity verified.\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: {\"usage\":{\"prompt_tokens\":28,\"completion_tokens\":4}}\n\n",
                    "data: [DONE]\n\n"
                )
            };
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                sse.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(sse.as_bytes()).await;
        }
    });

    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor {
            handoff: SidecarHandoff {
                pid: 0,
                loopback: addr,
            },
        }),
        provider_id: "local".into(),
        embedding_model: None,
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        chain.clone(),
        Arc::new(MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry)
    .with_live_streaming(
        chain as Arc<dyn HttpStreamingChain>,
        Arc::new(DefaultLeakDetector::default()),
    );

    let read_tool = ToolDefinition {
        name: "read".into(),
        description: "Read a workspace file".into(),
        parameters: json!({"type": "object", "properties": {"path": {"type": "string"}}}),
    };
    let streams = Arc::new(StreamRegistry::new());
    let ctx1 = LlmRequestContext {
        agent_id: "test-agent".into(),
        callables_selected: true,
        messages: vec![ChatMessage::new(ChatRole::User, "Who are you?")],
        params: ChatParams {
            model: Some("llama".into()),
            tools: Some(vec![read_tool.clone()]),
            ..Default::default()
        },
        ..Default::default()
    };
    let h_first = gw
        .stream_begin_live(ctx1, &streams)
        .await
        .expect("begin first");
    let ready_first = loop {
        match tokio::time::timeout(
            Duration::from_secs(5),
            streams.poll_live(h_first, "test-agent"),
        )
        .await
        .expect("poll first")
        {
            PollOutcome::Delta(_) => {}
            PollOutcome::Done(r) => break r,
            PollOutcome::Failed(e) => panic!("first stream failed: {e}"),
            PollOutcome::Unknown => panic!("unknown first stream handle"),
        }
    };
    assert_eq!(ready_first.response.finish_reason, "tool_calls");
    assert_eq!(ready_first.response.tool_calls.len(), 1);
    assert_eq!(ready_first.response.tool_calls[0].id, "call_first");
    assert_eq!(ready_first.response.tool_calls[0].name, "read");
    assert_eq!(
        ready_first.response.tool_calls[0].arguments,
        r#"{"path":".agent/AGENTS.md"}"#
    );

    let ctx2 = LlmRequestContext {
        agent_id: "test-agent".into(),
        callables_selected: true,
        messages: vec![
            ChatMessage::new(ChatRole::User, "Who are you?"),
            ChatMessage {
                role: ChatRole::Assistant,
                content: String::new(),
                tool_call_id: None,
                tool_calls: vec![ToolCall {
                    id: "call_first".into(),
                    name: "read".into(),
                    arguments: r#"{"path":".agent/AGENTS.md"}"#.into(),
                }],
            },
            ChatMessage::tool("call_first", "# Agent Identity"),
        ],
        params: ChatParams {
            model: Some("llama".into()),
            tools: Some(vec![read_tool]),
            ..Default::default()
        },
        ..Default::default()
    };
    let h_second = gw
        .stream_begin_live(ctx2, &streams)
        .await
        .expect("begin second");
    let mut visible2 = String::new();
    let ready_second = loop {
        match tokio::time::timeout(
            Duration::from_secs(5),
            streams.poll_live(h_second, "test-agent"),
        )
        .await
        .expect("poll second")
        {
            PollOutcome::Delta(d) => visible2.push_str(&d),
            PollOutcome::Done(r) => break r,
            PollOutcome::Failed(e) => panic!("second stream failed: {e}"),
            PollOutcome::Unknown => panic!("unknown second stream handle"),
        }
    };
    assert_eq!(visible2, "Identity verified.");
    assert_eq!(ready_second.response.text, "Identity verified.");

    let bodies = seen_bodies.lock().unwrap();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["tools"][0]["function"]["name"], "read");
    assert!(
        !bodies[0]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["content"]
                .as_str()
                .is_some_and(|s| s.contains("# Tool Calling Protocol"))),
        "local OpenAI sidecar must receive native wire tools without prompt-emulation clutter"
    );
    assert_eq!(
        bodies[1]["messages"][1]["tool_calls"][0]["function"]["name"],
        "read"
    );
    assert_eq!(bodies[1]["messages"][2]["role"], "tool");
    assert_eq!(bodies[1]["messages"][2]["tool_call_id"], "call_first");
}

#[tokio::test]
async fn local_sidecar_intercepts_unclosed_text_tool_calls_when_server_omits_tool_parser() {
    use advance_shared_types::inference::SidecarHandoff;
    use advance_shared_types::traits::HttpStreamingChain;
    use cap_http::DefaultLeakDetector;
    use serde_json::json;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::gateway::{LlmRequestContext, ToolDefinition};
    use crate::stream::{PollOutcome, StreamRegistry};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _server = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 8192];
        let _ = sock.read(&mut buf).await;
        let sse = concat!(
            "data: {\"choices\":[{\"delta\":{\"content\":\"I'll check my identity file to answer accurately.\\n\\n\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"<tool_call>{\\\"name\\\": \\\"read\\\", \\\"arguments\\\": {\\\"path\\\": \\\".agent/AGENTS.md\\\"}}\\n\"}}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"content\":\"<tool_call>{\\\"name\\\": \\\"read\\\", \\\"arguments\\\": {\\\"path\\\": \\\".agent/config.yaml\\\"}}\"},\"finish_reason\":\"stop\"}]}\n\n",
            "data: {\"usage\":{\"prompt_tokens\":20,\"completion_tokens\":25}}\n\n",
            "data: [DONE]\n\n"
        );
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            sse.len()
        );
        let _ = sock.write_all(header.as_bytes()).await;
        let _ = sock.write_all(sse.as_bytes()).await;
    });

    let client = SidecarClient {
        policy: Arc::new(DefaultLocalInferenceTransport),
        supervisor: Arc::new(StaticHandoffSupervisor {
            handoff: SidecarHandoff {
                pid: 0,
                loopback: addr,
            },
        }),
        provider_id: "local".into(),
        embedding_model: None,
    };
    let mut registry = InferenceBackendRegistry::new();
    registry.insert("local", Arc::new(client));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers = vec![local_cfg()];
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        chain.clone(),
        Arc::new(MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(registry)
    .with_live_streaming(
        chain as Arc<dyn HttpStreamingChain>,
        Arc::new(DefaultLeakDetector::default()),
    );

    let streams = Arc::new(StreamRegistry::new());
    let ctx = LlmRequestContext {
        agent_id: "test-agent".into(),
        callables_selected: true,
        messages: vec![ChatMessage::new(ChatRole::User, "Check identity")],
        params: ChatParams {
            model: Some("llama".into()),
            tools: Some(vec![ToolDefinition {
                name: "read".into(),
                description: "Read a file".into(),
                parameters: json!({"type": "object"}),
            }]),
            ..Default::default()
        },
        ..Default::default()
    };
    let h = gw.stream_begin_live(ctx, &streams).await.expect("begin");
    let mut visible = String::new();
    let ready = loop {
        match tokio::time::timeout(Duration::from_secs(5), streams.poll_live(h, "test-agent"))
            .await
            .expect("poll")
        {
            PollOutcome::Delta(d) => visible.push_str(&d),
            PollOutcome::Done(r) => break r,
            PollOutcome::Failed(e) => panic!("stream failed: {e}"),
            PollOutcome::Unknown => panic!("unknown stream handle"),
        }
    };
    assert!(
        !visible.contains("<tool_call>"),
        "leaked raw tag: {visible:?}"
    );
    assert_eq!(
        visible.trim(),
        "I'll check my identity file to answer accurately."
    );
    assert_eq!(ready.response.finish_reason, "tool_calls");
    assert_eq!(ready.response.tool_calls.len(), 2);
    assert_eq!(ready.response.tool_calls[0].name, "read");
    assert_eq!(
        ready.response.tool_calls[0].arguments,
        r#"{"path":".agent/AGENTS.md"}"#
    );
    assert_eq!(ready.response.tool_calls[1].name, "read");
    assert_eq!(
        ready.response.tool_calls[1].arguments,
        r#"{"path":".agent/config.yaml"}"#
    );
}

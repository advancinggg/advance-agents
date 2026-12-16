//! V11 — guest-rust-callables loopback: remember → write → text.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use advance_cli::callables::{
    read_page_tokens, register_agent_callables, register_fs_callables, register_memory_callables,
    CallableDispatcher, FsReadPaging, StaticCaps,
};
use advance_runtime::callable_registry::InMemoryCallableRegistry;
use advance_runtime::capability_injector::CapabilityInjector;
use advance_runtime::circuit_breaker::DefaultCircuitBreakerBus;
use advance_runtime::config::WasmConfig;
use advance_runtime::host_registry::{HostRegistry, InMemoryHostRegistry};
use advance_runtime::wit_bindings::with_caps::advance::runtime::types as wit_types;
use advance_runtime::{ComponentCtx, ComponentRuntime};

use advance_shared_types::agent_tree::{
    AgentId, AgentKind, AgentNode, AgentStatus, AgentTreeReader, AgentTreeSnapshot,
    AgentTreeSnapshotData,
};
use advance_shared_types::capability::{CapParams, CapRequest, CapabilityId, GrantDecision};
use advance_shared_types::context::LlmMessage;
use advance_shared_types::event::Event;
use advance_shared_types::repetition::{OutputHash, RepetitionDecision, ToolCallSignature};
use advance_shared_types::traits::{EventBusEmit, GrantCheck, RepetitionGuardCheck};

use cap_fs::{
    register_agent_fs, DefaultAtomicWriter, DefaultVirtualPathResolver, MetaSchemaLoader,
    StubFileHistoryProvider,
};
use cap_llm::register_agent_llm;
use cap_memory::{register_agent_memory, L6CursorStore, MemoryStore};
use system_acceptance::llm_loopback::{LoopbackLlm, ScriptedResponse};

struct CaptureBus {
    events: Mutex<Vec<Event>>,
}
impl EventBusEmit for CaptureBus {
    fn emit(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

struct AllowAllGrant;
impl GrantCheck for AllowAllGrant {
    fn check(
        &self,
        _agent_id: &str,
        _capability: &str,
        _function: &str,
        _params: &CapParams,
    ) -> GrantDecision {
        GrantDecision::Allow
    }
}

struct PassRep;
impl RepetitionGuardCheck for PassRep {
    fn record_tool_call(&self, _: &str, _: ToolCallSignature) -> RepetitionDecision {
        RepetitionDecision::Pass
    }
    fn record_output(&self, _: &str, _: OutputHash) -> RepetitionDecision {
        RepetitionDecision::Pass
    }
}

struct OneAgentTree {
    nodes: Vec<AgentNode>,
}
impl OneAgentTree {
    fn new(workspace: PathBuf) -> Self {
        Self {
            nodes: vec![AgentNode {
                id: AgentId(AGENT_ID.to_string()),
                kind: AgentKind::Root,
                parent: None,
                workspace_path: workspace,
                capabilities: Vec::new(),
                template_ref: None,
                status: AgentStatus::Active,
            }],
        }
    }
}
impl AgentTreeReader for OneAgentTree {
    fn parent_of(&self, _: &str) -> Option<String> {
        None
    }
    fn children_of(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn siblings_of(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn agent_exists(&self, id: &str) -> bool {
        self.nodes.iter().any(|n| n.id.0 == id)
    }
    fn agent_kind(&self, id: &str) -> Option<AgentKind> {
        self.nodes
            .iter()
            .find(|n| n.id.0 == id)
            .map(|n| n.kind.clone())
    }
    fn capabilities(&self, _: &str) -> Vec<advance_shared_types::agent_tree::Capability> {
        Vec::new()
    }
}
impl AgentTreeSnapshot for OneAgentTree {
    fn snapshot(&self) -> AgentTreeSnapshotData {
        AgentTreeSnapshotData {
            handles: Default::default(),
            nodes: self.nodes.clone(),
            parent_of: HashMap::new(),
            children_of: HashMap::new(),
            peer_slug_map: HashMap::new(),
            revision: 0,
        }
    }
}

const CALLABLES_CORE: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-callables.core.wasm");

const AGENT_ID: &str = "agent:callables";
const FINAL_REPLY: &str = "remembered-and-wrote";
const REMEMBER_ARGS: &str = r##"{"content":"remember-this","tags":["insight"]}"##;
const WRITE_ARGS: &str = r##"{"path":"roadmap.md","content":"# Roadmap\n"}"##;
const IDENTITY: &str = "IDENTITY-PREFIX-CALLABLES";

struct CallablesGuestOutcome {
    payload: Vec<u8>,
    bodies: Vec<String>,
    invoked: Vec<Event>,
    roadmap: Option<String>,
}

async fn run_callables_guest(
    scripts: Vec<ScriptedResponse>,
    prompt: &str,
) -> CallablesGuestOutcome {
    run_callables_guest_with(scripts, prompt, None).await
}

/// [`run_callables_guest`] with a turn of at most `turn_model_calls` model calls
/// (`run-budget.model-calls-per-turn`; `None`: the default).
async fn run_callables_guest_with(
    scripts: Vec<ScriptedResponse>,
    prompt: &str,
    turn_model_calls: Option<u32>,
) -> CallablesGuestOutcome {
    let tmp = tempfile::TempDir::new().unwrap();
    let workspace_root = tmp.path().to_path_buf();
    let agent_workspace = workspace_root.join("callables");
    std::fs::create_dir_all(&agent_workspace).unwrap();

    let loopback = LoopbackLlm::start(
        scripts,
        None,
        None,
        Arc::new(CaptureBus {
            events: Mutex::new(Vec::new()),
        }),
        AGENT_ID.to_string(),
    )
    .await;
    if let Some(calls) = turn_model_calls {
        let mut cfg = (*loopback.config_provider().current()).clone();
        cfg.run_budget.model_calls_per_turn = Some(calls);
        loopback.replace_runtime_config(cfg);
    }

    let captured = Arc::new(CaptureBus {
        events: Mutex::new(Vec::new()),
    });
    let bus: Arc<dyn EventBusEmit> = captured.clone();
    let tree = Arc::new(OneAgentTree::new(agent_workspace.clone()));
    let resolver = Arc::new(DefaultVirtualPathResolver::new(
        workspace_root.clone(),
        tree.clone() as Arc<dyn AgentTreeSnapshot>,
    ));
    let schema = Arc::new(MetaSchemaLoader::new_with_default(PathBuf::new()));
    let registry: Arc<dyn HostRegistry> = Arc::new(InMemoryHostRegistry::new());
    let callable_reg = Arc::new(InMemoryCallableRegistry::new());
    loopback.gateway.publish_assembled(
        AGENT_ID,
        Arc::from(vec![LlmMessage {
            role: "system".into(),
            content: IDENTITY.into(),
        }]),
    );
    register_agent_llm(&*registry, loopback.gateway.clone());
    let read_paging = FsReadPaging {
        resolver: resolver.clone(),
        emitter: bus.clone(),
        page_tokens: Arc::new(|_: &str| read_page_tokens(None)),
    };
    let direct_fs = register_agent_fs(
        &*registry,
        resolver,
        bus.clone(),
        schema,
        Arc::new(StubFileHistoryProvider),
        Arc::new(DefaultAtomicWriter),
        None,
        None,
        None,
        None,
        None,
    );
    let direct_memory = register_agent_memory(
        &*registry,
        Arc::new(MemoryStore::new()),
        bus.clone(),
        Arc::new(L6CursorStore::new()),
    );
    register_fs_callables(&*callable_reg, &direct_fs, read_paging);
    register_memory_callables(&*callable_reg, &direct_memory);

    let dispatcher = Arc::new(CallableDispatcher::new(
        callable_reg,
        Arc::new(StaticCaps(vec!["llm".into(), "fs".into(), "memory".into()])),
        Arc::new(AllowAllGrant),
        Arc::new(DefaultCircuitBreakerBus::new()),
        Arc::new(PassRep),
        bus,
    ));
    register_agent_callables(&*registry, Arc::clone(&dispatcher));
    loopback
        .gateway
        .set_callable_catalog(Arc::clone(&dispatcher) as Arc<dyn cap_llm::CallableCatalogPort>);
    dispatcher.bind_gateway(loopback.gateway.clone());

    let injector = CapabilityInjector::new(
        registry,
        Arc::new(AllowAllGrant),
        Arc::new(DefaultCircuitBreakerBus::new()),
    );

    let component = build_agent::encode_core_to_component(CALLABLES_CORE)
        .expect("encode callables core into a component");
    let runtime = ComponentRuntime::new(&WasmConfig {
        max_memory_pages: 256,
        epoch_interruption_ms: 100,
        fuel_enabled: false,
    })
    .expect("construct runtime");
    let loaded = runtime
        .load_component(&component)
        .expect("load_component accepts the callables component");

    let caps = vec![
        CapRequest {
            capability: CapabilityId::from("llm"),
        },
        CapRequest {
            capability: CapabilityId::from("fs"),
        },
        CapRequest {
            capability: CapabilityId::from("memory"),
        },
    ];
    let mut ctx = ComponentCtx::new(
        AGENT_ID.to_string(),
        "trace-callables".to_string(),
        Vec::new(),
    );
    ctx.stamp_trusted_turn("turn-callables-1".to_string());
    let (bindings, mut store) = runtime
        .instantiate_advance_host_with_capabilities_async(&loaded, ctx, &caps, &injector)
        .await
        .expect("instantiate the callables guest");

    let state = bindings
        .advance_runtime_message_driven()
        .call_init(
            &mut store,
            &wit_types::ComponentConfig {
                id: AGENT_ID.to_string(),
                config_data: None,
                trigger_context: None,
            },
        )
        .await
        .expect("call_init does not trap")
        .expect("init returns Ok");

    let msg = wit_types::Message {
        payload: prompt.as_bytes().to_vec(),
    };
    let action_result = bindings
        .advance_runtime_message_driven()
        .call_handle_message(&mut store, &msg, &state)
        .await
        .expect("call_handle_message does not trap")
        .expect("handle_message returns Ok");

    let invoked: Vec<Event> = captured
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.event_type == "callable.invoked")
        .cloned()
        .collect();
    let roadmap = std::fs::read_to_string(agent_workspace.join("roadmap.md")).ok();
    CallablesGuestOutcome {
        payload: action_result
            .actions
            .first()
            .map(|a| a.payload.clone())
            .unwrap_or_default(),
        bodies: loopback.all_chat_request_bodies(),
        invoked,
        roadmap,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn v11_callables_guest_remember_then_write_then_text() {
    let out = run_callables_guest(
        vec![
            ScriptedResponse::ok_tool_calls("call_1", "remember", REMEMBER_ARGS, 11, 6),
            ScriptedResponse::ok_tool_calls("call_2", "write", WRITE_ARGS, 14, 6),
            ScriptedResponse::ok_chat(FINAL_REPLY, 18, 4),
        ],
        "remember then write a roadmap",
    )
    .await;

    assert_eq!(
        out.payload,
        FINAL_REPLY.as_bytes(),
        "final generate text is the action payload"
    );
    assert_eq!(
        out.bodies.len(),
        3,
        "guest generate loop: remember, write, then text"
    );
    for (i, body) in out.bodies.iter().enumerate() {
        assert!(
            body.contains(IDENTITY),
            "generate {} must keep the identity seed (F3 peek): {body}",
            i + 1
        );
    }
    assert_eq!(
        out.invoked.len(),
        2,
        "callable.invoked ×2, got {:?}",
        out.invoked.iter().map(|e| &e.payload).collect::<Vec<_>>()
    );
    assert_eq!(out.invoked[0].payload["name"], "remember");
    assert_eq!(out.invoked[0].payload["source"], "host-fn");
    assert_eq!(out.invoked[1].payload["name"], "write");
    assert_eq!(out.invoked[1].payload["source"], "host-fn");
    let body = out
        .roadmap
        .expect("guest callable loop must write roadmap.md");
    assert!(
        body.contains("Roadmap"),
        "written file carries tool content: {body:?}"
    );
}

/// V13 — a schema-invalid call is recorded as a tool-role message; the turn
/// still closes with the scripted final text.
#[tokio::test(flavor = "multi_thread")]
async fn v13_invalid_arguments_recorded_then_text() {
    let out = run_callables_guest(
        vec![
            ScriptedResponse::ok_tool_calls("bad_1", "remember", "{}", 11, 6),
            ScriptedResponse::ok_chat(FINAL_REPLY, 18, 4),
        ],
        "please remember",
    )
    .await;

    assert_eq!(out.payload, FINAL_REPLY.as_bytes());
    assert_eq!(out.bodies.len(), 2, "invalid call then closing text");
    let body: serde_json::Value = serde_json::from_str(&out.bodies[1]).expect("request 2 is JSON");
    let msgs = body["messages"].as_array().expect("request 2 has messages");
    assert!(
        msgs.iter().any(|m| {
            m["role"] == "tool"
                && m["tool_call_id"] == "bad_1"
                && m["content"]
                    .as_str()
                    .is_some_and(|c| c.contains("invalid-arguments"))
        }),
        "request 2 carries the refusal as a tool-role message: {msgs:?}"
    );
    assert!(
        out.invoked.iter().any(|e| {
            e.payload["name"] == "remember"
                && e.payload["is_error"] == true
                && !e.trace_id.is_empty()
        }),
        "callable.invoked is_error with a trace_id: {:?}",
        out.invoked
    );
}

/// `remember` arguments that differ for each `i`, so no two calls are alike.
fn remember_args(i: usize) -> String {
    format!(r#"{{"content":"remember-this-{i}","tags":["insight"]}}"#)
}

/// The content of the last message of a chat request body.
fn last_message_content(body: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(body).expect("chat body is JSON");
    v["messages"]
        .as_array()
        .and_then(|m| m.last())
        .and_then(|m| m["content"].as_str())
        .unwrap_or_default()
        .to_string()
}

/// ADR 2026-10-24 V14 (MODULE-009 §1.4.2a) — the call that reaches the turn's limit of model
/// calls goes without a tools array and ends with the note that asks for an answer from the
/// results; that text is the action payload.
#[tokio::test(flavor = "multi_thread")]
async fn v14_round_cap_closing_generate_omits_tools() {
    let mut scripts: Vec<ScriptedResponse> = (0..7)
        .map(|i| {
            ScriptedResponse::ok_tool_calls(
                &format!("call_{i}"),
                "remember",
                &remember_args(i),
                11,
                6,
            )
        })
        .collect();
    scripts.push(ScriptedResponse::ok_chat(FINAL_REPLY, 18, 4));
    let out = run_callables_guest_with(scripts, "keep calling tools", Some(8)).await;

    assert_eq!(out.payload, FINAL_REPLY.as_bytes());
    assert_eq!(out.bodies.len(), 8, "7 tool rounds + the closing call");
    for (i, body) in out.bodies.iter().enumerate().take(7) {
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert!(
            v.get("tools").is_some(),
            "round {i} still advertises tools: {body}"
        );
    }
    let closing: serde_json::Value =
        serde_json::from_str(&out.bodies[7]).expect("closing body is JSON");
    assert!(
        closing.get("tools").is_none(),
        "closing generate has no tools array: {closing}"
    );
    let note = last_message_content(&out.bodies[7]);
    assert!(
        note.starts_with("[runtime] This turn has made 8 model calls, its limit"),
        "{note}"
    );
}

/// MODULE-009 §1.4.2a — alike tool calls in a row: the call after the third carries a note,
/// the call after the fifth goes without tools, and a tool call its provider returns anyway
/// is dropped: it reaches no dispatch, and the turn ends with that reply's text.
#[tokio::test(flavor = "multi_thread")]
async fn alike_tool_calls_in_a_row_close_the_loop() {
    let mut scripts: Vec<ScriptedResponse> = (0..5)
        .map(|i| {
            ScriptedResponse::ok_tool_calls(&format!("call_{i}"), "remember", REMEMBER_ARGS, 11, 6)
        })
        .collect();
    // The closing call's reply still asks for the tool, beside its text.
    scripts.push(ScriptedResponse::raw(
        200,
        &serde_json::json!({
            "choices": [{
                "message": {
                    "content": FINAL_REPLY,
                    "tool_calls": [{
                        "id": "call_5",
                        "type": "function",
                        "function": { "name": "remember", "arguments": REMEMBER_ARGS }
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": { "prompt_tokens": 11, "completion_tokens": 6 },
            "model": "harness-llm-mock"
        })
        .to_string(),
    ));
    let out = run_callables_guest(scripts, "keep calling tools").await;

    assert_eq!(out.bodies.len(), 6, "5 tool rounds + the closing call");
    assert_eq!(out.payload, FINAL_REPLY.as_bytes());
    let notes: Vec<String> = out.bodies.iter().map(|b| last_message_content(b)).collect();
    assert!(
        notes[3]
            .starts_with("[runtime] The last 3 tool calls were remember with the same arguments."),
        "{}",
        notes[3]
    );
    assert!(
        !notes[4].starts_with("[runtime]"),
        "one note a streak: {}",
        notes[4]
    );
    assert!(
        notes[5].starts_with(
            "[runtime] The last 5 tool calls were remember with the same arguments, so this reply has no tools."
        ),
        "{}",
        notes[5]
    );
    let closing: serde_json::Value = serde_json::from_str(&out.bodies[5]).unwrap();
    assert!(closing.get("tools").is_none(), "{closing}");
    let remembered = out
        .invoked
        .iter()
        .filter(|e| e.payload["name"] == "remember")
        .count();
    assert_eq!(remembered, 5, "the closing reply's call is not dispatched");
}

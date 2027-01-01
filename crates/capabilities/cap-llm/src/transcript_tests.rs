//! ADR 2026-10-24 D4 — host-owned turn transcript (S1 / V1).
//!
//! Three guest `generate`s inside one stamped turn: every captured OpenAI
//! request body starts with the assembled identity prefix; request 3 carries
//! request 2's assistant `tool_calls` plus a matching tool-role message;
//! `transcript: fresh` carries neither.
//!
//! The transcript is keyed by the invocation's transcript scope: a trusted turn's
//! id, or a key the host mints for one unprotected invocation, which never reaches
//! the trusted turn id. A prompt the assembled seed already ends with is sent and
//! recorded once.

use std::sync::{Arc, Mutex};

use advance_runtime::host_registry::{HostCallContext, HostFunctionHandler};
use advance_shared_types::context::LlmMessage;
use advance_shared_types::security_validator::HttpResponse;
use advance_shared_types::turn_attribution::{CostAttributionLookup, TurnCostAttributionReadPort};
use serde_json::Value;
use wasmtime::component::Val;

use crate::gateway::{ChatMessage, ChatResponse, ChatRole, ToolCall, TranscriptMode};
use crate::host_fn::{AgentLlmGenerateHandler, AgentLlmPollStreamHandler, AgentLlmStreamHandler};
use crate::stream::StreamRegistry;
use crate::test_support::{
    fixture_runtime_config, test_gateway_with, test_gateway_with_config, MockEventBusEmit,
    MockHttpSecurityChain,
};

const AGENT: &str = "agent-transcript";
const TURN: &str = "turn-1";
const IDENTITY: &str = "IDENTITY-PREFIX-ROOT";

fn turn_ctx() -> HostCallContext {
    HostCallContext {
        agent_id: AGENT.into(),
        trace_id: "tr-transcript".into(),
        turn_id: Some(TURN.into()),
        transcript_scope: Some(TURN.into()),
        capability: "llm".into(),
        function: "advance:runtime/agent-llm@0.1.0::generate".into(),
        run_id: None,
        iteration: None,
    }
}

fn ok_text(content: &str, prompt_tokens: u64, completion_tokens: u64) -> HttpResponse {
    let body = serde_json::json!({
        "choices": [{"message": {"content": content}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens},
        "model": "gpt-4o-mini",
    });
    HttpResponse {
        status: 200,
        headers: vec![],
        body: serde_json::to_vec(&body).unwrap(),
    }
}

fn ok_tools(id: &str, name: &str, arguments: &str) -> HttpResponse {
    let body = serde_json::json!({
        "choices": [{
            "message": {
                "content": serde_json::Value::Null,
                "tool_calls": [{
                    "id": id,
                    "type": "function",
                    "function": { "name": name, "arguments": arguments }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 20, "completion_tokens": 8},
        "model": "gpt-4o-mini",
    });
    HttpResponse {
        status: 200,
        headers: vec![],
        body: serde_json::to_vec(&body).unwrap(),
    }
}

fn messages_json(body: &[u8]) -> Vec<Value> {
    let v: Value = serde_json::from_slice(body).expect("chat body is JSON");
    v.get("messages")
        .and_then(Value::as_array)
        .cloned()
        .expect("messages array")
}

fn prompt_val(prompt: &str) -> Val {
    Val::Record(vec![("prompt".into(), Val::String(prompt.into()))])
}

fn fresh_val(prompt: &str) -> Val {
    let params = Val::Option(Some(Box::new(Val::Record(vec![(
        "transcript".into(),
        Val::Option(Some(Box::new(Val::Enum("fresh".into())))),
    )]))));
    Val::Record(vec![
        ("prompt".into(), Val::String(prompt.into())),
        ("params".into(), params),
    ])
}

/// A `fresh` request that offers the catalog's callables.
fn fresh_callables_val(prompt: &str) -> Val {
    let params = Val::Option(Some(Box::new(Val::Record(vec![
        (
            "transcript".into(),
            Val::Option(Some(Box::new(Val::Enum("fresh".into())))),
        ),
        (
            "callables".into(),
            Val::Option(Some(Box::new(Val::Variant("all".into(), None)))),
        ),
    ]))));
    Val::Record(vec![
        ("prompt".into(), Val::String(prompt.into())),
        ("params".into(), params),
    ])
}

/// A `continue` request that offers the catalog's callables.
fn callables_val(prompt: &str) -> Val {
    let params = Val::Option(Some(Box::new(Val::Record(vec![(
        "callables".into(),
        Val::Option(Some(Box::new(Val::Variant("all".into(), None)))),
    )]))));
    Val::Record(vec![
        ("prompt".into(), Val::String(prompt.into())),
        ("params".into(), params),
    ])
}

/// A catalog of one tool.
struct OneTool;

impl crate::callables::CallableCatalogPort for OneTool {
    fn list_for_agent(&self, _agent_id: &str) -> Vec<crate::gateway::ToolDefinition> {
        vec![crate::gateway::ToolDefinition {
            name: "read".into(),
            description: "Read a file.".into(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "path": { "type": "string" } }
            }),
        }]
    }
}

/// A gateway whose turns make at most `limit` model calls, offering [`OneTool`].
fn gateway_with_turn_limit(
    chain: &Arc<MockHttpSecurityChain>,
    limit: u32,
) -> Arc<crate::gateway::LlmGateway> {
    let mut config = fixture_runtime_config();
    config.run_budget.model_calls_per_turn = Some(limit);
    let gw = test_gateway_with_config(
        Arc::new(MockEventBusEmit::default()),
        Arc::clone(chain),
        config,
    );
    gw.set_callable_catalog(Arc::new(OneTool));
    gw
}

/// The guest-visible `parsed-output` of a generate result.
fn parsed_output(result: &[Val]) -> Option<Vec<u8>> {
    let [Val::Result(Ok(Some(response)))] = result else {
        panic!("expected generate Ok, got {result:?}");
    };
    let Val::Record(fields) = response.as_ref() else {
        panic!("llm-response is a record: {response:?}");
    };
    match &fields.iter().find(|(name, _)| name == "parsed-output")?.1 {
        Val::Option(Some(bytes)) => match bytes.as_ref() {
            Val::List(items) => Some(
                items
                    .iter()
                    .map(|v| match v {
                        Val::U8(b) => *b,
                        other => panic!("byte: {other:?}"),
                    })
                    .collect(),
            ),
            other => panic!("parsed-output bytes: {other:?}"),
        },
        _ => None,
    }
}

/// The request bodies the provider got, as JSON.
fn sent_bodies(chain: &MockHttpSecurityChain) -> Vec<Value> {
    chain
        .call_log
        .lock()
        .unwrap()
        .iter()
        .map(|r| serde_json::from_slice(&r.body).expect("chat body is JSON"))
        .collect()
}

fn last_message(body: &Value) -> Value {
    body["messages"]
        .as_array()
        .and_then(|m| m.last())
        .cloned()
        .expect("a message")
}

/// MODULE-009 — the call that reaches the turn's limit of model calls goes without tools and
/// ends with the note that asks for an answer from the results; a tool call its provider
/// returns anyway reaches neither the guest nor the transcript; and a call past the limit is not
/// made: the guest reads `budget-exceeded`.
#[tokio::test]
async fn the_call_that_reaches_the_turns_limit_goes_without_tools() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    for i in 0..4 {
        chain.push_response(
            "/v1/chat/completions",
            Ok(ok_tools(
                &format!("call_{i}"),
                "read",
                &format!(r#"{{"path":"{i}.md"}}"#),
            )),
        );
    }
    let gw = gateway_with_turn_limit(&chain, 3);
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: None,
    };
    let ctx = turn_ctx();
    for i in 0..2 {
        let prompt = if i == 0 { "read the files" } else { "" };
        let out = handler
            .call(ctx.clone(), vec![callables_val(prompt)], 1)
            .await
            .unwrap();
        assert!(
            parsed_output(&out).is_some(),
            "call {} asks for a read",
            i + 1
        );
        gw.record_tool_result(AGENT, TURN, &format!("call_{i}"), "read", "text");
    }
    // The third call reaches the limit: its reply hands the guest no tool call, though the
    // provider returned one.
    let out = handler
        .call(ctx.clone(), vec![callables_val("")], 1)
        .await
        .unwrap();
    assert_eq!(
        parsed_output(&out),
        None,
        "call 3 hands the guest no tool call"
    );
    // A call past the limit is not made.
    let out = handler
        .call(ctx.clone(), vec![callables_val("")], 1)
        .await
        .unwrap();
    let refused = match out.as_slice() {
        [Val::Result(Err(Some(err)))] => {
            matches!(err.as_ref(), Val::Variant(case, _) if case == "budget-exceeded")
        }
        _ => false,
    };
    assert!(refused, "call 4 is refused with budget-exceeded: {out:?}");

    let bodies = sent_bodies(&chain);
    assert_eq!(
        bodies.len(),
        3,
        "the call past the limit reaches no provider"
    );
    for (i, body) in bodies.iter().enumerate() {
        assert_eq!(
            body.get("tools").is_some(),
            i < 2,
            "call {} carries the tool only under the limit: {body}",
            i + 1
        );
    }
    let last = last_message(&bodies[2]);
    assert_eq!(last["role"], "user", "{last}");
    let note = last["content"].as_str().unwrap();
    assert!(
        note.starts_with(
            "[runtime] This turn has made 3 model calls, its limit, so this reply has no tools."
        ),
        "{note}"
    );
    assert!(note.contains("reply \"continue\""), "{note}");
    // The note is not recorded, and the closing reply records no tool call.
    gw.end_turn(AGENT, TURN);
    let recorded = gw.take_turn_transcript(AGENT);
    assert!(
        recorded.iter().all(|m| !m.content.starts_with("[runtime]")),
        "{recorded:?}"
    );
    let calls: Vec<usize> = recorded
        .iter()
        .filter(|m| m.role == ChatRole::Assistant)
        .map(|m| m.tool_calls.len())
        .collect();
    assert_eq!(calls, vec![1, 1, 0]);
}

/// MODULE-009 — a reply recorded on a closed loop records no tool call, though it holds one:
/// each path of the gateway drops such calls before it records a reply, and `record_generate`
/// keeps none of them for a caller that does not.
#[test]
fn a_reply_recorded_on_a_closed_loop_records_no_tool_call() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = gateway_with_turn_limit(&chain, 1);
    // The turn's first call reaches its limit of one: the loop closes.
    let plan = gw.plan_turn_call(AGENT, Some(TURN), TranscriptMode::Continue);
    assert!(plan.tools_off && !plan.refused);
    gw.record_generate(
        AGENT,
        TURN,
        "read the file",
        &ChatResponse {
            text: String::new(),
            model: "m".into(),
            input_tokens: 1,
            output_tokens: 1,
            finish_reason: "tool_calls".into(),
            parsed_output: None,
            tool_calls: vec![ToolCall {
                id: "c1".into(),
                name: "read".into(),
                arguments: "{}".into(),
            }],
        },
    );
    gw.end_turn(AGENT, TURN);
    let calls: Vec<usize> = gw
        .take_turn_transcript(AGENT)
        .iter()
        .filter(|m| m.role == ChatRole::Assistant)
        .map(|m| m.tool_calls.len())
        .collect();
    assert_eq!(calls, vec![0]);
}

/// MODULE-009 — three alike tool calls in a row put a note on the next call, once; five close
/// the loop. Failed calls in a row do the same.
#[tokio::test]
async fn alike_and_failed_tool_calls_in_a_row_get_a_note_then_close_the_loop() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    for i in 0..6 {
        chain.push_response(
            "/v1/chat/completions",
            Ok(ok_tools(&format!("call_{i}"), "read", r#"{"path":"a.md"}"#)),
        );
    }
    let gw = gateway_with_turn_limit(&chain, 200);
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: None,
    };
    let ctx = turn_ctx();
    for i in 0..6 {
        let prompt = if i == 0 { "read a.md" } else { "" };
        handler
            .call(ctx.clone(), vec![callables_val(prompt)], 1)
            .await
            .unwrap();
        gw.record_tool_result(AGENT, TURN, &format!("call_{i}"), "read", "same text");
    }
    let bodies = sent_bodies(&chain);
    let notes: Vec<Option<String>> = bodies
        .iter()
        .map(|b| {
            let last = last_message(b);
            last["content"]
                .as_str()
                .filter(|c| c.starts_with("[runtime]"))
                .map(str::to_string)
        })
        .collect();
    assert_eq!(notes[..3], [None, None, None]);
    assert!(notes[3]
        .as_deref()
        .unwrap()
        .starts_with("[runtime] The last 3 tool calls were read with the same arguments."));
    assert_eq!(notes[4], None, "one note a streak");
    assert!(notes[5]
        .as_deref()
        .unwrap()
        .starts_with("[runtime] The last 5 tool calls were read with the same arguments, so this reply has no tools."));
    assert!(bodies[5].get("tools").is_none());

    // Failed results in a row.
    let chain = Arc::new(MockHttpSecurityChain::default());
    for i in 0..6 {
        chain.push_response(
            "/v1/chat/completions",
            Ok(ok_tools(
                &format!("call_{i}"),
                "read",
                &format!(r#"{{"path":"{i}.md"}}"#),
            )),
        );
    }
    let gw = gateway_with_turn_limit(&chain, 200);
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: None,
    };
    for i in 0..6 {
        let prompt = if i == 0 { "read them" } else { "" };
        handler
            .call(ctx.clone(), vec![callables_val(prompt)], 1)
            .await
            .unwrap();
        gw.record_tool_outcome(AGENT, TURN, &format!("call_{i}"), "read", "not found", true);
    }
    let bodies = sent_bodies(&chain);
    let last = |i: usize| {
        last_message(&bodies[i])["content"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    assert!(
        last(3).starts_with("[runtime] The last 3 tool calls failed."),
        "{}",
        last(3)
    );
    assert!(
        last(5).starts_with("[runtime] The last 5 tool calls failed, so this reply has no tools."),
        "{}",
        last(5)
    );
}

/// The content of `body`'s last message, or "".
fn last_content(body: &Value) -> String {
    last_message(body)["content"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

/// MODULE-009 — a call in `fresh` mode is no part of the turn's loop: it is not counted, keeps
/// its tools, and keeps its tool calls after the loop closed; the results of its tool calls do
/// not count toward the failed streak. A `continue` call past the turn's limit is not made.
#[tokio::test]
async fn a_fresh_call_is_no_part_of_the_turns_loop() {
    let ctx = turn_ctx();
    // The failed results of fresh calls' tool calls.
    let chain = Arc::new(MockHttpSecurityChain::default());
    for i in 0..6 {
        chain.push_response(
            "/v1/chat/completions",
            Ok(ok_tools(
                &format!("fresh_{i}"),
                "read",
                &format!(r#"{{"path":"{i}.md"}}"#),
            )),
        );
    }
    let gw = gateway_with_turn_limit(&chain, 200);
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: None,
    };
    for i in 0..5 {
        let out = handler
            .call(ctx.clone(), vec![fresh_callables_val("side")], 1)
            .await
            .unwrap();
        assert!(parsed_output(&out).is_some(), "fresh call {i}");
        gw.record_tool_outcome(
            AGENT,
            TURN,
            &format!("fresh_{i}"),
            "read",
            "not found",
            true,
        );
    }
    handler
        .call(ctx.clone(), vec![callables_val("main")], 1)
        .await
        .unwrap();
    let bodies = sent_bodies(&chain);
    assert!(bodies.iter().all(|b| b.get("tools").is_some()));
    assert!(
        !last_content(&bodies[5]).starts_with("[runtime]"),
        "they do not count: {}",
        bodies[5]
    );

    // A limit of 1.
    let chain = Arc::new(MockHttpSecurityChain::default());
    for id in ["fresh_0", "main_0", "fresh_1"] {
        chain.push_response(
            "/v1/chat/completions",
            Ok(ok_tools(id, "read", r#"{"path":"a.md"}"#)),
        );
    }
    let gw = gateway_with_turn_limit(&chain, 1);
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: None,
    };
    let call = |val: Val| {
        let handler = &handler;
        let ctx = ctx.clone();
        async move { handler.call(ctx, vec![val], 1).await.unwrap() }
    };
    // A fresh call is not counted: the first `continue` call is the closing one.
    assert!(parsed_output(&call(fresh_callables_val("side")).await).is_some());
    let closing = call(callables_val("main")).await;
    assert_eq!(parsed_output(&closing), None, "its tool call is dropped");
    // A fresh call after it keeps its tools and its tool call.
    assert!(parsed_output(&call(fresh_callables_val("side")).await).is_some());
    // A `continue` call past the limit is not made.
    match call(callables_val("")).await.as_slice() {
        [Val::Result(Err(Some(err)))] => assert!(
            matches!(err.as_ref(), Val::Variant(case, _) if case == "budget-exceeded"),
            "{err:?}"
        ),
        other => panic!("expected budget-exceeded, got {other:?}"),
    }
    // Nor is a `stream` call past it.
    let stream = AgentLlmStreamHandler {
        gateway: Arc::clone(&gw),
        registry: Arc::new(StreamRegistry::new()),
        turn_cost: None,
    };
    match stream
        .call(ctx.clone(), vec![callables_val("")], 1)
        .await
        .unwrap()
        .as_slice()
    {
        [Val::Result(Err(Some(err)))] => assert!(
            matches!(err.as_ref(), Val::Variant(case, _) if case == "budget-exceeded"),
            "{err:?}"
        ),
        other => panic!("expected budget-exceeded, got {other:?}"),
    }
    let bodies = sent_bodies(&chain);
    assert_eq!(bodies.len(), 3, "no provider is asked past the limit");
    assert!(bodies[0].get("tools").is_some());
    assert!(!last_content(&bodies[0]).starts_with("[runtime]"));
    assert!(bodies[1].get("tools").is_none());
    assert!(last_content(&bodies[1])
        .starts_with("[runtime] This turn has made 1 model call, its limit"));
    assert!(bodies[2].get("tools").is_some());
    assert!(!last_content(&bodies[2]).starts_with("[runtime]"));
}

fn expect_ok(result: &[Val]) {
    match result {
        [Val::Result(Ok(_))] => {}
        other => panic!("expected generate Ok, got {other:?}"),
    }
}

#[tokio::test]
async fn v1_three_generates_identity_tool_role_and_fresh() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response("/v1/chat/completions", Ok(ok_text("round-1-ok", 40, 6)));
    chain.push_response(
        "/v1/chat/completions",
        Ok(ok_tools("call_1", "write", r#"{"path":"roadmap.md"}"#)),
    );
    chain.push_response("/v1/chat/completions", Ok(ok_text("round-3-ok", 80, 4)));
    chain.push_response("/v1/chat/completions", Ok(ok_text("fresh-ok", 12, 3)));
    let gw = test_gateway_with(bus, Arc::clone(&chain));
    gw.publish_assembled(
        AGENT,
        Arc::from(vec![LlmMessage {
            role: "system".into(),
            content: IDENTITY.into(),
        }]),
    );

    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: None,
    };
    let ctx = turn_ctx();

    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("round-1")], 1)
            .await
            .unwrap(),
    );
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("round-2")], 1)
            .await
            .unwrap(),
    );
    gw.record_tool_result(AGENT, TURN, "call_1", "write", "wrote roadmap.md");
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("")], 1)
            .await
            .unwrap(),
    );
    expect_ok(
        &handler
            .call(ctx, vec![fresh_val("side-query")], 1)
            .await
            .unwrap(),
    );

    let log = chain.call_log.lock().unwrap();
    assert_eq!(log.len(), 4, "three continue generates plus one fresh");
    let bodies: Vec<Vec<Value>> = log.iter().map(|r| messages_json(&r.body)).collect();

    for (i, msgs) in bodies.iter().enumerate() {
        assert_eq!(
            msgs[0]["role"].as_str(),
            Some("system"),
            "generate {} must start with the identity prefix",
            i + 1
        );
        assert_eq!(
            msgs[0]["content"].as_str(),
            Some(IDENTITY),
            "generate {} lost the assembled identity seed",
            i + 1
        );
    }

    let g2 = &bodies[1];
    assert!(
        g2.iter()
            .any(|m| m["role"] == "user" && m["content"] == "round-1"),
        "generate 2 carries the first user prompt: {g2:?}"
    );
    assert!(
        g2.iter()
            .any(|m| m["role"] == "assistant" && m["content"] == "round-1-ok"),
        "generate 2 carries the first assistant reply: {g2:?}"
    );

    let g3 = &bodies[2];
    let tool_assistant = g3.iter().find(|m| {
        m["role"] == "assistant" && m.get("tool_calls").and_then(Value::as_array).is_some()
    });
    let tool_calls = tool_assistant
        .expect("generate 3 carries assistant tool_calls from generate 2")
        .get("tool_calls")
        .and_then(Value::as_array)
        .expect("tool_calls array");
    assert_eq!(tool_calls[0]["id"].as_str(), Some("call_1"));
    assert_eq!(tool_calls[0]["function"]["name"].as_str(), Some("write"));
    let tool_msg = g3
        .iter()
        .find(|m| m["role"] == "tool")
        .expect("generate 3 carries a tool-role message");
    assert_eq!(tool_msg["tool_call_id"].as_str(), Some("call_1"));
    assert!(
        tool_msg["content"]
            .as_str()
            .is_some_and(|c| c.contains("wrote roadmap.md")),
        "tool-role content: {tool_msg:?}"
    );

    let fresh = &bodies[3];
    assert!(
        fresh
            .iter()
            .any(|m| m["role"] == "user" && m["content"] == "side-query"),
        "fresh carries the side prompt: {fresh:?}"
    );
    assert!(
        !fresh
            .iter()
            .any(|m| m["content"] == "round-1" || m["content"] == "round-2"),
        "fresh must not carry the continue transcript: {fresh:?}"
    );
    assert!(
        !fresh.iter().any(|m| m["role"] == "tool"
            || m.get("tool_calls")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())),
        "fresh must not carry tool_calls or tool-role messages: {fresh:?}"
    );
}

#[test]
fn build_guest_messages_continue_fresh_empty_prompt_and_end_turn() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = test_gateway_with(bus, chain);
    gw.publish_assembled(
        AGENT,
        Arc::from(vec![LlmMessage {
            role: "system".into(),
            content: IDENTITY.into(),
        }]),
    );

    let first = gw.build_guest_messages(AGENT, Some(TURN), "hello", TranscriptMode::Continue);
    assert_eq!(first[0].content, IDENTITY);
    assert_eq!(first[1].role, ChatRole::User);
    assert_eq!(first[1].content, "hello");

    gw.record_generate(
        AGENT,
        TURN,
        "hello",
        &ChatResponse {
            text: "hi".into(),
            model: "m".into(),
            input_tokens: 1,
            output_tokens: 1,
            finish_reason: "stop".into(),
            parsed_output: None,
            tool_calls: vec![ToolCall {
                id: "c1".into(),
                name: "write".into(),
                arguments: "{}".into(),
            }],
        },
    );
    gw.record_tool_result(AGENT, TURN, "c1", "write", "ok");

    let cont = gw.build_guest_messages(AGENT, Some(TURN), "", TranscriptMode::Continue);
    assert_eq!(cont[0].content, IDENTITY);
    assert!(cont.iter().any(|m| m.role == ChatRole::Tool
        && m.tool_call_id.as_deref() == Some("c1")
        && m.content == "ok"));
    assert!(
        !cont
            .iter()
            .any(|m| m.role == ChatRole::User && m.content.is_empty()),
        "empty prompt is omitted"
    );

    let orphan_before = gw.build_guest_messages(AGENT, Some(TURN), "", TranscriptMode::Continue);
    gw.record_tool_result(AGENT, TURN, "missing", "other", "nope");
    let orphan_after = gw.build_guest_messages(AGENT, Some(TURN), "", TranscriptMode::Continue);
    assert_eq!(orphan_after.len(), orphan_before.len() + 1);
    assert!(orphan_after
        .iter()
        .any(|m| m.role == ChatRole::User && m.content.starts_with("[tool result: other]")));

    let fresh = gw.build_guest_messages(AGENT, Some(TURN), "side", TranscriptMode::Fresh);
    assert_eq!(fresh.len(), 2);
    assert_eq!(fresh[0].content, IDENTITY);
    assert_eq!(fresh[1].content, "side");

    gw.end_turn(AGENT, TURN);
    assert!(
        gw.assembled_for(AGENT).is_none(),
        "end_turn also clears the assembled seed"
    );
    let after = gw.build_guest_messages(AGENT, Some(TURN), "next", TranscriptMode::Continue);
    assert_eq!(
        after.len(),
        1,
        "end_turn drops the transcript slot and the seed"
    );
    assert_eq!(after[0].content, "next");
}

#[test]
fn v13_error_format_records_as_tool_role() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = test_gateway_with(bus, chain);
    gw.record_generate(
        AGENT,
        TURN,
        "please remember",
        &ChatResponse {
            text: String::new(),
            model: "m".into(),
            input_tokens: 1,
            output_tokens: 1,
            finish_reason: "tool_calls".into(),
            parsed_output: None,
            tool_calls: vec![ToolCall {
                id: "bad_1".into(),
                name: "remember".into(),
                arguments: "{}".into(),
            }],
        },
    );
    let content = "[invoke-callable error: invalid-arguments] missing required property 'content'";
    gw.record_tool_result(AGENT, TURN, "bad_1", "remember", content);
    let msgs = gw.build_guest_messages(AGENT, Some(TURN), "", TranscriptMode::Continue);
    assert!(
        msgs.iter().any(|m| m.role == ChatRole::Tool
            && m.tool_call_id.as_deref() == Some("bad_1")
            && m.content.contains("invalid-arguments")),
        "refusal is a tool-role message answering the pending call: {msgs:?}"
    );
}

#[test]
fn assembled_seed_is_peeked_not_consumed() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = test_gateway_with(bus, chain);
    gw.publish_assembled(
        AGENT,
        Arc::from(vec![LlmMessage {
            role: "system".into(),
            content: IDENTITY.into(),
        }]),
    );
    let a = gw.build_guest_messages(AGENT, None, "one", TranscriptMode::Continue);
    let b = gw.build_guest_messages(AGENT, None, "two", TranscriptMode::Continue);
    assert_eq!(a[0].content, IDENTITY);
    assert_eq!(b[0].content, IDENTITY);
    assert_eq!(a[1].content, "one");
    assert_eq!(b[1].content, "two");
}

#[test]
fn chat_message_helpers() {
    let m = ChatMessage::new(ChatRole::User, "hi");
    assert_eq!(m.tool_call_id, None);
    assert!(m.tool_calls.is_empty());
    let t = ChatMessage::tool("c1", "ok");
    assert_eq!(t.role, ChatRole::Tool);
    assert_eq!(t.tool_call_id.as_deref(), Some("c1"));
    let a = ChatMessage::assistant_with_calls(
        "",
        vec![ToolCall {
            id: "c1".into(),
            name: "write".into(),
            arguments: "{}".into(),
        }],
    );
    assert_eq!(a.role, ChatRole::Assistant);
    assert_eq!(a.tool_calls.len(), 1);
}

// ── A host-minted transcript scope (an unprotected invocation) ──────────────────────────────

/// The key the host mints for one unprotected invocation (its shape does not matter here).
const MINTED: &str = "invocation-7f1c";

/// An unprotected invocation: no trusted turn, a host-minted transcript scope.
fn minted_ctx() -> HostCallContext {
    HostCallContext {
        turn_id: None,
        transcript_scope: Some(MINTED.into()),
        ..turn_ctx()
    }
}

/// Records every cost-attribution lookup (the trusted-turn ids it is asked about).
#[derive(Default)]
struct RecordingTurnCost(Mutex<Vec<String>>);

impl TurnCostAttributionReadPort for RecordingTurnCost {
    fn cost_attribution(&self, turn_id: &str, _expected_agent: &str) -> CostAttributionLookup {
        self.0.lock().unwrap().push(turn_id.to_string());
        CostAttributionLookup::Untracked
    }
}

/// An unprotected invocation records its rounds under the minted scope: round 2 replays round
/// 1's tool call and its result, cost attribution is never asked about the minted key, and
/// `end_turn` with the key drops the transcript and the seed.
#[tokio::test]
async fn a_minted_scope_records_and_replays_tool_results_without_a_trusted_turn() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(
        "/v1/chat/completions",
        Ok(ok_tools("call_1", "write", r#"{"path":"notes.md"}"#)),
    );
    chain.push_response("/v1/chat/completions", Ok(ok_text("written", 30, 2)));
    let gw = test_gateway_with(bus, Arc::clone(&chain));
    gw.publish_assembled(
        AGENT,
        Arc::from(vec![LlmMessage {
            role: "system".into(),
            content: IDENTITY.into(),
        }]),
    );
    let turn_cost = Arc::new(RecordingTurnCost::default());
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: Some(Arc::clone(&turn_cost) as Arc<dyn TurnCostAttributionReadPort>),
    };

    expect_ok(
        &handler
            .call(minted_ctx(), vec![prompt_val("write the notes")], 1)
            .await
            .unwrap(),
    );
    // The callable dispatcher records the result under the invocation's scope.
    gw.record_tool_result(AGENT, MINTED, "call_1", "write", "wrote notes.md");
    expect_ok(
        &handler
            .call(minted_ctx(), vec![prompt_val("")], 1)
            .await
            .unwrap(),
    );

    let log = chain.call_log.lock().unwrap();
    assert_eq!(log.len(), 2);
    let round2 = messages_json(&log[1].body);
    assert_eq!(round2[0]["content"], IDENTITY);
    assert_eq!(round2[1]["role"], "user");
    assert_eq!(round2[1]["content"], "write the notes");
    assert_eq!(round2[2]["role"], "assistant");
    assert_eq!(round2[2]["tool_calls"][0]["id"], "call_1");
    assert_eq!(round2[2]["tool_calls"][0]["function"]["name"], "write");
    assert_eq!(round2[3]["role"], "tool");
    assert_eq!(round2[3]["tool_call_id"], "call_1");
    assert_eq!(round2[3]["content"], "wrote notes.md");
    assert_eq!(round2.len(), 4, "{round2:?}");
    drop(log);

    assert!(
        turn_cost.0.lock().unwrap().is_empty(),
        "cost attribution never sees the minted scope"
    );

    gw.end_turn(AGENT, MINTED);
    assert!(gw.assembled_for(AGENT).is_none());
    assert!(
        gw.build_guest_messages(AGENT, Some(MINTED), "", TranscriptMode::Continue)
            .is_empty(),
        "the invocation's transcript is gone"
    );
}

/// A trusted turn keeps its own id as its transcript scope, and attribution still reads the
/// trusted turn.
#[tokio::test]
async fn a_trusted_turn_is_its_own_transcript_scope_and_attribution_reads_it() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response("/v1/chat/completions", Ok(ok_text("one", 10, 1)));
    let gw = test_gateway_with(bus, Arc::clone(&chain));
    let turn_cost = Arc::new(RecordingTurnCost::default());
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: Some(Arc::clone(&turn_cost) as Arc<dyn TurnCostAttributionReadPort>),
    };
    expect_ok(
        &handler
            .call(turn_ctx(), vec![prompt_val("first")], 1)
            .await
            .unwrap(),
    );
    assert_eq!(*turn_cost.0.lock().unwrap(), [TURN]);
    let replay = gw.build_guest_messages(AGENT, Some(TURN), "", TranscriptMode::Continue);
    assert_eq!(replay.len(), 2, "{replay:?}");
    assert_eq!(replay[0].content, "first");
    assert_eq!(replay[1].content, "one");
    // Another scope sees nothing of it.
    assert!(gw
        .build_guest_messages(AGENT, Some(MINTED), "", TranscriptMode::Continue)
        .is_empty());
}

// ── The current prompt is sent once ─────────────────────────────────────────────────────────

/// A seed as the context engine assembles it: the identity, then the inbound message as the
/// current prompt (its last message, unwrapped).
fn seed_ending_with(prompt: &str) -> Arc<[LlmMessage]> {
    Arc::from(vec![
        LlmMessage {
            role: "system".into(),
            content: IDENTITY.into(),
        },
        LlmMessage {
            role: "user".into(),
            content: prompt.into(),
        },
    ])
}

fn roles_and_contents(msgs: &[Value]) -> Vec<(String, String)> {
    msgs.iter()
        .map(|m| {
            (
                m["role"].as_str().unwrap_or_default().to_string(),
                m["content"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
    expected
        .iter()
        .map(|(r, c)| (r.to_string(), c.to_string()))
        .collect()
}

/// The guest sends the inbound text as its prompt: round 1 carries it once, and round 2's
/// transcript does not repeat it.
#[tokio::test]
async fn the_prompt_the_seed_ends_with_is_sent_and_recorded_once() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response("/v1/chat/completions", Ok(ok_text("hi there", 10, 2)));
    chain.push_response("/v1/chat/completions", Ok(ok_text("still here", 12, 2)));
    let gw = test_gateway_with(bus, Arc::clone(&chain));
    gw.publish_assembled(AGENT, seed_ending_with("hello"));
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: None,
    };
    expect_ok(
        &handler
            .call(turn_ctx(), vec![prompt_val("hello")], 1)
            .await
            .unwrap(),
    );
    expect_ok(
        &handler
            .call(turn_ctx(), vec![prompt_val("")], 1)
            .await
            .unwrap(),
    );
    let log = chain.call_log.lock().unwrap();
    assert_eq!(
        roles_and_contents(&messages_json(&log[0].body)),
        pairs(&[("system", IDENTITY), ("user", "hello")]),
        "round 1 carries the prompt once"
    );
    assert_eq!(
        roles_and_contents(&messages_json(&log[1].body)),
        pairs(&[
            ("system", IDENTITY),
            ("user", "hello"),
            ("assistant", "hi there")
        ]),
        "round 2's transcript does not repeat it"
    );
}

/// Any other prompt is appended and recorded as before: a different prompt, an empty seed, a
/// seed whose last message is not a user message, and `fresh` mode.
#[test]
fn any_other_prompt_is_appended_and_recorded() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = test_gateway_with(bus, chain);
    let contents = |msgs: &[ChatMessage]| -> Vec<(ChatRole, String)> {
        msgs.iter().map(|m| (m.role, m.content.clone())).collect()
    };

    // A different prompt.
    gw.publish_assembled(AGENT, seed_ending_with("hello"));
    let guest = gw.guest_messages(AGENT, Some(TURN), "hello again", TranscriptMode::Continue);
    assert!(!guest.prompt_in_seed);
    assert_eq!(
        contents(&guest.messages),
        [
            (ChatRole::System, IDENTITY.to_string()),
            (ChatRole::User, "hello".to_string()),
            (ChatRole::User, "hello again".to_string()),
        ]
    );
    // A prompt the seed carries, but not as its last message.
    gw.publish_assembled(
        AGENT,
        Arc::from(vec![
            LlmMessage {
                role: "user".into(),
                content: "hello".into(),
            },
            LlmMessage {
                role: "system".into(),
                content: IDENTITY.into(),
            },
        ]),
    );
    let guest = gw.guest_messages(AGENT, Some(TURN), "hello", TranscriptMode::Continue);
    assert!(!guest.prompt_in_seed);
    assert_eq!(guest.messages.len(), 3);
    // The same text as an assistant message is not the prompt.
    gw.publish_assembled(
        AGENT,
        Arc::from(vec![LlmMessage {
            role: "assistant".into(),
            content: "hello".into(),
        }]),
    );
    let guest = gw.guest_messages(AGENT, Some(TURN), "hello", TranscriptMode::Continue);
    assert!(!guest.prompt_in_seed);
    assert_eq!(guest.messages.len(), 2);
    // `fresh` keeps its meaning: seed ++ prompt.
    gw.publish_assembled(AGENT, seed_ending_with("hello"));
    let guest = gw.guest_messages(AGENT, Some(TURN), "hello", TranscriptMode::Fresh);
    assert!(!guest.prompt_in_seed);
    assert_eq!(guest.messages.len(), 3);
    // An empty seed.
    gw.end_turn(AGENT, TURN);
    let guest = gw.guest_messages(AGENT, Some(TURN), "hello", TranscriptMode::Continue);
    assert!(!guest.prompt_in_seed);
    assert_eq!(
        contents(&guest.messages),
        [(ChatRole::User, "hello".to_string())]
    );
    // What is appended is also recorded: the next round replays it.
    gw.record_generate(
        AGENT,
        TURN,
        "hello",
        &ChatResponse {
            text: "hi".into(),
            model: "m".into(),
            input_tokens: 1,
            output_tokens: 1,
            finish_reason: "stop".into(),
            parsed_output: None,
            tool_calls: Vec::new(),
        },
    );
    let next = gw.build_guest_messages(AGENT, Some(TURN), "", TranscriptMode::Continue);
    assert_eq!(
        contents(&next),
        [
            (ChatRole::User, "hello".to_string()),
            (ChatRole::Assistant, "hi".to_string()),
        ]
    );
}

/// A differing prompt reaches the wire after the seed, and round 2 replays it.
#[tokio::test]
async fn a_differing_prompt_is_still_sent_and_replayed() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response("/v1/chat/completions", Ok(ok_text("sure", 10, 1)));
    chain.push_response("/v1/chat/completions", Ok(ok_text("done", 12, 1)));
    let gw = test_gateway_with(bus, Arc::clone(&chain));
    gw.publish_assembled(AGENT, seed_ending_with("hello"));
    let handler = AgentLlmGenerateHandler {
        gateway: Arc::clone(&gw),
        turn_cost: None,
    };
    expect_ok(
        &handler
            .call(turn_ctx(), vec![prompt_val("summarise it")], 1)
            .await
            .unwrap(),
    );
    expect_ok(
        &handler
            .call(turn_ctx(), vec![prompt_val("")], 1)
            .await
            .unwrap(),
    );
    let log = chain.call_log.lock().unwrap();
    assert_eq!(
        roles_and_contents(&messages_json(&log[0].body)),
        pairs(&[
            ("system", IDENTITY),
            ("user", "hello"),
            ("user", "summarise it")
        ])
    );
    assert_eq!(
        roles_and_contents(&messages_json(&log[1].body)),
        pairs(&[
            ("system", IDENTITY),
            ("user", "hello"),
            ("user", "summarise it"),
            ("assistant", "sure"),
        ])
    );
}

/// The stream path follows the same rule: its request carries the prompt once, and what it
/// records at the end of the stream does not repeat it.
#[tokio::test]
async fn the_stream_path_sends_and_records_the_prompt_once() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    let body = serde_json::json!({
        "choices": [{"message": {"content": "streamed answer"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2},
        "model": "gpt-4o-mini",
    });
    chain.push_response(
        "/v1/chat/completions",
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: serde_json::to_vec(&body).unwrap(),
        }),
    );
    let gw = test_gateway_with(bus, Arc::clone(&chain));
    gw.publish_assembled(AGENT, seed_ending_with("hello"));
    let registry = Arc::new(StreamRegistry::new());
    let stream = AgentLlmStreamHandler {
        gateway: Arc::clone(&gw),
        registry: Arc::clone(&registry),
        turn_cost: None,
    };
    let poll = AgentLlmPollStreamHandler {
        gateway: Arc::clone(&gw),
        registry,
    };
    let handle = match stream
        .call(turn_ctx(), vec![prompt_val("hello")], 1)
        .await
        .unwrap()
        .as_slice()
    {
        [Val::Result(Ok(Some(boxed)))] => match boxed.as_ref() {
            Val::U64(handle) => *handle,
            other => panic!("expected a handle, got {other:?}"),
        },
        other => panic!("expected a stream handle, got {other:?}"),
    };
    let mut done = false;
    for _ in 0..1000 {
        let chunk = poll
            .call(turn_ctx(), vec![Val::U64(handle)], 1)
            .await
            .unwrap();
        let [Val::Result(Ok(Some(record)))] = chunk.as_slice() else {
            panic!("expected a stream chunk, got {chunk:?}");
        };
        let Val::Record(fields) = record.as_ref() else {
            panic!("expected a stream-chunk record, got {record:?}");
        };
        if fields
            .iter()
            .any(|(name, val)| name == "done" && matches!(val, Val::Bool(true)))
        {
            done = true;
            break;
        }
    }
    assert!(done, "the stream must finish");
    let log = chain.call_log.lock().unwrap();
    assert_eq!(
        roles_and_contents(&messages_json(&log[0].body)),
        pairs(&[("system", IDENTITY), ("user", "hello")]),
        "the stream request carries the prompt once"
    );
    drop(log);
    let next = gw.build_guest_messages(AGENT, Some(TURN), "", TranscriptMode::Continue);
    let next: Vec<(ChatRole, String)> = next.iter().map(|m| (m.role, m.content.clone())).collect();
    assert_eq!(
        next,
        [
            (ChatRole::System, IDENTITY.to_string()),
            (ChatRole::User, "hello".to_string()),
            (ChatRole::Assistant, "streamed answer".to_string()),
        ],
        "the recorded transcript does not repeat the prompt"
    );
}

// ── MODULE-010 S6: the L0 view, the fit to the window, one retry after a too-long refusal ────

const COMPLETIONS: &str = "/v1/chat/completions";

/// The openai fixture entry's default model: what a request of the agent's own that names no
/// model is sent with, so the model the agent chats on.
const DEFAULT_MODEL: &str = "gpt-4o-2024-08-06";

fn ok_text_with_call(content: &str, id: &str, name: &str, arguments: &str) -> HttpResponse {
    let body = serde_json::json!({
        "choices": [{
            "message": {
                "content": content,
                "tool_calls": [{
                    "id": id,
                    "type": "function",
                    "function": { "name": name, "arguments": arguments }
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 20, "completion_tokens": 8},
        "model": "gpt-4o-mini",
    });
    HttpResponse {
        status: 200,
        headers: vec![],
        body: serde_json::to_vec(&body).unwrap(),
    }
}

/// How NEAR AI refuses an input past the model's window (witnessed 2026-11-21 on its vLLM
/// stack): a 400 `invalid_request_error` with no code, the overflow said in the message.
const NEAR_TOO_LONG: &[u8] = br#"{"error":{"message":"This model's maximum context length is 32768 tokens. However, your prompt contains at least 32769 input tokens, which exceeds this limit even without any output tokens. Please reduce the length of the input prompt. (parameter=input_tokens, value=32769)","type":"invalid_request_error","param":null,"code":null}}"#;

fn too_long() -> HttpResponse {
    HttpResponse {
        status: 400,
        headers: vec![],
        body: NEAR_TOO_LONG.to_vec(),
    }
}

/// A gateway whose head entry declares `window` tokens for its default model, the entry the
/// agent chats on.
fn gateway_with_window(
    chain: &Arc<MockHttpSecurityChain>,
    window: Option<u32>,
) -> Arc<crate::gateway::LlmGateway> {
    use crate::test_support::{
        fixture_runtime_config, no_op_repetition_guard, MockRunBudget, MockRuntimeConfigProvider,
    };
    let mut cfg = fixture_runtime_config();
    if let Some(window) = window {
        cfg.llm_providers[0]
            .model_context_windows
            .insert(DEFAULT_MODEL.into(), window);
    }
    let gw = crate::gateway::LlmGateway::new(
        Arc::new(MockRuntimeConfigProvider::new(cfg)),
        Arc::clone(chain) as Arc<dyn advance_shared_types::security_validator::HttpSecurityChain>,
        Arc::new(MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        no_op_repetition_guard(),
        "test-agent".into(),
    );
    let gw = Arc::new(gw);
    gw.test_agent_chats_on(AGENT, "openai");
    gw
}

fn publish_seed(gw: &crate::gateway::LlmGateway, history_bytes: usize) {
    let mut seed = vec![LlmMessage {
        role: "system".into(),
        content: IDENTITY.into(),
    }];
    if history_bytes > 0 {
        seed.push(LlmMessage {
            role: "system".into(),
            content: format!(
                "{}{}",
                advance_shared_types::context::RECENT_TURNS_HEADING,
                "h".repeat(history_bytes)
            ),
        });
    }
    gw.publish_assembled(AGENT, Arc::from(seed));
}

fn bodies(chain: &MockHttpSecurityChain) -> Vec<Vec<Value>> {
    chain
        .call_log
        .lock()
        .unwrap()
        .iter()
        .map(|r| messages_json(&r.body))
        .collect()
}

/// The content of the tool-role message answering `call_id`.
fn tool_content(body: &[Value], call_id: &str) -> String {
    body.iter()
        .find(|m| m["role"] == "tool" && m["tool_call_id"] == call_id)
        .and_then(|m| m["content"].as_str())
        .unwrap_or_else(|| panic!("no tool message for {call_id}: {body:?}"))
        .to_string()
}

fn carries_history(body: &[Value]) -> bool {
    body.iter().any(|m| {
        m["content"]
            .as_str()
            .is_some_and(advance_shared_types::context::is_tier3_history)
    })
}

fn generate_handler(gw: &Arc<crate::gateway::LlmGateway>) -> AgentLlmGenerateHandler {
    AgentLlmGenerateHandler {
        gateway: Arc::clone(gw),
        turn_cost: None,
    }
}

/// PRD §11.3.3 Step A: a file the turn read again reaches the next call once — the older
/// result is superseded, and keeps its role and its tool-call id.
#[tokio::test]
async fn l0_a_file_read_twice_reaches_the_next_call_once() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(
        COMPLETIONS,
        Ok(ok_tools("c1", "read", r#"{"path":"plan.md"}"#)),
    );
    chain.push_response(
        COMPLETIONS,
        Ok(ok_tools("c2", "read", r#"{"path":"plan.md"}"#)),
    );
    chain.push_response(COMPLETIONS, Ok(ok_text("done", 30, 2)));
    let gw = test_gateway_with(Arc::new(MockEventBusEmit::default()), Arc::clone(&chain));
    publish_seed(&gw, 0);
    let handler = generate_handler(&gw);
    let ctx = turn_ctx();
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("plan it")], 1)
            .await
            .unwrap(),
    );
    gw.record_tool_result(AGENT, TURN, "c1", "read", "PLAN: the first version");
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("")], 1)
            .await
            .unwrap(),
    );
    gw.record_tool_result(AGENT, TURN, "c2", "read", "PLAN: the second version");
    expect_ok(&handler.call(ctx, vec![prompt_val("")], 1).await.unwrap());

    let bodies = bodies(&chain);
    assert_eq!(bodies.len(), 3);
    assert_eq!(tool_content(&bodies[1], "c1"), "PLAN: the first version");
    assert_eq!(
        tool_content(&bodies[2], "c1"),
        "[superseded: a later read of plan.md replaces this result]"
    );
    assert_eq!(tool_content(&bodies[2], "c2"), "PLAN: the second version");
    // The turn log keeps what the view shortens.
    let raw = gw.take_turn_transcript(AGENT);
    assert!(raw.iter().any(|m| m.content == "PLAN: the first version"));
}

/// PRD §11.3.3 Steps B and C: a read a later write of the file made stale reaches the next
/// call as its skeleton — the call, and the model's conclusion after it.
#[tokio::test]
async fn l0_a_read_a_later_write_made_stale_is_sent_as_its_skeleton() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(
        COMPLETIONS,
        Ok(ok_tools("c1", "read", r#"{"path":"plan.md"}"#)),
    );
    chain.push_response(
        COMPLETIONS,
        Ok(ok_text_with_call(
            "The plan has three steps. I add a fourth.",
            "c2",
            "write",
            r#"{"path":"plan.md","content":"four steps"}"#,
        )),
    );
    chain.push_response(COMPLETIONS, Ok(ok_text("done", 30, 2)));
    let gw = test_gateway_with(Arc::new(MockEventBusEmit::default()), Arc::clone(&chain));
    publish_seed(&gw, 0);
    let handler = generate_handler(&gw);
    let ctx = turn_ctx();
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("extend the plan")], 1)
            .await
            .unwrap(),
    );
    gw.record_tool_result(AGENT, TURN, "c1", "read", "1. Sow 2. Water 3. Wait");
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("")], 1)
            .await
            .unwrap(),
    );
    gw.record_tool_result(AGENT, TURN, "c2", "write", "wrote plan.md");
    expect_ok(&handler.call(ctx, vec![prompt_val("")], 1).await.unwrap());

    let bodies = bodies(&chain);
    assert_eq!(tool_content(&bodies[1], "c1"), "1. Sow 2. Water 3. Wait");
    assert_eq!(
        tool_content(&bodies[2], "c1"),
        "[collapsed] read(path=plan.md) → The plan has three steps."
    );
    assert_eq!(tool_content(&bodies[2], "c2"), "wrote plan.md");
}

/// A request inside the window is sent with its history.
#[tokio::test]
async fn a_request_inside_the_window_keeps_the_seed_history() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(COMPLETIONS, Ok(ok_text("ok", 30, 2)));
    let gw = gateway_with_window(&chain, Some(100_000));
    publish_seed(&gw, 8_000);
    expect_ok(
        &generate_handler(&gw)
            .call(turn_ctx(), vec![prompt_val("go")], 1)
            .await
            .unwrap(),
    );
    assert!(carries_history(&bodies(&chain)[0]));
}

/// Over the window, the seed's Tier 3 history goes first; the identity and the prompt stay.
#[tokio::test]
async fn an_over_window_request_takes_the_seed_history_out_first() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(COMPLETIONS, Ok(ok_text("ok", 30, 2)));
    // 2 000 tokens less the 300-token reserve: no room for 8 KB of history.
    let gw = gateway_with_window(&chain, Some(2_000));
    assert_eq!(gw.chat_budget_for(AGENT), Some(1_700));
    publish_seed(&gw, 8_000);
    expect_ok(
        &generate_handler(&gw)
            .call(turn_ctx(), vec![prompt_val("go")], 1)
            .await
            .unwrap(),
    );
    let body = &bodies(&chain)[0];
    assert!(!carries_history(body), "{body:?}");
    assert_eq!(body[0]["content"], IDENTITY);
    assert_eq!(body.last().unwrap()["content"], "go");
}

/// Then the turn's oldest results are cut to one line; the last two stay whole.
#[tokio::test]
async fn then_the_turns_oldest_results_are_cut_and_its_last_two_kept() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    for (id, path) in [("c1", "a.md"), ("c2", "b.md"), ("c3", "c.md")] {
        let args = serde_json::json!({ "path": path }).to_string();
        chain.push_response(COMPLETIONS, Ok(ok_tools(id, "read", &args)));
    }
    chain.push_response(COMPLETIONS, Ok(ok_text("done", 30, 2)));
    let gw = gateway_with_window(&chain, Some(2_000));
    publish_seed(&gw, 0);
    let handler = generate_handler(&gw);
    let ctx = turn_ctx();
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("read three")], 1)
            .await
            .unwrap(),
    );
    for id in ["c1", "c2", "c3"] {
        gw.record_tool_result(AGENT, TURN, id, "read", &"r".repeat(3_000));
        expect_ok(
            &handler
                .call(ctx.clone(), vec![prompt_val("")], 1)
                .await
                .unwrap(),
        );
    }
    let bodies = bodies(&chain);
    assert_eq!(bodies.len(), 4);
    // Two results fit whole.
    assert_eq!(tool_content(&bodies[2], "c1").len(), 3_000);
    // Three do not: the oldest is cut, the last two are whole.
    assert_eq!(
        tool_content(&bodies[3], "c1"),
        "[cut to fit the model's context window: the result of read(path=a.md), 3000 bytes]"
    );
    assert_eq!(tool_content(&bodies[3], "c2").len(), 3_000);
    assert_eq!(tool_content(&bodies[3], "c3").len(), 3_000);
}

/// A request the provider refuses as too long is sent once more, fitted to 80 % of its size:
/// without the history the window it was budgeted with did not rule out.
#[tokio::test]
async fn a_request_refused_as_too_long_is_sent_once_more_smaller() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(COMPLETIONS, Ok(too_long()));
    chain.push_response(COMPLETIONS, Ok(ok_text("answered", 30, 2)));
    let gw = test_gateway_with(Arc::new(MockEventBusEmit::default()), Arc::clone(&chain));
    publish_seed(&gw, 8_000);
    expect_ok(
        &generate_handler(&gw)
            .call(turn_ctx(), vec![prompt_val("go")], 1)
            .await
            .unwrap(),
    );
    let bodies = bodies(&chain);
    assert_eq!(bodies.len(), 2);
    assert!(carries_history(&bodies[0]));
    assert!(!carries_history(&bodies[1]));
    assert_eq!(bodies[1][0]["content"], IDENTITY);
    assert_eq!(bodies[1].last().unwrap()["content"], "go");
}

/// A second refusal goes back to the guest; nothing is sent a third time.
#[tokio::test]
async fn a_second_too_long_refusal_goes_back_to_the_guest() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(COMPLETIONS, Ok(too_long()));
    chain.push_response(COMPLETIONS, Ok(too_long()));
    let gw = test_gateway_with(Arc::new(MockEventBusEmit::default()), Arc::clone(&chain));
    publish_seed(&gw, 8_000);
    let out = generate_handler(&gw)
        .call(turn_ctx(), vec![prompt_val("go")], 1)
        .await
        .unwrap();
    assert!(matches!(out.as_slice(), [Val::Result(Err(_))]), "{out:?}");
    assert_eq!(bodies(&chain).len(), 2);
}

/// A refused request with nothing to take out goes back to the guest at once.
#[tokio::test]
async fn a_too_long_refusal_with_nothing_to_cut_is_not_sent_again() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(COMPLETIONS, Ok(too_long()));
    let gw = test_gateway_with(Arc::new(MockEventBusEmit::default()), Arc::clone(&chain));
    publish_seed(&gw, 0);
    let out = generate_handler(&gw)
        .call(turn_ctx(), vec![prompt_val("go")], 1)
        .await
        .unwrap();
    assert!(matches!(out.as_slice(), [Val::Result(Err(_))]), "{out:?}");
    assert_eq!(bodies(&chain).len(), 1);
}

/// The stream path takes the same one retry: its first head is refused as too long, the
/// second begins without the history.
#[tokio::test]
async fn a_stream_refused_as_too_long_begins_once_more_smaller() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_stream(COMPLETIONS, 400, vec![Ok(NEAR_TOO_LONG.to_vec())]);
    let body = serde_json::json!({
        "choices": [{"message": {"content": "streamed answer"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 2},
        "model": "gpt-4o-mini",
    });
    chain.push_response(
        COMPLETIONS,
        Ok(HttpResponse {
            status: 200,
            headers: vec![],
            body: serde_json::to_vec(&body).unwrap(),
        }),
    );
    let gw = test_gateway_with(Arc::new(MockEventBusEmit::default()), Arc::clone(&chain));
    publish_seed(&gw, 8_000);
    let stream = AgentLlmStreamHandler {
        gateway: Arc::clone(&gw),
        registry: Arc::new(StreamRegistry::new()),
        turn_cost: None,
    };
    let out = stream
        .call(turn_ctx(), vec![prompt_val("go")], 1)
        .await
        .unwrap();
    assert!(
        matches!(out.as_slice(), [Val::Result(Ok(Some(_)))]),
        "the second begin returns a handle: {out:?}"
    );
    let bodies = bodies(&chain);
    assert_eq!(bodies.len(), 2);
    assert!(carries_history(&bodies[0]));
    assert!(!carries_history(&bodies[1]));
}

/// MODULE-010 B1: the result of a call that failed reads and changes nothing. A write the
/// dispatcher refused leaves the earlier read of the file whole, and the turn log marks the
/// refused result.
#[tokio::test]
async fn l0_a_refused_write_leaves_the_read_before_it_whole() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(
        COMPLETIONS,
        Ok(ok_tools("c1", "read", r#"{"path":"plan.md"}"#)),
    );
    chain.push_response(
        COMPLETIONS,
        Ok(ok_text_with_call(
            "The plan has three steps. I add a fourth.",
            "c2",
            "write",
            r#"{"path":"plan.md","content":"four steps"}"#,
        )),
    );
    chain.push_response(COMPLETIONS, Ok(ok_text("done", 30, 2)));
    let gw = test_gateway_with(Arc::new(MockEventBusEmit::default()), Arc::clone(&chain));
    publish_seed(&gw, 0);
    let handler = generate_handler(&gw);
    let ctx = turn_ctx();
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("extend the plan")], 1)
            .await
            .unwrap(),
    );
    gw.record_tool_result(AGENT, TURN, "c1", "read", "1. Sow 2. Water 3. Wait");
    expect_ok(
        &handler
            .call(ctx.clone(), vec![prompt_val("")], 1)
            .await
            .unwrap(),
    );
    gw.record_tool_outcome(AGENT, TURN, "c2", "write", "refused: not granted", true);
    expect_ok(&handler.call(ctx, vec![prompt_val("")], 1).await.unwrap());

    let bodies = bodies(&chain);
    assert_eq!(tool_content(&bodies[2], "c1"), "1. Sow 2. Water 3. Wait");
    assert_eq!(tool_content(&bodies[2], "c2"), "refused: not granted");
    let logged =
        advance_shared_types::turn_log::TurnTranscriptSource::take_turn_transcript(&*gw, AGENT);
    let results: Vec<(Option<&str>, bool)> = logged
        .iter()
        .filter(|m| m.role == "tool")
        .map(|m| (m.tool_call_id.as_deref(), m.is_error))
        .collect();
    assert_eq!(results, [(Some("c1"), false), (Some("c2"), true)]);
}

/// A result for a call the transcript does not hold goes in as a user note; when its call
/// failed, the note says so.
#[tokio::test]
async fn a_failed_result_for_no_pending_call_says_it_failed() {
    let chain = Arc::new(MockHttpSecurityChain::default());
    let gw = test_gateway_with(Arc::new(MockEventBusEmit::default()), Arc::clone(&chain));
    gw.record_tool_outcome(AGENT, TURN, "zz", "write", "refused: not granted", true);
    let logged =
        advance_shared_types::turn_log::TurnTranscriptSource::take_turn_transcript(&*gw, AGENT);
    let last = logged.last().expect("the result is recorded");
    assert_eq!(last.role, "user");
    assert!(
        last.content.starts_with("[tool result: write (failed)]"),
        "{}",
        last.content
    );
}

#[tokio::test]
async fn agent_cli_callable_emulation_drives_multi_turn_tool_loop_and_flattens_history() {
    use advance_runtime::config::{
        AgentCliSpec, AgentCliVendor, InferenceBackendClass, ProviderAuthSource, ProviderBackend,
    };
    use advance_shared_types::inference::{
        InferenceBackendError, InferenceBackendPort, InferenceBackendRegistry,
        InferenceChatRequest, InferenceChatResponse, InferenceEmbedRequest, InferenceEmbedResponse,
        InferenceStream, InferenceStreamHead,
    };

    struct MockCliPort {
        seen: Mutex<Vec<InferenceChatRequest>>,
        replies: Mutex<std::collections::VecDeque<String>>,
    }

    #[async_trait::async_trait]
    impl InferenceBackendPort for MockCliPort {
        async fn chat(
            &self,
            req: InferenceChatRequest,
        ) -> Result<InferenceChatResponse, InferenceBackendError> {
            self.seen.lock().unwrap().push(req.clone());
            let text = self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("scripted reply available");
            Ok(InferenceChatResponse {
                text,
                model: req.model,
                input_tokens: 18,
                output_tokens: 9,
                finish_reason: "stop".into(),
                tool_calls: Vec::new(),
            })
        }
        async fn embed(
            &self,
            _req: InferenceEmbedRequest,
        ) -> Result<InferenceEmbedResponse, InferenceBackendError> {
            Err(InferenceBackendError::Unwired)
        }
        async fn start_stream(
            &self,
            _req: InferenceChatRequest,
        ) -> Result<(InferenceStreamHead, Box<dyn InferenceStream>), InferenceBackendError>
        {
            Err(InferenceBackendError::Unwired)
        }
        fn is_wired(&self) -> bool {
            true
        }
    }

    let port = Arc::new(MockCliPort {
        seen: Mutex::new(Vec::new()),
        replies: Mutex::new(std::collections::VecDeque::from([
            "Inspecting file.\n<tool_call>{\"name\":\"read\",\"arguments\":{\"path\":\"notes.md\"}}</tool_call>".to_string(),
            "Summary: all clear.".to_string(),
        ])),
    });
    let mut backends = InferenceBackendRegistry::new();
    backends.insert(
        "claude-cli",
        Arc::clone(&port) as Arc<dyn InferenceBackendPort>,
    );

    let mut cfg = fixture_runtime_config();
    let mut aliases = std::collections::HashMap::new();
    aliases.insert("sonnet".into(), "sonnet".into());
    cfg.llm_providers = vec![advance_runtime::config::LlmProviderConfig {
        id: "claude-cli".into(),
        endpoint: String::new(),
        api_key_secret: "unused".into(),
        model_aliases: aliases,
        cost_per_mtoken_in: 0.0,
        cost_per_mtoken_out: 0.0,
        cost_per_mtoken_cache_read: None,
        cost_per_mtoken_cache_write: None,
        cost_per_mtoken_cache_write_1h: None,
        rate_limit: None,
        retry_default: None,
        backend: Some(ProviderBackend::OpenAiChat),
        auth_scheme: None,
        backend_class: InferenceBackendClass::AgentCli,
        embedding_model: None,
        sidecar: None,
        profile_id: None,
        device_id: None,
        agent_cli: Some(AgentCliSpec {
            vendor: AgentCliVendor::Claude,
            command: "/usr/bin/true".into(),
            args: vec![],
        }),
        auth_source: ProviderAuthSource::ApiKey,
        generate_timeout_secs: None,
        reasoning_effort: None,
        system_messages: None,
        model_context_windows: Default::default(),
        private_inference: None,
        embedding_only: false,
    }];

    let cli_chain = Arc::new(MockHttpSecurityChain::default());
    let gw = crate::gateway::LlmGateway::new(
        Arc::new(crate::test_support::MockRuntimeConfigProvider::new(cfg)),
        Arc::clone(&cli_chain)
            as Arc<dyn advance_shared_types::security_validator::HttpSecurityChain>,
        Arc::new(crate::test_support::MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        crate::test_support::no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_inference_backends(backends)
    .with_live_streaming(
        cli_chain as Arc<dyn advance_shared_types::traits::HttpStreamingChain>,
        Arc::new(cap_http::DefaultLeakDetector::default()),
    );
    let gw = Arc::new(gw);
    gw.set_callable_catalog(Arc::new(OneTool));
    publish_seed(&gw, 0);

    let handler = generate_handler(&gw);
    let ctx = turn_ctx();
    let first = handler
        .call(ctx.clone(), vec![callables_val("check notes.md")], 1)
        .await
        .unwrap();
    let envelope_bytes = parsed_output(&first).expect("emulated tool call envelope");
    let envelope: Value = serde_json::from_slice(&envelope_bytes).unwrap();
    assert_eq!(
        envelope,
        serde_json::json!({
            "tool_calls": [{
                "id": "emul_call_1",
                "name": "read",
                "arguments": "{\"path\":\"notes.md\"}"
            }]
        })
    );
    let [Val::Result(Ok(Some(first_rec)))] = first.as_slice() else {
        panic!("expected Ok record");
    };
    let Val::Record(first_fields) = first_rec.as_ref() else {
        panic!("expected record");
    };
    assert!(first_fields
        .iter()
        .any(|(k, v)| k == "text" && matches!(v, Val::String(s) if s == "Inspecting file.")));
    assert!(first_fields
        .iter()
        .any(|(k, v)| k == "finish-reason" && matches!(v, Val::String(s) if s == "tool_calls")));

    gw.record_tool_result(AGENT, TURN, "emul_call_1", "read", "Note contents: green");

    // Follow-up turn omits `callables` (`prompt_val("")`), verifying prior tool history still flattens.
    let second = handler.call(ctx, vec![prompt_val("")], 1).await.unwrap();
    assert!(parsed_output(&second).is_none());
    let [Val::Result(Ok(Some(second_rec)))] = second.as_slice() else {
        panic!("expected Ok record");
    };
    let Val::Record(second_fields) = second_rec.as_ref() else {
        panic!("expected record");
    };
    assert!(second_fields
        .iter()
        .any(|(k, v)| k == "text" && matches!(v, Val::String(s) if s == "Summary: all clear.")));

    let seen = port.seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(
        seen[0].tools.is_none(),
        "emulated request strips wire tools"
    );
    assert!(seen[0]
        .messages
        .iter()
        .any(|m| m.role == "system" && m.content.contains("# Tool Calling Protocol")));
    assert!(seen[1]
        .messages
        .iter()
        .any(|m| m.role == "assistant" && m.content.contains("<tool_call>")));
    assert!(seen[1].messages.iter().any(|m| m.role == "user"
        && m.content
            .contains("[tool_result id=emul_call_1]\nNote contents: green")));
}

#[tokio::test]
async fn live_stream_surfaces_emulated_and_native_anthropic_tool_calls_at_terminal() {
    use crate::capability::{CapabilityDescriptor, ToolCallingLevel};
    use crate::catalog::{
        CatalogTier, ModelProfile, ModelProfileCatalog, ProfileKey, ProfileQuirks,
    };

    // Case A: Non-native catalog profile over live SSE stream withholds `<tool_call>` from deltas
    // and surfaces `parsed-output` on the terminal chunk.
    let chain = Arc::new(MockHttpSecurityChain::default());
    let sse_chunks = vec![
        Ok(b"data: {\"choices\":[{\"delta\":{\"content\":\"Checking. <tool_\"}}]}\n\n".to_vec()),
        Ok(b"data: {\"choices\":[{\"delta\":{\"content\":\"call>{\\\"name\\\":\\\"read\\\",\\\"arguments\\\":{\\\"path\\\":\\\"live.md\\\"}}</tool_call>\"}}]}\n\n".to_vec()),
        Ok(b"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":9}}\n\n".to_vec()),
        Ok(b"data: [DONE]\n\n".to_vec()),
    ];
    chain.push_stream(COMPLETIONS, 200, sse_chunks);

    let mut catalog = ModelProfileCatalog::default();
    catalog
        .insert(
            "disabled-tools-profile".to_string(),
            ModelProfile {
                key: ProfileKey {
                    model_version: "v1".into(),
                    quantization: "fp16".into(),
                    backend: "cloud".into(),
                    chat_template: "chatml".into(),
                    tool_parser: "none".into(),
                },
                tier: CatalogTier::Stable,
                licence: "Apache-2.0".into(),
                benchmark_provenance: None,
                quirks: ProfileQuirks::default(),
                capabilities: CapabilityDescriptor {
                    tool_calling: ToolCallingLevel::Disabled,
                    ..CapabilityDescriptor::unbound_cloud_http()
                },
            },
        )
        .unwrap();
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers.truncate(1);
    cfg.llm_providers[0].profile_id = Some("disabled-tools-profile".into());

    let gw = crate::gateway::LlmGateway::new(
        Arc::new(crate::test_support::MockRuntimeConfigProvider::new(cfg)),
        Arc::clone(&chain) as Arc<dyn advance_shared_types::security_validator::HttpSecurityChain>,
        Arc::new(crate::test_support::MockRunBudget::default()),
        Arc::new(MockEventBusEmit::default()),
        crate::test_support::no_op_repetition_guard(),
        "test-agent".into(),
    )
    .with_catalog(catalog)
    .with_live_streaming(
        Arc::clone(&chain) as Arc<dyn advance_shared_types::traits::HttpStreamingChain>,
        Arc::new(cap_http::DefaultLeakDetector::default()),
    );
    let gw = Arc::new(gw);
    gw.set_callable_catalog(Arc::new(OneTool));
    publish_seed(&gw, 0);

    let registry = Arc::new(StreamRegistry::new());
    let stream = AgentLlmStreamHandler {
        gateway: Arc::clone(&gw),
        registry: Arc::clone(&registry),
        turn_cost: None,
    };
    let poll = AgentLlmPollStreamHandler {
        gateway: Arc::clone(&gw),
        registry: Arc::clone(&registry),
    };
    let begun = stream
        .call(turn_ctx(), vec![callables_val("read live.md")], 1)
        .await
        .unwrap();
    let handle = match begun.as_slice() {
        [Val::Result(Ok(Some(b)))] => match b.as_ref() {
            Val::U64(h) => *h,
            other => panic!("expected u64 handle, got {other:?}"),
        },
        other => panic!("expected Ok handle, got {other:?}"),
    };

    let mut streamed_deltas = String::new();
    let mut terminal_response: Option<Val> = None;
    for _ in 0..200 {
        let out = poll
            .call(turn_ctx(), vec![Val::U64(handle)], 1)
            .await
            .unwrap();
        let [Val::Result(Ok(Some(rec)))] = out.as_slice() else {
            panic!("expected stream chunk, got {out:?}");
        };
        let Val::Record(fields) = rec.as_ref() else {
            panic!("expected record");
        };
        if let Some((_, Val::Option(Some(d)))) = fields.iter().find(|(k, _)| k == "delta") {
            if let Val::String(s) = d.as_ref() {
                streamed_deltas.push_str(s);
            }
        }
        let is_done = fields
            .iter()
            .any(|(k, v)| k == "done" && matches!(v, Val::Bool(true)));
        if is_done {
            if let Some((_, Val::Option(Some(resp)))) = fields.iter().find(|(k, _)| k == "response")
            {
                terminal_response = Some((**resp).clone());
            }
            break;
        }
    }
    assert_eq!(streamed_deltas, "Checking. ");
    assert!(!streamed_deltas.contains("<tool_call>"));
    let term = terminal_response.expect("terminal response present");
    let wrapped = [Val::Result(Ok(Some(Box::new(term))))];
    let emul_bytes = parsed_output(&wrapped).expect("emulated live tool call");
    let emul_json: Value = serde_json::from_slice(&emul_bytes).unwrap();
    assert_eq!(
        emul_json,
        serde_json::json!({
            "tool_calls": [{
                "id": "emul_call_1",
                "name": "read",
                "arguments": "{\"path\":\"live.md\"}"
            }]
        })
    );

    // Case B: Native Anthropic SSE `tool_use` + `input_json_delta` folds into terminal `parsed-output`.
    let anth_chain = Arc::new(MockHttpSecurityChain::default());
    let anth_sse = vec![
        Ok(b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":18}}}\n\n".to_vec()),
        Ok(b"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_live_1\",\"name\":\"read\",\"input\":{}}}\n\n".to_vec()),
        Ok(b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"anth.md\\\"}\"}}\n\n".to_vec()),
        Ok(b"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":11}}\n\n".to_vec()),
        Ok(b"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n".to_vec()),
    ];
    anth_chain.push_stream("/v1/messages", 200, anth_sse);
    let mut anth_cfg = fixture_runtime_config();
    anth_cfg.llm_providers.remove(0); // leave anthropic as head
    anth_cfg.llm_providers[0].backend =
        Some(advance_runtime::config::ProviderBackend::AnthropicMessages);
    let anth_gw = test_gateway_with_config(
        Arc::new(MockEventBusEmit::default()),
        Arc::clone(&anth_chain),
        anth_cfg,
    );
    anth_gw.set_callable_catalog(Arc::new(OneTool));
    publish_seed(&anth_gw, 0);

    let anth_reg = Arc::new(StreamRegistry::new());
    let anth_stream = AgentLlmStreamHandler {
        gateway: Arc::clone(&anth_gw),
        registry: Arc::clone(&anth_reg),
        turn_cost: None,
    };
    let anth_poll = AgentLlmPollStreamHandler {
        gateway: Arc::clone(&anth_gw),
        registry: Arc::clone(&anth_reg),
    };
    let anth_begun = anth_stream
        .call(
            HostCallContext {
                turn_id: Some("turn-anth".into()),
                transcript_scope: Some("turn-anth".into()),
                ..turn_ctx()
            },
            vec![callables_val("read anth.md")],
            1,
        )
        .await
        .unwrap();
    let anth_handle = match anth_begun.as_slice() {
        [Val::Result(Ok(Some(b)))] => match b.as_ref() {
            Val::U64(h) => *h,
            other => panic!("expected u64 handle, got {other:?}"),
        },
        other => panic!("expected Ok handle, got {other:?}"),
    };
    let mut anth_term: Option<Val> = None;
    for _ in 0..200 {
        let out = anth_poll
            .call(
                HostCallContext {
                    turn_id: Some("turn-anth".into()),
                    transcript_scope: Some("turn-anth".into()),
                    ..turn_ctx()
                },
                vec![Val::U64(anth_handle)],
                1,
            )
            .await
            .unwrap();
        let [Val::Result(Ok(Some(rec)))] = out.as_slice() else {
            panic!("expected stream chunk, got {out:?}");
        };
        let Val::Record(fields) = rec.as_ref() else {
            panic!("expected record");
        };
        if fields
            .iter()
            .any(|(k, v)| k == "done" && matches!(v, Val::Bool(true)))
        {
            if let Some((_, Val::Option(Some(resp)))) = fields.iter().find(|(k, _)| k == "response")
            {
                anth_term = Some((**resp).clone());
            }
            break;
        }
    }
    let anth_wrapped = [Val::Result(Ok(Some(Box::new(
        anth_term.expect("anthropic terminal response"),
    ))))];
    let anth_bytes = parsed_output(&anth_wrapped).expect("anthropic streamed tool call");
    let anth_json: Value = serde_json::from_slice(&anth_bytes).unwrap();
    assert_eq!(
        anth_json,
        serde_json::json!({
            "tool_calls": [{
                "id": "toolu_live_1",
                "name": "read",
                "arguments": "{\"path\":\"anth.md\"}"
            }]
        })
    );
}

#[tokio::test]
async fn turn_fit_emits_numeric_telemetry_on_preflight_trim_and_overflow_refit() {
    // Preflight trim: small declared window drops Tier 3 seed history and emits `llm.turn_fit`.
    let bus_pre = Arc::new(MockEventBusEmit::default());
    let chain_pre = Arc::new(MockHttpSecurityChain::default());
    chain_pre.push_response(COMPLETIONS, Ok(ok_text("trimmed-ok", 20, 4)));
    let mut cfg = fixture_runtime_config();
    cfg.llm_providers[0]
        .model_context_windows
        .insert(DEFAULT_MODEL.into(), 2_000);
    let gw_pre = test_gateway_with_config(Arc::clone(&bus_pre), Arc::clone(&chain_pre), cfg);
    gw_pre.test_agent_chats_on(AGENT, "openai");
    publish_seed(&gw_pre, 8_000);
    expect_ok(
        &generate_handler(&gw_pre)
            .call(
                HostCallContext {
                    iteration: Some(3),
                    ..turn_ctx()
                },
                vec![prompt_val("secret-user-prompt-do-not-leak")],
                1,
            )
            .await
            .unwrap(),
    );
    let pre_events: Vec<_> = bus_pre
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.event_type == crate::events::LLM_TURN_FIT)
        .cloned()
        .collect();
    assert_eq!(pre_events.len(), 1);
    assert_eq!(pre_events[0].payload["phase"], "preflight");
    assert_eq!(pre_events[0].payload["history_dropped"], 1);
    assert_eq!(pre_events[0].payload["results_cut"], 0);
    assert_eq!(pre_events[0].payload["iteration"], 3);
    assert!(
        pre_events[0].payload["tokens_before"].as_u64().unwrap()
            > pre_events[0].payload["tokens_after"].as_u64().unwrap()
    );
    assert!(
        !pre_events[0]
            .payload
            .to_string()
            .contains("secret-user-prompt-do-not-leak"),
        "turn_fit payload must never leak prompt content"
    );

    // Overflow retry: upstream refuses as too long; refit shrinks to 80% and emits `overflow_retry`.
    let bus_ovf = Arc::new(MockEventBusEmit::default());
    let chain_ovf = Arc::new(MockHttpSecurityChain::default());
    chain_ovf.push_response(COMPLETIONS, Ok(too_long()));
    chain_ovf.push_response(COMPLETIONS, Ok(ok_text("recovered", 20, 4)));
    let gw_ovf = test_gateway_with(Arc::clone(&bus_ovf), Arc::clone(&chain_ovf));
    publish_seed(&gw_ovf, 8_000);
    expect_ok(
        &generate_handler(&gw_ovf)
            .call(turn_ctx(), vec![prompt_val("secret-overflow-prompt")], 1)
            .await
            .unwrap(),
    );
    let ovf_events: Vec<_> = bus_ovf
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.event_type == crate::events::LLM_TURN_FIT)
        .cloned()
        .collect();
    assert_eq!(ovf_events.len(), 1);
    assert_eq!(ovf_events[0].payload["phase"], "overflow_retry");
    assert_eq!(ovf_events[0].payload["history_dropped"], 1);
    assert!(
        !ovf_events[0]
            .payload
            .to_string()
            .contains("secret-overflow-prompt"),
        "overflow turn_fit payload must never leak prompt content"
    );
}

#[tokio::test]
async fn tool_result_images_age_out_older_frames_compact_ephemeral_history_and_fallback_on_400() {
    let bus = Arc::new(MockEventBusEmit::default());
    let chain = Arc::new(MockHttpSecurityChain::default());
    chain.push_response(
        COMPLETIONS,
        Ok(ok_tools("c1", "computer_use__observe", "{}")),
    );
    chain.push_response(
        COMPLETIONS,
        Ok(ok_tools("c2", "computer_use__click", "{\"id\":1}")),
    );
    chain.push_response(
        COMPLETIONS,
        Ok(ok_tools("c3", "computer_use__click", "{\"id\":2}")),
    );
    chain.push_response(
        COMPLETIONS,
        Ok(ok_tools("c4", "computer_use__sequence", "{\"steps\":[]}")),
    );
    // Simulate a text-only upstream rejecting image_url with HTTP 400 on the first attempt of hop 5,
    // followed by 200 OK when gateway retries without the image attachment.
    chain.push_response(
        COMPLETIONS,
        Ok(HttpResponse {
            status: 400,
            headers: vec![],
            body: br#"{"error":{"type":"invalid_request_error","message":"image_url is not supported by this model"}}"#.to_vec(),
        }),
    );
    chain.push_response(COMPLETIONS, Ok(ok_text("Task completed.", 42, 6)));

    let gw = test_gateway_with(Arc::clone(&bus), Arc::clone(&chain));
    let handler = generate_handler(&gw);

    // Hop 1 -> c1
    expect_ok(
        &handler
            .call(turn_ctx(), vec![prompt_val("Complete checkout")], 1)
            .await
            .unwrap(),
    );

    let obs_json = |step: usize| {
        serde_json::json!({
            "__ephemeral_observation": true,
            "observation": format!("[Safari] Checkout Step {step}"),
            "elements": [
                {"id": 1, "role": "button", "label": "Continue"},
                {"id": 2, "role": "textfield", "label": "Email"},
            ]
        })
        .to_string()
    };

    for (idx, cid) in [(1usize, "c1"), (2, "c2"), (3, "c3"), (4, "c4")] {
        let img = crate::ToolResultImage {
            mime: "image/jpeg".into(),
            data_base64: format!("FRAMEB64STEP{idx}"),
        };
        gw.record_tool_outcome_with_images(
            AGENT,
            TURN,
            cid,
            "computer_use__click",
            &obs_json(idx),
            &[img],
            false,
        );
        expect_ok(
            &handler
                .call(turn_ctx(), vec![prompt_val("")], 1)
                .await
                .unwrap(),
        );
    }

    let bodies = sent_bodies(&chain);
    // 1 initial + 3 intermediate + 1 image-400 + 1 text-only fallback = 6 HTTP calls.
    assert_eq!(bodies.len(), 6);

    // Hop 2 (index 1) must include FRAMEB64STEP1 right after tool c1.
    let hop2_str = bodies[1].to_string();
    assert!(hop2_str.contains("data:image/jpeg;base64,FRAMEB64STEP1"));

    // Hop 5 first attempt (index 4) must ONLY include FRAMEB64STEP4 (steps 1..3 aged out!),
    // AND must have L0-compacted c1 & c2 while keeping c3 & c4 intact!
    let hop5_first = bodies[4].to_string();
    assert!(hop5_first.contains("data:image/jpeg;base64,FRAMEB64STEP4"));
    assert!(!hop5_first.contains("FRAMEB64STEP1"));
    assert!(!hop5_first.contains("FRAMEB64STEP2"));
    assert!(!hop5_first.contains("FRAMEB64STEP3"));
    let hop5_msgs = bodies[4]["messages"].as_array().expect("messages array");
    let tool_contents: Vec<&str> = hop5_msgs
        .iter()
        .filter(|m| m["role"] == "tool")
        .filter_map(|m| m["content"].as_str())
        .collect();
    assert_eq!(tool_contents.len(), 4);
    assert!(
        tool_contents[0]
            .starts_with("[collapsed] computer_use__observe → [Safari] Checkout Step 1"),
        "oldest observation compacted: {}",
        tool_contents[0]
    );
    assert!(
        tool_contents[1].starts_with("[collapsed] computer_use__click → [Safari] Checkout Step 2"),
        "second observation compacted: {}",
        tool_contents[1]
    );
    assert!(
        tool_contents[2].contains("\"elements\""),
        "third observation kept intact"
    );
    assert!(
        tool_contents[3].contains("\"elements\""),
        "fourth observation kept intact"
    );

    // Hop 5 fallback attempt (index 5) stripped the image after HTTP 400 and succeeded!
    let hop5_fallback = bodies[5].to_string();
    assert!(!hop5_fallback.contains("FRAMEB64STEP4"));

    // Persisted turn transcript must contain ZERO base64 image strings.
    let persisted = advance_shared_types::turn_log::TurnTranscriptSource::take_turn_transcript(
        gw.as_ref(),
        AGENT,
    );
    assert!(!persisted.is_empty());
    for m in &persisted {
        assert!(!m.content.contains("FRAMEB64STEP"));
    }
}

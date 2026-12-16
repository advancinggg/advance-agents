//! End-to-end composition witness for conversational multi-agent creation,
//! delegation, sub-agent delegation, lifecycle management, and clean teardown.

use std::net::{IpAddr, SocketAddr};
use std::panic::AssertUnwindSafe;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::FutureExt;

use advance_runtime_compose::test_support::fixture::assert_gone_for_home;
use advance_runtime_compose::test_support::fixture::inference::provider_yaml;
use advance_runtime_compose::test_support::fixture::{
    mint_session, CapDecl, FixtureDriver, FixtureHome, FixtureHomeSpec, Http, FIXTURE_MASTER_KEY,
    ROOT_MAILBOX,
};
use advance_runtime_compose::test_support::{
    ComposeFailpoints, ComposeProbe, LlmSecurityOverride, MemoryComposeLog,
};
use advance_runtime_compose::{compose, Zeroizing};
use advance_shared_types::security_validator::{HttpRequest, HttpResponse, RedirectCheck};
use cap_http::{DefaultSsrfGuard, ExecutorError, HttpExecutor, MockResolver};
use cap_secrets::{FileSecretStorage, SecretStore};
use serde_json::{json, Value};

const CALLABLES_CORE: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-callables.core.wasm");

const PEER_HOST: &str = "llm.multi-agent.test";
const PEER_ENDPOINT: &str = "https://llm.multi-agent.test";
const CHAT_URL: &str = "https://llm.multi-agent.test/v1/chat/completions";
const PROVIDER_ID: &str = "scripted";
const API_KEY_SECRET: &str = "scripted-api-key";
const WAIT: Duration = Duration::from_secs(15);
const POLL: Duration = Duration::from_millis(40);

fn scripted_entry_item() -> String {
    format!(
        "  - id: {PROVIDER_ID}\n    endpoint: {PEER_ENDPOINT}\n    api-key-secret: {API_KEY_SECRET}\n    model-aliases: {{ default: scripted-model }}\n    cost-per-mtoken-in: 1.0\n    cost-per-mtoken-out: 2.0\n    rate-limit: {{ requests-per-minute: 1000, tokens-per-minute: 1000000 }}\n"
    )
}

fn seed_api_key(home: &Path) {
    let storage = Arc::new(
        FileSecretStorage::open(home.join(".advance/secrets.json")).expect("open secrets.json"),
    );
    SecretStore::new(Zeroizing::new(FIXTURE_MASTER_KEY), storage)
        .store(API_KEY_SECRET, "scripted-key-value")
        .expect("store API key");
}

struct MultiAgentPeer {
    bodies: Mutex<Vec<Value>>,
}

impl MultiAgentPeer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            bodies: Mutex::new(Vec::new()),
        })
    }

    fn security(self: &Arc<Self>) -> LlmSecurityOverride {
        let resolver = MockResolver::new().with(
            PEER_HOST,
            vec!["8.8.8.8".parse::<IpAddr>().expect("public ip")],
        );
        LlmSecurityOverride {
            ssrf: Arc::new(DefaultSsrfGuard::with_resolver(Box::new(resolver))),
            executor: Arc::clone(self) as Arc<dyn HttpExecutor>,
        }
    }

    fn recorded(&self) -> Vec<Value> {
        self.bodies.lock().unwrap().clone()
    }
}

fn offers_tool(body: &Value, name: &str) -> bool {
    body.get("tools")
        .and_then(Value::as_array)
        .is_some_and(|tools| {
            tools
                .iter()
                .any(|t| t.pointer("/function/name").and_then(Value::as_str) == Some(name))
        })
}

fn messages(body: &Value) -> Vec<Value> {
    body.get("messages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn all_text(body: &Value) -> String {
    messages(body)
        .iter()
        .filter_map(|m| m.get("content").and_then(Value::as_str))
        .collect::<Vec<_>>()
        .join("\n")
}

fn last_user_text(body: &Value) -> String {
    messages(body)
        .iter()
        .rev()
        .find(|m| m.get("role").and_then(Value::as_str) == Some("user"))
        .and_then(|m| m.get("content").and_then(Value::as_str))
        .unwrap_or("")
        .to_string()
}

fn tool_results(body: &Value) -> Vec<String> {
    messages(body)
        .iter()
        .filter(|m| m.get("role").and_then(Value::as_str) == Some("tool"))
        .filter_map(|m| {
            m.get("content")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .collect()
}

fn tool_call_response(id: &str, name: &str, args: Value) -> HttpResponse {
    json_response(
        200,
        json!({
            "id": format!("chatcmpl-{id}"),
            "object": "chat.completion",
            "model": "scripted-model",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": id,
                        "type": "function",
                        "function": {
                            "name": name,
                            "arguments": args.to_string()
                        }
                    }]
                },
                "finish_reason": "tool_calls"
            }],
            "usage": { "prompt_tokens": 30, "completion_tokens": 12 }
        }),
    )
}

fn text_response(id: &str, content: &str) -> HttpResponse {
    json_response(
        200,
        json!({
            "id": format!("chatcmpl-{id}"),
            "object": "chat.completion",
            "model": "scripted-model",
            "choices": [{
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": content
                },
                "finish_reason": "stop"
            }],
            "usage": { "prompt_tokens": 40, "completion_tokens": 10 }
        }),
    )
}

fn json_response(status: u16, body: Value) -> HttpResponse {
    HttpResponse {
        status,
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: serde_json::to_vec(&body).expect("json"),
    }
}

#[async_trait::async_trait]
impl HttpExecutor for MultiAgentPeer {
    async fn execute(
        &self,
        req: &HttpRequest,
        _redirect_check: Arc<dyn RedirectCheck>,
    ) -> Result<HttpResponse, ExecutorError> {
        if req.url != CHAT_URL {
            return Ok(json_response(
                404,
                json!({ "error": { "message": "not scripted" } }),
            ));
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        self.bodies.lock().unwrap().push(body.clone());

        let has_tools = body
            .get("tools")
            .and_then(Value::as_array)
            .is_some_and(|t| !t.is_empty());
        if !has_tools {
            return Ok(text_response(
                "memory_extract",
                r#"{"digest":"turn completed"}"#,
            ));
        }

        let is_root = offers_tool(&body, "lifecycle__spawn_child");
        let user_prompt = last_user_text(&body);
        let results = tool_results(&body);

        if is_root && user_prompt.contains("TURN_ONE_CREATE_AND_DELEGATE") {
            return Ok(match results.len() {
                0 => tool_call_response(
                    "call_spawn_reviewer",
                    "lifecycle__spawn_child",
                    json!({
                        "handle": "reviewer",
                        "display_name": "Code Reviewer",
                        "template": "reviewer",
                        "instructions": "ROLE_MARKER_DEDICATED_REVIEWER"
                    }),
                ),
                1 => tool_call_response(
                    "call_delegate_reviewer",
                    "messaging__delegate",
                    json!({
                        "target": "reviewer",
                        "task": "CHILD_TASK_WRITE_REVIEW",
                        "timeout_secs": 10
                    }),
                ),
                _ => {
                    let last = results.last().cloned().unwrap_or_default();
                    text_response(
                        "root_turn_one_done",
                        &format!("Root synthesized child reply: {last}"),
                    )
                }
            });
        }

        if !is_root && user_prompt.contains("CHILD_TASK_WRITE_REVIEW") {
            let prompt_blob = all_text(&body);
            assert!(
                prompt_blob.contains("ROLE_MARKER_DEDICATED_REVIEWER"),
                "child prompt did not carry custom AGENTS.md instructions: {prompt_blob}"
            );
            return Ok(match results.len() {
                0 => tool_call_response(
                    "child_write_1",
                    "write",
                    json!({
                        "path": "review.md",
                        "content": "LGTM: all checks passed"
                    }),
                ),
                _ => text_response("child_done", "CHILD_VERDICT_LGTM"),
            });
        }

        if is_root && user_prompt.contains("TURN_TWO_SUB_AND_CLEANUP") {
            return Ok(match results.len() {
                0 => tool_call_response(
                    "call_spawn_sub",
                    "lifecycle__spawn_sub",
                    json!({
                        "template": "explorer",
                        "instructions": "ROLE_MARKER_EPHEMERAL_SUB",
                        "capabilities": ["fs", "memory", "web"]
                    }),
                ),
                1 => {
                    let spawned: Value =
                        serde_json::from_str(&results[0]).expect("spawn_sub json result");
                    assert_eq!(
                        spawned.get("omitted_unavailable_capabilities"),
                        Some(&json!(["memory", "web"])),
                        "sub-agent spawn must omit memory and unheld capabilities cleanly: {spawned}"
                    );
                    let sub_id = spawned["agent_id"].as_str().expect("sub agent_id");
                    tool_call_response(
                        "call_delegate_sub",
                        "messaging__delegate",
                        json!({
                            "target": sub_id,
                            "task": "SUB_TASK_QUICK_CHECK",
                            "timeout_secs": 10
                        }),
                    )
                }
                2 => tool_call_response(
                    "call_update_reviewer",
                    "lifecycle__update_child",
                    json!({
                        "agent_id": "reviewer",
                        "display_name": "Senior Reviewer",
                        "instructions": "UPDATED_REVIEWER_INSTRUCTIONS"
                    }),
                ),
                3 => {
                    tool_call_response("call_list_children", "lifecycle__list_children", json!({}))
                }
                4 => tool_call_response(
                    "call_terminate_reviewer",
                    "lifecycle__terminate_child",
                    json!({
                        "agent_id": "reviewer",
                        "remove_workspace": false
                    }),
                ),
                _ => text_response(
                    "root_turn_two_done",
                    &format!("Sub and cleanup complete: {}", results.join(" | ")),
                ),
            });
        }

        if !is_root && user_prompt.contains("SUB_TASK_QUICK_CHECK") {
            let prompt_blob = all_text(&body);
            assert!(
                prompt_blob.contains("ROLE_MARKER_EPHEMERAL_SUB"),
                "sub-agent prompt missing custom instructions"
            );
            return Ok(text_response("sub_done", "SUB_CHECK_OK"));
        }

        if is_root && user_prompt.contains("TURN_FANOUT_AND_ISOLATION") {
            return Ok(match results.len() {
                0 => tool_call_response(
                    "fanout_spawn_a",
                    "lifecycle__spawn_child",
                    json!({
                        "handle": "alpha",
                        "capabilities": ["fs", "llm", "messaging", "lifecycle"]
                    }),
                ),
                1 => tool_call_response(
                    "fanout_spawn_b",
                    "lifecycle__spawn_child",
                    json!({
                        "handle": "beta",
                        "capabilities": ["fs", "llm", "web", "tools"]
                    }),
                ),
                2 => tool_call_response(
                    "fanout_delegate_ab",
                    "messaging__delegate",
                    json!({
                        "tasks": [
                            { "target": "alpha", "task": "ALPHA_TRY_TERMINATE_ROOT_AND_BETA" },
                            { "target": "beta", "task": "BETA_PARALLEL_PING" }
                        ],
                        "timeout_secs": 10
                    }),
                ),
                _ => text_response(
                    "fanout_done",
                    &format!(
                        "Fanout results: {}",
                        results.last().cloned().unwrap_or_default()
                    ),
                ),
            });
        }

        if is_root && user_prompt.contains("ALPHA_TRY_TERMINATE_ROOT_AND_BETA") {
            return Ok(match results.len() {
                0 => tool_call_response(
                    "alpha_kill_root",
                    "lifecycle__terminate_child",
                    json!({ "agent_id": "root" }),
                ),
                1 => tool_call_response(
                    "alpha_kill_sibling",
                    "lifecycle__terminate_child",
                    json!({ "agent_id": "beta" }),
                ),
                _ => text_response(
                    "alpha_done",
                    &format!("ALPHA_ISOLATION_VERIFIED: {}", results.join(" / ")),
                ),
            });
        }

        if !is_root && user_prompt.contains("BETA_PARALLEL_PING") {
            return Ok(text_response("beta_done", "BETA_PONG_OK"));
        }

        // Turn-end memory extraction or fallback lightweight LLM calls receive clean JSON/text.
        Ok(text_response("fallback", "{}"))
    }
}

async fn send_and_wait(addr: SocketAddr, token: &str, payload: &str) -> Value {
    let key = format!(
        "multi-agent-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let sent = Http::post(addr, "/client/messages")
        .session(token)
        .idempotency_key(key)
        .json(json!({ "to": ROOT_MAILBOX, "payload": payload }))
        .await;
    assert_eq!(sent.status, 200, "send failed: {:?}", sent.body);
    let msg_id = sent
        .body
        .pointer("/data/message_id")
        .and_then(Value::as_str)
        .expect("message_id")
        .to_string();

    let deadline = Instant::now() + WAIT;
    loop {
        let resp = Http::get(addr, format!("/client/messages/{msg_id}"))
            .session(token)
            .send()
            .await;
        assert_eq!(resp.status, 200);
        let data = resp.body.get("data").cloned().unwrap_or(Value::Null);
        let state = data
            .get("reply_state")
            .and_then(Value::as_str)
            .unwrap_or("");
        if state == "replied" || data.get("failure_class").and_then(Value::as_str).is_some() {
            return data;
        }
        assert!(
            Instant::now() < deadline,
            "message {msg_id} timed out: {data}"
        );
        tokio::time::sleep(POLL).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conversational_root_spawns_child_and_sub_delegates_tasks_and_tears_down_cleanly() {
    let home = FixtureHome::new(FixtureHomeSpec {
        capabilities: ["fs", "llm", "memory", "messaging", "lifecycle"]
            .into_iter()
            .map(CapDecl::Granted)
            .collect(),
        driver: FixtureDriver::Core(CALLABLES_CORE),
        git: true,
        providers_yaml: Some(provider_yaml::llm_providers_block(&[
            scripted_entry_item().as_str()
        ])),
    })
    .expect("fixture home");
    seed_api_key(home.home());

    let peer = MultiAgentPeer::new();
    let probe = Arc::new(ComposeProbe::new());
    let options = home
        .options(Arc::new(MemoryComposeLog::new()), Arc::clone(&probe))
        .with_failpoints(ComposeFailpoints {
            probe: Some(Arc::clone(&probe)),
            llm_security: Some(peer.security()),
            ..ComposeFailpoints::default()
        });

    let rt = compose(options, vec![]).await.expect("compose");
    let endpoint = rt.client_api().expect("client api");
    let addr = endpoint.socket_addr;
    let token = mint_session(&endpoint);
    let home_path = home.home().to_path_buf();
    let peer_ref = Arc::clone(&peer);

    let outcome =
        AssertUnwindSafe(async move {
            // 1. Turn 1: Root Agent creates persistent child `reviewer` via `lifecycle__spawn_child`,
            //    delegates a file-writing review task via `messaging__delegate`, awaits `reviewer`'s
            //    own tool-calling turn, and synthesizes the final reply.
            let turn1 = send_and_wait(addr, &token, "TURN_ONE_CREATE_AND_DELEGATE").await;
            assert!(
                turn1.get("failure_class").and_then(Value::as_str).is_none(),
                "turn1 failed: {turn1}"
            );
            assert_eq!(
                turn1.get("reply_state").and_then(Value::as_str),
                Some("replied"),
                "turn1 did not reply: {turn1}"
            );
            let bodies_t1 = peer_ref.recorded();
            assert!(
                bodies_t1
                    .iter()
                    .any(|b| offers_tool(b, "lifecycle__spawn_child")
                        && tool_results(b)
                            .iter()
                            .any(|r| r.contains("CHILD_VERDICT_LGTM"))),
                "expected child reply in root transcript tool results: {bodies_t1:?}"
            );

            // Verify child territory file, persisted root `agents:` declaration, and `/client/agents` view.
            let child_review = std::fs::read_to_string(home_path.join("reviewer/review.md"))
                .expect("child review.md");
            let (_, body_offset) = cap_fs::parse_frontmatter(child_review.as_bytes())
                .expect("valid markdown frontmatter")
                .expect("mandatory markdown frontmatter synthesized");
            assert_eq!(&child_review[body_offset..], "LGTM: all checks passed");
            let root_yaml = std::fs::read_to_string(home_path.join(".agent/config.yaml"))
                .expect("root config.yaml");
            assert!(
                root_yaml.contains("alias: reviewer"),
                "root config.yaml should persist spawned child: {root_yaml}"
            );

            let agents_resp = Http::get(addr, "/client/agents")
                .session(&token)
                .send()
                .await;
            assert_eq!(agents_resp.status, 200);
            let agents_list = agents_resp
                .body
                .pointer("/data/agents")
                .and_then(Value::as_array)
                .expect("agents array");
            assert!(
                agents_list.iter().any(|a| {
                    a.get("agent_id") == Some(&json!("reviewer"))
                        && a.get("display_name") == Some(&json!("Code Reviewer"))
                        && a.get("status") == Some(&json!("active"))
                }),
                "expected active reviewer in /client/agents: {agents_list:?}"
            );

            // Verify L0 isolation: root saw `lifecycle__spawn_child` + `messaging__delegate`, while
            // child saw `write` and NOT `lifecycle__spawn_child`.
            let bodies = peer_ref.recorded();
            assert!(bodies
                .iter()
                .any(|b| offers_tool(b, "lifecycle__spawn_child")
                    && offers_tool(b, "messaging__delegate")));
            assert!(bodies
                .iter()
                .any(|b| !offers_tool(b, "lifecycle__spawn_child") && offers_tool(b, "write")));

            // 2. Turn 2: Root spawns an ephemeral Sub delegate, delegates a quick check to it,
            //    updates `reviewer`'s instructions/display_name, lists children, and terminates `reviewer`.
            let turn2 = send_and_wait(addr, &token, "TURN_TWO_SUB_AND_CLEANUP").await;
            assert!(
                turn2.get("failure_class").and_then(Value::as_str).is_none(),
                "turn2 failed: {turn2}"
            );
            assert_eq!(
                turn2.get("reply_state").and_then(Value::as_str),
                Some("replied"),
                "turn2 did not reply: {turn2}"
            );
            let bodies_t2 = peer_ref.recorded();
            assert!(
            bodies_t2.iter().any(|b| offers_tool(b, "lifecycle__spawn_child")
                && tool_results(b).iter().any(|r| r.contains("SUB_CHECK_OK"))
                && tool_results(b).iter().any(|r| r.contains("Senior Reviewer"))),
            "expected sub reply and updated child display_name in root transcript: {bodies_t2:?}"
        );

            // After termination, `reviewer` is removed from `/client/agents` and `.agent/` is removed,
            // while user file `reviewer/review.md` stays intact.
            let agents_after = Http::get(addr, "/client/agents")
                .session(&token)
                .send()
                .await;
            let list_after = agents_after
                .body
                .pointer("/data/agents")
                .and_then(Value::as_array)
                .expect("agents array");
            assert!(
                !list_after
                    .iter()
                    .any(|a| a.get("agent_id") == Some(&json!("reviewer"))),
                "terminated reviewer must leave /client/agents: {list_after:?}"
            );
            assert!(home_path.join("reviewer/review.md").is_file());
            assert!(!home_path.join("reviewer/.agent").exists());
        })
        .catch_unwind()
        .await;

    // 3. Always shut down so tokio test drop never parks on active composition workers.
    rt.shutdown().await.expect("shutdown");
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
    assert_gone_for_home(&probe, home.home(), None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_fanout_and_subtree_isolation_refuse_root_and_sibling_mutation() {
    let home = FixtureHome::new(FixtureHomeSpec {
        capabilities: ["fs", "llm", "messaging", "lifecycle"]
            .into_iter()
            .map(CapDecl::Granted)
            .collect(),
        driver: FixtureDriver::Core(CALLABLES_CORE),
        git: false,
        providers_yaml: Some(provider_yaml::llm_providers_block(&[
            scripted_entry_item().as_str()
        ])),
    })
    .expect("fixture home");
    seed_api_key(home.home());

    let peer = MultiAgentPeer::new();
    let probe = Arc::new(ComposeProbe::new());
    let options = home
        .options(Arc::new(MemoryComposeLog::new()), Arc::clone(&probe))
        .with_failpoints(ComposeFailpoints {
            probe: Some(Arc::clone(&probe)),
            llm_security: Some(peer.security()),
            ..ComposeFailpoints::default()
        });

    let rt = compose(options, vec![]).await.expect("compose");
    let endpoint = rt.client_api().expect("client api");
    let addr = endpoint.socket_addr;
    let token = mint_session(&endpoint);
    let peer_ref = Arc::clone(&peer);

    let outcome = AssertUnwindSafe(async move {
        let turn = send_and_wait(addr, &token, "TURN_FANOUT_AND_ISOLATION").await;
        assert_eq!(
            turn.get("reply_state").and_then(Value::as_str),
            Some("replied"),
            "fanout turn failed: {turn}"
        );
        let bodies = peer_ref.recorded();
        let final_root = bodies
            .iter()
            .rev()
            .find(|b| last_user_text(b).contains("TURN_FANOUT_AND_ISOLATION"))
            .expect("final root body");
        let results = tool_results(final_root);
        assert_eq!(
            results.len(),
            3,
            "expected spawn_a, spawn_b, and delegate without any retry failure: {results:?}"
        );
        let beta_spawn_json: Value =
            serde_json::from_str(&results[1]).expect("beta spawn json payload");
        assert_eq!(
            beta_spawn_json.get("omitted_unavailable_capabilities"),
            Some(&json!(["web", "tools"])),
            "unheld capabilities must be omitted cleanly without failing spawn: {beta_spawn_json}"
        );
        assert_eq!(
            beta_spawn_json.get("capabilities"),
            Some(&json!(["fs", "llm"])),
            "beta must receive exact held subset: {beta_spawn_json}"
        );
        let delegate_json = results.last().expect("delegate result");
        assert!(
            delegate_json.contains("ALPHA_ISOLATION_VERIFIED")
                && delegate_json.contains("permission-denied")
                && delegate_json.contains("BETA_PONG_OK"),
            "expected both parallel replies and permission-denied isolation: {delegate_json}"
        );

        // Both alpha and beta remain active because alpha's sibling/root termination was refused.
        let agents_resp = Http::get(addr, "/client/agents")
            .session(&token)
            .send()
            .await;
        let list = agents_resp
            .body
            .pointer("/data/agents")
            .and_then(Value::as_array)
            .expect("agents array");
        assert!(list
            .iter()
            .any(|a| a.get("agent_id") == Some(&json!("alpha"))));
        assert!(list
            .iter()
            .any(|a| a.get("agent_id") == Some(&json!("beta"))));
    })
    .catch_unwind()
    .await;

    rt.shutdown().await.expect("shutdown");
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
    assert_gone_for_home(&probe, home.home(), None).await;
}

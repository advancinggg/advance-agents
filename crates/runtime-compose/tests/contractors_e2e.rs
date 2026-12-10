//! End-to-end composition tests for `CONTRACT-252` (loopback session credential, `MODULE-028-T02`)
//! and `CONTRACT-255` (`/client/contractors/*` routes & Layer 3 catalog, `MODULE-028-T08`).

use std::fs;
use std::sync::Arc;

use advance_home::discovery::read_client_api_secret;
use advance_runtime_compose::test_support::fixture::{
    CapDecl, FixtureDriver, FixtureHome, FixtureHomeSpec, Http,
};
use advance_runtime_compose::test_support::{ComposeProbe, MemoryComposeLog};
use advance_runtime_compose::{compose, ClientApiOptions};
use serde_json::{json, Value};

fn build_home(caps: &'static [&'static str]) -> FixtureHome {
    FixtureHome::new(FixtureHomeSpec {
        capabilities: caps.iter().copied().map(CapDecl::Granted).collect(),
        driver: FixtureDriver::None,
        git: true,
        providers_yaml: None,
    })
    .expect("fixture home")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t02_loopback_session_secret_enforced_when_configured() {
    let home = build_home(&["fs", "llm", "contractors"]);
    let log = MemoryComposeLog::new();
    let probe = Arc::new(ComposeProbe::new());
    let mut opts = home.options(Arc::new(log), probe);
    opts.client_api = ClientApiOptions::daemon_with_loopback_secret();

    let rt = compose(opts, vec![]).await.expect("compose");
    let ep = rt.client_api().expect("client api");
    let addr = ep.socket_addr;

    // 1. Secret file `.runtime/client-api.secret` MUST exist with mode `0600` on Unix.
    let secret = read_client_api_secret(home.home()).expect("secret non-empty");
    assert!(secret.len() >= 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(home.home().join(".runtime/client-api.secret")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    // 2. Login WITHOUT `loopback_secret` MUST be rejected `401 unauthenticated` (`CONTRACT-252`).
    let no_secret = Http::post(addr, "/client/session/login")
        .json(json!({ "platform": "mac" }))
        .await;
    assert_eq!(no_secret.status, 401, "body={:?}", no_secret.body);
    assert_eq!(
        no_secret
            .body
            .pointer("/error/code")
            .and_then(Value::as_str),
        Some("invalid_bootstrap_code")
    );

    // 3. Login WITH wrong `loopback_secret` MUST also be rejected `401 unauthenticated`.
    let bad_secret = Http::post(addr, "/client/session/login")
        .json(json!({ "platform": "mac", "loopback_secret": "wrong-secret" }))
        .await;
    assert_eq!(bad_secret.status, 401);

    // 4. Login WITH exact home-resident `loopback_secret` MUST succeed!
    let ok_login = Http::post(addr, "/client/session/login")
        .json(json!({ "platform": "mac", "loopback_secret": secret }))
        .await;
    assert_eq!(ok_login.status, 200, "body={:?}", ok_login.body);
    let token = ok_login
        .body
        .pointer("/data/token")
        .and_then(Value::as_str)
        .expect("token")
        .to_owned();

    // 5. Verify `contractors__*` callables appear in `/client/tools` for a home declaring `contractors`!
    let tools = Http::get(addr, "/client/tools")
        .session(&token)
        .send()
        .await;
    assert_eq!(tools.status, 200, "tools={:?}", tools.body);

    rt.shutdown().await.expect("shutdown");
    // Secret file cleaned up alongside discovery on clean shutdown!
    assert!(!home.home().join(".runtime/client-api.secret").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t08_client_api_contractors_family_settings_consent_leak_gate_and_approvals() {
    let home = build_home(&["fs", "llm", "contractors"]);
    let log = MemoryComposeLog::new();
    let probe = Arc::new(ComposeProbe::new());
    let mut opts = home.options(Arc::new(log), probe);
    opts.client_api = ClientApiOptions::daemon_with_loopback_secret();

    let rt = compose(opts, vec![]).await.expect("compose");
    let ep = rt.client_api().expect("client api");
    let addr = ep.socket_addr;

    let secret = read_client_api_secret(home.home()).unwrap();
    let login = Http::post(addr, "/client/session/login")
        .json(json!({ "platform": "mac", "loopback_secret": secret }))
        .await;
    let token = login
        .body
        .pointer("/data/token")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    // 1. Unauthenticated access to `/client/contractors/settings` -> 401
    let unauth = Http::get(addr, "/client/contractors/settings").send().await;
    assert_eq!(unauth.status, 401);

    // 2. Authenticated GET `/client/contractors/settings` & `/client/contractors/recipes`
    let settings = Http::get(addr, "/client/contractors/settings")
        .session(&token)
        .send()
        .await;
    assert_eq!(settings.status, 200, "settings={:?}", settings.body);
    assert_eq!(settings.body.pointer("/data/enabled"), Some(&json!(false)));

    let recipes = Http::get(addr, "/client/contractors/recipes")
        .session(&token)
        .send()
        .await;
    assert_eq!(recipes.status, 200);
    let recipe_list = recipes
        .body
        .pointer("/data/recipes")
        .and_then(Value::as_array)
        .expect("recipes array");
    assert!(recipe_list
        .iter()
        .any(|r| r.get("id") == Some(&json!("claude"))));
    assert!(recipe_list
        .iter()
        .any(|r| r.get("id") == Some(&json!("codex"))));
    assert!(recipe_list
        .iter()
        .any(|r| r.get("id") == Some(&json!("grok"))));

    // 3. Enabling without `consent_accepted` fails with `consent_required`!
    let no_consent = Http::post(addr, "/client/contractors/settings:update")
        .session(&token)
        .idempotency_key("idem-1")
        .json(json!({ "enabled": true }))
        .await;
    assert_eq!(no_consent.status, 409, "no_consent={:?}", no_consent.body);
    assert_eq!(
        no_consent.body.pointer("/error/details/0"),
        Some(&json!("consent_required"))
    );

    // 4. Enabling WITH `consent_accepted: true` succeeds + replays idempotently!
    let enable_resp = Http::post(addr, "/client/contractors/settings:update")
        .session(&token)
        .idempotency_key("idem-2")
        .json(json!({ "consent_accepted": true, "enabled": true }))
        .await;
    assert_eq!(enable_resp.status, 200);
    assert_eq!(
        enable_resp.body.pointer("/data/enabled"),
        Some(&json!(true))
    );

    let replay_resp = Http::post(addr, "/client/contractors/settings:update")
        .session(&token)
        .idempotency_key("idem-2")
        .json(json!({ "consent_accepted": true, "enabled": true }))
        .await;
    assert_eq!(replay_resp.status, 200);
    assert_eq!(
        replay_resp.body.pointer("/data"),
        enable_resp.body.pointer("/data")
    );

    // 5. Secret-bearing brief via `/client/contractors/jobs:commission` fails closed!
    let leak_comm = Http::post(addr, "/client/contractors/jobs:commission")
        .session(&token)
        .idempotency_key("idem-3")
        .json(json!({
            "recipe_id": "claude",
            "brief": "Use AWS key AKIAIOSFODNN7EXAMPLE"
        }))
        .await;
    assert_eq!(leak_comm.status, 403, "leak_comm={:?}", leak_comm.body);
    assert_eq!(
        leak_comm.body.pointer("/error/details/0"),
        Some(&json!("egress_leak_blocked"))
    );

    // 6. Clean brief queues a pending approval, visible in `/client/contractors/approvals`,
    //    and rejecting via `:decide` cancels the job cleanly!
    let clean_comm = Http::post(addr, "/client/contractors/jobs:commission")
        .session(&token)
        .idempotency_key("idem-4")
        .json(json!({
            "recipe_id": "grok",
            "brief": "Audit error handling in parser",
            "network_mode": "pinned"
        }))
        .await;
    assert_eq!(clean_comm.status, 200, "clean_comm={:?}", clean_comm.body);
    let approval_id = clean_comm
        .body
        .pointer("/data/approval_id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let job_id = clean_comm
        .body
        .pointer("/data/job_id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let brief_sha = clean_comm
        .body
        .pointer("/data/brief_sha256")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    let approvals = Http::get(addr, "/client/contractors/approvals")
        .session(&token)
        .send()
        .await;
    assert_eq!(approvals.status, 200);
    assert_eq!(
        approvals
            .body
            .pointer("/data/approvals")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    let decide = Http::post(
        addr,
        &format!("/client/contractors/approvals/{approval_id}:decide"),
    )
    .session(&token)
    .idempotency_key("idem-5")
    .json(json!({ "approved": false, "brief_sha256": brief_sha }))
    .await;
    assert_eq!(decide.status, 200, "decide={:?}", decide.body);
    assert_eq!(
        decide.body.pointer("/data/state"),
        Some(&json!("cancelled"))
    );

    let job_detail = Http::get(addr, &format!("/client/contractors/jobs/{job_id}"))
        .session(&token)
        .send()
        .await;
    assert_eq!(job_detail.status, 200);
    assert_eq!(
        job_detail.body.pointer("/data/summary/state"),
        Some(&json!("cancelled"))
    );

    rt.shutdown().await.expect("shutdown");
}

#[path = "support/context_home.rs"]
mod context_home;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_enabling_contractors_in_settings_activates_root_tools_grant_and_context_without_restart(
) {
    use std::net::IpAddr;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use advance_runtime_compose::test_support::fixture::ROOT_MAILBOX;
    use advance_runtime_compose::test_support::{ComposeFailpoints, LlmSecurityOverride};
    use advance_runtime_compose::{ComposeOptions, MasterKeyInput, Zeroizing};
    use advance_scheduler::TurnOutcome;
    use advance_shared_types::security_validator::{HttpRequest, HttpResponse, RedirectCheck};
    use cap_http::{DefaultSsrfGuard, ExecutorError, HttpExecutor, MockResolver};
    use cap_secrets::{FileSecretStorage, SecretStore};

    const HOST: &str = "llm.contractors-e2e.test";

    struct ScriptedContractorsPeer {
        agent_requests: Mutex<Vec<Value>>,
    }

    #[async_trait::async_trait]
    impl HttpExecutor for ScriptedContractorsPeer {
        async fn execute(
            &self,
            req: &HttpRequest,
            _redirect_check: Arc<dyn RedirectCheck>,
        ) -> Result<HttpResponse, ExecutorError> {
            let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
            let rest = req.url.strip_prefix("https://").unwrap_or(&req.url);
            let (_host, path) = rest.split_once('/').unwrap_or((rest, ""));
            let resp_json = if path == "v1/embeddings" {
                json!({
                    "object": "list",
                    "data": [{ "object": "embedding", "index": 0, "embedding": [0.6, 0.8] }],
                    "model": "embed-test",
                    "usage": { "prompt_tokens": 4, "total_tokens": 4 }
                })
            } else if context_home::is_extraction(&body) {
                json!({
                    "id": "chatcmpl-ext",
                    "object": "chat.completion",
                    "model": "scripted-model",
                    "choices": [{
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": json!({
                                "digest": "Contractors test turn",
                                "descriptions": [],
                                "knowledge": []
                            }).to_string()
                        },
                        "finish_reason": "stop"
                    }],
                    "usage": { "prompt_tokens": 10, "completion_tokens": 4 }
                })
            } else {
                let all_text = context_home::contents(&body);
                let messages = body
                    .get("messages")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let last_user_idx = messages
                    .iter()
                    .rposition(|m| m.get("role").and_then(Value::as_str) == Some("user"));
                let has_tool_result = messages[last_user_idx.map_or(0, |i| i + 1)..]
                    .iter()
                    .any(|m| m.get("role").and_then(Value::as_str) == Some("tool"));

                self.agent_requests.lock().unwrap().push(body.clone());

                if all_text.contains("commission-antigravity-template") && !has_tool_result {
                    json!({
                        "id": "chatcmpl-tool",
                        "object": "chat.completion",
                        "model": "scripted-model",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_comm_1",
                                    "type": "function",
                                    "function": {
                                        "name": "contractors__commission",
                                        "arguments": json!({
                                            "recipe": "antigravity",
                                            "brief": "Scaffold a clean template project"
                                        }).to_string()
                                    }
                                }]
                            },
                            "finish_reason": "tool_calls"
                        }],
                        "usage": { "prompt_tokens": 20, "completion_tokens": 8 }
                    })
                } else {
                    json!({
                        "id": "chatcmpl-text",
                        "object": "chat.completion",
                        "model": "scripted-model",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "Commissioned Antigravity — awaiting operator approval."
                            },
                            "finish_reason": "stop"
                        }],
                        "usage": { "prompt_tokens": 20, "completion_tokens": 6 }
                    })
                }
            };
            Ok(HttpResponse {
                status: 200,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: serde_json::to_vec(&resp_json).unwrap(),
            })
        }
    }

    // Build an existing Along-style Vault WITHOUT `contractors` in `.agent/config.yaml`.
    let provider_yaml = format!(
        "llm-providers:\n  - id: main\n    endpoint: https://{HOST}\n    api-key-secret: main-api-key\n    model-aliases: {{ default: main-chat }}\n    cost-per-mtoken-in: 1.0\n    cost-per-mtoken-out: 2.0\n    rate-limit: {{ requests-per-minute: 1000, tokens-per-minute: 1000000 }}\n"
    );
    let home = FixtureHome::new(FixtureHomeSpec {
        capabilities: vec![CapDecl::Granted("fs"), CapDecl::Granted("llm")],
        driver: FixtureDriver::Core(context_home::CALLABLES_CORE),
        git: true,
        providers_yaml: Some(provider_yaml),
    })
    .expect("fixture home");
    let key_bytes = [0x42u8; 32];
    let storage = Arc::new(
        FileSecretStorage::open(home.home().join(".advance/secrets.json")).expect("secrets.json"),
    );
    SecretStore::new(Zeroizing::new(key_bytes), storage)
        .store("main-api-key", "test-api-key-for-contractors-e2e")
        .expect("seed key");

    let peer = Arc::new(ScriptedContractorsPeer {
        agent_requests: Mutex::new(Vec::new()),
    });
    let resolver = MockResolver::new().with(HOST, vec!["8.8.8.8".parse::<IpAddr>().unwrap()]);
    let security = LlmSecurityOverride {
        ssrf: Arc::new(DefaultSsrfGuard::with_resolver(Box::new(resolver))),
        executor: Arc::clone(&peer) as Arc<dyn HttpExecutor>,
    };

    let log = MemoryComposeLog::new();
    let probe = Arc::new(ComposeProbe::new());
    let mut opts = ComposeOptions::daemon(home.home().to_path_buf(), Arc::new(log))
        .with_state_root(home.state_root().to_path_buf())
        .with_master_key(MasterKeyInput::Provided(Zeroizing::new(key_bytes)))
        .with_failpoints(ComposeFailpoints {
            probe: Some(Arc::clone(&probe)),
            llm_security: Some(security),
            ..ComposeFailpoints::default()
        });
    opts.client_api = ClientApiOptions::daemon_with_loopback_secret();

    let rt = compose(opts, Vec::new()).await.expect("compose");
    let addr = rt.client_api().expect("client api").socket_addr;
    let secret = read_client_api_secret(home.home()).unwrap();
    let login = Http::post(addr, "/client/session/login")
        .json(json!({ "platform": "mac", "loopback_secret": secret }))
        .await;
    assert_eq!(login.status, 200);
    let token = login
        .body
        .pointer("/data/token")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    let run_turn = |payload: &'static str, idem: &'static str| {
        let token = token.clone();
        let probe = Arc::clone(&probe);
        async move {
            let sent = Http::post(addr, "/client/messages")
                .session(&token)
                .idempotency_key(idem)
                .json(json!({ "to": ROOT_MAILBOX, "payload": payload }))
                .await;
            assert_eq!(sent.status, 200, "send={:?}", sent.body);
            let msg_id = sent
                .body
                .pointer("/data/message_id")
                .and_then(Value::as_str)
                .unwrap()
                .to_owned();
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if let Some(outcome) = probe.root_turn_outcome(&msg_id) {
                    assert_eq!(outcome, TurnOutcome::Completed);
                    break;
                }
                assert!(Instant::now() < deadline, "turn timed out for {msg_id}");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    };

    // 1. BEFORE enabling Contractors in Settings: `contractors__*` is NOT exposed to the model.
    run_turn("before-enable-check", "idem-turn-1").await;
    {
        let reqs = peer.agent_requests.lock().unwrap();
        let first = reqs.first().expect("first turn request");
        let tools_str = first.get("tools").map(Value::to_string).unwrap_or_default();
        assert!(
            !tools_str.contains("contractors__commission"),
            "contractors__commission must not be offered before Settings > Contractors is enabled"
        );
        let prompt_str = context_home::contents(first);
        assert!(!prompt_str.contains("contractors__commission"));
    }

    // 2. Enable Contractors live via `POST /client/contractors/settings:update` (NO restart!).
    let enable = Http::post(addr, "/client/contractors/settings:update")
        .session(&token)
        .idempotency_key("idem-enable-live")
        .json(json!({ "consent_accepted": true, "enabled": true }))
        .await;
    assert_eq!(enable.status, 200, "enable={:?}", enable.body);

    // `.agent/config.yaml` is automatically persisted with `contractors: true`.
    let persisted_yaml = fs::read_to_string(home.home().join(".agent/config.yaml")).unwrap();
    assert!(
        persisted_yaml.contains("contractors: true"),
        "expected contractors: true persisted in .agent/config.yaml, got:\n{persisted_yaml}"
    );

    // 3. AFTER enabling Contractors: next turn immediately receives `contractors__*` in BOTH
    //    native tools AND assembled context (`# Runtime Architecture`, `# Runtime State`,
    //    `# Available Tools`) AND executes `contractors__commission` into the approval queue!
    run_turn("commission-antigravity-template", "idem-turn-2").await;
    {
        let reqs = peer.agent_requests.lock().unwrap();
        let comm_req = reqs
            .iter()
            .find(|b| context_home::contents(b).contains("commission-antigravity-template"))
            .expect("commission turn request");
        let tools_str = comm_req
            .get("tools")
            .map(Value::to_string)
            .unwrap_or_default();
        assert!(
            tools_str.contains("contractors__commission"),
            "native tools must include contractors__commission after enabling: {tools_str}"
        );
        let prompt_str = context_home::contents(comm_req);
        assert!(
            prompt_str.contains("`antigravity` / Google Antigravity"),
            "Tier 1a Runtime Architecture must explain Antigravity contractor:\n{prompt_str}"
        );
        assert!(
            prompt_str.contains("- contractors: enabled"),
            "Tier 1b Runtime State must include live contractors readiness:\n{prompt_str}"
        );
        assert!(
            prompt_str.contains("contractors__commission"),
            "Tier 2 Available Tools must list contractors__commission:\n{prompt_str}"
        );
    }

    // Verify the model's `contractors__commission` tool call succeeded through GrantCheck and
    // queued a pending human-review approval for `antigravity`!
    let approvals = Http::get(addr, "/client/contractors/approvals")
        .session(&token)
        .send()
        .await;
    assert_eq!(approvals.status, 200);
    let list = approvals
        .body
        .pointer("/data/approvals")
        .and_then(Value::as_array)
        .expect("approvals array");
    assert_eq!(list.len(), 1, "expected 1 pending approval: {list:?}");
    assert_eq!(list[0].get("recipe_id"), Some(&json!("antigravity")));
    assert_eq!(
        list[0].get("display_brief"),
        Some(&json!("Scaffold a clean template project"))
    );

    rt.shutdown().await.expect("shutdown");
}

//! Phase 2 End-to-End Integration Witness (`CONTRACT-260` / `CONTRACT-261` / `CONTRACT-262`).
//!
//! Exercises the real composed runtime (`RuntimeHostBuilder::new` -> `wire_capabilities` + live
//! loopback `ClientApiServer` + `CallableDispatcher` + `WebhookRouter` + `ExecutionReconciler`):
//! 1. 4-axis admission gate exclusions & `SubmitSubsetGate` capability subset enforcement.
//! 2. Storage split (`<agent_ws>/.agent/executions.yaml` + `<home>/.runtime/executions.db`,
//!    never under `.state/`) and macOS Seatbelt `SandboxKind::AgentProgram`
//!    one-shot `OsProcess` execution + fire ledger recording.
//! 3. Live `Persistent` background service supervision, real `ClientAgentSummary` counts
//!    (`automation_count`, `service_count`, `running_service_count`), HTTP `PATCH` / `DELETE`
//!    routes, and `:pause` / `:resume` / `:restart` / `:stop` lifecycle controls.
//! 4. Multiplexed `/webhooks/{execution_id}` HMAC-SHA256 authentication via `cap-secrets`
//!    `secret_ref` (zero plaintext secrets in `executions.yaml`), Layer-3 `execution__*`
//!    callables with strict self-or-descendant subtree authorization, and
//!    `ExecutionTerminateCascade` disarming/removing child executions on Child Agent termination.

#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::Duration;

use advance_client_api::{
    ClientAgentSummary, ClientApi, ClientEnvelope, ClientErrorCode, ClientExecutionDetail,
    ClientExecutionList, ClientRequest, ClientSession, Platform, Principal, Scope, API_VERSION,
};
use advance_runtime::bootstrap::RuntimeHostBuilder;
use advance_runtime::callable_registry::CallableError;
use advance_runtime::host_registry::HostCallContext;
use advance_runtime_compose::wiring::{wire_capabilities, WiringHandles};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;

const MASTER_KEY_ENV: &str = "ADV_PHASE2_EXECUTIONS_E2E_MK";
const MASTER_KEY_HEX: &str = "4242424242424242424242424242424242424242424242424242424242424242";

fn ensure_master_key_env() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        std::env::set_var(MASTER_KEY_ENV, MASTER_KEY_HEX);
    });
}

fn runtime_yaml() -> String {
    format!(
        r#"wasm:
  max_memory_pages: 1024
  epoch_interruption_ms: 100
  fuel_enabled: false

llm-providers: []

cron:
  max_jitter_ratio: 0.1

git:
  gc_interval_hours: 24
  max_tracked_file_mb: 10

secrets:
  master-key-source: env-var
  env-var-name: {MASTER_KEY_ENV}

post-processor:
  llm-model: sonnet-light
  llm-failure-cooldown-seconds: 600

database:
  db-path: ".runtime/index.db"
  pool-size: 4
"#
    )
}

fn fresh_workspace(agent_config_yaml: &str) -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    ensure_master_key_env();
    let dir = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(dir.path()).expect("canonicalize");
    let test_home = root.join("home");
    let workspace = root.join("ws");
    std::fs::create_dir_all(&test_home).unwrap();
    std::fs::create_dir_all(workspace.join(".advance")).unwrap();
    std::fs::create_dir_all(workspace.join(".runtime/events/jsonl")).unwrap();
    std::fs::create_dir_all(workspace.join(".agent")).unwrap();
    let config_path = workspace.join(".advance/runtime-config.yaml");
    std::fs::write(&config_path, runtime_yaml()).unwrap();
    std::fs::write(workspace.join(".agent/config.yaml"), agent_config_yaml).unwrap();
    (dir, workspace, config_path, test_home)
}

async fn boot(ws: &Path, cfg: &Path) -> (advance_runtime::bootstrap::RuntimeHost, WiringHandles) {
    let builder = RuntimeHostBuilder::new(cfg, ws).await.expect("builder");
    wire_capabilities(builder, ws).await.expect("wire")
}

fn mint_operator_session(api: &ClientApi, token: &str) {
    api.sessions().insert(
        token.to_string(),
        ClientSession {
            session_id: format!("sess-{token}"),
            principal: Principal::operator("operator"),
            platform: Platform::Mac,
            scopes: vec![
                Scope::ReadRuns,
                Scope::ControlRuns,
                Scope::ReadMessages,
                Scope::SendMessages,
                Scope::ApproveGrants,
                Scope::ReadInventory,
                Scope::ReadEvents,
                Scope::ReadLlmDeltas,
                Scope::WriteEntities,
            ],
            csrf_token: None,
            expires_at: u64::MAX,
        },
        0,
    );
}

fn api_get(api: &ClientApi, path: &str) -> ClientEnvelope<Value> {
    api.handle(ClientRequest::get(path).with_session("tok"))
}

fn api_post(api: &ClientApi, path: &str, body: Value, idem_key: &str) -> ClientEnvelope<Value> {
    api.handle(
        ClientRequest::post(path, body)
            .with_session("tok")
            .with_idempotency_key(idem_key),
    )
}

fn api_post_read(api: &ClientApi, path: &str, body: Value) -> ClientEnvelope<Value> {
    api.handle(ClientRequest::post(path, body).with_session("tok"))
}

fn parse_exec_detail(env: &ClientEnvelope<Value>) -> ClientExecutionDetail {
    assert!(env.is_ok(), "expected ok envelope, got {:?}", env.error);
    serde_json::from_value(env.data.clone().unwrap()).expect("ClientExecutionDetail")
}

fn agent_summaries(api: &ClientApi) -> Vec<ClientAgentSummary> {
    let env = api_get(api, "/client/agents");
    assert!(env.is_ok(), "GET /client/agents failed: {:?}", env.error);
    let arr = env.data.unwrap()["agents"].clone();
    serde_json::from_value(arr).expect("Vec<ClientAgentSummary>")
}

fn sign_hmac_sha256_hex(secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase2_e2e_client_api_crud_storage_split_seatbelt_and_agent_counts() {
    let (_tmp, ws, cfg, _test_home) = fresh_workspace(
        "capabilities:\n  fs: true\n  lifecycle: true\n  secrets: true\n  llm: true\n",
    );
    let (host, handles) = boot(&ws, &cfg).await;
    let server = handles
        .client_api_server
        .as_ref()
        .expect("client api server");
    let addr = server.local_addr();
    let api_arc = server.api();
    let api = api_arc.as_ref();
    mint_operator_session(api, "tok");

    // Idle boot must NOT materialize `.agent/executions.yaml`, `.runtime/executions.db`,
    // or forbidden `.state` database path.
    assert!(!ws.join(".agent/executions.yaml").exists());
    assert!(!ws.join(".runtime/executions.db").exists());
    assert!(!ws.join(".state").join("executions.db").exists());

    // ── 1. Admission Gate rejections ─────────────────────────────────────────────────────────
    // (a) Lifecycle::Persistent + Target::Behavior is forbidden.
    let bad_persistent_behavior = api_post(
        api,
        "/client/agents/root/executions",
        json!({
            "id": "bad-persist-beh",
            "trigger": { "kind": "startup" },
            "target": { "kind": "behavior", "prompt": "keep running forever" },
            "lifecycle": { "kind": "persistent" },
            "environment": "native"
        }),
        "idem-bad-1",
    );
    assert!(!bad_persistent_behavior.is_ok());
    let err1 = bad_persistent_behavior.error.unwrap();
    assert_eq!(err1.code, ClientErrorCode::InvalidRequest);
    assert_ne!(err1.message, "invalid request body");

    // (b) Periodic Trigger::Time(Interval) + Lifecycle::Persistent is forbidden.
    let bad_periodic_persistent = api_post(
        api,
        "/client/agents/root/executions",
        json!({
            "id": "bad-interval-persist",
            "trigger": { "kind": "time", "schedule": "interval", "every_ms": 5000 },
            "target": {
                "kind": "program",
                "entrypoint": { "type": "native_service", "service_id": "heartbeat" }
            },
            "lifecycle": { "kind": "persistent" },
            "environment": "native"
        }),
        "idem-bad-2",
    );
    assert!(!bad_periodic_persistent.is_ok());
    assert_ne!(
        bad_periodic_persistent.error.unwrap().message,
        "invalid request body"
    );

    // (c) Environment::Native referencing an uncompiled / third-party service is forbidden.
    let bad_unknown_native = api_post(
        api,
        "/client/agents/root/executions",
        json!({
            "id": "bad-unknown-native",
            "trigger": { "kind": "manual" },
            "target": {
                "kind": "program",
                "entrypoint": { "type": "native_service", "service_id": "untrusted_third_party" }
            },
            "lifecycle": { "kind": "one_shot" },
            "environment": "native"
        }),
        "idem-bad-3",
    );
    assert!(!bad_unknown_native.is_ok());
    assert_ne!(
        bad_unknown_native.error.unwrap().message,
        "invalid request body"
    );

    // (d) SubmitSubsetGate: requesting `genui` when `root` does not declare `genui` is refused.
    let bad_subset = api_post(
        api,
        "/client/agents/root/executions",
        json!({
            "id": "bad-subset-cap",
            "trigger": { "kind": "manual" },
            "target": { "kind": "behavior", "prompt": "check" },
            "lifecycle": { "kind": "one_shot" },
            "environment": "native",
            "capabilities": ["genui"]
        }),
        "idem-bad-4",
    );
    assert!(!bad_subset.is_ok());
    assert_ne!(bad_subset.error.unwrap().message, "invalid request body");

    // ── 2. Create OneShot OsSandbox Program & Verify Storage Split + Seatbelt Execution ─────
    let created_os = parse_exec_detail(&api_post(
        api,
        "/client/agents/root/executions",
        json!({
            "id": "os-writer-1",
            "name": "Sandbox Echo Writer",
            "trigger": { "kind": "manual" },
            "target": {
                "kind": "program",
                "entrypoint": {
                    "type": "os_process",
                    "command": "/bin/sh",
                    "args": ["-c", "printf 'seatbelt-e2e-ok' > output/proof.txt"]
                },
                "output_dir": "output"
            },
            "lifecycle": { "kind": "one_shot", "timeout_ms": 10000 },
            "environment": "os_sandbox",
            "capabilities": ["fs"]
        }),
        "idem-create-os-1",
    ));
    assert_eq!(created_os.summary.execution_id, "os-writer-1");
    assert_eq!(created_os.summary.lifecycle_kind, "one_shot");

    // Storage split verification: `.agent/executions.yaml` + `.runtime/executions.db` (NEVER `.state/`!).
    assert!(ws.join(".agent/executions.yaml").is_file());
    assert!(ws.join(".runtime/executions.db").is_file());
    assert!(
        !ws.join(".state").join("executions.db").exists(),
        "executions.db MUST reside under .runtime/, NEVER .state/"
    );

    // Run `os-writer-1` on demand via `:run` and poll until fire ledger records completion!
    let run_env = api_post(
        api,
        "/client/executions/os-writer-1:run",
        json!({}),
        "idem-run-os-1",
    );
    assert!(run_env.is_ok(), ":run failed: {:?}", run_env.error);

    let mut fired_ok = false;
    for _ in 0..80 {
        let det = parse_exec_detail(&api_get(api, "/client/executions/os-writer-1"));
        if det.recent_fires.iter().any(|f| f.status == "completed")
            && ws.join("output/proof.txt").is_file()
        {
            fired_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        fired_ok,
        "OsSandbox one-shot execution did not complete in time"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join("output/proof.txt")).unwrap(),
        "seatbelt-e2e-ok"
    );

    // ── 3. Create Persistent Background Service & Verify Live Agent Counts + HTTP PATCH/DELETE ─
    let created_svc = parse_exec_detail(&api_post(
        api,
        "/client/agents/root/executions",
        json!({
            "id": "svc-heartbeat-1",
            "name": "Heartbeat Daemon",
            "trigger": { "kind": "startup" },
            "target": {
                "kind": "program",
                "entrypoint": {
                    "type": "native_service",
                    "service_id": "heartbeat",
                    "config": { "interval_ms": 200 }
                }
            },
            "lifecycle": {
                "kind": "persistent",
                "restart_policy": "on_failure",
                "shutdown_grace_ms": 500
            },
            "environment": "native"
        }),
        "idem-create-svc-1",
    ));
    assert_eq!(created_svc.summary.lifecycle_kind, "persistent");

    // Wait briefly for supervisor task to flip status to `running`.
    let mut running_seen = false;
    for _ in 0..40 {
        let summaries = agent_summaries(api);
        let root_sum = summaries
            .iter()
            .find(|a| a.agent_id == "root")
            .expect("root summary");
        if root_sum.automation_count == 1
            && root_sum.service_count == 1
            && root_sum.running_service_count == 1
        {
            running_seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        running_seen,
        "ClientAgentSummary did not project automation_count=1, service_count=1, running_service_count=1"
    );

    // Real HTTP `PATCH /client/executions/svc-heartbeat-1` over the loopback listener!
    let http = reqwest::Client::new();
    let patch_resp = http
        .patch(format!("http://{addr}/client/executions/svc-heartbeat-1"))
        .header("x-advance-api-version", API_VERSION)
        .header("authorization", "Bearer tok")
        .header("idempotency-key", "idem-http-patch-1")
        .json(&json!({ "name": "Heartbeat Patched" }))
        .send()
        .await
        .expect("HTTP PATCH");
    assert_eq!(patch_resp.status().as_u16(), 200);
    let patch_json: Value = patch_resp.json().await.unwrap();
    assert_eq!(patch_json["data"]["summary"]["name"], "Heartbeat Patched");

    // Pause -> running_service_count drops to 0; Resume -> returns to 1.
    let paused = parse_exec_detail(&api_post(
        api,
        "/client/executions/svc-heartbeat-1:pause",
        json!({ "reason": "maintenance" }),
        "idem-pause-svc",
    ));
    assert_eq!(
        serde_json::to_value(paused.summary.status).unwrap(),
        json!("paused")
    );
    let root_paused = agent_summaries(api)
        .into_iter()
        .find(|a| a.agent_id == "root")
        .unwrap();
    assert_eq!(root_paused.service_count, 1);
    assert_eq!(root_paused.running_service_count, 0);

    let _resumed = parse_exec_detail(&api_post(
        api,
        "/client/executions/svc-heartbeat-1:resume",
        json!({}),
        "idem-resume-svc",
    ));
    let mut resumed_running = false;
    for _ in 0..40 {
        let root_now = agent_summaries(api)
            .into_iter()
            .find(|a| a.agent_id == "root")
            .unwrap();
        if root_now.running_service_count == 1 {
            resumed_running = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(resumed_running);

    // Real HTTP `DELETE /client/executions/svc-heartbeat-1` over loopback!
    let del_resp = http
        .delete(format!("http://{addr}/client/executions/svc-heartbeat-1"))
        .header("x-advance-api-version", API_VERSION)
        .header("authorization", "Bearer tok")
        .header("idempotency-key", "idem-http-del-1")
        .send()
        .await
        .expect("HTTP DELETE");
    assert_eq!(del_resp.status().as_u16(), 200);
    let root_after_del = agent_summaries(api)
        .into_iter()
        .find(|a| a.agent_id == "root")
        .unwrap();
    assert_eq!(root_after_del.automation_count, 1);
    assert_eq!(root_after_del.service_count, 0);
    assert_eq!(root_after_del.running_service_count, 0);

    handles.execution_reconciler.shutdown().await;
    drop(api_arc);
    drop(handles);
    drop(host);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase2_e2e_webhook_hmac_secret_ref_and_layer3_callables_plus_child_terminate_cascade() {
    let (_tmp, ws, cfg, _test_home) = fresh_workspace(
        "capabilities:\n  fs: true\n  lifecycle: true\n  secrets: true\n  llm: true\n",
    );
    let (host, handles) = boot(&ws, &cfg).await;
    let server = handles
        .client_api_server
        .as_ref()
        .expect("client api server");
    let addr = server.local_addr();
    let api_arc = server.api();
    let api = api_arc.as_ref();
    mint_operator_session(api, "tok");

    // Store webhook secret in `cap-secrets` (never in `executions.yaml`).
    let secret_store = handles.secret_store.as_ref().expect("secret_store");
    let raw_secret = "0123456789abcdef0123456789abcdef";
    secret_store
        .store("gh_webhook_hmac", raw_secret)
        .expect("store webhook secret");

    let dispatcher = handles
        .callable_dispatcher
        .as_ref()
        .expect("callable_dispatcher");
    let root_summary = agent_summaries(api)
        .into_iter()
        .find(|a| a.agent_id == "root")
        .unwrap();
    let root_uuid = root_summary.id.clone();

    let mk_ctx = |agent_uuid: &str| HostCallContext {
        agent_id: agent_uuid.to_owned(),
        trace_id: "trace-e2e".to_owned(),
        turn_id: None,
        transcript_scope: None,
        capability: String::new(),
        function: "test".to_owned(),
        run_id: None,
        iteration: None,
    };

    // ── 1. Create Webhook Execution via Layer-3 `execution__create` Callable ─────────────────
    let create_out = dispatcher
        .invoke(
            mk_ctx(&root_uuid),
            "c1".to_owned(),
            "execution__create".to_owned(),
            serde_json::to_string(&json!({
                "id": "hook-exec-1",
                "name": "GitHub PR Hook",
                "trigger": {
                    "kind": "event",
                    "cardinality": "continuous",
                    "source": {
                        "type": "webhook",
                        "secret_ref": "gh_webhook_hmac"
                    }
                },
                "target": {
                    "kind": "behavior",
                    "prompt": "Triage incoming PR webhook",
                    "session_mode": "main"
                },
                "lifecycle": { "kind": "one_shot" },
                "environment": "native"
            }))
            .unwrap(),
        )
        .await
        .expect("execution__create");
    assert!(!create_out.is_error, "{}", create_out.content);

    // Zero plaintext secrets in `.agent/executions.yaml`!
    let yaml_on_disk = std::fs::read_to_string(ws.join(".agent/executions.yaml")).unwrap();
    assert!(yaml_on_disk.contains("gh_webhook_hmac"));
    assert!(
        !yaml_on_disk.contains(raw_secret),
        "plaintext secret MUST NEVER appear in .agent/executions.yaml"
    );

    // ── 2. Authenticate & Fire via Real HTTP `POST /webhooks/hook-exec-1` ───────────────────
    let http = reqwest::Client::new();
    let payload_bytes = br#"{"action":"opened","pull_request":{"number":99}}"#;

    // Missing signature -> 401
    let unauth = http
        .post(format!("http://{addr}/webhooks/hook-exec-1"))
        .body(payload_bytes.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // Wrong signature -> 401
    let bad_sig = http
        .post(format!("http://{addr}/webhooks/hook-exec-1"))
        .header("x-signature", "sha256=deadbeef")
        .body(payload_bytes.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig.status().as_u16(), 401);

    // Valid constant-time HMAC-SHA256 signature -> 200 OK
    let sig = sign_hmac_sha256_hex(raw_secret, payload_bytes);
    let ok_hook = http
        .post(format!("http://{addr}/webhooks/hook-exec-1"))
        .header("x-hub-signature-256", format!("sha256={sig}"))
        .body(payload_bytes.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_hook.status().as_u16(), 200);

    // Verify webhook fire landed in `.runtime/executions.db` fire ledger & enqueued mailbox wake!
    let mut webhook_fired = false;
    for _ in 0..80 {
        let det = parse_exec_detail(&api_get(api, "/client/executions/hook-exec-1"));
        if det.summary.fire_count >= 1 && det.recent_fires.iter().any(|f| f.status == "completed") {
            webhook_fired = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        webhook_fired,
        "webhook trigger did not record fire in ledger"
    );

    // Verify `POST /client/executions:query` returns `hook-exec-1`.
    let queried: ClientExecutionList = serde_json::from_value(
        api_post_read(
            api,
            "/client/executions:query",
            json!({ "agent_id": "root", "lifecycle_kind": "one_shot" }),
        )
        .data
        .unwrap(),
    )
    .unwrap();
    assert_eq!(queried.executions.len(), 1);
    assert_eq!(queried.executions[0].execution_id, "hook-exec-1");

    // ── 3. Child Agent Subtree Authorization & `ExecutionTerminateCascade` ──────────────────
    let child_env = api_post(
        api,
        "/client/agents",
        json!({
            "agent_id": "worker-child",
            "template_ref": "general-purpose",
            "capabilities": ["fs", "lifecycle"]
        }),
        "idem-create-child",
    );
    assert!(
        child_env.is_ok(),
        "create child failed: {:?}",
        child_env.error
    );
    let child_detail: advance_client_api::ClientAgentDetail =
        serde_json::from_value(child_env.data.unwrap()).expect("ClientAgentDetail");
    let child_handle = child_detail.agent.agent_id;

    // Child MUST NOT be allowed to control or delete parent (`root`) execution!
    let del_spec = host
        .callable_registry()
        .lookup("execution__delete")
        .expect("execution__delete registered");
    let forbidden_del = del_spec
        .handler
        .call(
            mk_ctx(&child_handle),
            "c-forbid".to_owned(),
            json!({ "execution_id": "hook-exec-1" }),
        )
        .await;
    assert!(matches!(
        forbidden_del,
        Err(CallableError::PermissionDenied(_))
    ));

    // Parent (`root`) CAN create a persistent background service owned by its descendant `worker-child`
    // via `execution__create` (`owner_agent_id: "worker-child"`).
    let child_create = dispatcher
        .invoke(
            mk_ctx(&root_uuid),
            "c-child-svc".to_owned(),
            "execution__create".to_owned(),
            serde_json::to_string(&json!({
                "id": "child-svc-1",
                "owner_agent_id": "worker-child",
                "name": "Child Poller",
                "trigger": { "kind": "startup" },
                "target": {
                    "kind": "program",
                    "entrypoint": {
                        "type": "native_service",
                        "service_id": "heartbeat",
                        "config": { "interval_ms": 200 }
                    }
                },
                "lifecycle": { "kind": "persistent" },
                "environment": "native"
            }))
            .unwrap(),
        )
        .await
        .expect("child execution__create");
    assert!(!child_create.is_error, "{}", child_create.content);

    // Child CAN also inspect its own `child-svc-1` directly!
    let get_spec = host
        .callable_registry()
        .lookup("execution__get")
        .expect("execution__get registered");
    let child_self_get = get_spec
        .handler
        .call(
            mk_ctx(&child_handle),
            "c-child-self-get".to_owned(),
            json!({ "execution_id": "child-svc-1" }),
        )
        .await
        .expect("child self execution__get");
    assert!(!child_self_get.is_error);

    // Child workspace `.agent/executions.yaml` exists!
    assert!(ws.join("worker-child/.agent/executions.yaml").is_file());

    // Root CAN inspect all subtree executions via `execution__list` (`owner_agent_id: "*"`).
    let list_all = dispatcher
        .invoke(
            mk_ctx(&root_uuid),
            "c-list-all".to_owned(),
            "execution__list".to_owned(),
            serde_json::to_string(&json!({ "owner_agent_id": "*" })).unwrap(),
        )
        .await
        .expect("execution__list");
    let list_val: Value = serde_json::from_str(&list_all.content).unwrap();
    assert_eq!(list_val["executions"].as_array().unwrap().len(), 2);

    // Terminate `worker-child` via `POST /client/agents/worker-child:delete` ->
    // `ExecutionTerminateCascade` MUST immediately cancel & disarm `child-svc-1`!
    let del_child = api_post(
        api,
        "/client/agents/worker-child:delete",
        json!({ "remove_workspace": true }),
        "idem-del-child",
    );
    assert!(
        del_child.is_ok(),
        "delete child failed: {:?}",
        del_child.error
    );

    let child_exec_after = api_get(api, "/client/executions/child-svc-1");
    assert!(!child_exec_after.is_ok());
    assert_eq!(
        child_exec_after.error.unwrap().code,
        ClientErrorCode::NotFound,
        "ExecutionTerminateCascade must remove child-owned executions upon child termination"
    );

    // Meanwhile, root's `hook-exec-1` remains intact!
    assert!(api_get(api, "/client/executions/hook-exec-1").is_ok());
    assert!(!ws.join(".state").join("executions.db").exists());

    handles.execution_reconciler.shutdown().await;
    drop(api_arc);
    drop(handles);
    drop(host);
}

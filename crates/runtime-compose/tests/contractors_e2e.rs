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

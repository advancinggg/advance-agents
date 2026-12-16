//! SYS-J-33 webhook journey witnesses (SYS-AC-105, SYS-AC-106, SYS-AC-107).

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use advance_cli::webhook_listener::WebhookListener;
use advance_scheduler::execution_admission::{ExecutionAdmissionEngine, StaticNativeCatalog};
use advance_scheduler::execution_reconciler::{
    BehaviorExecutionDispatcher, ExecutionFireContext, ExecutionReconciler,
    OneShotProgramDispatcher, PersistentProgramSupervisor, SingleWorkspaceLookup,
    WebhookRouteRegistrar,
};
use advance_scheduler::execution_store::ExecutionStateStore;
use advance_scheduler::hook::{HookError, WebhookSource};
use advance_scheduler::trigger_source::TriggerFireEvent;
use advance_scheduler::types::WebhookConfig;
use advance_scheduler::webhook_hmac::{
    compute_signature_hex, verify_webhook, WebhookRejection, WEBHOOK_MAX_BODY_BYTES,
};
use advance_scheduler::TriggerBusDispatchImpl;
use advance_shared_types::event::Event;
use advance_shared_types::execution::{
    BehaviorSessionMode, Environment, EventSource, EventTrigger, ExecutionId, ExecutionSpec,
    Lifecycle, ProgramEntrypoint, Target, Trigger, TriggerCardinality,
};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use system_acceptance::{SystemUnderTest, AGENT_ID};

const J01_SKELETON: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-j01-skeleton.core.wasm");

const GOOD_SECRET: &str = "this-is-a-strong-enough-secret";

fn cfg() -> WebhookConfig {
    WebhookConfig {
        path: "/hooks/test".into(),
        secret: Some(GOOD_SECRET.into()),
    }
}

#[test]
fn sys_ac_105_valid_hmac_is_admitted() {
    let body = br#"{"event":"push"}"#;
    let sig = compute_signature_hex(GOOD_SECRET.as_bytes(), body);
    assert!(verify_webhook(&cfg(), body, Some(&sig), WEBHOOK_MAX_BODY_BYTES).is_ok());
}

#[test]
fn sys_ac_106_missing_or_wrong_hmac_is_401() {
    let rej = verify_webhook(&cfg(), b"body", None, WEBHOOK_MAX_BODY_BYTES).unwrap_err();
    assert_eq!(rej, WebhookRejection::Unauthorized);
    assert_eq!(rej.http_status(), 401);

    let sig = compute_signature_hex(GOOD_SECRET.as_bytes(), b"original");
    let rej2 = verify_webhook(&cfg(), b"tampered", Some(&sig), WEBHOOK_MAX_BODY_BYTES).unwrap_err();
    assert_eq!(rej2, WebhookRejection::Unauthorized);
    assert_eq!(rej2.http_status(), 401);
}

#[test]
fn sys_ac_107_oversize_body_is_413_before_hmac() {
    assert_eq!(WEBHOOK_MAX_BODY_BYTES, 1_048_576);
    let body = vec![b'a'; WEBHOOK_MAX_BODY_BYTES + 1];
    let sig = compute_signature_hex(GOOD_SECRET.as_bytes(), &body);
    let rej = verify_webhook(&cfg(), &body, Some(&sig), WEBHOOK_MAX_BODY_BYTES).unwrap_err();
    assert_eq!(
        rej,
        WebhookRejection::PayloadTooLarge {
            len: WEBHOOK_MAX_BODY_BYTES + 1,
            cap: WEBHOOK_MAX_BODY_BYTES,
        }
    );
    assert_eq!(rej.http_status(), 413);
}

struct LiveWebhookRegistrar {
    listener: Arc<WebhookListener>,
    secret: String,
    cancel: CancellationToken,
}

impl WebhookRouteRegistrar for LiveWebhookRegistrar {
    fn register_webhook(
        &self,
        _execution_id: &ExecutionId,
        _owner_agent_id: &str,
        custom_path: Option<&str>,
        _secret_ref: &str,
        tx: mpsc::Sender<TriggerFireEvent>,
    ) -> Result<Vec<String>, String> {
        let path = custom_path.unwrap_or("/hooks/wh105").to_owned();
        let cfg = WebhookConfig {
            path: path.clone(),
            secret: Some(self.secret.clone()),
        };
        let listener = Arc::clone(&self.listener);
        let cancel = self.cancel.child_token();
        tokio::spawn(async move {
            let _ = listener.run(cfg, tx, cancel).await;
        });
        Ok(vec![path])
    }

    fn unregister_webhook(&self, _execution_id: &ExecutionId) {}
}

struct EchoProgramDispatcher;

#[async_trait]
impl BehaviorExecutionDispatcher for EchoProgramDispatcher {
    async fn dispatch_behavior(
        &self,
        _spec: &ExecutionSpec,
        _prompt: &str,
        _session_mode: BehaviorSessionMode,
        _fire_ctx: &ExecutionFireContext,
        _cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        Ok(serde_json::Value::Null)
    }
}

#[async_trait]
impl OneShotProgramDispatcher for EchoProgramDispatcher {
    async fn dispatch_oneshot_program(
        &self,
        _spec: &ExecutionSpec,
        _entrypoint: &ProgramEntrypoint,
        _agent_workspace: &Path,
        fire_ctx: &ExecutionFireContext,
        _cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        Ok(serde_json::json!({
            "trigger_kind": fire_ctx.trigger_kind,
            "chain_id": fire_ctx.trigger_chain_id,
            "chain_depth": fire_ctx.chain_depth,
            "payload": fire_ctx.trigger_payload,
        }))
    }
}

#[async_trait]
impl PersistentProgramSupervisor for EchoProgramDispatcher {
    async fn run_persistent_program(
        &self,
        _spec: &ExecutionSpec,
        _entrypoint: &ProgramEntrypoint,
        _agent_workspace: &Path,
        _shutdown_grace_ms: u64,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        cancel.cancelled().await;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_105_live_webhook_post_runs_real_guest() {
    let sut = SystemUnderTest::builder()
        .with_triggers()
        .build(J01_SKELETON)
        .await;

    const SECRET: &str = "this-is-a-strong-enough-secret";
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let listener =
        Arc::new(WebhookListener::new("127.0.0.1:0".parse().unwrap()).with_ready_signal(ready_tx));

    let cancel = CancellationToken::new();
    let store =
        Arc::new(ExecutionStateStore::open_for_home(sut.workspace_root()).expect("exec store"));
    let admission = Arc::new(
        ExecutionAdmissionEngine::new().with_native_catalog(Arc::new(
            StaticNativeCatalog::new().with_callables(["harness__noop"]),
        )),
    );
    let disp = Arc::new(EchoProgramDispatcher);
    let rec = Arc::new(
        ExecutionReconciler::new(
            admission,
            store,
            Arc::new(SingleWorkspaceLookup {
                owner_agent_id: AGENT_ID.into(),
                workspace_path: sut.workspace_root().to_path_buf(),
            }),
            Arc::new(TriggerBusDispatchImpl::new()),
            Arc::clone(&disp) as Arc<dyn BehaviorExecutionDispatcher>,
            Arc::clone(&disp) as Arc<dyn OneShotProgramDispatcher>,
            disp as Arc<dyn PersistentProgramSupervisor>,
            cancel.clone(),
        )
        .with_event_bus(sut.event_emitter())
        .with_webhook_registrar(Arc::new(LiveWebhookRegistrar {
            listener,
            secret: SECRET.into(),
            cancel: cancel.clone(),
        })),
    );

    rec.create_execution(ExecutionSpec {
        id: ExecutionId("wh-105".into()),
        owner_agent_id: AGENT_ID.into(),
        display_name: None,
        enabled: true,
        trigger: Trigger::Event(EventTrigger {
            cardinality: TriggerCardinality::Continuous,
            source: EventSource::Webhook {
                path: Some("/hooks/wh105".into()),
                secret_ref: Some("wh-secret".into()),
                debounce_ms: None,
            },
        }),
        target: Target::Program {
            entrypoint: ProgramEntrypoint::Callable {
                name: "harness__noop".into(),
                args: serde_json::json!({}),
            },
            output_dir: Some("out-wh-105".into()),
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Native,
        capabilities: Vec::new(),
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    })
    .await
    .expect("admit webhook execution");

    let addr = tokio::time::timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("webhook listener bound within 5s")
        .expect("ready signal");

    let body = br#"{"event":"push","ref":"refs/heads/main"}"#;
    let sig = compute_signature_hex(SECRET.as_bytes(), body);
    let req = format!(
        "POST /hooks/wh105 HTTP/1.1\r\nHost: {addr}\r\nx-signature: {sig}\r\n\
         Content-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
        len = body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect to webhook listener");
    stream.write_all(req.as_bytes()).await.expect("write head");
    stream.write_all(body).await.expect("write body");
    stream.flush().await.expect("flush");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read response");
    let resp = String::from_utf8_lossy(&resp);
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "valid-HMAC POST is admitted (200); got: {}",
        resp.lines().next().unwrap_or("")
    );

    let finished_for_id = |e: &Event| {
        e.event_type == "execution.finished"
            && e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("wh-105")
    };
    let mut completed = false;
    for _ in 0..400u32 {
        if sut.events().iter().any(finished_for_id) {
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(completed, "valid-HMAC POST drove execution to completion");
    cancel.cancel();

    let events = sut.events();
    let started_pos = events
        .iter()
        .position(|e| {
            e.event_type == "execution.started"
                && e.payload.get("execution_id").and_then(|v| v.as_str()) == Some("wh-105")
        })
        .expect("execution.started captured");
    let finished_pos = events.iter().position(finished_for_id).expect("finished");
    assert!(started_pos < finished_pos);

    let echoed_bytes = std::fs::read(sut.workspace_root().join("out-wh-105/result.bin"))
        .expect("execution wrote {output_dir}/result.bin");
    let echoed: serde_json::Value = serde_json::from_slice(&echoed_bytes).expect("json");
    assert!(
        echoed["trigger_kind"]
            .as_str()
            .unwrap_or("")
            .contains("webhook"),
        "got {echoed:?}"
    );
}

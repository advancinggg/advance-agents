//! MODULE-012-T10 / Legacy M001–019 closure capstone.
//!
//! One production composition registers an anchored C218 v2 Agent identity +
//! durable 4-axis ExecutionSpec carrying `sensitive_params`, executes the real
//! WASM guest bytes, and proves the guest sentinel is absent from JSONL,
//! SQLite, EventBus WebSocket, public task history, public pending approval,
//! and the public Web Console WebSocket.

use std::sync::Once;
use std::time::Duration;

use advance_cli::agent_loop::WasmMessageHandler;
use advance_cli::wiring::wire_capabilities;
use advance_client_api::{API_VERSION, CLIENT_WS_PROTOCOL};
use advance_runtime::bootstrap::RuntimeHostBuilder;
use advance_scheduler::hook::MessageHandler;
use advance_scheduler::types::ComponentConfig;
use advance_shared_types::event::Event;
use advance_shared_types::execution::{
    BehaviorSessionMode, Environment, ExecutionId, ExecutionSpec, Lifecycle, Target, Trigger,
};
use advance_shared_types::mailbox::{Message as MailboxMessage, MessageKind};
use cap_grant::{CapParam, ChannelApprovalPort, ChannelApprovalRequest, GrantTtl};
use futures::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use wit_component::ComponentEncoder;

const SENTINEL: &str = "legacy3-raw-secret-7f3a";
const MASTER_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const MASTER_KEY_ENV: &str = "ADV_LEGACY3_CAPSTONE_MASTER_KEY";
const CORE_BYTES: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-legacy3-sensitive.core.wasm");

fn install_master_key() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| std::env::set_var(MASTER_KEY_ENV, MASTER_KEY));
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

fn component_bytes() -> Vec<u8> {
    ComponentEncoder::default()
        .validate(true)
        .module(CORE_BYTES)
        .expect("legacy guest core module")
        .encode()
        .expect("legacy guest component")
}

async fn http(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    origin: Option<&str>,
    token: Option<&str>,
    body: Option<&str>,
) -> String {
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect Client API");
    let body = body.unwrap_or("");
    let origin = origin
        .map(|value| format!("Origin: {value}\r\n"))
        .unwrap_or_default();
    let authorization = token
        .map(|value| format!("Authorization: Bearer {value}\r\n"))
        .unwrap_or_default();
    let content = if body.is_empty() {
        String::new()
    } else {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        )
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nX-Advance-Api-Version: {API_VERSION}\r\n{origin}{authorization}{content}Connection: close\r\n\r\n{body}"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    let response = String::from_utf8(bytes).expect("HTTP UTF-8");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    response
        .split_once("\r\n\r\n")
        .expect("HTTP body")
        .1
        .to_owned()
}

async fn next_text<S>(socket: &mut S, surface: &str) -> String
where
    S: futures::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    loop {
        match tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .unwrap_or_else(|_| panic!("{surface} WebSocket frame timeout"))
            .expect("WebSocket remains open")
            .expect("WebSocket frame")
        {
            Message::Text(text) => return text.to_string(),
            Message::Ping(_) | Message::Pong(_) | Message::Binary(_) | Message::Frame(_) => {}
            Message::Close(frame) => panic!("WebSocket closed early: {frame:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_guest_is_raw_only_at_execution_and_redacted_on_every_surface() {
    install_master_key();
    let directory = tempfile::tempdir().expect("workspace");
    let workspace = std::fs::canonicalize(directory.path()).unwrap();
    std::fs::create_dir_all(workspace.join(".advance")).unwrap();
    std::fs::create_dir_all(workspace.join(".runtime/events/jsonl")).unwrap();
    std::fs::create_dir_all(workspace.join(".agent")).unwrap();
    let runtime_config = workspace.join(".advance/runtime-config.yaml");
    std::fs::write(&runtime_config, runtime_yaml()).unwrap();
    std::fs::write(
        workspace.join(".agent/config.yaml"),
        "capabilities:\n  lifecycle: true\n  grant: true\n",
    )
    .unwrap();

    let builder = RuntimeHostBuilder::new(&runtime_config, &workspace)
        .await
        .expect("runtime builder");
    let (host, handles) = wire_capabilities(builder, &workspace)
        .await
        .expect("production composition");
    let sensitive_names = vec![
        "api_key".to_owned(),
        "event_type".to_owned(),
        "id".to_owned(),
        "run_id".to_owned(),
    ];
    handles
        .contract219_projector
        .as_ref()
        .expect("production C219 projector")
        .register_agent_with_sensitive_params("legacy3-sensitive", sensitive_names.clone())
        .await
        .expect("anchored C218 v2 agent identity");

    let reconciler = &handles.execution_reconciler;
    let root_id = handles.root_agent_id.clone();
    reconciler
        .create_execution(ExecutionSpec {
            id: ExecutionId("legacy3-sensitive-exec".to_owned()),
            owner_agent_id: root_id,
            display_name: Some("legacy3-sensitive".to_owned()),
            enabled: false,
            trigger: Trigger::Manual,
            target: Target::Behavior {
                prompt: "legacy3 capstone".to_owned(),
                session_mode: BehaviorSessionMode::IsolatedSubTurn,
            },
            lifecycle: Lifecycle::OneShot {
                timeout_ms: None,
                retry: None,
            },
            environment: Environment::Native,
            capabilities: Vec::new(),
            requested_grants: Vec::new(),
            sensitive_params: sensitive_names.clone(),
            limits: None,
            owner_device_id: None,
        })
        .await
        .expect("admit 4-axis ExecutionSpec");
    let stored = reconciler
        .get_execution("legacy3-sensitive-exec")
        .expect("durable execution store read")
        .expect("persisted execution row");
    assert_eq!(stored.spec.sensitive_params, sensitive_names);

    handles
        .grant_approval_intake
        .as_ref()
        .expect("real grant intake")
        .request_approval(ChannelApprovalRequest {
            request_id: "legacy3-pending".to_owned(),
            caller: "legacy3-sensitive".to_owned(),
            capability: "http".to_owned(),
            params: Some(vec![CapParam {
                key: "api_key".to_owned(),
                value: SENTINEL.to_owned(),
            }]),
            ttl: GrantTtl::Once,
            justification: Some("legacy capstone".to_owned()),
        })
        .expect("park production approval");

    let event_address = handles.event_bus.server_addr().expect("EventBus server");
    let (mut event_ws, _) =
        tokio_tungstenite::connect_async(format!("ws://{event_address}/events"))
            .await
            .expect("EventBus WebSocket");

    let public_server = handles
        .client_api_server
        .as_ref()
        .expect("production public Client API");
    let public_address = public_server.local_addr();
    let origin = format!("http://{public_address}");
    let login = http(
        public_address,
        "POST",
        "/client/session/login",
        Some(&origin),
        None,
        Some(r#"{"platform":"web"}"#),
    )
    .await;
    let login: serde_json::Value = serde_json::from_str(&login).expect("login envelope");
    let token = login["data"]["token"]
        .as_str()
        .expect("session token")
        .to_owned();

    let mut request = format!("ws://{public_address}/client/events/stream")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        format!("{CLIENT_WS_PROTOCOL}, advance.bearer.{token}")
            .parse()
            .unwrap(),
    );
    let (mut public_ws, _) = tokio_tungstenite::connect_async(request)
        .await
        .expect("public dashboard WebSocket");
    let seed = next_text(&mut public_ws, "public seed").await;
    assert!(!seed.contains(SENTINEL), "public WS seed leaked: {seed}");

    let loaded = host
        .component_runtime()
        .load_component(&component_bytes())
        .expect("load admitted guest component");
    let handler = WasmMessageHandler::new(
        host.component_runtime(),
        loaded,
        host.capability_injector(),
        Vec::new(),
        "legacy3-sensitive".to_owned(),
        "legacy3-trace".to_owned(),
    );
    let initial_state = handler
        .init(ComponentConfig {
            id: "legacy3-sensitive".to_owned(),
            config_data: None,
            trigger_context: None,
        })
        .await
        .expect("guest init");
    let turn_msg = MailboxMessage {
        id: "legacy3-turn-1".to_owned(),
        kind: MessageKind::User,
        from: "user:cli".to_owned(),
        to: "legacy3-sensitive".to_owned(),
        payload: Vec::new(),
        context: None,
        timestamp: std::time::SystemTime::now(),
        origin: None,
    };
    let action_res = handler
        .handle_message(&turn_msg, initial_state)
        .await
        .expect("real guest execution");
    let raw = String::from_utf8(action_res.new_state).unwrap();
    assert!(
        raw.contains(SENTINEL),
        "execution must retain the raw value"
    );
    let parsed_result: serde_json::Value = serde_json::from_str(&raw).expect("guest JSON output");
    let mut completed_event = Event::observability(
        "run.completed",
        "legacy3-sensitive",
        serde_json::json!({ "result": parsed_result }),
        None,
    );
    completed_event.task_id = Some("task:legacy3-sensitive".to_owned());
    completed_event.run_id = Some(uuid::Uuid::new_v4().to_string());
    completed_event.trace_id = uuid::Uuid::new_v4().to_string();
    completed_event.span_id = uuid::Uuid::new_v4().simple().to_string();
    handles.event_bus_dyn.emit(completed_event);

    let event_frame = next_text(&mut event_ws, "EventBus run.completed").await;
    assert!(event_frame.contains("[REDACTED]"), "{event_frame}");
    assert!(
        !event_frame.contains(SENTINEL),
        "EventBus WS leaked: {event_frame}"
    );

    // CONTRACT-190 streams from CONTRACT-185's durable cursor surface, while
    // the EventBus socket above is intentionally best-effort broadcast. Wait
    // for the SQLite commit before requiring the recoverable public stream.
    let mut durable_run_id = None;
    for _ in 0..100 {
        let query = handles
            .observability_read_api
            .as_ref()
            .unwrap()
            .query(&Default::default(), 20)
            .await
            .unwrap();
        if let Some(completed) = query
            .iter()
            .find(|event| event.event.event_type == "run.completed")
        {
            durable_run_id = completed.event.run_id.clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let durable_run_id = durable_run_id.expect("run.completed durable run id");

    let public_frame = loop {
        let frame = next_text(&mut public_ws, "public run.completed").await;
        assert!(!frame.contains(SENTINEL), "public WS leaked: {frame}");
        if frame.contains("run.completed") {
            break frame;
        }
    };
    assert!(public_frame.contains("legacy3-sensitive"));

    let pending = http(
        public_address,
        "GET",
        "/client/grants/pending",
        Some(&origin),
        Some(&token),
        None,
    )
    .await;
    let history = http(
        public_address,
        "GET",
        "/client/tasks/task%3Alegacy3-sensitive/history",
        Some(&origin),
        Some(&token),
        None,
    )
    .await;
    let run_history = http(
        public_address,
        "GET",
        &format!("/client/runs/{durable_run_id}/history"),
        Some(&origin),
        Some(&token),
        None,
    )
    .await;
    let console = http(public_address, "GET", "/app.js", None, None, None).await;
    for (name, value) in [
        ("pending approval", &pending),
        ("task history", &history),
        ("run history", &run_history),
        ("Web Console asset", &console),
    ] {
        assert!(!value.contains(SENTINEL), "{name} leaked: {value}");
    }
    assert!(pending.contains("[REDACTED]") && pending.contains("legacy3-pending"));
    assert!(history.contains("[REDACTED]") && history.contains("run.completed"));
    assert!(run_history.contains("[REDACTED]") && run_history.contains("run.completed"));
    assert!(console.contains("textContent"));
    assert!(!console.contains("/query"));

    let jsonl = std::fs::read_dir(workspace.join(".runtime/events/jsonl"))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .collect::<String>();
    assert!(
        jsonl.contains("[REDACTED]"),
        "JSONL did not persist redaction"
    );
    assert!(!jsonl.contains(SENTINEL), "JSONL leaked: {jsonl}");

    let database = rusqlite::Connection::open(workspace.join(".runtime/events.db")).unwrap();
    let payload: String = database
        .query_row(
            "SELECT payload FROM events WHERE event_type='run.completed' ORDER BY rowid DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("SQLite projected payload");
    assert!(payload.contains("[REDACTED]"));
    assert!(!payload.contains(SENTINEL), "SQLite leaked: {payload}");

    let _ = event_ws.send(Message::Close(None)).await;
    let _ = public_ws.send(Message::Close(None)).await;
}

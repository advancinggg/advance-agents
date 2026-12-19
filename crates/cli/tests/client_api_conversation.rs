//! CONTRACT-263 conversation timeline, semantic topics, quote-reply, and two-tier tool detail
//! over the production daemon wiring (`RuntimeHostBuilder::new` -> `wire_capabilities`).

use std::path::{Path, PathBuf};

use advance_cli::wiring::{wire_capabilities, WiringHandles};
use advance_client_api::{
    ClientAgentDetail, ClientApi, ClientConversationPage, ClientConversationTopic,
    ClientConversationTopicList, ClientConversationTurnDetail, ClientEnvelope, ClientErrorCode,
    ClientMessageAck, ClientRequest, ClientSession, Platform, Principal, Scope,
};
use advance_runtime::bootstrap::RuntimeHostBuilder;
use advance_shared_types::agent_tree::{AgentId, AgentKind, AgentNode, AgentStatus};
use advance_shared_types::turn_log::{
    L0Mark, TranscriptMessage, TranscriptToolCall, TurnReplyLog, TURN_LOG_FILENAME,
};
use cap_memory::summary::{Summary, SummaryMeta, TitleSource};
use cap_memory::task_storage::{TASK_SUMMARY_FILENAME, TASK_TURN_INDEX_FILENAME};
use cap_memory::turn_index::{TurnEntry, TurnIndex, TurnIndexMeta};
use cap_memory::turn_log::{
    append_turn_log_known_with_meta, extract_tool_previews, KnownLogs, TurnLogMeta,
    FAILED_TURN_NOTE,
};
use serde_json::{json, Value};

const TEST_MASTER_KEY_HEX: &str =
    "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
const MASTER_KEY_ENV: &str = "ADV_C263_CONVERSATION_MK";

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
    std::env::set_var(MASTER_KEY_ENV, TEST_MASTER_KEY_HEX);
    let dir = tempfile::tempdir().expect("tempdir");
    let root = std::fs::canonicalize(dir.path()).expect("canonicalize");
    let workspace = root.join("ws");
    let home = root.join("home");
    std::fs::create_dir_all(workspace.join(".advance")).unwrap();
    std::fs::create_dir_all(workspace.join(".runtime/events/jsonl")).unwrap();
    std::fs::create_dir_all(workspace.join(".agent")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    let config_path = workspace.join(".advance/runtime-config.yaml");
    std::fs::write(&config_path, runtime_yaml()).unwrap();
    std::fs::write(workspace.join(".agent/config.yaml"), agent_config_yaml).unwrap();
    (dir, workspace, config_path, home)
}

async fn boot(
    ws: &Path,
    cfg: &Path,
    _home: &Path,
) -> (advance_runtime::bootstrap::RuntimeHost, WiringHandles) {
    let builder = RuntimeHostBuilder::new(cfg, ws).await.expect("builder");
    wire_capabilities(builder, ws).await.expect("wire")
}

fn mint(api: &ClientApi, token: &str) {
    api.sessions().insert(
        token.to_string(),
        ClientSession {
            session_id: format!("sess-{token}"),
            principal: Principal::operator("operator"),
            platform: Platform::Mac,
            scopes: Scope::operator_default(),
            csrf_token: None,
            expires_at: u64::MAX,
        },
        0,
    );
}

fn get(api: &ClientApi, path: &str) -> ClientEnvelope<Value> {
    api.handle(ClientRequest::get(path).with_session("tok"))
}

fn post_read(api: &ClientApi, path: &str, body: Value) -> ClientEnvelope<Value> {
    api.handle(ClientRequest::post(path, body).with_session("tok"))
}

fn post_mut(api: &ClientApi, path: &str, body: Value, key: &str) -> ClientEnvelope<Value> {
    api.handle(
        ClientRequest::post(path, body)
            .with_session("tok")
            .with_idempotency_key(key),
    )
}

fn seed_agent_history(agent_ws: &Path, agent_handle: &str) {
    let known = KnownLogs::default();
    let tasks_root = agent_ws.join(".agent/tasks/active");

    // Topic A: turn 1 at 10:00 (with tool call containing a leakable token) + failed turn 2 at 10:05.
    let dir_a = tasks_root.join("task-20261218-1111aaaa");
    std::fs::create_dir_all(&dir_a).unwrap();

    let fake_key = "sk-proj-1234567890abcdef1234567890abcdef";
    let mut tool_msg = TranscriptMessage::new("assistant", "正在读取配置文件...");
    tool_msg.tool_calls.push(TranscriptToolCall {
        id: "call-cfg-1".into(),
        name: "fs__read".into(),
        arguments: r#"{"path":".agent/config.yaml"}"#.into(),
    });
    let mut tool_res =
        TranscriptMessage::new("tool", format!("provider_key={fake_key}\nmemory: true"));
    tool_res.tool_call_id = Some("call-cfg-1".into());
    let msgs_a1 = vec![
        TranscriptMessage::new("user", "检查客户端对话历史为什么重启后看不到"),
        tool_msg,
        tool_res,
        TranscriptMessage::new(
            "assistant",
            format!("已确认记忆落盘正常（凭证 {fake_key} 已掩码），只需客户端接入会话流接口。"),
        ),
    ];
    let marks_a1 = vec![L0Mark::default(); msgs_a1.len()];
    let (_, off_a1) = append_turn_log_known_with_meta(
        &known,
        &dir_a.join(TURN_LOG_FILENAME),
        1,
        "2026-12-18T10:00:00Z",
        &msgs_a1,
        &marks_a1,
        &TurnLogMeta {
            message_id: Some("cmsg-a1".into()),
            reply_to: None,
            closing_failure_class: None,
        },
    )
    .unwrap();

    let summary_a = Summary {
        meta: SummaryMeta {
            task_id: "task-20261218-1111aaaa".into(),
            agent_id: agent_handle.into(),
            title: "历史对话流排查".into(),
            title_source: TitleSource::Auto,
            last_title_update: 1,
            status: "active".into(),
            profile: String::new(),
            turns_total: 1,
            last_updated: "2026-12-18T10:00:00Z".into(),
            last_turn_at: "2026-12-18T10:00:00Z".into(),
            last_brief_update: 1,
            last_decisions_update: 1,
            last_state_update: 1,
            completed_at: None,
        },
        brief: "排查客户端重启后看不到历史对话的问题".into(),
        current_state: String::new(),
        key_decisions: vec![],
        findings: vec![],
        open_questions: vec![],
        errors_and_corrections: vec![],
        workflow: Default::default(),
    };
    std::fs::write(
        dir_a.join(TASK_SUMMARY_FILENAME),
        serde_yml::to_string(&summary_a).unwrap(),
    )
    .unwrap();
    let index_a = TurnIndex {
        meta: TurnIndexMeta {
            last_epoch_turn: 0,
            last_epoch_at: String::new(),
        },
        epochs: vec![],
        turns: vec![TurnEntry {
            turn: 1,
            timestamp: "2026-12-18T10:00:00Z".into(),
            agent_id: agent_handle.into(),
            task_id: "task-20261218-1111aaaa".into(),
            log_offset: off_a1,
            digest: "确认记忆已落盘".into(),
            message_id: Some("cmsg-a1".into()),
            tool_calls: extract_tool_previews(&msgs_a1),
            ..Default::default()
        }],
    };
    std::fs::write(
        dir_a.join(TASK_TURN_INDEX_FILENAME),
        serde_yml::to_string(&index_a).unwrap(),
    )
    .unwrap();

    // Topic B: turn 1 at 10:02 (interleaved chronologically between Topic A turn 1 and turn 2).
    let dir_b = tasks_root.join("task-20261218-2222bbbb");
    std::fs::create_dir_all(&dir_b).unwrap();
    let msgs_b1 = vec![
        TranscriptMessage::new("user", "顺便帮我拟一份版本发布说明"),
        TranscriptMessage::new("assistant", "好的，这是 0.1.96 版本的发布说明草稿。"),
    ];
    let marks_b1 = vec![L0Mark::default(); 2];
    append_turn_log_known_with_meta(
        &known,
        &dir_b.join(TURN_LOG_FILENAME),
        1,
        "2026-12-18T10:02:00Z",
        &msgs_b1,
        &marks_b1,
        &TurnLogMeta {
            message_id: Some("cmsg-b1".into()),
            reply_to: None,
            closing_failure_class: None,
        },
    )
    .unwrap();

    // Topic A: unindexed failed turn 2 at 10:05 quoting user prompt of Topic A turn 1.
    let msgs_a2 = vec![
        TranscriptMessage::new("user", "那我们按单对话流加话题筛选来实现"),
        TranscriptMessage::new("system", FAILED_TURN_NOTE),
    ];
    let marks_a2 = vec![L0Mark::default(); 2];
    append_turn_log_known_with_meta(
        &known,
        &dir_a.join(TURN_LOG_FILENAME),
        2,
        "2026-12-18T10:05:00Z",
        &msgs_a2,
        &marks_a2,
        &TurnLogMeta {
            message_id: Some("cmsg-a2".into()),
            reply_to: Some(TurnReplyLog {
                turn_key: "task-20261218-1111aaaa:1".into(),
                message_id: Some("cmsg-a1".into()),
                role: "user".into(),
                excerpt: String::new(),
            }),
            closing_failure_class: Some("provider-error".into()),
        },
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn conv01_root_and_child_timeline_topics_rename_and_turn_detail_over_production_wiring() {
    let (_g, ws, cfg, home) = fresh_workspace(
        "capabilities:\n  fs: true\n  llm: true\n  memory: true\n  lifecycle: true\n",
    );
    let (_host, handles) = boot(&ws, &cfg, &home).await;
    let api = handles
        .client_api_server
        .as_ref()
        .expect("client api wired")
        .api();
    mint(&api, "tok");

    // 1. Create a Child agent with empty `capabilities: []` -> inherits `llm` and `memory` from Root!
    let created_env = post_mut(
        &api,
        "/client/agents",
        json!({
            "agent_id": "researcher",
            "template_ref": "general-purpose",
            "display_name": "Researcher"
        }),
        "k-create-researcher",
    );
    assert!(
        created_env.is_ok(),
        "create child ok: {:?}",
        created_env.error
    );
    let child_detail: ClientAgentDetail =
        serde_json::from_value(created_env.data.unwrap()).expect("child detail");
    assert!(
        child_detail.capabilities.iter().any(|c| c == "memory"),
        "child must inherit `memory` capability: {:?}",
        child_detail.capabilities
    );
    assert!(
        child_detail.capabilities.iter().any(|c| c == "llm"),
        "child must inherit `llm` capability: {:?}",
        child_detail.capabilities
    );

    // 2. Seed turns on both Root and Child workspaces.
    seed_agent_history(&ws, "root");
    let child_ws = ws.join(&child_detail.agent.workspace_path);
    seed_agent_history(&child_ws, "researcher");

    // 3. Query Root latest page (limit=2): returns ascending Oldest -> Newest [B:1 (10:02), A:2 (10:05)].
    let page1_env = post_read(
        &api,
        "/client/agents/root/conversation:query",
        json!({ "limit": 2 }),
    );
    assert!(page1_env.is_ok(), "query root ok: {:?}", page1_env.error);
    let page1: ClientConversationPage = serde_json::from_value(page1_env.data.unwrap()).unwrap();
    assert!(page1.has_more);
    assert_eq!(page1.turns.len(), 2);
    assert_eq!(page1.turns[0].turn_key, "task-20261218-2222bbbb:1");
    assert_eq!(page1.turns[1].turn_key, "task-20261218-1111aaaa:2");
    assert_eq!(page1.turns[1].status, "failed");
    assert_eq!(
        page1.turns[1].failure_class.as_deref(),
        Some("provider-error")
    );
    // Quoting user turn A:1 automatically resolves user_text excerpt!
    let reply_ref = page1.turns[1].reply_to.as_ref().expect("reply_to present");
    assert_eq!(reply_ref.role, "user");
    assert_eq!(
        reply_ref.excerpt,
        "检查客户端对话历史为什么重启后看不到"
    );

    // 4. Upward pagination (`before_cursor`) fetches A:1 (10:00), with LeakDetector redaction + tool preview!
    let page2_env = post_read(
        &api,
        "/client/agents/root/conversation:query",
        json!({
            "before_cursor": page1.next_cursor,
            "limit": 2
        }),
    );
    assert!(page2_env.is_ok(), "page2 ok: {:?}", page2_env.error);
    let page2: ClientConversationPage = serde_json::from_value(page2_env.data.unwrap()).unwrap();
    assert!(!page2.has_more);
    assert_eq!(page2.turns.len(), 1);
    let turn_a1 = &page2.turns[0];
    assert_eq!(turn_a1.turn_key, "task-20261218-1111aaaa:1");
    assert_eq!(turn_a1.topic_title, "历史对话流排查");
    assert_eq!(turn_a1.tool_call_count, 1);
    assert_eq!(turn_a1.tool_calls[0].name, "fs__read");
    assert!(
        !turn_a1.assistant_text.contains("sk-proj-"),
        "LeakDetector must redact secret in assistant_text: {}",
        turn_a1.assistant_text
    );

    // 5. Two-tier tool call detail (`turn:detail`) returns intermediate steps with redacted tool output.
    let detail_env = post_read(
        &api,
        "/client/agents/root/conversation/turn:detail",
        json!({ "turn_key": "task-20261218-1111aaaa:1" }),
    );
    assert!(detail_env.is_ok(), "turn detail ok: {:?}", detail_env.error);
    let detail: ClientConversationTurnDetail =
        serde_json::from_value(detail_env.data.unwrap()).unwrap();
    assert_eq!(detail.steps.len(), 4);
    assert_eq!(detail.steps[1].role, "assistant");
    assert_eq!(detail.steps[1].content, "正在读取配置文件...");
    assert_eq!(detail.steps[1].tool_calls[0].name, "fs__read");
    assert_eq!(detail.steps[2].role, "tool");
    assert!(
        !detail.steps[2].content.contains("sk-proj-"),
        "LeakDetector must redact secret in tool step result: {}",
        detail.steps[2].content
    );

    // 6. List topics & manual rename (`title_source: "user"` lock + `reset_to_auto: true`).
    let topics_env = get(&api, "/client/agents/root/topics");
    assert!(topics_env.is_ok(), "topics ok: {:?}", topics_env.error);
    let topic_list: ClientConversationTopicList =
        serde_json::from_value(topics_env.data.unwrap()).unwrap();
    assert_eq!(topic_list.topics.len(), 2);
    // Topic B had no summary.yaml yet, so fallback condensed semantic title is derived from user prompt (never raw task-id).
    let topic_b = topic_list
        .topics
        .iter()
        .find(|t| t.task_id == "task-20261218-2222bbbb")
        .expect("topic B");
    assert!(!topic_b.title.starts_with("Task task-"));
    assert!(topic_b.title.contains("版本发布说明"));

    let renamed_env = post_mut(
        &api,
        "/client/agents/root/topics/task-20261218-1111aaaa:rename",
        json!({ "title": "Along 会话历史重构" }),
        "k-rename-topic",
    );
    assert!(renamed_env.is_ok(), "rename ok: {:?}", renamed_env.error);
    let renamed: ClientConversationTopic =
        serde_json::from_value(renamed_env.data.unwrap()).unwrap();
    assert_eq!(renamed.title, "Along 会话历史重构");
    assert_eq!(renamed.title_source, "user");

    let reset_env = post_mut(
        &api,
        "/client/agents/root/topics/task-20261218-1111aaaa:rename",
        json!({ "reset_to_auto": true }),
        "k-reset-topic",
    );
    assert!(reset_env.is_ok(), "reset ok: {:?}", reset_env.error);
    let reset_topic: ClientConversationTopic =
        serde_json::from_value(reset_env.data.unwrap()).unwrap();
    assert_eq!(reset_topic.title_source, "auto");

    // 7. Child agent timeline is independently addressable and isolated.
    let child_page_env = post_read(
        &api,
        "/client/agents/researcher/conversation:query",
        json!({ "task_id": "task-20261218-1111aaaa" }),
    );
    assert!(
        child_page_env.is_ok(),
        "child query ok: {:?}",
        child_page_env.error
    );
    let child_page: ClientConversationPage =
        serde_json::from_value(child_page_env.data.unwrap()).unwrap();
    assert_eq!(child_page.agent_id, "researcher");
    assert_eq!(child_page.turns.len(), 2);

    if let Some(ref mgr) = handles.perchild_manager {
        mgr.unbind();
    }
    drop(handles);
}

#[tokio::test(flavor = "multi_thread")]
async fn conv02_send_message_targets_active_root_and_child_binds_topic_and_reply_to_and_rejects_sub()
{
    let (_g, ws, cfg, home) = fresh_workspace(
        "capabilities:\n  fs: true\n  llm: true\n  memory: true\n  lifecycle: true\n",
    );
    let (_host, handles) = boot(&ws, &cfg, &home).await;
    let api = handles
        .client_api_server
        .as_ref()
        .expect("client api wired")
        .api();
    mint(&api, "tok");

    // Create Child agent `writer` via Client API.
    let created_env = post_mut(
        &api,
        "/client/agents",
        json!({
            "agent_id": "writer",
            "template_ref": "general-purpose",
            "display_name": "Writer"
        }),
        "k-create-writer",
    );
    assert!(
        created_env.is_ok(),
        "create writer ok: {:?}",
        created_env.error
    );

    // Send a topic-pinned quote-reply directly to Child agent `writer`.
    let send_child_env = post_mut(
        &api,
        "/client/messages",
        json!({
            "to": "agent:writer",
            "payload": "基于上一条草稿继续润色第二段",
            "task_id": "task-20261218-2222bbbb",
            "reply_to": {
                "turn_key": "task-20261218-2222bbbb:1",
                "message_id": "cmsg-b1",
                "role": "assistant",
                "excerpt": "好的，这是 0.1.96 版本的发布说明草稿。"
            }
        }),
        "k-send-writer",
    );
    assert!(
        send_child_env.is_ok(),
        "send to child ok: {:?}",
        send_child_env.error
    );
    let ack: ClientMessageAck = serde_json::from_value(send_child_env.data.unwrap()).unwrap();
    assert_eq!(ack.to, "agent:writer");
    assert!(ack.message_id.starts_with("cmsg-"));

    // Register an ephemeral Sub agent in the shared AgentTreeStore and verify both messaging and
    // conversation queries reject `Sub` principals with 400 InvalidRequest.
    let tree = handles.agent_tree.as_ref().expect("agent_tree");
    let writer_id = tree.node_by_handle("writer").expect("writer in tree").id;
    let sub_ws = ws.join("writer/.sub/sub-worker");
    std::fs::create_dir_all(&sub_ws).unwrap();
    tree.insert_child(
        &writer_id,
        AgentNode {
            id: AgentId("sub-worker".into()),
            kind: AgentKind::Sub,
            parent: Some(writer_id.clone()),
            workspace_path: sub_ws,
            capabilities: Vec::new(),
            template_ref: Some("explorer".into()),
            status: AgentStatus::Active,
        },
    )
    .expect("insert sub node");

    let send_sub_env = post_mut(
        &api,
        "/client/messages",
        json!({
            "to": "agent:sub-worker",
            "payload": "should fail"
        }),
        "k-send-sub",
    );
    assert!(!send_sub_env.is_ok());
    assert_eq!(
        send_sub_env.error.as_ref().unwrap().code,
        ClientErrorCode::InvalidRequest
    );

    let query_sub_env = post_read(
        &api,
        "/client/agents/sub-worker/conversation:query",
        json!({}),
    );
    assert!(!query_sub_env.is_ok());
    assert_eq!(
        query_sub_env.error.as_ref().unwrap().code,
        ClientErrorCode::InvalidRequest
    );

    if let Some(ref mgr) = handles.perchild_manager {
        mgr.unbind();
    }
    drop(handles);
}

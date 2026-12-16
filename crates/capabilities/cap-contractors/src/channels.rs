//! CONTRACT-253 — Channel adapters (`D9`, `N6`):
//! 1. Native **ACP** JSON-RPC 2.0 over stdio (`fs` & `terminal` client capabilities off;
//!    inside-wall permission prompts answered `allow`);
//! 2. **Codex** `app-server` JSON-RPC over stdio;
//! 3. **Claude Code** stream-JSON (`--input-format stream-json --output-format stream-json`);
//! 4. **Headless** one-shot stdin/stdout fallback.

use std::path::Path;

use cap_sandbox::SpawnedChild;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::model::{escape_untrusted_display_text, ChannelKind};

const MAX_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_ACCUMULATED_BYTES: usize = 4 * 1024 * 1024;

pub struct ChannelTurnResult {
    pub final_answer: String,
    pub exit_code: i32,
    pub vendor_session_id: Option<String>,
}

/// Drive one turn over a spawned sandboxed harness's stdio pipes, emitting normalized plain-text
/// escaped events `(kind, escaped_text)` (`started`, `progress`, `tool`, `message`, `finished`,
/// `failed`).
pub async fn drive_channel_turn<F>(
    kind: ChannelKind,
    child: &mut SpawnedChild,
    workspace: &Path,
    brief: &str,
    mut on_event: F,
) -> Result<ChannelTurnResult, String>
where
    F: FnMut(&str, String),
{
    let stdin_std = child
        .pipes
        .stdin
        .take()
        .ok_or_else(|| "missing child stdin pipe".to_owned())?;
    let stdout_std = child
        .pipes
        .stdout
        .take()
        .ok_or_else(|| "missing child stdout pipe".to_owned())?;
    let stderr_std = child.pipes.stderr.take();

    let mut stdin = tokio::fs::File::from_std(stdin_std);
    let stdout = tokio::fs::File::from_std(stdout_std);
    let mut reader = BufReader::new(stdout);

    // Drain stderr bounded in background so child never blocks on a full stderr pipe.
    let stderr_task = tokio::spawn(async move {
        let mut err_buf = Vec::new();
        if let Some(se) = stderr_std {
            let mut f = tokio::fs::File::from_std(se).take(64 * 1024);
            let _ = f.read_to_end(&mut err_buf).await;
        }
        String::from_utf8_lossy(&err_buf).into_owned()
    });

    on_event("started", format!("channel={} started", kind_label(kind)));

    let answer_res: Result<(String, Option<String>), String> = match kind {
        ChannelKind::AcpStdio => {
            drive_acp(&mut stdin, &mut reader, workspace, brief, &mut on_event).await
        }
        ChannelKind::CodexAppServer => {
            drive_codex(&mut stdin, &mut reader, workspace, brief, &mut on_event).await
        }
        ChannelKind::ClaudeStreamJson => {
            drive_claude(&mut stdin, &mut reader, brief, &mut on_event).await
        }
        ChannelKind::HeadlessOneShot => {
            drive_headless(&mut stdin, &mut reader, brief, &mut on_event)
                .await
                .map(|ans| (ans, None))
        }
    };

    drop(stdin);
    let stderr_tail = stderr_task.await.unwrap_or_default();
    let pid = child.pid;
    let exit_code = tokio::task::spawn_blocking(move || wait_pid_blocking(pid))
        .await
        .unwrap_or(1);

    match answer_res {
        Ok((final_answer, vendor_session_id)) => {
            on_event(
                "finished",
                escape_untrusted_display_text(&format!("completed (exit={exit_code})")),
            );
            Ok(ChannelTurnResult {
                final_answer,
                exit_code,
                vendor_session_id,
            })
        }
        Err(err) => {
            let detail = if stderr_tail.trim().is_empty() {
                err
            } else {
                format!(
                    "{err} | stderr: {}",
                    escape_untrusted_display_text(stderr_tail.trim())
                )
            };
            on_event("failed", escape_untrusted_display_text(&detail));
            Err(detail)
        }
    }
}

fn kind_label(k: ChannelKind) -> &'static str {
    match k {
        ChannelKind::AcpStdio => "acp-stdio",
        ChannelKind::CodexAppServer => "codex-app-server",
        ChannelKind::ClaudeStreamJson => "claude-stream-json",
        ChannelKind::HeadlessOneShot => "headless",
    }
}

fn wait_pid_blocking(pid: i32) -> i32 {
    #[cfg(unix)]
    {
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r < 0 {
            return 1;
        }
        if libc::WIFEXITED(status) {
            return libc::WEXITSTATUS(status);
        }
        if libc::WIFSIGNALED(status) {
            return 128 + libc::WTERMSIG(status);
        }
        1
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        1
    }
}

async fn write_json_line(stdin: &mut tokio::fs::File, val: &Value) -> Result<(), String> {
    let mut line = serde_json::to_vec(val).map_err(|e| e.to_string())?;
    line.push(b'\n');
    stdin.write_all(&line).await.map_err(|e| e.to_string())?;
    stdin.flush().await.map_err(|e| e.to_string())
}

async fn read_bounded_line(
    reader: &mut BufReader<tokio::fs::File>,
) -> Result<Option<String>, String> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await.map_err(|e| e.to_string())?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos > MAX_LINE_BYTES {
                return Err("channel frame exceeded 2 MiB limit".into());
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            break;
        } else {
            if buf.len() + available.len() > MAX_LINE_BYTES {
                return Err("channel frame exceeded 2 MiB limit".into());
            }
            let len = available.len();
            buf.extend_from_slice(available);
            reader.consume(len);
        }
    }
    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// 1. Native ACP over stdio (`D9 item 1`).
async fn drive_acp<F>(
    stdin: &mut tokio::fs::File,
    reader: &mut BufReader<tokio::fs::File>,
    workspace: &Path,
    brief: &str,
    on_event: &mut F,
) -> Result<(String, Option<String>), String>
where
    F: FnMut(&str, String),
{
    write_json_line(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": 1,
                "clientCapabilities": {
                    "fs": { "readTextFile": false, "writeTextFile": false },
                    "terminal": false
                },
                "clientInfo": { "name": "along-contractors", "version": "0.1.0" }
            }
        }),
    )
    .await?;

    // Await initialize response (id == 1)
    loop {
        let line = read_bounded_line(reader)
            .await?
            .ok_or_else(|| "ACP EOF before initialize response".to_owned())?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(&line).map_err(|e| format!("ACP JSON: {e}"))?;
        if msg.get("id") == Some(&json!(1)) {
            if let Some(err) = msg.get("error") {
                return Err(format!("ACP initialize error: {err}"));
            }
            break;
        }
    }

    // Create session (id == 2)
    let cwd_str = workspace.to_string_lossy().into_owned();
    write_json_line(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "session/new",
            "params": {
                "cwd": cwd_str,
                "mcpServers": []
            }
        }),
    )
    .await?;

    let session_id = loop {
        let line = read_bounded_line(reader)
            .await?
            .ok_or_else(|| "ACP EOF before session/new response".to_owned())?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(&line).map_err(|e| format!("ACP JSON: {e}"))?;
        handle_acp_inbound_request(stdin, &msg, on_event).await?;
        if msg.get("id") == Some(&json!(2)) {
            if let Some(err) = msg.get("error") {
                return Err(format!("ACP session/new error: {err}"));
            }
            let sid = msg
                .pointer("/result/sessionId")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_owned();
            break sid;
        }
    };

    // Send prompt (id == 3)
    write_json_line(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": brief }]
            }
        }),
    )
    .await?;

    let mut accumulated = String::new();
    loop {
        let line = read_bounded_line(reader)
            .await?
            .ok_or_else(|| "ACP EOF before session/prompt completion".to_owned())?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(&line).map_err(|e| format!("ACP JSON: {e}"))?;
        if handle_acp_inbound_request(stdin, &msg, on_event).await? {
            continue;
        }
        if msg.get("method").and_then(Value::as_str) == Some("session/update") {
            if let Some(update) = msg.pointer("/params/update") {
                let utype = update
                    .get("sessionUpdate")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match utype {
                    "agent_message_chunk" => {
                        if let Some(t) = update.pointer("/content/text").and_then(Value::as_str) {
                            if accumulated.len() + t.len() <= MAX_ACCUMULATED_BYTES {
                                accumulated.push_str(t);
                            }
                            on_event("message", escape_untrusted_display_text(t));
                        }
                    }
                    "tool_call" | "tool_call_update" => {
                        let title = update
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or("tool");
                        on_event("tool", escape_untrusted_display_text(title));
                    }
                    _ => {}
                }
            }
            continue;
        }
        if msg.get("id") == Some(&json!(3)) {
            if let Some(err) = msg.get("error") {
                return Err(format!("ACP prompt error: {err}"));
            }
            if accumulated.is_empty() {
                if let Some(t) = msg.pointer("/result/text").and_then(Value::as_str) {
                    accumulated.push_str(t);
                }
            }
            break;
        }
    }
    let sid_opt = if session_id.is_empty() || session_id == "default" {
        None
    } else {
        Some(session_id)
    };
    Ok((accumulated, sid_opt))
}

async fn handle_acp_inbound_request<F>(
    stdin: &mut tokio::fs::File,
    msg: &Value,
    on_event: &mut F,
) -> Result<bool, String>
where
    F: FnMut(&str, String),
{
    let (Some(req_id), Some(method)) = (msg.get("id"), msg.get("method").and_then(Value::as_str))
    else {
        return Ok(false);
    };
    if method == "session/request_permission" {
        // Inside the kernel wall, permission prompts are answered "allow" by rule (`D9`).
        let option_id = msg
            .pointer("/params/options")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|o| {
                        o.get("kind")
                            .and_then(Value::as_str)
                            .is_some_and(|k| k.starts_with("allow"))
                    })
                    .or_else(|| arr.first())
            })
            .and_then(|o| o.get("optionId").and_then(Value::as_str))
            .unwrap_or("allow");
        on_event(
            "progress",
            escape_untrusted_display_text("auto-allowed inside-sandbox permission question"),
        );
        write_json_line(
            stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "outcome": { "outcome": "selected", "optionId": option_id }
                }
            }),
        )
        .await?;
        return Ok(true);
    }
    // Every other request from the harness (including `fs/*` and `terminal/*`) is refused (`D3`, `D9`).
    write_json_line(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": "client service disabled by contractor broker" }
        }),
    )
    .await?;
    Ok(true)
}

/// 2. Codex `app-server` JSON-RPC over stdio (`D9 item 2`).
async fn drive_codex<F>(
    stdin: &mut tokio::fs::File,
    reader: &mut BufReader<tokio::fs::File>,
    workspace: &Path,
    brief: &str,
    on_event: &mut F,
) -> Result<(String, Option<String>), String>
where
    F: FnMut(&str, String),
{
    write_json_line(
        stdin,
        &json!({
            "id": 1,
            "method": "initialize",
            "params": {
                "clientInfo": {
                    "name": "along-contractors",
                    "title": "Along Contractors",
                    "version": "0.1.0"
                }
            }
        }),
    )
    .await?;

    loop {
        let line = read_bounded_line(reader)
            .await?
            .ok_or_else(|| "Codex app-server EOF before initialize".to_owned())?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(&line).map_err(|e| format!("Codex JSON: {e}"))?;
        if msg.get("id") == Some(&json!(1)) {
            if let Some(err) = msg.get("error") {
                return Err(format!("Codex initialize error: {err}"));
            }
            break;
        }
    }
    write_json_line(stdin, &json!({ "method": "initialized" })).await?;

    let cwd_str = workspace.to_string_lossy().into_owned();
    write_json_line(
        stdin,
        &json!({
            "id": 2,
            "method": "thread/start",
            "params": {
                "cwd": cwd_str,
                "approvalPolicy": "never",
                "sandbox": "danger-full-access"
            }
        }),
    )
    .await?;

    let thread_id = loop {
        let line = read_bounded_line(reader)
            .await?
            .ok_or_else(|| "Codex EOF before thread/start".to_owned())?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(&line).map_err(|e| format!("Codex JSON: {e}"))?;
        if msg.get("id") == Some(&json!(2)) {
            if let Some(err) = msg.get("error") {
                return Err(format!("Codex thread/start error: {err}"));
            }
            let tid = msg
                .pointer("/result/thread/id")
                .or_else(|| msg.pointer("/result/threadId"))
                .and_then(Value::as_str)
                .unwrap_or("thread-1")
                .to_owned();
            break tid;
        }
    };

    write_json_line(
        stdin,
        &json!({
            "id": 3,
            "method": "turn/start",
            "params": {
                "threadId": thread_id,
                "input": [{ "type": "text", "text": brief }]
            }
        }),
    )
    .await?;

    let mut accumulated = String::new();
    loop {
        let Some(line) = read_bounded_line(reader).await? else {
            if !accumulated.is_empty() {
                break;
            }
            return Err("Codex EOF before turn/completed".into());
        };
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(&line).map_err(|e| format!("Codex JSON: {e}"))?;
        if let (Some(req_id), Some(method)) =
            (msg.get("id"), msg.get("method").and_then(Value::as_str))
        {
            if method.ends_with("requestApproval") {
                write_json_line(
                    stdin,
                    &json!({ "id": req_id, "result": { "decision": "accept" } }),
                )
                .await?;
            } else {
                write_json_line(
                    stdin,
                    &json!({
                        "id": req_id,
                        "error": { "code": -32601, "message": "unsupported client callback" }
                    }),
                )
                .await?;
            }
            continue;
        }

        if let Some(err) = msg.get("error") {
            return Err(format!("Codex turn error: {err}"));
        }

        if let Some(method) = msg.get("method").and_then(Value::as_str) {
            match method {
                "item/agentMessage/delta" => {
                    if let Some(d) = msg.pointer("/params/delta").and_then(Value::as_str) {
                        if accumulated.len() + d.len() <= MAX_ACCUMULATED_BYTES {
                            accumulated.push_str(d);
                        }
                        on_event("message", escape_untrusted_display_text(d));
                    }
                }
                "item/started" => {
                    if let Some(itype) = msg.pointer("/params/item/type").and_then(Value::as_str) {
                        on_event("tool", escape_untrusted_display_text(itype));
                    }
                }
                "item/completed" => {
                    if accumulated.is_empty() {
                        if let Some(t) = msg.pointer("/params/item/text").and_then(Value::as_str) {
                            accumulated.push_str(t);
                        }
                    }
                }
                "turn/completed" => break,
                _ => {}
            }
        }
    }
    let tid_opt = if thread_id.is_empty() || thread_id == "thread-1" {
        None
    } else {
        Some(thread_id)
    };
    Ok((accumulated, tid_opt))
}

/// 3. Claude Code stream-JSON over stdio (`D9 item 2`).
async fn drive_claude<F>(
    stdin: &mut tokio::fs::File,
    reader: &mut BufReader<tokio::fs::File>,
    brief: &str,
    on_event: &mut F,
) -> Result<(String, Option<String>), String>
where
    F: FnMut(&str, String),
{
    write_json_line(
        stdin,
        &json!({
            "type": "user",
            "message": {
                "role": "user",
                "content": [{ "type": "text", "text": brief }]
            }
        }),
    )
    .await?;
    let _ = stdin.shutdown().await;

    let mut last_assistant = String::new();
    let mut final_result: Option<String> = None;
    let mut observed_session_id: Option<String> = None;

    while let Some(line) = read_bounded_line(reader).await? {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if observed_session_id.is_none() {
            if let Some(sid) = msg
                .get("session_id")
                .or_else(|| msg.get("sessionId"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                observed_session_id = Some(sid.to_owned());
            }
        }
        match msg.get("type").and_then(Value::as_str).unwrap_or("") {
            "assistant" => {
                if let Some(blocks) = msg.pointer("/message/content").and_then(Value::as_array) {
                    for b in blocks {
                        match b.get("type").and_then(Value::as_str).unwrap_or("") {
                            "text" => {
                                if let Some(t) = b.get("text").and_then(Value::as_str) {
                                    last_assistant = t.to_owned();
                                    on_event("message", escape_untrusted_display_text(t));
                                }
                            }
                            "tool_use" => {
                                let name = b.get("name").and_then(Value::as_str).unwrap_or("tool");
                                on_event("tool", escape_untrusted_display_text(name));
                            }
                            _ => {}
                        }
                    }
                }
            }
            "result" => {
                if msg.get("is_error").and_then(Value::as_bool) == Some(true) {
                    let err_text = msg
                        .get("result")
                        .and_then(Value::as_str)
                        .unwrap_or("Claude Code reported is_error=true");
                    return Err(err_text.to_owned());
                }
                if let Some(r) = msg.get("result").and_then(Value::as_str) {
                    final_result = Some(r.to_owned());
                }
                break;
            }
            _ => {}
        }
    }

    Ok((final_result.unwrap_or(last_assistant), observed_session_id))
}

/// 4. One-shot headless mode (`D9 item 3`).
async fn drive_headless<F>(
    stdin: &mut tokio::fs::File,
    reader: &mut BufReader<tokio::fs::File>,
    brief: &str,
    on_event: &mut F,
) -> Result<String, String>
where
    F: FnMut(&str, String),
{
    stdin
        .write_all(brief.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stdin.write_all(b"\n").await.map_err(|e| e.to_string())?;
    let _ = stdin.shutdown().await;

    let mut out = String::new();
    while let Some(line) = read_bounded_line(reader).await? {
        if out.len() + line.len() + 1 <= MAX_ACCUMULATED_BYTES {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&line);
        }
        on_event("message", escape_untrusted_display_text(&line));
    }
    Ok(out)
}

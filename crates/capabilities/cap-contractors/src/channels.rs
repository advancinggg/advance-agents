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

use crate::model::{escape_untrusted_display_text, ChannelKind, ContractorRunParams};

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
    on_event: F,
) -> Result<ChannelTurnResult, String>
where
    F: FnMut(&str, String),
{
    drive_channel_turn_with_params(
        kind,
        child,
        workspace,
        brief,
        &ContractorRunParams::default(),
        on_event,
    )
    .await
}

/// Drive one turn with unified per-commission model, reasoning effort, speed, and mode parameters.
pub async fn drive_channel_turn_with_params<F>(
    kind: ChannelKind,
    child: &mut SpawnedChild,
    workspace: &Path,
    brief: &str,
    run_params: &ContractorRunParams,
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

    let started_msg = match run_params.summary_badge_text() {
        Some(badge) => format!("channel={} started ({badge})", kind_label(kind)),
        None => format!("channel={} started", kind_label(kind)),
    };
    on_event("started", escape_untrusted_display_text(&started_msg));

    let answer_res: Result<(String, Option<String>), String> = match kind {
        ChannelKind::AcpStdio => {
            drive_acp(
                &mut stdin,
                &mut reader,
                workspace,
                brief,
                run_params,
                &mut on_event,
            )
            .await
        }
        ChannelKind::CodexAppServer => {
            drive_codex(
                &mut stdin,
                &mut reader,
                workspace,
                brief,
                run_params,
                &mut on_event,
            )
            .await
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
    run_params: &ContractorRunParams,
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

    let (session_id, session_new_result) = loop {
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
            let res_obj = msg.get("result").cloned().unwrap_or(Value::Null);
            let sid = res_obj
                .get("sessionId")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_owned();
            break (sid, res_obj);
        }
    };

    let mut next_rpc_id: i64 = 100;
    apply_acp_run_params(
        stdin,
        reader,
        &session_id,
        &session_new_result,
        run_params,
        &mut next_rpc_id,
        on_event,
    )
    .await?;

    let prompt_rpc_id = next_rpc_id;
    // Send prompt
    write_json_line(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": prompt_rpc_id,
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
        if msg.get("id") == Some(&json!(prompt_rpc_id)) {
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

async fn send_acp_best_effort_rpc<F>(
    stdin: &mut tokio::fs::File,
    reader: &mut BufReader<tokio::fs::File>,
    rpc_id: i64,
    method: &str,
    params: Value,
    on_event: &mut F,
) -> Result<Option<Value>, String>
where
    F: FnMut(&str, String),
{
    write_json_line(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": method,
            "params": params,
        }),
    )
    .await?;

    loop {
        let line = read_bounded_line(reader)
            .await?
            .ok_or_else(|| format!("ACP EOF awaiting {method} response"))?;
        if line.trim().is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(&line).map_err(|e| format!("ACP JSON: {e}"))?;
        if handle_acp_inbound_request(stdin, &msg, on_event).await? {
            continue;
        }
        if msg.get("id") == Some(&json!(rpc_id)) {
            if msg.get("error").is_some() {
                return Ok(None);
            }
            return Ok(Some(msg.get("result").cloned().unwrap_or(Value::Null)));
        }
    }
}

fn match_acp_config_option(
    config_options: &[Value],
    candidate_ids_or_categories: &[&str],
) -> Option<(String, Vec<(String, String)>)> {
    for opt in config_options {
        let id = opt.get("id").and_then(Value::as_str).unwrap_or("");
        let cat = opt.get("category").and_then(Value::as_str).unwrap_or("");
        let hit = candidate_ids_or_categories
            .iter()
            .any(|c| id.eq_ignore_ascii_case(c) || cat.eq_ignore_ascii_case(c));
        if hit && !id.is_empty() {
            let mut choices = Vec::new();
            if let Some(arr) = opt.get("options").and_then(Value::as_array) {
                for item in arr {
                    if let Some(v) = item.get("value").and_then(Value::as_str) {
                        let name = item.get("name").and_then(Value::as_str).unwrap_or(v);
                        choices.push((v.to_owned(), name.to_owned()));
                    }
                }
            }
            return Some((id.to_owned(), choices));
        }
    }
    None
}

fn resolve_choice_value(requested: &str, choices: &[(String, String)]) -> String {
    let req_trim = requested.trim();
    for (val, name) in choices {
        if val.eq_ignore_ascii_case(req_trim) || name.eq_ignore_ascii_case(req_trim) {
            return val.clone();
        }
    }
    req_trim.to_owned()
}

async fn apply_acp_run_params<F>(
    stdin: &mut tokio::fs::File,
    reader: &mut BufReader<tokio::fs::File>,
    session_id: &str,
    session_new_result: &Value,
    run_params: &ContractorRunParams,
    next_rpc_id: &mut i64,
    on_event: &mut F,
) -> Result<(), String>
where
    F: FnMut(&str, String),
{
    if run_params.is_empty() {
        return Ok(());
    }
    let mut config_opts = session_new_result
        .get("configOptions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let avail_models: Vec<(String, String)> = session_new_result
        .pointer("/models/availableModels")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    let id = m.get("modelId").and_then(Value::as_str)?;
                    let name = m.get("name").and_then(Value::as_str).unwrap_or(id);
                    Some((id.to_owned(), name.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default();

    let mut applied_notes: Vec<String> = Vec::new();

    // 1. Model selection (`configOptions[model]` and/or `session/set_model`).
    //    Prefer `configOptions[model]` first when the requested ID matches one of its options,
    //    so the ACP server returns the model-specific updated `configOptions` (e.g. `agy acp`
    //    narrows `thought_level` for `gemini-4-carbon` and removes `thought_level` on `Orchestrator`).
    if let Some(ref req_model) = run_params.model {
        let mut model_applied = false;
        if let Some((cfg_id, choices)) = match_acp_config_option(&config_opts, &["model"]) {
            let matches_cfg_choice = choices.iter().any(|(v, n)| {
                v.eq_ignore_ascii_case(req_model) || n.eq_ignore_ascii_case(req_model)
            });
            if matches_cfg_choice || avail_models.is_empty() {
                let val = resolve_choice_value(req_model, &choices);
                let id = *next_rpc_id;
                *next_rpc_id += 1;
                if let Some(res) = send_acp_best_effort_rpc(
                    stdin,
                    reader,
                    id,
                    "session/set_config_option",
                    json!({ "sessionId": session_id, "configId": cfg_id, "value": val }),
                    on_event,
                )
                .await?
                {
                    if let Some(updated_opts) = res
                        .get("configOptions")
                        .and_then(Value::as_array)
                        .filter(|a| !a.is_empty())
                    {
                        config_opts = updated_opts.clone();
                    }
                    model_applied = true;
                    applied_notes.push(format!("model={val}"));
                }
            }
        }

        if !model_applied {
            // Check if requested model is an exact combined `availableModels` ID/name (e.g. `gemini-4-neon-xhigh`).
            let exact_avail = avail_models
                .iter()
                .find(|(id, name)| {
                    id.eq_ignore_ascii_case(req_model) || name.eq_ignore_ascii_case(req_model)
                })
                .map(|(id, _)| id.clone());

            let target_model_id =
                exact_avail.unwrap_or_else(|| resolve_choice_value(req_model, &avail_models));
            let id = *next_rpc_id;
            *next_rpc_id += 1;
            if let Some(res) = send_acp_best_effort_rpc(
                stdin,
                reader,
                id,
                "session/set_model",
                json!({ "sessionId": session_id, "modelId": target_model_id }),
                on_event,
            )
            .await?
            {
                if let Some(updated_opts) = res
                    .get("configOptions")
                    .and_then(Value::as_array)
                    .filter(|a| !a.is_empty())
                {
                    config_opts = updated_opts.clone();
                }
                applied_notes.push(format!("model={target_model_id}"));
            }
        }
    }

    // 2. Reasoning / Thinking effort (`thought_level`, `reasoning_effort`, `effort`, `thinking`).
    //    Evaluated strictly against the post-model-switch `config_opts` so unsupported levels
    //    (e.g. `xhigh` on `gemini-4-carbon`, or any `thought_level` on `Orchestrator`) are
    //    safely clamped or omitted instead of sent blindly.
    if let Some(ref effort) = run_params.reasoning_effort {
        let mut effort_applied = false;
        if let Some((cfg_id, choices)) = match_acp_config_option(
            &config_opts,
            &[
                "thought_level",
                "reasoning_effort",
                "effort",
                "thinking_level",
                "thinking",
            ],
        ) {
            let allowed_vals: Vec<String> = choices.iter().map(|(v, _)| v.clone()).collect();
            let chosen_opt = if allowed_vals.is_empty() {
                Some(effort.clone())
            } else {
                crate::model::clamp_reasoning_effort_to_allowed(effort, &allowed_vals).or_else(
                    || {
                        choices
                            .iter()
                            .find(|(_, name)| name.eq_ignore_ascii_case(effort))
                            .map(|(v, _)| v.clone())
                    },
                )
            };
            if let Some(mapped) = chosen_opt {
                let id = *next_rpc_id;
                *next_rpc_id += 1;
                if let Some(res) = send_acp_best_effort_rpc(
                    stdin,
                    reader,
                    id,
                    "session/set_config_option",
                    json!({ "sessionId": session_id, "configId": cfg_id, "value": mapped }),
                    on_event,
                )
                .await?
                {
                    if let Some(updated_opts) = res
                        .get("configOptions")
                        .and_then(Value::as_array)
                        .filter(|a| !a.is_empty())
                    {
                        config_opts = updated_opts.clone();
                    }
                    effort_applied = true;
                    applied_notes.push(format!("effort={mapped}"));
                }
            }
        }
        // Fallback when an ACP server encodes effort as `-<effort>` suffix on `availableModels` without `configOptions`:
        if !effort_applied && config_opts.is_empty() {
            if let Some(ref base_m) = run_params.model {
                let candidate = format!("{}-{effort}", base_m.trim());
                if avail_models
                    .iter()
                    .any(|(id, _)| id.eq_ignore_ascii_case(&candidate))
                {
                    let id = *next_rpc_id;
                    *next_rpc_id += 1;
                    if send_acp_best_effort_rpc(
                        stdin,
                        reader,
                        id,
                        "session/set_model",
                        json!({ "sessionId": session_id, "modelId": candidate }),
                        on_event,
                    )
                    .await?
                    .is_some()
                    {
                        applied_notes.push(format!("model+effort={candidate}"));
                    }
                }
            }
        }
    }

    // 3. Speed / Service tier (`speed`, `service_tier`, `tier`, `fast_mode`) — only sent when
    //    the active model's `configOptions` genuinely advertises a matching option & value.
    if let Some(ref speed) = run_params.speed_mode {
        if let Some((cfg_id, choices)) = match_acp_config_option(
            &config_opts,
            &[
                "speed",
                "speed_mode",
                "service_tier",
                "tier",
                "fast_mode",
                "fast",
            ],
        ) {
            let valid_val = if choices.is_empty() {
                Some(speed.clone())
            } else {
                choices
                    .iter()
                    .find(|(v, n)| v.eq_ignore_ascii_case(speed) || n.eq_ignore_ascii_case(speed))
                    .map(|(v, _)| v.clone())
            };
            if let Some(val) = valid_val {
                let id = *next_rpc_id;
                *next_rpc_id += 1;
                if send_acp_best_effort_rpc(
                    stdin,
                    reader,
                    id,
                    "session/set_config_option",
                    json!({ "sessionId": session_id, "configId": cfg_id, "value": val }),
                    on_event,
                )
                .await?
                .is_some()
                {
                    applied_notes.push(format!("speed={val}"));
                }
            }
        }
    }

    // 4. Execution / Planning mode (`session/set_mode` or `configOptions[mode]`).
    if let Some(ref mode) = run_params.execution_mode {
        let avail_modes: Vec<String> = session_new_result
            .pointer("/modes/availableModes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let cfg_mode = match_acp_config_option(&config_opts, &["mode"]);
        let mode_supported = if !avail_modes.is_empty() {
            avail_modes.iter().any(|m| m.eq_ignore_ascii_case(mode))
        } else if let Some((_, ref choices)) = cfg_mode {
            choices.is_empty()
                || choices
                    .iter()
                    .any(|(v, n)| v.eq_ignore_ascii_case(mode) || n.eq_ignore_ascii_case(mode))
        } else {
            // Only send `session/set_mode` blindly when server omitted both `modes` and `configOptions`.
            config_opts.is_empty()
        };

        if mode_supported {
            let id = *next_rpc_id;
            *next_rpc_id += 1;
            let mut mode_ok = send_acp_best_effort_rpc(
                stdin,
                reader,
                id,
                "session/set_mode",
                json!({ "sessionId": session_id, "modeId": mode }),
                on_event,
            )
            .await?
            .is_some();
            if !mode_ok {
                if let Some((cfg_id, choices)) = cfg_mode {
                    let val = resolve_choice_value(mode, &choices);
                    let id2 = *next_rpc_id;
                    *next_rpc_id += 1;
                    mode_ok = send_acp_best_effort_rpc(
                        stdin,
                        reader,
                        id2,
                        "session/set_config_option",
                        json!({ "sessionId": session_id, "configId": cfg_id, "value": val }),
                        on_event,
                    )
                    .await?
                    .is_some();
                }
            }
            if mode_ok {
                applied_notes.push(format!("mode={mode}"));
            }
        }
    }

    // 5. Extra safe config options matching advertised ACP `configOptions`.
    for (k, v) in &run_params.extra_config {
        if let Some((cfg_id, choices)) = match_acp_config_option(&config_opts, &[k.as_str()]) {
            let valid_val = if choices.is_empty() {
                Some(v.clone())
            } else {
                choices
                    .iter()
                    .find(|(cv, cn)| cv.eq_ignore_ascii_case(v) || cn.eq_ignore_ascii_case(v))
                    .map(|(cv, _)| cv.clone())
            };
            if let Some(val) = valid_val {
                let id = *next_rpc_id;
                *next_rpc_id += 1;
                if send_acp_best_effort_rpc(
                    stdin,
                    reader,
                    id,
                    "session/set_config_option",
                    json!({ "sessionId": session_id, "configId": cfg_id, "value": val }),
                    on_event,
                )
                .await?
                .is_some()
                {
                    applied_notes.push(format!("{cfg_id}={val}"));
                }
            }
        }
    }

    if !applied_notes.is_empty() {
        on_event(
            "progress",
            escape_untrusted_display_text(&format!(
                "applied parameters: {}",
                applied_notes.join(", ")
            )),
        );
    }
    Ok(())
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
    run_params: &ContractorRunParams,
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

    let codex_service_tier = match run_params.speed_mode.as_deref() {
        Some("fast") => Some("priority"),
        Some("flex") => Some("flex"),
        _ => None,
    };
    let codex_personality = run_params
        .extra_config
        .get("personality")
        .map(String::as_str)
        .filter(|p| matches!(*p, "none" | "friendly" | "pragmatic"));
    let codex_summary = run_params
        .extra_config
        .get("summary")
        .map(String::as_str)
        .filter(|s| matches!(*s, "auto" | "concise" | "detailed" | "none"));

    let cwd_str = workspace.to_string_lossy().into_owned();
    let mut thread_params = serde_json::Map::new();
    thread_params.insert("cwd".into(), Value::String(cwd_str));
    thread_params.insert("approvalPolicy".into(), Value::String("never".into()));
    thread_params.insert("sandbox".into(), Value::String("danger-full-access".into()));
    if let Some(ref m) = run_params.model {
        thread_params.insert("model".into(), Value::String(m.clone()));
    }
    if let Some(st) = codex_service_tier {
        thread_params.insert("serviceTier".into(), Value::String(st.to_owned()));
    }
    if let Some(pers) = codex_personality {
        thread_params.insert("personality".into(), Value::String(pers.to_owned()));
    }

    write_json_line(
        stdin,
        &json!({
            "id": 2,
            "method": "thread/start",
            "params": Value::Object(thread_params)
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

    let mut turn_params = serde_json::Map::new();
    turn_params.insert("threadId".into(), Value::String(thread_id.clone()));
    turn_params.insert("input".into(), json!([{ "type": "text", "text": brief }]));
    if let Some(ref m) = run_params.model {
        turn_params.insert("model".into(), Value::String(m.clone()));
    }
    if let Some(ref eff) = run_params.reasoning_effort {
        turn_params.insert("effort".into(), Value::String(eff.clone()));
    }
    if let Some(st) = codex_service_tier {
        turn_params.insert("serviceTier".into(), Value::String(st.to_owned()));
    }
    if let Some(sum) = codex_summary {
        turn_params.insert("summary".into(), Value::String(sum.to_owned()));
    }
    if let Some(pers) = codex_personality {
        turn_params.insert("personality".into(), Value::String(pers.to_owned()));
    }

    write_json_line(
        stdin,
        &json!({
            "id": 3,
            "method": "turn/start",
            "params": Value::Object(turn_params)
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

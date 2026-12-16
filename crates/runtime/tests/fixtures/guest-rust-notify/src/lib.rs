//! Rust guest fixture targeting `world advance-host-with-capabilities` that
//! IMPORTS + CALLS the `notify` host fns (M006-AC-02/AC-15).

wit_bindgen::generate!({
    path: "wit",
    world: "advance-host-with-capabilities",
});

use advance::runtime::agent_messaging::MessageContext;
use advance::runtime::notify;
use advance::runtime::types::{ActionResult, ComponentConfig, Message};
use exports::advance::runtime::message_driven::Guest as MessageDrivenGuest;

struct NotifyAgent;

const STATE_OK: [u8; 4] = [0xAD, 0x11, 0xCE, 0x10];
const NOTIFY_PAYLOAD: [u8; 4] = [0x07, 0x1F, 0xAB, 0x01];
const SECRET_PAYLOAD: &[u8] = b"AKIAEXAMPLE123456789";
const STATE_NOTIFY_AGENT_OK: [u8; 4] = [0x07, 0x1F, 0x0A, 0x01];
const STATE_NOTIFY_CHANNEL_OK: [u8; 4] = [0x07, 0x1F, 0x0C, 0x01];
const STATE_NOTIFY_AGENT_FULL: [u8; 4] = [0x07, 0x1F, 0xF0, 0x01];
const STATE_NOTIFY_AGENT_BLOCKED: [u8; 4] = [0x07, 0x1F, 0xB0, 0x01];
const STATE_NOTIFY_CHANNEL_BLOCKED: [u8; 4] = [0x07, 0x1F, 0xB0, 0x02];

const NOTIFY_AGENT_TARGET: &str = "agent:target";
const NOTIFY_AGENT_DEFAULT: &str = "agent:root";
const NOTIFY_AGENT_HARNESS: &str = "agent:harness";
const NOTIFY_AGENT_UNKNOWN: &str = "agent:does-not-exist";
const NOTIFY_CHANNEL_ID: &str = "channel:test";
const NOTIFY_CHANNEL_USER: &str = "user:bob";

fn branch(state: &[u8]) -> &'static str {
    match state {
        b"notify-agent" => "notify-agent",
        b"notify-agent-default" => "notify-agent-default",
        b"notify-agent-harness" => "notify-agent-harness",
        b"notify-agent-harness-full" => "notify-agent-harness-full",
        b"notify-agent-harness-context" => "notify-agent-harness-context",
        b"notify-agent-unknown" => "notify-agent-unknown",
        b"notify-agent-secret" => "notify-agent-secret",
        b"notify-channel" => "notify-channel",
        b"notify-channel-secret" => "notify-channel-secret",
        _ => "default",
    }
}

fn notify_scan_blocked(e: &notify::NotifyError) -> bool {
    match e {
        notify::NotifyError::InvalidTarget(reason) => reason.contains("NotifyOutbound"),
        _ => false,
    }
}

fn notify_context() -> MessageContext {
    MessageContext {
        task_id: Some("task-175".to_string()),
        run_id: Some("run-175".to_string()),
        execution_id: Some("exec-175".to_string()),
    }
}

fn ok_state(bytes: &[u8]) -> ActionResult {
    ActionResult {
        new_state: bytes.to_vec(),
        actions: vec![],
    }
}

fn notify_agent_action(
    target: &str,
    payload: &[u8],
    context: Option<MessageContext>,
) -> Result<ActionResult, String> {
    match notify::notify_agent(target, payload, context.as_ref()) {
        Ok(()) => Ok(ok_state(&STATE_NOTIFY_AGENT_OK)),
        Err(_e) => Err("notify_agent_host_fn_returned_err".into()),
    }
}

impl MessageDrivenGuest for NotifyAgent {
    fn init(config: ComponentConfig) -> Result<Vec<u8>, String> {
        if let Some(data) = &config.config_data {
            return Ok(data.clone());
        }
        Ok(STATE_OK.to_vec())
    }

    fn handle_message(msg: Message, state: Vec<u8>) -> Result<ActionResult, String> {
        let selector = if !msg.payload.is_empty() && state == STATE_OK {
            msg.payload.as_slice()
        } else {
            state.as_slice()
        };
        match branch(selector) {
            "notify-agent" => notify_agent_action(NOTIFY_AGENT_TARGET, &NOTIFY_PAYLOAD, None),
            "notify-agent-default" => {
                notify_agent_action(NOTIFY_AGENT_DEFAULT, &NOTIFY_PAYLOAD, None)
            }
            "notify-agent-harness" => {
                notify_agent_action(NOTIFY_AGENT_HARNESS, &NOTIFY_PAYLOAD, None)
            }
            "notify-agent-harness-full" => {
                match notify::notify_agent(NOTIFY_AGENT_HARNESS, &NOTIFY_PAYLOAD, None) {
                    Ok(()) => Err("notify_agent_full_unexpected_ok".into()),
                    Err(notify::NotifyError::MailboxFull) => Ok(ok_state(&STATE_NOTIFY_AGENT_FULL)),
                    Err(_e) => Err("notify_agent_full_wrong_error".into()),
                }
            }
            "notify-agent-harness-context" => {
                notify_agent_action(NOTIFY_AGENT_HARNESS, &NOTIFY_PAYLOAD, Some(notify_context()))
            }
            "notify-agent-unknown" => {
                match notify::notify_agent(NOTIFY_AGENT_UNKNOWN, &NOTIFY_PAYLOAD, None) {
                    Ok(()) => Err("notify_agent_unknown_unexpected_ok".into()),
                    Err(notify::NotifyError::InvalidTarget(reason))
                        if reason == "target_unknown" =>
                    {
                        Ok(ok_state(&STATE_NOTIFY_AGENT_OK))
                    }
                    Err(_e) => Err("notify_agent_unknown_wrong_error".into()),
                }
            }
            "notify-agent-secret" => {
                match notify::notify_agent(NOTIFY_AGENT_DEFAULT, SECRET_PAYLOAD, None) {
                    Ok(()) => Err("notify_agent_secret_unexpected_ok".into()),
                    Err(e) if notify_scan_blocked(&e) => Ok(ok_state(&STATE_NOTIFY_AGENT_BLOCKED)),
                    Err(_e) => Err("notify_agent_secret_wrong_error".into()),
                }
            }
            "notify-channel" => {
                match notify::notify_channel(
                    NOTIFY_CHANNEL_ID,
                    NOTIFY_CHANNEL_USER,
                    &NOTIFY_PAYLOAD,
                    None,
                ) {
                    Ok(()) => Ok(ok_state(&STATE_NOTIFY_CHANNEL_OK)),
                    Err(_e) => Err("notify_channel_host_fn_returned_err".into()),
                }
            }
            "notify-channel-secret" => {
                match notify::notify_channel(
                    NOTIFY_CHANNEL_ID,
                    NOTIFY_CHANNEL_USER,
                    SECRET_PAYLOAD,
                    None,
                ) {
                    Ok(()) => Err("notify_channel_secret_unexpected_ok".into()),
                    Err(e) if notify_scan_blocked(&e) => {
                        Ok(ok_state(&STATE_NOTIFY_CHANNEL_BLOCKED))
                    }
                    Err(_e) => Err("notify_channel_secret_wrong_error".into()),
                }
            }
            _ => Ok(ok_state(&STATE_OK)),
        }
    }
}

export!(NotifyAgent with_types_in crate);

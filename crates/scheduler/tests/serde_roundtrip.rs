//! Serde wire-format round-trip and bounded-deserialize lock for MODULE-014 records.

use advance_scheduler::types::*;
use advance_scheduler::{
    Environment, ExecutionId, ExecutionSpec, Lifecycle, ProgramEntrypoint, Target, TimeTrigger,
    Trigger,
};

fn rt<T>(v: T) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug + PartialEq,
{
    let s = serde_json::to_string(&v).expect("ser");
    let r: T = serde_json::from_str(&s).expect("de");
    assert_eq!(r, v);
    r
}

#[test]
fn component_config_roundtrip() {
    rt(ComponentConfig {
        id: "agent-a".into(),
        config_data: Some(b"hello".to_vec()),
        trigger_context: Some(TriggerContext {
            event_type: "git.commit".into(),
            timestamp: 1_700_000_000,
            payload: b"payload".to_vec(),
            trigger_chain_id: "chain-1".into(),
            chain_depth: 3,
        }),
    });
}

#[test]
fn trigger_context_roundtrip() {
    rt(TriggerContext {
        event_type: "trigger.fired".into(),
        timestamp: 42,
        payload: vec![1, 2, 3],
        trigger_chain_id: "abc".into(),
        chain_depth: 1,
    });
}

#[test]
fn run_result_completed_roundtrip() {
    rt(RunResult {
        status: RunStatus::Completed,
        output: Some(b"ok".to_vec()),
    });
}

#[test]
fn run_result_failed_roundtrip() {
    rt(RunResult {
        status: RunStatus::Failed("trap".into()),
        output: None,
    });
}

#[test]
fn execution_spec_four_axis_roundtrip() {
    rt(ExecutionSpec {
        id: ExecutionId("daily-summary".into()),
        owner_agent_id: "agent-root".into(),
        display_name: Some("Daily Summary".into()),
        enabled: true,
        trigger: Trigger::Time(TimeTrigger::Cron {
            expr: "0 9 * * *".into(),
            timezone: "UTC".into(),
            misfire: Default::default(),
            jitter_ratio: Some(0.1),
        }),
        target: Target::Program {
            entrypoint: ProgramEntrypoint::Callable {
                name: "fs__read".into(),
                args: serde_json::json!({"path": "README.md"}),
            },
            output_dir: Some("out".into()),
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: Some(5_000),
            retry: None,
        },
        environment: Environment::Native,
        capabilities: Vec::new(),
        requested_grants: Vec::new(),
        sensitive_params: vec!["api_key".into()],
        limits: None,
        owner_device_id: None,
    });
}

#[test]
fn restart_policy_roundtrip() {
    rt(RestartPolicy::Never);
    rt(RestartPolicy::OnFailure);
    rt(RestartPolicy::Always);
}

#[test]
fn spawn_error_roundtrip() {
    rt(SpawnError::CapabilityDenied("x".into()));
    rt(SpawnError::InvalidConfig("y".into()));
    rt(SpawnError::ResourceLimit("z".into()));
    rt(SpawnError::AlreadyExists("w".into()));
    rt(SpawnError::SubsetViolation("v".into()));
}

#[test]
fn trigger_filter_roundtrip() {
    rt(TriggerFilter {
        agent_id: Some("agent:root".into()),
        affected_paths: Some(vec!["a/b".into(), "c/d".into()]),
        ..Default::default()
    });
}

#[test]
fn deny_unknown_fields_component_config() {
    let bad = r#"{"id":"x","config-data":null,"trigger-context":null,"evil":true}"#;
    let r: Result<ComponentConfig, _> = serde_json::from_str(bad);
    assert!(r.is_err(), "extra field must be rejected");
}

#[test]
fn deny_unknown_fields_trigger_context() {
    let bad = r#"{"event-type":"x","timestamp":1,"payload":[],"trigger-chain-id":"c","chain-depth":1,"evil":true}"#;
    let r: Result<TriggerContext, _> = serde_json::from_str(bad);
    assert!(r.is_err());
}

#[test]
fn deny_unknown_fields_run_result() {
    let bad = r#"{"status":"completed","output":null,"evil":true}"#;
    let r: Result<RunResult, _> = serde_json::from_str(bad);
    assert!(r.is_err());
}

#[test]
fn deny_unknown_fields_webhook_config() {
    let bad = r#"{"path":"/x","secret":null,"evil":true}"#;
    let r: Result<WebhookConfig, _> = serde_json::from_str(bad);
    assert!(r.is_err());
}

#[test]
fn deny_unknown_fields_trigger_subscription() {
    let bad = r#"{"event-type":"git.commit","filter":null,"debounce-ms":null,"evil":true}"#;
    let r: Result<TriggerSubscription, _> = serde_json::from_str(bad);
    assert!(r.is_err());
}

#[test]
fn deny_unknown_fields_trigger_filter() {
    let bad = r#"{"id":null,"parent-id":null,"child-id":null,"agent-id":null,"run-id":null,"component-id":null,"capability":null,"trigger-type":null,"affected-paths":null,"evil":true}"#;
    let r: Result<TriggerFilter, _> = serde_json::from_str(bad);
    assert!(r.is_err());
}

#[test]
fn component_config_rejects_oversize_id_field() {
    let big = "x".repeat(MAX_WIRE_STRING_LEN + 1);
    let json = format!(r#"{{"id":"{big}","config-data":null,"trigger-context":null}}"#);
    let r: Result<ComponentConfig, _> = serde_json::from_str(&json);
    assert!(r.is_err(), "oversize id must reject");
}

#[test]
fn trigger_context_rejects_oversize_chain_depth() {
    let json = format!(
        r#"{{"event-type":"git.commit","timestamp":1,"payload":[1,2],"trigger-chain-id":"c","chain-depth":{}}}"#,
        MAX_TRIGGER_CHAIN_DEPTH + 1
    );
    let r: Result<TriggerContext, _> = serde_json::from_str(&json);
    assert!(r.is_err(), "chain_depth > MAX must reject");
}

#[test]
fn trigger_context_accepts_at_chain_depth_limit() {
    let json = format!(
        r#"{{"event-type":"git.commit","timestamp":1,"payload":[1,2],"trigger-chain-id":"c","chain-depth":{}}}"#,
        MAX_TRIGGER_CHAIN_DEPTH
    );
    let r: Result<TriggerContext, _> = serde_json::from_str(&json);
    assert!(r.is_ok(), "chain_depth == MAX must pass");
}

#[test]
fn trigger_subscription_rejects_oversize_debounce() {
    let json = format!(
        r#"{{"event-type":"git.commit","filter":null,"debounce-ms":{}}}"#,
        MAX_DEBOUNCE_MS + 1
    );
    let r: Result<TriggerSubscription, _> = serde_json::from_str(&json);
    assert!(r.is_err(), "debounce_ms > MAX must reject");
}

#[test]
fn trigger_subscription_accepts_at_debounce_limit() {
    let json = format!(
        r#"{{"event-type":"git.commit","filter":null,"debounce-ms":{}}}"#,
        MAX_DEBOUNCE_MS
    );
    let r: Result<TriggerSubscription, _> = serde_json::from_str(&json);
    assert!(r.is_ok());
}

#[test]
fn trigger_filter_rejects_oversize_affected_paths_count() {
    let paths: Vec<String> = (0..(MAX_AFFECTED_PATHS + 1))
        .map(|i| format!("p{i}"))
        .collect();
    let f = TriggerFilter {
        affected_paths: Some(paths),
        ..Default::default()
    };
    let s = serde_json::to_string(&f).unwrap();
    let r: Result<TriggerFilter, _> = serde_json::from_str(&s);
    assert!(
        r.is_err(),
        "affected_paths length > MAX_AFFECTED_PATHS must reject"
    );
}

#[test]
fn trigger_filter_rejects_oversize_affected_path_entry() {
    let big = "x".repeat(MAX_WIRE_STRING_LEN + 1);
    let json = format!(
        r#"{{"id":null,"parent-id":null,"child-id":null,"agent-id":null,"run-id":null,"component-id":null,"capability":null,"trigger-type":null,"affected-paths":["{big}"]}}"#
    );
    let r: Result<TriggerFilter, _> = serde_json::from_str(&json);
    assert!(r.is_err());
}

#[test]
fn subscription_id_rejects_max_sentinel() {
    let json = format!("{}", u64::MAX);
    let r: Result<SubscriptionId, _> = serde_json::from_str(&json);
    assert!(
        r.is_err(),
        "SubscriptionId(u64::MAX) on the wire must reject"
    );
}

#[test]
fn subscription_id_accepts_below_sentinel() {
    let json = format!("{}", u64::MAX - 1);
    let r: Result<SubscriptionId, _> = serde_json::from_str(&json);
    assert!(r.is_ok());
}

#[test]
fn subscription_id_accepts_zero() {
    let r: Result<SubscriptionId, _> = serde_json::from_str("0");
    assert!(r.is_ok());
    assert_eq!(r.unwrap().0, 0);
}

#[test]
fn webhook_config_secret_redacted_in_debug() {
    let cfg = WebhookConfig {
        path: "/hooks/github".into(),
        secret: Some("super-secret-hmac-key".into()),
    };
    let dbg = format!("{:?}", cfg);
    assert!(!dbg.contains("super-secret-hmac-key"));
    assert!(dbg.contains("<redacted>"));
}

#[test]
fn webhook_config_secret_none_does_not_show_redacted() {
    let cfg = WebhookConfig {
        path: "/hooks/x".into(),
        secret: None,
    };
    let dbg = format!("{:?}", cfg);
    assert!(!dbg.contains("<redacted>"));
}

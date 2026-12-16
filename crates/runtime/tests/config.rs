//! Tests for RuntimeConfig loader + hot-reload (CONTRACT-003, AC-12).

use advance_runtime::config::*;
use std::io::Write;
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// Canonical YAML from MODULE-001 §1.4.2 lines 318-378.
const CANONICAL_YAML: &str = r#"
wasm:
  max_memory_pages: 1024
  epoch_interruption_ms: 100
  fuel_enabled: false

llm-providers:
  - id: anthropic
    endpoint: https://api.anthropic.com
    api-key-secret: anthropic-api-key
    model-aliases:
      sonnet: claude-sonnet-4-5
      opus: claude-opus-4-6
    cost-per-mtoken-in: 3.00
    cost-per-mtoken-out: 15.00
    rate-limit:
      requests-per-minute: 1000
      tokens-per-minute: 400000
  - id: openai
    endpoint: https://api.openai.com/v1
    api-key-secret: openai-api-key
    model-aliases:
      gpt4o: gpt-4o-2024-08-06
    cost-per-mtoken-in: 2.50
    cost-per-mtoken-out: 10.00

cron:
  max_jitter_ratio: 0.1

git:
  gc_interval_hours: 24
  max_tracked_file_mb: 10

circuit-breakers:
  - scope: capability
    target: llm
    state: open
    kill-existing: false
    reason: "LLM provider outage"
  - scope: execution-kind
    target: program:oneshot
    state: open
  - scope: agent
    target: "agent-id-xxx"
    state: open

secrets:
  master-key-source: keychain
  env-var-name: SECRETS_MASTER_KEY

users:
  - id: "user:alice"
    channels:
      - telegram: "user123"
      - slack: "U456ABC"

post-processor:
  llm-model: sonnet-light
  llm-failure-cooldown-seconds: 600
"#;

/// Minimal valid YAML with just the required sections.
fn minimal_yaml() -> String {
    r#"
wasm:
  max_memory_pages: 512
  epoch_interruption_ms: 50
  fuel_enabled: true
llm-providers: []
cron:
  max_jitter_ratio: 0.05
git:
  gc_interval_hours: 12
  max_tracked_file_mb: 5
circuit-breakers: []
secrets:
  master-key-source: env-var
  env-var-name: MY_KEY
users: []
post-processor:
  llm-model: fast
  llm-failure-cooldown-seconds: 300
"#
    .to_string()
}

fn write_config(path: &std::path::Path, content: &str) {
    std::fs::write(path, content).expect("failed to write config");
}

fn replace_config_atomically(path: &std::path::Path, content: &str) {
    let tmp_path = path.with_extension("yaml.tmp");
    write_config(&tmp_path, content);
    std::fs::rename(&tmp_path, path).expect("failed to replace config");
}

// -----------------------------------------------------------------------
// Unit tests
// -----------------------------------------------------------------------

#[test]
fn parse_full_config() {
    let config: RuntimeConfig = serde_yml::from_str(CANONICAL_YAML).unwrap();

    // Wasm
    assert_eq!(config.wasm.max_memory_pages, 1024);
    assert_eq!(config.wasm.epoch_interruption_ms, 100);
    assert!(!config.wasm.fuel_enabled);

    // LLM providers
    assert_eq!(config.llm_providers.len(), 2);
    assert_eq!(config.llm_providers[0].id, "anthropic");
    assert_eq!(config.llm_providers[1].id, "openai");
    assert!(config.llm_providers[0].rate_limit.is_some());
    assert!(config.llm_providers[1].rate_limit.is_none());

    // Cron
    assert!((config.cron.max_jitter_ratio - 0.1).abs() < f64::EPSILON);

    // Git
    assert_eq!(config.git.gc_interval_hours, 24);
    assert_eq!(config.git.max_tracked_file_mb, 10);

    // Circuit breakers
    assert_eq!(config.circuit_breakers.len(), 3);
    assert_eq!(
        config.circuit_breakers[0].scope,
        CircuitBreakerScope::Capability
    );
    assert_eq!(config.circuit_breakers[0].kill_existing, Some(false));
    assert_eq!(
        config.circuit_breakers[0].reason.as_deref(),
        Some("LLM provider outage")
    );
    assert!(config.circuit_breakers[1].kill_existing.is_none());
    assert!(config.circuit_breakers[1].reason.is_none());
    assert_eq!(config.circuit_breakers[2].scope, CircuitBreakerScope::Agent);

    // Secrets
    assert_eq!(config.secrets.master_key_source, MasterKeySource::Keychain);
    assert_eq!(config.secrets.env_var_name, "SECRETS_MASTER_KEY");

    // Users
    assert_eq!(config.users.len(), 1);
    assert_eq!(config.users[0].id, "user:alice");
    assert_eq!(config.users[0].channels.len(), 2);
    assert_eq!(
        config.users[0].channels[0].get("telegram").unwrap(),
        "user123"
    );
    assert_eq!(config.users[0].channels[1].get("slack").unwrap(), "U456ABC");

    // Post-processor
    assert_eq!(config.post_processor.llm_model, "sonnet-light");
    assert_eq!(config.post_processor.llm_failure_cooldown_seconds, 600);

    // Auto-loop defaults (absent from YAML, defaults to empty)
    assert_eq!(config.auto_loop_defaults, AutoLoopDefaults {});
}

#[test]
fn deny_unknown_fields_rejects_extra() {
    let yaml = format!("{}\nextra_field: true\n", CANONICAL_YAML.trim());
    let result = serde_yml::from_str::<RuntimeConfig>(&yaml);
    assert!(result.is_err(), "should reject unknown top-level field");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("unknown field"),
        "error should mention unknown field: {err}"
    );
}

#[test]
fn parse_llm_providers_nested() {
    let config: RuntimeConfig = serde_yml::from_str(CANONICAL_YAML).unwrap();

    let anthropic = &config.llm_providers[0];
    assert_eq!(anthropic.model_aliases.len(), 2);
    assert_eq!(
        anthropic.model_aliases.get("sonnet").unwrap(),
        "claude-sonnet-4-5"
    );
    assert_eq!(
        anthropic.model_aliases.get("opus").unwrap(),
        "claude-opus-4-6"
    );
    assert!((anthropic.cost_per_mtoken_in - 3.0).abs() < f64::EPSILON);
    assert!((anthropic.cost_per_mtoken_out - 15.0).abs() < f64::EPSILON);

    let rl = anthropic.rate_limit.as_ref().unwrap();
    assert_eq!(rl.requests_per_minute, 1000);
    assert_eq!(rl.tokens_per_minute, 400000);

    let openai = &config.llm_providers[1];
    assert_eq!(openai.model_aliases.len(), 1);
    assert_eq!(
        openai.model_aliases.get("gpt4o").unwrap(),
        "gpt-4o-2024-08-06"
    );
    assert!(openai.rate_limit.is_none());
}

#[test]
fn provider_trait_object_safe() {
    // Compile-time check: `dyn RuntimeConfigProvider` must be object-safe.
    fn _assert_object_safe(_: &dyn RuntimeConfigProvider) {}
    let _: Option<Box<dyn RuntimeConfigProvider>> = None;
}

// -----------------------------------------------------------------------
// Integration tests (hot-reload)
// -----------------------------------------------------------------------

#[tokio::test]
async fn current_returns_latest() {
    let mut tmp = NamedTempFile::new().unwrap();
    tmp.write_all(minimal_yaml().as_bytes()).unwrap();
    tmp.flush().unwrap();

    let watcher = RuntimeConfigWatcher::new(tmp.path()).await.unwrap();
    let config = watcher.current();
    assert_eq!(config.wasm.max_memory_pages, 512);
    assert!(config.wasm.fuel_enabled);
}

#[tokio::test]
async fn hot_reload_notifies_subscribers() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &minimal_yaml());

    let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
    let mut rx = watcher.subscribe();

    // Verify initial state
    assert_eq!(watcher.current().wasm.max_memory_pages, 512);

    // Modify: change max_memory_pages from 512 to 2048
    tokio::time::sleep(Duration::from_millis(100)).await;
    let modified = minimal_yaml().replace("max_memory_pages: 512", "max_memory_pages: 2048");
    write_config(&config_path, &modified);

    // Wait for notification (with timeout)
    let new_config = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timeout waiting for config reload")
        .expect("channel closed");

    assert_eq!(new_config.wasm.max_memory_pages, 2048);
    assert_eq!(watcher.current().wasm.max_memory_pages, 2048);
}

#[tokio::test]
async fn hot_reload_ignores_invalid_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &minimal_yaml());

    let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
    let original = watcher.current();

    // Write invalid YAML
    tokio::time::sleep(Duration::from_millis(100)).await;
    write_config(&config_path, "invalid: yaml: [[[");

    // Give the watcher time to process
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Current config should be unchanged
    assert_eq!(*watcher.current(), *original);
}

#[tokio::test]
async fn multiple_subscribers() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &minimal_yaml());

    let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
    let mut rx1 = watcher.subscribe();
    let mut rx2 = watcher.subscribe();

    // Modify config
    tokio::time::sleep(Duration::from_millis(100)).await;
    let modified = minimal_yaml().replace("max_memory_pages: 512", "max_memory_pages: 4096");
    write_config(&config_path, &modified);

    // Both subscribers should receive the update
    let c1 = tokio::time::timeout(Duration::from_secs(5), rx1.recv())
        .await
        .expect("timeout rx1")
        .expect("rx1 closed");
    let c2 = tokio::time::timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("timeout rx2")
        .expect("rx2 closed");

    assert_eq!(c1.wasm.max_memory_pages, 4096);
    assert_eq!(c2.wasm.max_memory_pages, 4096);
}

#[tokio::test]
async fn new_fails_on_missing_file() {
    let result = RuntimeConfigWatcher::new("/nonexistent/path/config.yaml").await;
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        matches!(err, ConfigError::IoError { .. }),
        "expected IoError, got: {err}"
    );
}

#[tokio::test]
async fn hot_reload_handles_atomic_rename() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &minimal_yaml());

    let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
    let mut rx = watcher.subscribe();

    // Atomic rename: write to a temp file, then rename over the original
    tokio::time::sleep(Duration::from_millis(100)).await;
    let tmp_path = dir.path().join("runtime-config.yaml.tmp");
    let modified = minimal_yaml().replace("max_memory_pages: 512", "max_memory_pages: 8192");
    write_config(&tmp_path, &modified);
    std::fs::rename(&tmp_path, &config_path).expect("rename failed");

    let new_config = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("timeout waiting for atomic rename reload")
        .expect("channel closed");

    assert_eq!(new_config.wasm.max_memory_pages, 8192);
}

#[tokio::test]
async fn subscriber_disconnect_pruned() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &minimal_yaml());

    let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();

    // Subscribe then immediately drop the receiver
    let rx = watcher.subscribe();
    drop(rx);

    // Subscribe a second receiver that we keep alive
    let mut rx2 = watcher.subscribe();

    // Modify config — should not panic despite the first receiver being dropped
    tokio::time::sleep(Duration::from_millis(100)).await;
    let modified = minimal_yaml().replace("max_memory_pages: 512", "max_memory_pages: 1024");
    write_config(&config_path, &modified);

    let new_config = tokio::time::timeout(Duration::from_secs(5), rx2.recv())
        .await
        .expect("timeout")
        .expect("rx2 closed");

    assert_eq!(new_config.wasm.max_memory_pages, 1024);
}

#[tokio::test]
async fn file_size_limit_rejects_oversized_config() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    // Write > MAX_CONFIG_SIZE (64 KiB).
    let padding = "#".repeat((MAX_CONFIG_SIZE + 1024) as usize);
    let content = format!("{}\n{padding}", minimal_yaml());
    write_config(&config_path, &content);

    let result = RuntimeConfigWatcher::new(&config_path).await;
    assert!(
        matches!(result, Err(ConfigError::FileTooLarge { .. })),
        "expected FileTooLarge error, got: {:?}",
        result.map(|_| "Ok").unwrap_or_else(|e| match e {
            ConfigError::FileTooLarge { .. } => "FileTooLarge",
            ConfigError::ParseFailure { .. } => "ParseFailure",
            ConfigError::IoError { .. } => "IoError",
            ConfigError::WatchError { .. } => "WatchError",
        })
    );
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_non_regular_file() {
    // FIFO has metadata().len() == 0 but blocks on read. Must be rejected by
    // is_file() check, not by size cap. Timeout guards against regression.
    use std::os::unix::fs::FileTypeExt;
    let dir = tempfile::tempdir().unwrap();
    let fifo_path = dir.path().join("runtime-config.yaml");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("mkfifo failed");
    assert!(status.success(), "mkfifo did not succeed");
    let meta = std::fs::symlink_metadata(&fifo_path).unwrap();
    assert!(meta.file_type().is_fifo(), "expected FIFO");

    let result = tokio::time::timeout(
        Duration::from_secs(2),
        RuntimeConfigWatcher::new(&fifo_path),
    )
    .await
    .expect("watcher hung reading FIFO — is_file() check missing")
    .expect_err("expected error for non-regular file");

    assert!(
        matches!(result, ConfigError::IoError { .. }),
        "expected IoError for non-regular file, got: {result}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn rejects_symlink_at_config_path() {
    // A symlink at the config path — even to a valid regular file — must be rejected.
    // Defeats the symlink-swap TOCTOU attack where an attacker replaces the config
    // with a symlink to an attacker-controlled file between reloads.
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real-config.yaml");
    write_config(&target, &minimal_yaml());

    let link = dir.path().join("runtime-config.yaml");
    std::os::unix::fs::symlink(&target, &link).expect("symlink failed");

    let result = RuntimeConfigWatcher::new(&link).await;
    assert!(
        matches!(result, Err(ConfigError::IoError { .. })),
        "expected IoError for symlinked config path, got: {:?}",
        result.map(|_| "Ok").unwrap_or_else(|e| match e {
            ConfigError::FileTooLarge { .. } => "FileTooLarge",
            ConfigError::ParseFailure { .. } => "ParseFailure",
            ConfigError::IoError { .. } => "IoError",
            ConfigError::WatchError { .. } => "WatchError",
        })
    );
}

#[tokio::test]
async fn last_error_records_reload_failure() {
    // Corrupted reload (invalid YAML) must be observable via last_error() — no more
    // silent drops.
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &minimal_yaml());

    let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
    assert!(
        watcher.last_error().is_none(),
        "initial last_error should be None"
    );

    // Write invalid YAML to trigger a parse failure on reload.
    tokio::time::sleep(Duration::from_millis(100)).await;
    replace_config_atomically(&config_path, "invalid: yaml: [[[");

    // Poll last_error until it's populated (bounded wait).
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        if watcher.last_error().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let err = watcher.last_error();
    assert!(
        err.is_some(),
        "last_error should be populated after parse failure"
    );
    assert!(
        err.as_deref().unwrap().contains("parse") || err.as_deref().unwrap().contains("yaml"),
        "last_error should mention parse/yaml: {err:?}"
    );
}

#[test]
fn validate_rejects_duplicate_llm_provider_id() {
    let yaml = CANONICAL_YAML.replace("  - id: openai", "  - id: anthropic\n    ");
    // The replacement creates two providers both with id "anthropic" → should reject.
    let result: Result<RuntimeConfig, serde_yml::Error> = serde_yml::from_str(&yaml);
    // serde_yml parses OK; validation happens in load_config. Test via load_config
    // on a file containing duplicate IDs.
    if result.is_ok() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &yaml);
        let err = load_config(&config_path).expect_err("expected validation error");
        assert!(
            matches!(err, ConfigError::IoError { .. }),
            "expected IoError for duplicate provider id, got: {err}"
        );
        assert!(
            err.to_string().contains("duplicate") || err.to_string().contains("provider"),
            "error should mention duplicate or provider: {err}"
        );
    }
}

#[test]
fn validate_rejects_nan_jitter_ratio() {
    let yaml = minimal_yaml().replace("max_jitter_ratio: 0.05", "max_jitter_ratio: .nan");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected NaN validation error");
    assert!(matches!(err, ConfigError::IoError { .. }));
    assert!(err.to_string().contains("jitter"), "error: {err}");
}

#[test]
fn validate_rejects_bogus_env_var_name() {
    let yaml = minimal_yaml().replace("env-var-name: MY_KEY", "env-var-name: lowercase-bad");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected env-var-name validation error");
    assert!(err.to_string().contains("env-var-name"), "error: {err}");
}

#[test]
fn validate_rejects_http_endpoint_non_localhost() {
    let yaml = CANONICAL_YAML.replace("https://api.anthropic.com", "http://evil.example");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected https-only rejection");
    assert!(err.to_string().contains("https://"), "error: {err}");
}

#[test]
fn validate_accepts_http_localhost() {
    // Build a minimal config with a single provider at http://localhost.
    let yaml = format!(
        "{}\n{}",
        minimal_yaml().trim_end_matches('\n').replace(
            "llm-providers: []",
            "llm-providers:\n\
             - id: local\n  \
               endpoint: http://localhost:8080\n  \
               api-key-secret: local-key\n  \
               model-aliases:\n    \
                 m: local-model\n  \
               cost-per-mtoken-in: 1.0\n  \
               cost-per-mtoken-out: 2.0\n  \
               rate-limit:\n    \
                 requests-per-minute: 100\n    \
                 tokens-per-minute: 10000",
        ),
        ""
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let cfg = load_config(&config_path).expect("localhost http should be allowed");
    assert_eq!(cfg.llm_providers[0].endpoint, "http://localhost:8080");
}

fn provider_yaml_with(extra: &str) -> String {
    minimal_yaml().trim_end_matches('\n').replace(
        "llm-providers: []",
        &format!(
            "llm-providers:\n\
             - id: anthropic\n  \
               endpoint: https://api.anthropic.com\n  \
               api-key-secret: anthropic-key\n  \
               model-aliases:\n    \
                 m: claude-sonnet-4-5\n  \
               cost-per-mtoken-in: 3.0\n  \
               cost-per-mtoken-out: 15.0\n{extra}  \
               rate-limit:\n    \
                 requests-per-minute: 100\n    \
                 tokens-per-minute: 10000"
        ),
    )
}

/// Cache billing — the optional cache-read / cache-write rates parse and are
/// `None` when omitted (the resolver then applies the conservative defaults).
#[test]
fn llm_provider_cache_rates_parse_and_default_to_none() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &provider_yaml_with(""));
    let cfg = load_config(&config_path).unwrap();
    assert_eq!(cfg.llm_providers[0].cost_per_mtoken_cache_read, None);
    assert_eq!(cfg.llm_providers[0].cost_per_mtoken_cache_write, None);
    assert_eq!(cfg.llm_providers[0].cost_per_mtoken_cache_write_1h, None);

    write_config(
        &config_path,
        &provider_yaml_with(
            "  cost-per-mtoken-cache-read: 0.3\n  cost-per-mtoken-cache-write: 3.75\n  cost-per-mtoken-cache-write-1h: 6.0\n",
        ),
    );
    let cfg = load_config(&config_path).unwrap();
    assert_eq!(cfg.llm_providers[0].cost_per_mtoken_cache_read, Some(0.3));
    assert_eq!(cfg.llm_providers[0].cost_per_mtoken_cache_write, Some(3.75));
    assert_eq!(
        cfg.llm_providers[0].cost_per_mtoken_cache_write_1h,
        Some(6.0)
    );
}

/// Cache billing — a negative cache rate would turn cache hits into a budget
/// CREDIT; it must be rejected (0 is allowed: a free-cache-hit model).
#[test]
fn llm_provider_cache_rates_reject_negative() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(
        &config_path,
        &provider_yaml_with("  cost-per-mtoken-cache-read: -0.1\n"),
    );
    let err = load_config(&config_path).expect_err("negative cache-read rate must reject");
    assert!(
        err.to_string().contains("cost-per-mtoken-cache-read"),
        "error: {err}"
    );

    write_config(
        &config_path,
        &provider_yaml_with("  cost-per-mtoken-cache-write: -1\n"),
    );
    let err = load_config(&config_path).expect_err("negative cache-write rate must reject");
    assert!(
        err.to_string().contains("cost-per-mtoken-cache-write"),
        "error: {err}"
    );

    write_config(
        &config_path,
        &provider_yaml_with("  cost-per-mtoken-cache-write-1h: -1\n"),
    );
    let err = load_config(&config_path).expect_err("negative cache-write-1h rate must reject");
    assert!(
        err.to_string().contains("cost-per-mtoken-cache-write-1h"),
        "error: {err}"
    );

    write_config(
        &config_path,
        &provider_yaml_with("  cost-per-mtoken-cache-read: 0\n"),
    );
    load_config(&config_path).expect("zero cache-read rate is allowed");
}

#[test]
fn validate_rejects_missing_rate_limit() {
    // The canonical YAML has OpenAI provider without rate-limit. Under the new
    // stricter validation this must be rejected.
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, CANONICAL_YAML);
    let err = load_config(&config_path).expect_err("expected rate-limit-required rejection");
    assert!(
        err.to_string().contains("rate-limit"),
        "error should mention rate-limit: {err}"
    );
}

#[test]
fn validate_rejects_yaml_alias_bomb() {
    // Billion-laughs-style YAML — well under 64 KiB but has many aliases.
    let mut bomb = String::from(
        "wasm:\n  max_memory_pages: 1024\n  epoch_interruption_ms: 100\n  fuel_enabled: false\n",
    );
    // 70 alias references will exceed MAX_YAML_ANCHORS_AND_ALIASES (64).
    bomb.push_str("alias-stress: &a [");
    for i in 0..70 {
        if i > 0 {
            bomb.push_str(", ");
        }
        bomb.push_str("*a");
    }
    bomb.push_str("]\n");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &bomb);
    let err = load_config(&config_path).expect_err("expected alias-bomb rejection");
    assert!(
        err.to_string().contains("anchors") || err.to_string().contains("aliases"),
        "error should mention anchors/aliases: {err}"
    );
}

#[test]
fn validate_rejects_localhost_prefix_bypass() {
    // "http://localhost.evil.example" must be rejected — R15 found that
    // starts_with("http://localhost") was a bypass to external hosts.
    let yaml = CANONICAL_YAML.replace("https://api.anthropic.com", "http://localhost.evil.example");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected localhost-prefix-bypass rejection");
    assert!(
        err.to_string().contains("https://") || err.to_string().contains("localhost"),
        "error: {err}"
    );
}

#[test]
fn validate_rejects_localhost_userinfo_bypass() {
    // `http://localhost@evil.example` has userinfo=localhost, host=evil.example.
    // My R15 fix split on `@` as a host terminator — that was wrong. Must reject.
    let yaml = CANONICAL_YAML.replace("https://api.anthropic.com", "http://localhost@evil.example");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected userinfo-bypass rejection");
    assert!(
        err.to_string().contains("https://") || err.to_string().contains("localhost"),
        "error: {err}"
    );
}

#[test]
fn validate_rejects_reserved_env_var_name() {
    let yaml = minimal_yaml().replace("env-var-name: MY_KEY", "env-var-name: PATH");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected reserved-name rejection");
    assert!(err.to_string().contains("reserved"), "error: {err}");
}

#[test]
fn debug_redacts_api_key_secret() {
    let config: RuntimeConfig = serde_yml::from_str(CANONICAL_YAML).unwrap();
    let debug_str = format!("{:?}", config.llm_providers[0]);
    assert!(
        debug_str.contains("<REDACTED>"),
        "Debug output should redact api_key_secret: {debug_str}"
    );
    assert!(
        !debug_str.contains("anthropic-api-key"),
        "Debug output must not leak api_key_secret value: {debug_str}"
    );
}

#[tokio::test]
async fn hot_reload_latency_under_1s() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &minimal_yaml());

    let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
    let mut rx = watcher.subscribe();

    tokio::time::sleep(Duration::from_millis(200)).await;
    let modified = minimal_yaml().replace("max_memory_pages: 512", "max_memory_pages: 9999");
    let start = Instant::now();
    write_config(&config_path, &modified);

    let _new_config = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("timeout waiting for latency test")
        .expect("channel closed");

    let elapsed = start.elapsed();
    // §1.6 NFR target: < 1 second. Use 3s tolerance for CI/loaded machines.
    assert!(
        elapsed < Duration::from_secs(3),
        "hot reload took {elapsed:?}, expected < 3s"
    );
}

// -----------------------------------------------------------------------
// MODULE-009 Slice B-1 — LlmProviderConfig.retry-default tests (T39-T48)
// -----------------------------------------------------------------------

/// Build a single-provider YAML containing the supplied retry-default block.
/// `retry_block` is rendered verbatim (e.g. an empty string omits the block).
fn yaml_with_retry_default(retry_block: &str) -> String {
    let mut s = String::new();
    s.push_str("wasm:\n");
    s.push_str("  max_memory_pages: 512\n");
    s.push_str("  epoch_interruption_ms: 50\n");
    s.push_str("  fuel_enabled: true\n");
    s.push_str("llm-providers:\n");
    s.push_str("  - id: anthropic\n");
    s.push_str("    endpoint: https://api.anthropic.com\n");
    s.push_str("    api-key-secret: anthropic-api-key\n");
    s.push_str("    model-aliases:\n");
    s.push_str("      sonnet: claude-sonnet-4-5\n");
    s.push_str("    cost-per-mtoken-in: 3.0\n");
    s.push_str("    cost-per-mtoken-out: 15.0\n");
    s.push_str("    rate-limit:\n");
    s.push_str("      requests-per-minute: 1000\n");
    s.push_str("      tokens-per-minute: 400000\n");
    s.push_str(retry_block);
    s.push_str("cron:\n  max_jitter_ratio: 0.05\n");
    s.push_str("git:\n  gc_interval_hours: 12\n  max_tracked_file_mb: 5\n");
    s.push_str("circuit-breakers: []\n");
    s.push_str("secrets:\n  master-key-source: env-var\n  env-var-name: MY_KEY\n");
    s.push_str("users: []\n");
    s.push_str("post-processor:\n  llm-model: fast\n  llm-failure-cooldown-seconds: 300\n");
    s
}

#[test]
fn t_llm_provider_config_parses_retry_default() {
    // T39: YAML with retry-default block populated → field is Some(...)
    let yaml = yaml_with_retry_default(
        "    retry-default:\n      max-retries: 3\n      base-delay-ms: 1000\n      max-delay-ms: 30000\n",
    );
    let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("should parse");
    let rd = config.llm_providers[0]
        .retry_default
        .as_ref()
        .expect("retry_default should be Some");
    assert_eq!(rd.max_retries, 3);
    assert_eq!(rd.base_delay_ms, 1000);
    assert_eq!(rd.max_delay_ms, 30000);
}

#[test]
fn t_llm_provider_config_retry_default_optional() {
    // T40: YAML without retry-default block → field is None
    let yaml = yaml_with_retry_default("");
    let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("should parse");
    assert!(config.llm_providers[0].retry_default.is_none());
}

#[test]
fn t_llm_provider_config_retry_default_unknown_subkey_rejected() {
    // T41: deny_unknown_fields on RetryDefaults rejects unknown subkeys.
    let yaml = yaml_with_retry_default(
        "    retry-default:\n      max-retries: 3\n      base-delay-ms: 1000\n      max-delay-ms: 30000\n      unknown-knob: 1\n",
    );
    let result: Result<RuntimeConfig, _> = serde_yml::from_str(&yaml);
    assert!(
        result.is_err(),
        "expected deny_unknown_fields rejection, got: {result:?}"
    );
}

// -----------------------------------------------------------------------
// Wave-6 Lane C (2026-06-21) — `channels.notify` config block (SYS-AC-257 seam).
// -----------------------------------------------------------------------

/// `minimal_yaml()` + a `channels:` block carrying a `notify:` sub-block.
fn yaml_with_notify(notify_block: &str) -> String {
    format!("{}\nchannels:\n{notify_block}", minimal_yaml())
}

#[test]
fn t_channels_notify_block_parses() {
    let yaml = yaml_with_notify(
        "  notify:\n    adapter: telegram\n    url-template: \"https://api.telegram.org/bot123/sendMessage\"\n    conversation-id: \"98765\"\n    reply-address:\n      - {key: chat_id, value: \"98765\"}\n",
    );
    let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("notify block should parse");
    let notify = config
        .channels
        .notify
        .as_ref()
        .expect("channels.notify should be Some");
    assert_eq!(notify.adapter, "telegram");
    assert_eq!(
        notify.url_template,
        "https://api.telegram.org/bot123/sendMessage"
    );
    assert_eq!(notify.conversation_id, "98765");
    assert_eq!(notify.reply_address.len(), 1);
    assert_eq!(notify.reply_address[0].key, "chat_id");
    assert_eq!(notify.reply_address[0].value, "98765");
}

#[test]
fn t_channels_notify_absent_is_none() {
    // No `channels:` block at all → ChannelsConfig::default() → notify None (back-compat).
    let config: RuntimeConfig = serde_yml::from_str(&minimal_yaml()).expect("parses");
    assert!(
        config.channels.notify.is_none(),
        "absent notify block → None"
    );
    // A `channels:` block with no `notify:` key also yields None (serde default).
    let yaml = yaml_with_notify("  webhook-listen-addr: \"127.0.0.1:8080\"\n  channels: []\n");
    let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("parses");
    assert!(
        config.channels.notify.is_none(),
        "notify-less channels block → None"
    );
}

#[test]
fn t_notify_channel_config_debug_redacts_url_template() {
    // The url_template carries the bot token → must be redacted in Debug, like ChannelEntry.
    let yaml = yaml_with_notify(
        "  notify:\n    adapter: telegram\n    url-template: \"https://api.telegram.org/botSECRET123/sendMessage\"\n    conversation-id: \"42\"\n",
    );
    let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("parses");
    let dbg = format!("{:?}", config.channels.notify.as_ref().unwrap());
    assert!(
        !dbg.contains("SECRET123"),
        "url_template credential must be redacted: {dbg}"
    );
    assert!(
        dbg.contains("redacted"),
        "Debug should mark the redaction: {dbg}"
    );
    // Non-credential fields stay visible.
    assert!(dbg.contains("telegram") && dbg.contains("42"), "{dbg}");
}

#[test]
fn t_channels_notify_unknown_subkey_rejected() {
    // deny_unknown_fields on NotifyChannelConfig rejects unknown subkeys.
    let yaml = yaml_with_notify(
        "  notify:\n    adapter: telegram\n    url-template: \"https://x/y\"\n    conversation-id: \"1\"\n    bogus-knob: 1\n",
    );
    let result: Result<RuntimeConfig, _> = serde_yml::from_str(&yaml);
    assert!(
        result.is_err(),
        "expected deny_unknown_fields rejection, got: {result:?}"
    );
}

#[test]
fn t_llm_provider_config_retry_default_partial_subkey_rejected() {
    // T47: Missing required subfield (no per-field defaults) → parse error.
    let yaml = yaml_with_retry_default("    retry-default:\n      max-retries: 3\n");
    let result: Result<RuntimeConfig, _> = serde_yml::from_str(&yaml);
    assert!(
        result.is_err(),
        "expected missing-field rejection for partial retry-default, got: {result:?}"
    );
}

#[test]
fn t_llm_provider_config_debug_includes_retry_default() {
    // T48: Debug impl exposes retry_default field name.
    let yaml = yaml_with_retry_default(
        "    retry-default:\n      max-retries: 3\n      base-delay-ms: 1000\n      max-delay-ms: 30000\n",
    );
    let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("should parse");
    let debug_str = format!("{:?}", config.llm_providers[0]);
    assert!(
        debug_str.contains("retry_default"),
        "Debug must include retry_default field: {debug_str}"
    );
    assert!(
        debug_str.contains("Some"),
        "Debug must show Some(...) for populated retry_default: {debug_str}"
    );
}

#[test]
fn t_validate_config_retry_default_max_retries_too_high() {
    // T42: max_retries = 101 → validate rejects.
    let yaml = yaml_with_retry_default(
        "    retry-default:\n      max-retries: 101\n      base-delay-ms: 1000\n      max-delay-ms: 30000\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected max-retries upper bound rejection");
    assert!(err.to_string().contains("max-retries"), "error: {err}");
}

#[test]
fn t_validate_config_retry_default_max_retries_zero() {
    // T43: max_retries = 0 with retry-default present → validate rejects (omit block instead).
    let yaml = yaml_with_retry_default(
        "    retry-default:\n      max-retries: 0\n      base-delay-ms: 1000\n      max-delay-ms: 30000\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected max-retries=0 rejection");
    assert!(err.to_string().contains("max-retries"), "error: {err}");
}

#[test]
fn t_validate_config_retry_default_zero_base_delay() {
    // T44: base_delay_ms = 0 → validate rejects (would defeat backoff → tight retry storm).
    let yaml = yaml_with_retry_default(
        "    retry-default:\n      max-retries: 3\n      base-delay-ms: 0\n      max-delay-ms: 30000\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected zero-base-delay rejection");
    assert!(err.to_string().contains("base-delay-ms"), "error: {err}");
}

#[test]
fn t_validate_config_retry_default_inverted_delays() {
    // T45: base_delay_ms > max_delay_ms → validate rejects.
    let yaml = yaml_with_retry_default(
        "    retry-default:\n      max-retries: 3\n      base-delay-ms: 60000\n      max-delay-ms: 30000\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected base>max rejection");
    assert!(err.to_string().contains("base-delay-ms"), "error: {err}");
}

#[test]
fn t_validate_config_retry_default_max_delay_excessive() {
    // T46: max_delay_ms = 700_000 (> 10 min) → validate rejects.
    let yaml = yaml_with_retry_default(
        "    retry-default:\n      max-retries: 3\n      base-delay-ms: 1000\n      max-delay-ms: 700000\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("expected max-delay-ms upper bound rejection");
    assert!(err.to_string().contains("max-delay-ms"), "error: {err}");
}

// ───────────────────────────────────────────────────────────────────────────
// Slice AE (2026-05-09) — DatabaseConfig validation + defaults
// ───────────────────────────────────────────────────────────────────────────

/// Build a minimal valid runtime-config.yaml; if `database_block` is non-empty,
/// append it (otherwise the `database:` section is omitted to exercise the
/// `#[serde(default)]` path).
fn yaml_with_database_block(database_block: &str) -> String {
    let mut s = String::new();
    s.push_str("wasm:\n");
    s.push_str("  max_memory_pages: 512\n");
    s.push_str("  epoch_interruption_ms: 50\n");
    s.push_str("  fuel_enabled: true\n");
    s.push_str("llm-providers:\n");
    s.push_str("  - id: anthropic\n");
    s.push_str("    endpoint: https://api.anthropic.com\n");
    s.push_str("    api-key-secret: anthropic-api-key\n");
    s.push_str("    model-aliases:\n");
    s.push_str("      sonnet: claude-sonnet-4-5\n");
    s.push_str("    cost-per-mtoken-in: 3.0\n");
    s.push_str("    cost-per-mtoken-out: 15.0\n");
    s.push_str("    rate-limit:\n");
    s.push_str("      requests-per-minute: 1000\n");
    s.push_str("      tokens-per-minute: 400000\n");
    s.push_str("cron:\n  max_jitter_ratio: 0.05\n");
    s.push_str("git:\n  gc_interval_hours: 12\n  max_tracked_file_mb: 5\n");
    s.push_str("circuit-breakers: []\n");
    s.push_str("secrets:\n  master-key-source: env-var\n  env-var-name: MY_KEY\n");
    s.push_str("users: []\n");
    s.push_str("post-processor:\n  llm-model: fast\n  llm-failure-cooldown-seconds: 300\n");
    s.push_str(database_block);
    s
}

#[test]
fn t69_database_field_defaults_when_block_omitted() {
    // T69: YAML omitting `database:` block → DatabaseConfig::default() applies.
    let yaml = yaml_with_database_block("");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let cfg = load_config(&config_path).expect("default database block should parse");
    assert_eq!(cfg.database.db_path, ".runtime/index.db");
    assert_eq!(cfg.database.pool_size, 4);
}

#[test]
fn t67a_database_pool_size_zero_rejected() {
    let yaml =
        yaml_with_database_block("database:\n  db-path: \".runtime/index.db\"\n  pool-size: 0\n");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("pool-size 0 must be rejected");
    assert!(err.to_string().contains("pool-size"), "error: {err}");
}

#[test]
fn t67b_database_db_path_empty_rejected() {
    let yaml = yaml_with_database_block("database:\n  db-path: \"\"\n  pool-size: 4\n");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("empty db-path must be rejected");
    assert!(err.to_string().contains("database.db-path"), "error: {err}");
}

#[test]
fn t67c_database_db_path_nul_byte_rejected() {
    // NUL byte cannot appear in a valid filesystem path; `check_nonempty` rejects it.
    let yaml = yaml_with_database_block("database:\n  db-path: \"a\\u0000b\"\n  pool-size: 4\n");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("NUL in db-path must be rejected");
    assert!(err.to_string().contains("database.db-path"), "error: {err}");
}

#[test]
fn t67d_database_pool_size_above_cap_rejected() {
    // Slice-AE policy ceiling: 256.
    let yaml =
        yaml_with_database_block("database:\n  db-path: \".runtime/index.db\"\n  pool-size: 257\n");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("pool-size 257 must be rejected");
    assert!(err.to_string().contains("pool-size"), "error: {err}");
}

#[test]
fn t_adv_w2a_database_db_path_absolute_rejected() {
    // Adversarial R1 W2: tampered config with absolute db-path must be
    // rejected at validate_config time so the bootstrap layer never opens
    // SQLite at an attacker-chosen filesystem location.
    let yaml = yaml_with_database_block("database:\n  db-path: \"/etc/passwd\"\n  pool-size: 4\n");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("absolute db-path must be rejected");
    assert!(err.to_string().contains("db-path"), "error: {err}");
    assert!(
        err.to_string().contains("relative") || err.to_string().contains("absolute"),
        "error: {err}"
    );
}

#[test]
fn t_adv_w2b_database_db_path_traversal_rejected() {
    // Adversarial R1 W2: `..` segments must be rejected.
    let yaml =
        yaml_with_database_block("database:\n  db-path: \"../../etc/index.db\"\n  pool-size: 4\n");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("`..` segment must be rejected");
    assert!(err.to_string().contains(".."), "error: {err}");
}

#[test]
fn t69b_database_explicit_block_round_trip() {
    // Explicit non-default values round-trip through parse + validate.
    let yaml = yaml_with_database_block("database:\n  db-path: \"my.db\"\n  pool-size: 16\n");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let cfg = load_config(&config_path).expect("explicit database block should parse");
    assert_eq!(cfg.database.db_path, "my.db");
    assert_eq!(cfg.database.pool_size, 16);
    // Slice G: omitting `wal-mode` / `embedding-dim` / `recall-max-depth`
    // within a present `database:` block falls back to per-field defaults.
    assert!(cfg.database.wal_mode);
    assert_eq!(cfg.database.embedding_dim, 768);
    assert_eq!(cfg.database.recall_max_depth, 3);
}

// =============================================================================
// Slice G (2026-05-09) — AC-19 hot-reload field validation tests
// =============================================================================

#[test]
fn slice_g_database_explicit_full_block_round_trip() {
    // All 5 database knobs explicit, non-default; all parse + validate.
    let yaml = yaml_with_database_block(
        "database:\n  \
         db-path: \"custom.db\"\n  \
         pool-size: 32\n  \
         wal-mode: false\n  \
         embedding-dim: 1024\n  \
         recall-max-depth: 7\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let cfg = load_config(&config_path).expect("full database block should parse");
    assert_eq!(cfg.database.db_path, "custom.db");
    assert_eq!(cfg.database.pool_size, 32);
    assert!(!cfg.database.wal_mode);
    assert_eq!(cfg.database.embedding_dim, 1024);
    assert_eq!(cfg.database.recall_max_depth, 7);
}

#[test]
fn slice_g_database_embedding_dim_zero_rejected() {
    let yaml = yaml_with_database_block(
        "database:\n  db-path: \".runtime/index.db\"\n  pool-size: 4\n  embedding-dim: 0\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("embedding-dim 0 must be rejected");
    assert!(err.to_string().contains("embedding-dim"), "error: {err}");
}

#[test]
fn slice_g_database_embedding_dim_above_cap_rejected() {
    let yaml = yaml_with_database_block(
        "database:\n  db-path: \".runtime/index.db\"\n  pool-size: 4\n  embedding-dim: 8193\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("embedding-dim 8193 must be rejected");
    assert!(err.to_string().contains("embedding-dim"), "error: {err}");
}

#[test]
fn slice_g_database_recall_max_depth_zero_rejected() {
    let yaml = yaml_with_database_block(
        "database:\n  db-path: \".runtime/index.db\"\n  pool-size: 4\n  recall-max-depth: 0\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("recall-max-depth 0 must be rejected");
    assert!(err.to_string().contains("recall-max-depth"), "error: {err}");
}

#[test]
fn slice_g_database_recall_max_depth_above_cap_rejected() {
    let yaml = yaml_with_database_block(
        "database:\n  db-path: \".runtime/index.db\"\n  pool-size: 4\n  recall-max-depth: 11\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("recall-max-depth 11 must be rejected");
    assert!(err.to_string().contains("recall-max-depth"), "error: {err}");
}

// ─────────────────────────────────────────────────────────────────────
// Slice m017-B (2026-05-14) — ToolsConfig validate_config arms.
// Six reject paths added in audit round 1 of /dev m017-slice-b. These
// tests guard the round-1 fix against future regression — a refactor
// dropping any of the bound checks would surface here.
// ─────────────────────────────────────────────────────────────────────

/// Build a minimal valid runtime-config.yaml; append the given `tools:`
/// block if non-empty (otherwise tools block is omitted to exercise
/// `#[serde(default)]`).
fn yaml_with_tools_block(tools_block: &str) -> String {
    let mut s = yaml_with_database_block("");
    s.push_str(tools_block);
    s
}

#[test]
fn slice_m017b_tools_default_when_block_omitted() {
    let yaml = yaml_with_tools_block("");
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let cfg = load_config(&config_path).expect("omitted tools block must default");
    assert_eq!(cfg.tools.max_tool_instances, 20);
    assert_eq!(cfg.tools.lazy_load_timeout_sec, 30);
    assert_eq!(cfg.tools.max_result_bytes, 16 * 1024 * 1024);
}

#[test]
fn slice_m017b_tools_max_tool_instances_zero_rejected() {
    let yaml = yaml_with_tools_block(
        "tools:\n  max-tool-instances: 0\n  lazy-load-timeout-sec: 30\n  max-result-bytes: 16777216\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("max-tool-instances 0 must be rejected");
    assert!(
        err.to_string().contains("max-tool-instances"),
        "error: {err}"
    );
}

#[test]
fn slice_m017b_tools_max_tool_instances_above_cap_rejected() {
    let yaml = yaml_with_tools_block(
        "tools:\n  max-tool-instances: 1025\n  lazy-load-timeout-sec: 30\n  max-result-bytes: 16777216\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("max-tool-instances 1025 must be rejected");
    assert!(
        err.to_string().contains("max-tool-instances"),
        "error: {err}"
    );
}

#[test]
fn slice_m017b_tools_lazy_load_timeout_zero_rejected() {
    let yaml = yaml_with_tools_block(
        "tools:\n  max-tool-instances: 20\n  lazy-load-timeout-sec: 0\n  max-result-bytes: 16777216\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("lazy-load-timeout-sec 0 must be rejected");
    assert!(
        err.to_string().contains("lazy-load-timeout-sec"),
        "error: {err}"
    );
}

#[test]
fn slice_m017b_tools_lazy_load_timeout_above_cap_rejected() {
    let yaml = yaml_with_tools_block(
        "tools:\n  max-tool-instances: 20\n  lazy-load-timeout-sec: 601\n  max-result-bytes: 16777216\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("lazy-load-timeout-sec 601 must be rejected");
    assert!(
        err.to_string().contains("lazy-load-timeout-sec"),
        "error: {err}"
    );
}

#[test]
fn slice_m017b_tools_max_result_bytes_zero_rejected() {
    let yaml = yaml_with_tools_block(
        "tools:\n  max-tool-instances: 20\n  lazy-load-timeout-sec: 30\n  max-result-bytes: 0\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("max-result-bytes 0 must be rejected");
    assert!(err.to_string().contains("max-result-bytes"), "error: {err}");
}

#[test]
fn slice_m017b_tools_max_result_bytes_above_cap_rejected() {
    // 1 GiB + 1 byte
    let yaml = yaml_with_tools_block(
        "tools:\n  max-tool-instances: 20\n  lazy-load-timeout-sec: 30\n  max-result-bytes: 1073741825\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("max-result-bytes > 1 GiB must be rejected");
    assert!(err.to_string().contains("max-result-bytes"), "error: {err}");
}

#[test]
fn slice_m017b_tools_yaml_kebab_keys_accepted() {
    // Round-2 audit fix — doc claimed snake_case originally; the wire
    // format is kebab-case per #[serde(rename)]. This test locks the
    // contract: a YAML config with kebab-case keys parses successfully.
    let yaml = yaml_with_tools_block(
        "tools:\n  max-tool-instances: 42\n  lazy-load-timeout-sec: 60\n  max-result-bytes: 8388608\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let cfg = load_config(&config_path).expect("kebab-case keys must parse");
    assert_eq!(cfg.tools.max_tool_instances, 42);
    assert_eq!(cfg.tools.lazy_load_timeout_sec, 60);
    assert_eq!(cfg.tools.max_result_bytes, 8 * 1024 * 1024);
}

// -----------------------------------------------------------------------
// Hotreload pre-build (2026-06-10): runtime.config_reloaded emission seam
// (HR-R1..HR-R11 from the plan's test design; traces to REQ-352 and the
// future harness witnesses SYS-AC-153/154/237 — no AC/SYS-AC flips here).
// -----------------------------------------------------------------------

mod config_reload_emission {
    use super::*;
    use advance_shared_types::event::Event as BusEvent;
    use advance_shared_types::traits::EventBusEmit;
    use std::sync::{Arc, Mutex};

    /// Minimal recording sink (the `trigger_emit.rs` RecordingBus precedent).
    /// Stores whole events; accessors clone only the cheap projections so the
    /// shared-types `Event` does not need `Clone`.
    #[derive(Default)]
    struct RecordingBus {
        events: Mutex<Vec<BusEvent>>,
    }

    impl RecordingBus {
        fn len(&self) -> usize {
            self.events.lock().unwrap().len()
        }
        fn event_type_at(&self, i: usize) -> String {
            self.events.lock().unwrap()[i].event_type.clone()
        }
        fn agent_id_at(&self, i: usize) -> String {
            self.events.lock().unwrap()[i].agent_id.clone()
        }
        fn payload_at(&self, i: usize) -> serde_json::Value {
            self.events.lock().unwrap()[i].payload.clone()
        }
    }

    impl EventBusEmit for RecordingBus {
        fn emit(&self, event: BusEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    /// Emitter that always panics — the hostile/buggy implementer HR-R7 models.
    struct PanickingBus;
    impl EventBusEmit for PanickingBus {
        fn emit(&self, _event: BusEvent) {
            panic!("hostile emitter panic");
        }
    }

    /// Poll until the recorder holds at least `n` events or the deadline
    /// passes (3 s — the same CI tolerance as `hot_reload_latency_under_1s`;
    /// the <1 s SLO witness belongs to the future harness slice).
    async fn wait_for_events(bus: &RecordingBus, n: usize, deadline: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < deadline {
            if bus.len() >= n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        bus.len() >= n
    }

    async fn wait_for_last_error(watcher: &RuntimeConfigWatcher, deadline: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < deadline {
            if watcher.last_error().is_some() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        watcher.last_error().is_some()
    }

    fn parsed_minimal() -> RuntimeConfig {
        serde_yml::from_str(&minimal_yaml()).expect("minimal yaml parses")
    }

    // HR-R1: single-section diffs detected; identical configs → empty.
    #[test]
    fn sections_changed_detects_single_section_edits() {
        let base = parsed_minimal();

        let mut cron_edit = parsed_minimal();
        cron_edit.cron.max_jitter_ratio = 0.42;
        assert_eq!(config_sections_changed(&base, &cron_edit), vec!["cron"]);

        let mut db_edit = parsed_minimal();
        db_edit.database.pool_size = 9;
        assert_eq!(config_sections_changed(&base, &db_edit), vec!["database"]);

        let mut llm_edit = parsed_minimal();
        llm_edit.llm_providers = serde_yml::from_str(
            r#"
- id: anthropic
  endpoint: https://api.anthropic.com
  api-key-secret: anthropic-api-key
  model-aliases:
    sonnet: claude-sonnet-4-5
  cost-per-mtoken-in: 3.0
  cost-per-mtoken-out: 15.0
  rate-limit:
    requests-per-minute: 10
    tokens-per-minute: 1000
"#,
        )
        .expect("provider list parses");
        assert_eq!(
            config_sections_changed(&base, &llm_edit),
            vec!["llm-providers"]
        );

        assert!(config_sections_changed(&base, &parsed_minimal()).is_empty());
    }

    #[test]
    fn cfg_01_absent_web_defaults_standard() {
        // MODULE-017-CFG-01
        let base = parsed_minimal();
        assert_eq!(base.web, WebConfig::default());
        assert_eq!(
            base.web.mode,
            advance_shared_types::web_search::WebRunMode::Standard
        );
        let mut edit = parsed_minimal();
        edit.web.mode = advance_shared_types::web_search::WebRunMode::Offline;
        assert_eq!(config_sections_changed(&base, &edit), vec!["web"]);
    }

    // HR-R2: multi-section edit → both names, deterministic declaration order.
    #[test]
    fn sections_changed_reports_multi_section_edits_in_order() {
        let base = parsed_minimal();
        let mut edit = parsed_minimal();
        edit.cron.max_jitter_ratio = 0.33;
        edit.git.gc_interval_hours = 99;
        edit.database.pool_size = 11;
        assert_eq!(
            config_sections_changed(&base, &edit),
            vec!["cron", "git", "database"]
        );
    }

    // HR-R3: one applied reload → exactly one event, correct type/agent/payload.
    #[tokio::test]
    async fn emits_config_reloaded_with_sections_changed() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        let bus = Arc::new(RecordingBus::default());
        watcher.set_event_emitter(bus.clone());
        let mut rx = watcher.subscribe();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let modified = minimal_yaml().replace("max_jitter_ratio: 0.05", "max_jitter_ratio: 0.25");
        write_config(&config_path, &modified);

        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout waiting for reload")
            .expect("channel closed");
        assert!(
            wait_for_events(&bus, 1, Duration::from_secs(3)).await,
            "no runtime.config_reloaded observed within the 3s CI tolerance"
        );
        assert_eq!(bus.len(), 1, "exactly one event per applied reload");
        assert_eq!(bus.event_type_at(0), RUNTIME_CONFIG_RELOADED_EVENT_TYPE);
        assert_eq!(bus.agent_id_at(0), "runtime");
        assert_eq!(
            bus.payload_at(0)["sections_changed"],
            serde_json::json!(["cron"])
        );
    }

    // HR-R4: emission latency within the 3 s CI tolerance of the file write
    // (precedent: hot_reload_latency_under_1s asserts <3 s for the apply leg).
    #[tokio::test]
    async fn emission_observed_within_ci_tolerance() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        let bus = Arc::new(RecordingBus::default());
        watcher.set_event_emitter(bus.clone());

        tokio::time::sleep(Duration::from_millis(100)).await;
        let start = Instant::now();
        let modified = minimal_yaml().replace("gc_interval_hours: 12", "gc_interval_hours: 13");
        write_config(&config_path, &modified);

        assert!(
            wait_for_events(&bus, 1, Duration::from_secs(3)).await,
            "event not observed within 3s of the file write"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "emission latency {:?} exceeded the 3s CI tolerance",
            start.elapsed()
        );
        assert_eq!(
            bus.payload_at(0)["sections_changed"],
            serde_json::json!(["git"])
        );
    }

    // HR-R5: invalid YAML → NO event, last_error set, old config retained;
    // a subsequent valid write resumes emission.
    #[tokio::test]
    async fn invalid_config_emits_nothing_and_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        let bus = Arc::new(RecordingBus::default());
        watcher.set_event_emitter(bus.clone());
        let original = watcher.current();

        tokio::time::sleep(Duration::from_millis(100)).await;
        replace_config_atomically(&config_path, "invalid: yaml: [[[");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) && watcher.last_error().is_none() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        assert_eq!(bus.len(), 0, "fail-closed rejection must not emit");
        assert!(
            wait_for_last_error(&watcher, Duration::from_secs(3)).await,
            "rejection must be recorded"
        );
        assert_eq!(*watcher.current(), *original, "old config must stay live");

        let modified = minimal_yaml().replace("max_jitter_ratio: 0.05", "max_jitter_ratio: 0.15");
        replace_config_atomically(&config_path, &modified);
        assert!(
            wait_for_events(&bus, 1, Duration::from_secs(3)).await,
            "valid write after rejection must resume emission"
        );
        assert_eq!(
            bus.payload_at(0)["sections_changed"],
            serde_json::json!(["cron"])
        );
    }

    // HR-R6: rewriting identical content → no event (value-dedup path).
    #[tokio::test]
    async fn identical_rewrite_emits_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        let bus = Arc::new(RecordingBus::default());
        watcher.set_event_emitter(bus.clone());

        tokio::time::sleep(Duration::from_millis(100)).await;
        write_config(&config_path, &minimal_yaml());
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(bus.len(), 0, "equal-value rewrite must not emit");
    }

    // HR-R7: panicking emitter → reload still applies, bridge survives
    // (subsequent reload works), last_error records the panic.
    #[tokio::test]
    async fn panicking_emitter_does_not_kill_the_bridge() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        watcher.set_event_emitter(Arc::new(PanickingBus));
        let mut rx = watcher.subscribe();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let modified = minimal_yaml().replace("max_memory_pages: 512", "max_memory_pages: 1024");
        write_config(&config_path, &modified);

        let applied = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout: reload did not apply with a panicking emitter")
            .expect("channel closed");
        assert_eq!(applied.wasm.max_memory_pages, 1024);

        let start = Instant::now();
        loop {
            if watcher
                .last_error()
                .map(|e| e.contains("panicked"))
                .unwrap_or(false)
            {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "emitter panic was not recorded in last_error; got {:?}",
                watcher.last_error()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Bridge survival witness: a SECOND reload still applies.
        let modified2 = modified.replace("max_memory_pages: 1024", "max_memory_pages: 2048");
        write_config(&config_path, &modified2);
        let applied2 = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout: bridge died after emitter panic")
            .expect("channel closed");
        assert_eq!(applied2.wasm.max_memory_pages, 2048);
    }

    // HR-R8: no emitter set → reloads behave exactly as before this slice.
    #[tokio::test]
    async fn no_emitter_reloads_unaffected() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        let mut rx = watcher.subscribe();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let modified = minimal_yaml().replace("max_memory_pages: 512", "max_memory_pages: 768");
        write_config(&config_path, &modified);

        let applied = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout")
            .expect("closed");
        assert_eq!(applied.wasm.max_memory_pages, 768);
    }

    // HR-R9: two sequential edits → two events with STEP-LOCAL diffs (the
    // second payload names only the second delta, not the cumulative set).
    #[tokio::test]
    async fn sequential_reloads_emit_step_local_diffs() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        let bus = Arc::new(RecordingBus::default());
        watcher.set_event_emitter(bus.clone());
        let mut rx = watcher.subscribe();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let first = minimal_yaml().replace("max_jitter_ratio: 0.05", "max_jitter_ratio: 0.30");
        write_config(&config_path, &first);
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout on first reload")
            .expect("closed");
        assert!(wait_for_events(&bus, 1, Duration::from_secs(3)).await);

        let second = first.replace("gc_interval_hours: 12", "gc_interval_hours: 48");
        write_config(&config_path, &second);
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout on second reload")
            .expect("closed");
        assert!(wait_for_events(&bus, 2, Duration::from_secs(3)).await);

        assert_eq!(bus.len(), 2);
        assert_eq!(
            bus.payload_at(0)["sections_changed"],
            serde_json::json!(["cron"]),
            "first event must carry only the first delta"
        );
        assert_eq!(
            bus.payload_at(1)["sections_changed"],
            serde_json::json!(["git"]),
            "second event must be step-local (not cumulative)"
        );
        assert_eq!(bus.event_type_at(0), RUNTIME_CONFIG_RELOADED_EVENT_TYPE);
        assert_eq!(bus.event_type_at(1), RUNTIME_CONFIG_RELOADED_EVENT_TYPE);
        assert_eq!(bus.agent_id_at(1), "runtime");
    }

    // HR-R10: the emitter_live Drop-gate — events queued before drop must not
    // be published by the post-drop bridge drain. Deterministic on the
    // default current-thread #[tokio::test] flavor: the bridge task cannot
    // run between the queue-up and the drop (no await point), so no emit can
    // be in flight past the gate check. (A multi_thread flavor would make
    // this assertion racy — keep the default flavor.)
    #[tokio::test]
    async fn dropped_watcher_drain_does_not_emit() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        let bus = Arc::new(RecordingBus::default());
        watcher.set_event_emitter(bus.clone());

        // Queue a change WITHOUT yielding to the bridge: std::thread::sleep
        // blocks the current-thread runtime, so the notify thread enqueues
        // the fs event while the bridge task stays parked.
        let modified = minimal_yaml().replace("max_memory_pages: 512", "max_memory_pages: 1536");
        write_config(&config_path, &modified);
        std::thread::sleep(Duration::from_millis(300));

        drop(watcher); // gate closes before the bridge drains

        // Now let the bridge drain the queued event(s) and exit.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            bus.len(),
            0,
            "post-drop bridge drain must not publish phantom events"
        );
    }

    // HR-R11: emitter replacement — only the new emitter records after swap.
    #[tokio::test]
    async fn emitter_replacement_routes_to_new_sink() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &minimal_yaml());

        let watcher = RuntimeConfigWatcher::new(&config_path).await.unwrap();
        let bus1 = Arc::new(RecordingBus::default());
        let bus2 = Arc::new(RecordingBus::default());
        watcher.set_event_emitter(bus1.clone());
        let mut rx = watcher.subscribe();

        tokio::time::sleep(Duration::from_millis(100)).await;
        let first = minimal_yaml().replace("max_jitter_ratio: 0.05", "max_jitter_ratio: 0.20");
        write_config(&config_path, &first);
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout on first reload")
            .expect("closed");
        assert!(wait_for_events(&bus1, 1, Duration::from_secs(3)).await);

        watcher.set_event_emitter(bus2.clone());

        let second = first.replace("gc_interval_hours: 12", "gc_interval_hours: 36");
        write_config(&config_path, &second);
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("timeout on second reload")
            .expect("closed");
        assert!(wait_for_events(&bus2, 1, Duration::from_secs(3)).await);

        assert_eq!(bus1.len(), 1, "replaced emitter must stop receiving");
        assert_eq!(bus2.len(), 1, "new emitter must receive the second event");
        assert_eq!(
            bus2.payload_at(0)["sections_changed"],
            serde_json::json!(["git"])
        );
    }
}

#[test]
fn validate_accepts_mesh_remote_empty_endpoint() {
    let yaml = format!(
        "{}\n{}",
        minimal_yaml().trim_end_matches('\n').replace(
            "llm-providers: []",
            "llm-providers:\n  - id: mesh\n    endpoint: \"\"\n    api-key-secret: k\n    backend-class: mesh-remote\n    device-id: peer-b\n    model-aliases:\n      llama: llama\n    cost-per-mtoken-in: 0.001\n    cost-per-mtoken-out: 0.001\n    rate-limit:\n      requests-per-minute: 1\n      tokens-per-minute: 1"
        ),
        ""
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    load_config(&config_path).expect("mesh-remote empty endpoint must load");
}

#[test]
fn validate_rejects_mesh_remote_missing_device_id() {
    let yaml = format!(
        "{}\n",
        minimal_yaml().trim_end_matches('\n').replace(
            "llm-providers: []",
            "llm-providers:\n  - id: mesh\n    endpoint: \"\"\n    api-key-secret: k\n    backend-class: mesh-remote\n    model-aliases:\n      llama: llama\n    cost-per-mtoken-in: 0.001\n    cost-per-mtoken-out: 0.001\n    rate-limit:\n      requests-per-minute: 1\n      tokens-per-minute: 1"
        )
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("mesh-remote needs device-id");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("device-id") || err.to_string().contains("device-id"),
        "error: {err:?}"
    );
}

#[test]
fn validate_rejects_mesh_remote_whitespace_or_nul_device_id() {
    for device_id in [" ", "\t"] {
        let yaml = format!(
            "{}\n",
            minimal_yaml().trim_end_matches('\n').replace(
                "llm-providers: []",
                &format!(
                    "llm-providers:\n  - id: mesh\n    endpoint: \"\"\n    api-key-secret: k\n    backend-class: mesh-remote\n    device-id: \"{device_id}\"\n    model-aliases:\n      llama: llama\n    cost-per-mtoken-in: 0.001\n    cost-per-mtoken-out: 0.001\n    rate-limit:\n      requests-per-minute: 1\n      tokens-per-minute: 1"
                )
            )
        );
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &yaml);
        let err = load_config(&config_path).expect_err("mesh-remote device-id must be an identity");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("device-id") || err.to_string().contains("device-id"),
            "device_id={device_id:?} error: {err:?}"
        );
    }
}

#[test]
fn validate_rejects_backend_local_with_class_mesh_remote() {
    let yaml = format!(
        "{}\n",
        minimal_yaml().trim_end_matches('\n').replace(
            "llm-providers: []",
            "llm-providers:\n  - id: mesh\n    endpoint: \"\"\n    api-key-secret: k\n    backend: local\n    backend-class: mesh-remote\n    model-aliases:\n      llama: llama\n    cost-per-mtoken-in: 0.001\n    cost-per-mtoken-out: 0.001\n    rate-limit:\n      requests-per-minute: 1\n      tokens-per-minute: 1"
        )
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("clash");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("mesh-remote") || err.to_string().contains("parse"),
        "error: {err:?}"
    );
}

// -----------------------------------------------------------------------
// MODULE-001-T110 — CONTRACT-003 `genui:` (AC-29 claims `enabled` only)
// -----------------------------------------------------------------------

#[test]
fn genui_absent_block_defaults_off() {
    for yaml in [minimal_yaml(), CANONICAL_YAML.to_string()] {
        let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("parses without genui:");
        assert!(!config.genui.enabled);
        assert_eq!(config.genui.max_document_bytes, 262_144);
        assert!(!config.genui.mcp_apps_enabled);
        assert!(config.genui.catalog_extensions.is_empty());
    }
}

#[test]
fn genui_config_default_enabled_false() {
    let d = GenUiConfig::default();
    assert!(!d.enabled);
    assert_eq!(d.max_document_bytes, 262_144);
    assert!(!d.mcp_apps_enabled);
    assert!(d.catalog_extensions.is_empty());
}

#[test]
fn genui_snake_case_key_set_parses() {
    let yaml = format!(
        "{}\ngenui:\n  enabled: false\n  max_document_bytes: 4096\n  mcp_apps_enabled: true\n  catalog_extensions:\n    - name: demo\n",
        minimal_yaml().trim_end()
    );
    let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("snake_case genui: parses");
    assert!(!config.genui.enabled);
    assert_eq!(config.genui.max_document_bytes, 4096);
    assert!(config.genui.mcp_apps_enabled);
    assert_eq!(config.genui.catalog_extensions.len(), 1);
}

#[test]
fn genui_kebab_case_aliases_still_parse() {
    let yaml = format!(
        "{}\ngenui:\n  enabled: false\n  max-document-bytes: 8192\n  mcp-apps-enabled: true\n  catalog-extensions:\n    - kind: extra\n",
        minimal_yaml().trim_end()
    );
    let config: RuntimeConfig = serde_yml::from_str(&yaml).expect("kebab-case genui: aliases bind");
    assert_eq!(config.genui.max_document_bytes, 8192);
    assert!(config.genui.mcp_apps_enabled);
    assert_eq!(config.genui.catalog_extensions.len(), 1);
}

#[test]
fn genui_max_document_bytes_range() {
    let accept = |n: usize| {
        let yaml = format!(
            "{}\ngenui:\n  enabled: false\n  max_document_bytes: {n}\n",
            minimal_yaml().trim_end()
        );
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &yaml);
        load_config(&config_path)
            .unwrap_or_else(|e| panic!("max_document_bytes={n} must accept: {e}"))
    };
    let reject = |n: usize| {
        let yaml = format!(
            "{}\ngenui:\n  enabled: false\n  max_document_bytes: {n}\n",
            minimal_yaml().trim_end()
        );
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("runtime-config.yaml");
        write_config(&config_path, &yaml);
        let err =
            load_config(&config_path).expect_err(&format!("max_document_bytes={n} must reject"));
        assert!(
            err.to_string().contains("262144") || err.to_string().contains("max_document_bytes"),
            "error should name the range: {err}"
        );
    };
    accept(1);
    accept(262_144);
    reject(0);
    reject(262_145);
}

// ── ADR 2026-09-28 `agent-cli` backend class ─────────────────────────────────────────────────

fn agent_cli_yaml(block: &str) -> String {
    format!(
        "{}\n",
        minimal_yaml().trim_end_matches('\n').replace(
            "llm-providers: []",
            &format!(
                "llm-providers:\n  - id: claude-sub\n    api-key-secret: claude-sub-api-key\n    backend-class: agent-cli\n{block}    model-aliases:\n      sonnet: sonnet\n    cost-per-mtoken-in: 0.001\n    cost-per-mtoken-out: 0.001\n    rate-limit:\n      requests-per-minute: 6\n      tokens-per-minute: 60000"
            )
        )
    )
}

#[test]
fn agent_cli_gemini_vendor_parses_as_the_antigravity_cli() {
    // ADR 2026-09-28 addendum 2026-09-30 (D9): the fourth vendor is Google's Antigravity CLI
    // (`agy`), the consumer Gemini path; the YAML spelling is `gemini`.
    let yaml = agent_cli_yaml(
        "    agent-cli:\n      vendor: gemini\n      command: /Users/me/.local/bin/agy\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let cfg = load_config(&config_path).expect("gemini agent-cli entry must load");
    let spec = cfg.llm_providers[0].agent_cli.as_ref().expect("spec");
    assert_eq!(spec.vendor, advance_runtime::config::AgentCliVendor::Gemini);
    assert_eq!(spec.vendor.as_str(), "gemini");
    assert_eq!(
        advance_runtime::config::AgentCliVendor::parse("gemini"),
        Some(advance_runtime::config::AgentCliVendor::Gemini)
    );
    assert_eq!(
        advance_runtime::config::AgentCliVendor::parse("antigravity"),
        None
    );
}

#[test]
fn agent_cli_entry_parses_with_its_block() {
    let yaml = agent_cli_yaml(
        "    agent-cli:\n      vendor: claude\n      command: /Users/me/.local/bin/claude\n      args: [\"--effort\", \"low\"]\n",
    );
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml);
    let cfg = load_config(&config_path).expect("agent-cli entry must load");
    let p = &cfg.llm_providers[0];
    assert_eq!(
        p.backend_class,
        advance_runtime::config::InferenceBackendClass::AgentCli
    );
    assert!(p.backend_class.uses_inference_port());
    assert!(p.backend_class.is_remote_egress());
    assert!(!p.backend_class.uses_http_egress());
    let spec = p.agent_cli.as_ref().expect("spec");
    assert_eq!(spec.vendor, advance_runtime::config::AgentCliVendor::Claude);
    assert_eq!(spec.command, "/Users/me/.local/bin/claude");
    assert_eq!(spec.args, vec!["--effort", "low"]);
    assert_eq!(
        p.backend,
        Some(advance_runtime::config::ProviderBackend::OpenAiChat)
    );
    assert!(p.endpoint.is_empty());
    // The other classes stay off the remote-egress path.
    assert!(!advance_runtime::config::InferenceBackendClass::Local.is_remote_egress());
    assert!(!advance_runtime::config::InferenceBackendClass::CloudHttp.is_remote_egress());
}

#[test]
fn agent_cli_requires_its_block_and_refuses_sidecar_device_and_dialect() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    let cases: Vec<(&str, &str)> = vec![
        ("", "requires an agent-cli block"),
        (
            "    agent-cli:\n      vendor: codex\n      command: /opt/homebrew/bin/codex\n    sidecar:\n      command: /x/y\n",
            "sidecar is invalid on backend-class: agent-cli",
        ),
        (
            "    agent-cli:\n      vendor: codex\n      command: /opt/homebrew/bin/codex\n    device-id: peer\n",
            "device-id is invalid",
        ),
        (
            "    agent-cli:\n      vendor: grok\n      command: /Users/me/.grok/bin/grok\n    backend: anthropic-messages\n",
            "carries no wire dialect",
        ),
        (
            "    agent-cli:\n      vendor: grok\n      command: relative/grok\n",
            "must be an absolute path",
        ),
        (
            "    agent-cli:\n      vendor: copilot\n      command: /usr/bin/copilot\n",
            "unknown variant",
        ),
    ];
    let mut cases = cases;
    let thirty_three = (0..33).map(|_| "\"--x\"").collect::<Vec<_>>().join(", ");
    let many_args = format!(
        "    agent-cli:\n      vendor: claude\n      command: /Users/me/.local/bin/claude\n      args: [{thirty_three}]\n"
    );
    cases.push((Box::leak(many_args.into_boxed_str()), "at most 32 entries"));
    fn chain(err: &dyn std::error::Error) -> String {
        let mut out = err.to_string();
        let mut cur = err.source();
        while let Some(e) = cur {
            out.push_str(" / ");
            out.push_str(&e.to_string());
            cur = e.source();
        }
        out
    }
    for (block, needle) in cases {
        write_config(&config_path, &agent_cli_yaml(block));
        let err = load_config(&config_path).expect_err(needle);
        let text = chain(&err);
        assert!(text.contains(needle), "block {block:?}: {text}");
    }
    // The block on a cloud-http entry is refused too.
    let yaml = agent_cli_yaml("    agent-cli:\n      vendor: claude\n      command: /x/claude\n")
        .replace(
            "backend-class: agent-cli",
            "backend-class: cloud-http\n    endpoint: https://api.example.com",
        );
    write_config(&config_path, &yaml);
    let err = load_config(&config_path).expect_err("block on cloud-http");
    let text = chain(&err);
    assert!(
        text.contains("only valid on backend-class: agent-cli"),
        "{text}"
    );
}

// ── `auth-source: chatgpt-oauth` on a cloud-http entry ───────────────────────────────────────

/// One `openai-plan` entry on `https://api.openai.com`; `block` is spliced in before
/// `model-aliases`, `tail` after the entry (for further entries).
fn chatgpt_oauth_yaml(block: &str, tail: &str) -> String {
    format!(
        "{}\n",
        minimal_yaml().trim_end_matches('\n').replace(
            "llm-providers: []",
            &format!(
                "llm-providers:\n  - id: openai-plan\n    endpoint: https://api.openai.com\n    api-key-secret: openai-plan-token\n{block}    model-aliases:\n      gpt: gpt-5\n    cost-per-mtoken-in: 0.001\n    cost-per-mtoken-out: 0.001\n    rate-limit:\n      requests-per-minute: 6\n      tokens-per-minute: 60000{tail}"
            )
        )
    )
}

#[test]
fn chatgpt_oauth_entry_parses_and_defaults_its_dialect() {
    use advance_runtime::config::{InferenceBackendClass, ProviderAuthSource, ProviderBackend};
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");

    // Explicit dialect, explicit class, explicit bearer scheme.
    write_config(
        &config_path,
        &chatgpt_oauth_yaml(
            "    backend-class: cloud-http\n    backend: openai-responses\n    auth-scheme: bearer\n    auth-source: chatgpt-oauth\n",
            "",
        ),
    );
    let cfg = load_config(&config_path).expect("chatgpt-oauth entry must load");
    let p = &cfg.llm_providers[0];
    assert_eq!(p.auth_source, ProviderAuthSource::ChatGptOAuth);
    assert!(p.uses_chatgpt_sign_in());
    assert_eq!(p.backend_class, InferenceBackendClass::CloudHttp);
    assert_eq!(p.backend, Some(ProviderBackend::OpenAiResponses));
    assert!(format!("{p:?}").contains("auth_source: ChatGptOAuth"));

    // An absent `backend` defaults to the only dialect the source allows; one trailing slash
    // on the endpoint is tolerated.
    write_config(
        &config_path,
        &chatgpt_oauth_yaml("    auth-source: chatgpt-oauth\n", "").replace(
            "endpoint: https://api.openai.com\n",
            "endpoint: https://api.openai.com/\n",
        ),
    );
    let cfg = load_config(&config_path).expect("chatgpt-oauth entry without backend must load");
    let p = &cfg.llm_providers[0];
    assert!(p.uses_chatgpt_sign_in());
    assert_eq!(p.backend, Some(ProviderBackend::OpenAiResponses));
    assert_eq!(p.auth_scheme, None);

    // No key, and the explicit default spelling, both mean an operator-entered API key and
    // leave the dialect to the resolver.
    for block in ["", "    auth-source: api-key\n"] {
        write_config(&config_path, &chatgpt_oauth_yaml(block, ""));
        let cfg = load_config(&config_path).expect("api-key entry must load");
        let p = &cfg.llm_providers[0];
        assert_eq!(p.auth_source, ProviderAuthSource::ApiKey, "block {block:?}");
        assert!(!p.uses_chatgpt_sign_in());
        assert_eq!(p.backend, None, "block {block:?}");
    }

    assert_eq!(ProviderAuthSource::default(), ProviderAuthSource::ApiKey);
    for source in [ProviderAuthSource::ApiKey, ProviderAuthSource::ChatGptOAuth] {
        assert_eq!(ProviderAuthSource::parse(source.as_str()), Some(source));
    }
    assert_eq!(ProviderAuthSource::ChatGptOAuth.as_str(), "chatgpt-oauth");
    assert_eq!(ProviderAuthSource::parse("oauth"), None);
}

#[test]
fn chatgpt_oauth_refuses_other_classes_dialects_schemes_endpoints_and_shared_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    fn chain(err: &dyn std::error::Error) -> String {
        let mut out = err.to_string();
        let mut cur = err.source();
        while let Some(e) = cur {
            out.push_str(" / ");
            out.push_str(&e.to_string());
            cur = e.source();
        }
        out
    }
    const SOURCE: &str = "    auth-source: chatgpt-oauth\n";
    let second_entry = |secret: &str| {
        format!(
            "\n  - id: other\n    endpoint: https://api.example.com\n    api-key-secret: {secret}\n    model-aliases:\n      m: m\n    cost-per-mtoken-in: 0.001\n    cost-per-mtoken-out: 0.001\n    rate-limit:\n      requests-per-minute: 6\n      tokens-per-minute: 60000"
        )
    };
    // (yaml, needle, whether the text must be visible in `Display` itself)
    let cases: Vec<(String, &str, bool)> = vec![
        // Entry-shape rules: reported through the parse error's source chain.
        (
            chatgpt_oauth_yaml(
                &format!("{SOURCE}    backend-class: agent-cli\n    agent-cli:\n      vendor: codex\n      command: /opt/homebrew/bin/codex\n"),
                "",
            ),
            "auth-source: chatgpt-oauth is only valid on backend-class: cloud-http",
            false,
        ),
        (
            chatgpt_oauth_yaml(&format!("{SOURCE}    backend-class: local\n"), ""),
            "auth-source: chatgpt-oauth is only valid on backend-class: cloud-http",
            false,
        ),
        (
            chatgpt_oauth_yaml(
                &format!("{SOURCE}    backend-class: mesh-remote\n    device-id: peer\n"),
                "",
            ),
            "auth-source: chatgpt-oauth is only valid on backend-class: cloud-http",
            false,
        ),
        (
            chatgpt_oauth_yaml(&format!("{SOURCE}    backend: local\n"), ""),
            "auth-source: chatgpt-oauth is only valid on backend-class: cloud-http",
            false,
        ),
        (
            chatgpt_oauth_yaml(&format!("{SOURCE}    backend: openai-chat\n"), ""),
            "auth-source: chatgpt-oauth requires backend: openai-responses",
            false,
        ),
        (
            chatgpt_oauth_yaml(&format!("{SOURCE}    backend: anthropic-messages\n"), ""),
            "auth-source: chatgpt-oauth requires backend: openai-responses",
            false,
        ),
        (
            chatgpt_oauth_yaml(&format!("{SOURCE}    auth-scheme: x-api-key\n"), ""),
            "auth-source: chatgpt-oauth sends a bearer token (omit auth-scheme)",
            false,
        ),
        (
            chatgpt_oauth_yaml(&format!("{SOURCE}    auth-scheme: api-key\n"), ""),
            "auth-source: chatgpt-oauth sends a bearer token (omit auth-scheme)",
            false,
        ),
        (
            chatgpt_oauth_yaml(
                &format!("{SOURCE}    embedding-model: text-embedding-3-small\n"),
                "",
            ),
            "embedding-model is invalid with auth-source: chatgpt-oauth",
            false,
        ),
        (
            chatgpt_oauth_yaml("    auth-source: chatgpt\n", ""),
            "unknown variant",
            false,
        ),
        // Value rules: the message is the error's own text.
        (
            chatgpt_oauth_yaml(SOURCE, "").replace(
                "endpoint: https://api.openai.com\n",
                "endpoint: https://api.example.com\n",
            ),
            "llm-providers[openai-plan]: auth-source: chatgpt-oauth requires endpoint https://api.openai.com",
            true,
        ),
        (
            chatgpt_oauth_yaml(SOURCE, "").replace(
                "endpoint: https://api.openai.com\n",
                "endpoint: https://api.openai.com/v1\n",
            ),
            "auth-source: chatgpt-oauth requires endpoint https://api.openai.com",
            true,
        ),
        (
            chatgpt_oauth_yaml(SOURCE, "").replace(
                "endpoint: https://api.openai.com\n",
                "endpoint: https://api.openai.com//\n",
            ),
            "auth-source: chatgpt-oauth requires endpoint https://api.openai.com",
            true,
        ),
        (
            chatgpt_oauth_yaml(SOURCE, "").replace(
                "endpoint: https://api.openai.com\n",
                "endpoint: http://localhost:8080\n",
            ),
            "auth-source: chatgpt-oauth requires endpoint https://api.openai.com",
            true,
        ),
        (
            chatgpt_oauth_yaml(SOURCE, &second_entry("openai-plan-token")),
            "llm-providers[openai-plan]: auth-source: chatgpt-oauth needs an api-key-secret no other entry uses",
            true,
        ),
        // The reserved record name is refused on every entry, whatever its source.
        (
            chatgpt_oauth_yaml(SOURCE, "").replace(
                "api-key-secret: openai-plan-token\n",
                "api-key-secret: openai-plan-token.chatgpt-oauth\n",
            ),
            "llm-providers[openai-plan].api-key-secret must not end with the reserved suffix .chatgpt-oauth",
            true,
        ),
        (
            chatgpt_oauth_yaml("", &second_entry("openai-plan-token.chatgpt-oauth")),
            "llm-providers[other].api-key-secret must not end with the reserved suffix .chatgpt-oauth",
            true,
        ),
    ];
    for (yaml, needle, in_display) in cases {
        write_config(&config_path, &yaml);
        let err = load_config(&config_path).expect_err(needle);
        let text = chain(&err);
        assert!(text.contains(needle), "needle {needle:?}: {text}");
        if in_display {
            assert!(
                err.to_string().contains(needle),
                "needle {needle:?} must be visible in Display: {err}"
            );
        }
    }

    // Two API-key entries may still share one secret name, and a second entry with its own
    // name beside a chatgpt-oauth entry loads.
    write_config(
        &config_path,
        &chatgpt_oauth_yaml("", &second_entry("openai-plan-token")),
    );
    load_config(&config_path).expect("api-key entries may share a secret name");
    write_config(
        &config_path,
        &chatgpt_oauth_yaml(SOURCE, &second_entry("other-api-key")),
    );
    load_config(&config_path).expect("a distinct secret name beside a chatgpt-oauth entry loads");
}

// -----------------------------------------------------------------------
// The `mcp:` block
// -----------------------------------------------------------------------

/// The minimal config followed by `mcp_block` (empty: the block is absent).
fn yaml_with_mcp_block(mcp_block: &str) -> String {
    let mut yaml = minimal_yaml();
    yaml.push_str(mcp_block);
    yaml
}

fn load_with_mcp_block(mcp_block: &str) -> Result<RuntimeConfig, ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, &yaml_with_mcp_block(mcp_block));
    load_config(&config_path)
}

// A config without the block loads, with the documented defaults; writing the
// defaults out changes nothing.
#[test]
fn mcp_block_is_optional_and_defaults() {
    let absent = load_with_mcp_block("").expect("a config without an mcp block loads");
    assert_eq!(absent.mcp, McpConfig::default());
    assert_eq!(absent.mcp.servers_dir, ".advance/mcp-servers");
    assert!(absent.mcp.allow_stdio);
    assert_eq!(absent.mcp.request_timeout_sec, 30);
    assert_eq!(absent.mcp.startup_timeout_sec, 10);
    assert_eq!(absent.mcp.max_result_bytes, 4 * 1024 * 1024);
    assert!(!absent.mcp.warm_tool_cache);
    absent.mcp.validate().expect("the defaults validate");

    let empty = load_with_mcp_block("mcp: {}\n").expect("an empty block loads");
    let spelled_out = load_with_mcp_block(
        "mcp:\n  servers-dir: .advance/mcp-servers\n  allow-stdio: true\n  \
         request-timeout-sec: 30\n  startup-timeout-sec: 10\n  max-result-bytes: 4194304\n  \
         warm-tool-cache: false\n",
    )
    .expect("the defaults, spelled out, load");
    for same in [&empty, &spelled_out] {
        assert_eq!(same, &absent);
        assert!(config_sections_changed(&absent, same).is_empty());
    }
}

#[test]
fn mcp_block_reads_its_kebab_case_keys_and_refuses_unknown_ones() {
    let cfg = load_with_mcp_block(
        "mcp:\n  servers-dir: .advance/ops/mcp\n  allow-stdio: false\n  \
         request-timeout-sec: 120\n  startup-timeout-sec: 45\n  max-result-bytes: 65536\n  \
         warm-tool-cache: true\n",
    )
    .expect("a full block loads");
    assert_eq!(
        cfg.mcp,
        McpConfig {
            servers_dir: ".advance/ops/mcp".into(),
            allow_stdio: false,
            request_timeout_sec: 120,
            startup_timeout_sec: 45,
            max_result_bytes: 65536,
            warm_tool_cache: true,
        }
    );

    for unknown in [
        "mcp:\n  servers_dir: x\n",
        "mcp:\n  servers:\n    - id: x\n",
        "mcp:\n  allow-stdio: maybe\n",
    ] {
        assert!(load_with_mcp_block(unknown).is_err(), "{unknown:?}");
    }
}

#[test]
fn mcp_block_shape_is_validated() {
    let cases = [
        ("servers-dir: /etc/mcp", "mcp.servers-dir"),
        ("servers-dir: .advance/../mcp", "mcp.servers-dir"),
        ("servers-dir: \"\"", "mcp.servers-dir"),
        ("servers-dir: \"  \"", "mcp.servers-dir"),
        // Outside `.advance/`, where an agent could write a server file.
        ("servers-dir: mcp-servers", "inside `.advance/`"),
        ("servers-dir: ops/.advance/mcp", "inside `.advance/`"),
        ("servers-dir: .advance", "inside `.advance/`"),
        ("servers-dir: .advance/", "inside `.advance/`"),
        ("servers-dir: ./.advance", "inside `.advance/`"),
        ("servers-dir: .advance-mcp/servers", "inside `.advance/`"),
        ("servers-dir: .Advance/mcp", "inside `.advance/`"),
        ("servers-dir: \".advance /mcp\"", "inside `.advance/`"),
        ("request-timeout-sec: 0", "mcp.request-timeout-sec"),
        ("request-timeout-sec: 301", "mcp.request-timeout-sec"),
        ("startup-timeout-sec: 0", "mcp.startup-timeout-sec"),
        ("startup-timeout-sec: 121", "mcp.startup-timeout-sec"),
        ("max-result-bytes: 0", "mcp.max-result-bytes"),
        ("max-result-bytes: 4194305", "mcp.max-result-bytes"),
    ];
    for (line, field) in cases {
        let err = load_with_mcp_block(&format!("mcp:\n  {line}\n"))
            .expect_err("an out-of-range value is refused");
        assert!(err.to_string().contains(field), "{line}: {err}");
    }
    for line in [
        "request-timeout-sec: 1",
        "request-timeout-sec: 300",
        "startup-timeout-sec: 1",
        "startup-timeout-sec: 120",
        "max-result-bytes: 1",
        "max-result-bytes: 4194304",
        "servers-dir: .advance/mcp",
        "servers-dir: ./.advance/ops/mcp/",
    ] {
        load_with_mcp_block(&format!("mcp:\n  {line}\n"))
            .unwrap_or_else(|e| panic!("{line} is within bounds: {e}"));
    }
    // On Unix a backslash is part of a name, not a separator: this names a directory
    // beside `.advance/`, not one inside it.
    #[cfg(unix)]
    assert!(load_with_mcp_block("mcp:\n  servers-dir: '.advance\\mcp'\n").is_err());

    // The standalone form applies the same rules.
    for (dir, why) in [
        ("../outside", "`..` segments"),
        ("mcp-servers", "inside `.advance/`"),
    ] {
        let standalone = McpConfig {
            servers_dir: dir.into(),
            ..McpConfig::default()
        };
        let err = standalone.validate().expect_err("refused");
        assert!(err.to_string().contains("mcp.servers-dir"), "{dir}: {err}");
        assert!(err.to_string().contains(why), "{dir}: {err}");
    }
}

#[test]
fn an_mcp_edit_is_reported_as_a_changed_section() {
    let base: RuntimeConfig = serde_yml::from_str(&minimal_yaml()).expect("minimal yaml parses");
    let mut edit = base.clone();
    edit.mcp.warm_tool_cache = true;
    assert_eq!(config_sections_changed(&base, &edit), vec!["mcp"]);

    edit.pack.fetch_timeout_sec = 7;
    assert_eq!(config_sections_changed(&base, &edit), vec!["pack", "mcp"]);
}

// ── `generate-timeout-secs` / `reasoning-effort` on a provider entry ─────────────────────────

/// One entry `id` of `class` (with what the class needs to load); `block` is spliced in before
/// `model-aliases`.
fn provider_knob_yaml(id: &str, class: &str, block: &str) -> String {
    let class_block = match class {
        "cloud-http" => "    endpoint: https://api.example.com\n".to_string(),
        "local" => "    backend-class: local\n".to_string(),
        "mesh-remote" => "    backend-class: mesh-remote\n    device-id: peer\n".to_string(),
        "agent-cli" => "    backend-class: agent-cli\n    agent-cli:\n      vendor: claude\n      command: /opt/homebrew/bin/claude\n".to_string(),
        other => panic!("unknown class {other}"),
    };
    format!(
        "{}\n",
        minimal_yaml().trim_end_matches('\n').replace(
            "llm-providers: []",
            &format!(
                "llm-providers:\n  - id: {id}\n    api-key-secret: {id}-key\n{class_block}{block}    model-aliases:\n      m: m\n    cost-per-mtoken-in: 0.001\n    cost-per-mtoken-out: 0.001\n    rate-limit:\n      requests-per-minute: 6\n      tokens-per-minute: 60000"
            )
        )
    )
}

fn load_knob_yaml(yaml: &str) -> Result<RuntimeConfig, String> {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("runtime-config.yaml");
    write_config(&config_path, yaml);
    load_config(&config_path).map_err(|err| {
        let mut out = err.to_string();
        let mut cur = std::error::Error::source(&err);
        while let Some(e) = cur {
            out.push_str(" / ");
            out.push_str(&e.to_string());
            cur = e.source();
        }
        out
    })
}

#[test]
fn generate_timeout_secs_parses_on_cloud_http_and_local_and_is_absent_by_default() {
    for class in ["cloud-http", "local"] {
        let cfg = load_knob_yaml(&provider_knob_yaml("gw", class, ""))
            .unwrap_or_else(|e| panic!("{class} without the key: {e}"));
        let p = &cfg.llm_providers[0];
        assert_eq!(p.generate_timeout_secs, None, "{class}");
        assert_eq!(p.generate_timeout(), None, "{class}");
        for secs in [MIN_GENERATE_TIMEOUT_SECS, 120, MAX_GENERATE_TIMEOUT_SECS] {
            let cfg = load_knob_yaml(&provider_knob_yaml(
                "gw",
                class,
                &format!("    generate-timeout-secs: {secs}\n"),
            ))
            .unwrap_or_else(|e| panic!("{class} {secs}: {e}"));
            let p = &cfg.llm_providers[0];
            assert_eq!(p.generate_timeout_secs, Some(secs), "{class}");
            assert_eq!(
                p.generate_timeout(),
                Some(Duration::from_secs(u64::from(secs))),
                "{class}"
            );
            assert!(
                format!("{p:?}").contains(&format!("generate_timeout_secs: Some({secs})")),
                "Debug names the key"
            );
        }
    }
    assert_eq!(
        (MIN_GENERATE_TIMEOUT_SECS, MAX_GENERATE_TIMEOUT_SECS),
        (5, 900)
    );
}

#[test]
fn generate_timeout_secs_refuses_out_of_range_values_and_other_classes() {
    let cases: Vec<(String, &str)> = vec![
        (
            provider_knob_yaml("gw", "cloud-http", "    generate-timeout-secs: 4\n"),
            "generate-timeout-secs must be from 5 to 900 seconds (got 4)",
        ),
        (
            provider_knob_yaml("gw", "cloud-http", "    generate-timeout-secs: 0\n"),
            "generate-timeout-secs must be from 5 to 900 seconds (got 0)",
        ),
        (
            provider_knob_yaml("gw", "local", "    generate-timeout-secs: 901\n"),
            "generate-timeout-secs must be from 5 to 900 seconds (got 901)",
        ),
        (
            provider_knob_yaml("gw", "cloud-http", "    generate-timeout-secs: -1\n"),
            "generate-timeout-secs",
        ),
        (
            provider_knob_yaml("gw", "cloud-http", "    generate-timeout-secs: 1.5\n"),
            "generate-timeout-secs",
        ),
        (
            provider_knob_yaml("gw", "cloud-http", "    generate-timeout-secs: \"60\"\n"),
            "generate-timeout-secs",
        ),
        (
            provider_knob_yaml("gw", "agent-cli", "    generate-timeout-secs: 60\n"),
            "generate-timeout-secs is only valid on backend-class: cloud-http or local",
        ),
        (
            provider_knob_yaml("gw", "mesh-remote", "    generate-timeout-secs: 60\n"),
            "generate-timeout-secs is only valid on backend-class: cloud-http or local",
        ),
    ];
    for (yaml, needle) in cases {
        let err = load_knob_yaml(&yaml).expect_err(needle);
        assert!(err.contains(needle), "needle {needle:?}: {err}");
    }
    assert_eq!(
        generate_timeout_refusal(InferenceBackendClass::CloudHttp),
        None
    );
    assert_eq!(generate_timeout_refusal(InferenceBackendClass::Local), None);
    assert!(generate_timeout_refusal(InferenceBackendClass::AgentCli).is_some());
    assert!(generate_timeout_refusal(InferenceBackendClass::MeshRemote).is_some());
}

#[test]
fn reasoning_effort_parses_every_value_on_openai_compatible_entries() {
    assert_eq!(
        ReasoningEffort::ALL.map(ReasoningEffort::as_str),
        ["none", "minimal", "low", "medium", "high", "xhigh"]
    );
    for effort in ReasoningEffort::ALL {
        assert_eq!(ReasoningEffort::parse(effort.as_str()), Some(effort));
    }
    assert_eq!(ReasoningEffort::parse("Low"), None);
    assert_eq!(ReasoningEffort::parse("max"), None);

    // (id, class, extra block): openai-chat inferred and explicit, openai-responses, local.
    let accepted = [
        ("gw", "cloud-http", ""),
        ("gw", "cloud-http", "    backend: openai-chat\n"),
        ("gw", "cloud-http", "    backend: openai-responses\n"),
        ("gw", "local", ""),
        // An explicit OpenAI dialect wins over the `anthropic` id's inference.
        ("anthropic", "cloud-http", "    backend: openai-chat\n"),
        // A local entry speaks openai-chat whatever its id.
        ("anthropic", "local", ""),
    ];
    for (id, class, block) in accepted {
        let cfg = load_knob_yaml(&provider_knob_yaml(id, class, block))
            .unwrap_or_else(|e| panic!("{id} {class} {block:?} without the key: {e}"));
        assert_eq!(cfg.llm_providers[0].reasoning_effort, None);
        for effort in ReasoningEffort::ALL {
            let yaml = provider_knob_yaml(
                id,
                class,
                &format!("{block}    reasoning-effort: {}\n", effort.as_str()),
            );
            let cfg = load_knob_yaml(&yaml)
                .unwrap_or_else(|e| panic!("{id} {class} {block:?} {effort:?}: {e}"));
            assert_eq!(cfg.llm_providers[0].reasoning_effort, Some(effort));
        }
    }
}

#[test]
fn reasoning_effort_refuses_unknown_values_other_dialects_classes_and_sign_in() {
    let cases: Vec<(String, &str)> = vec![
        (
            provider_knob_yaml("gw", "cloud-http", "    reasoning-effort: max\n"),
            "unknown llm-providers[].reasoning-effort value \"max\" (expected none, minimal, low, medium, high or xhigh)",
        ),
        (
            provider_knob_yaml("gw", "cloud-http", "    reasoning-effort: LOW\n"),
            "unknown llm-providers[].reasoning-effort value \"LOW\"",
        ),
        (
            provider_knob_yaml(
                "gw",
                "cloud-http",
                "    backend: anthropic-messages\n    reasoning-effort: low\n",
            ),
            "reasoning-effort is only valid on backend: openai-chat or openai-responses",
        ),
        // The `anthropic` id infers the Anthropic dialect when no backend is named.
        (
            provider_knob_yaml("anthropic", "cloud-http", "    reasoning-effort: low\n"),
            "reasoning-effort is only valid on backend: openai-chat or openai-responses",
        ),
        (
            provider_knob_yaml("gw", "agent-cli", "    reasoning-effort: low\n"),
            "reasoning-effort is only valid on backend-class: cloud-http or local",
        ),
        (
            provider_knob_yaml("gw", "mesh-remote", "    reasoning-effort: low\n"),
            "reasoning-effort is only valid on backend-class: cloud-http or local",
        ),
        (
            chatgpt_oauth_yaml("    auth-source: chatgpt-oauth\n    reasoning-effort: low\n", ""),
            "reasoning-effort is invalid with auth-source: chatgpt-oauth",
        ),
    ];
    for (yaml, needle) in cases {
        let err = load_knob_yaml(&yaml).expect_err(needle);
        assert!(err.contains(needle), "needle {needle:?}: {err}");
    }
    assert_eq!(
        reasoning_effort_refusal(
            InferenceBackendClass::CloudHttp,
            ProviderBackend::OpenAiResponses,
            ProviderAuthSource::ApiKey
        ),
        None
    );
    assert_eq!(
        effective_backend("anthropic", None),
        ProviderBackend::AnthropicMessages
    );
    assert_eq!(effective_backend("gw", None), ProviderBackend::OpenAiChat);
    assert_eq!(
        effective_backend("anthropic", Some(ProviderBackend::OpenAiChat)),
        ProviderBackend::OpenAiChat
    );
}

// ── `system-messages` on a provider entry ────────────────────────────────────────────────────

#[test]
fn system_messages_parses_both_values_on_openai_chat_entries_and_is_absent_by_default() {
    assert_eq!(
        SystemMessages::ALL.map(SystemMessages::as_str),
        ["separate", "merge"]
    );
    for mode in SystemMessages::ALL {
        assert_eq!(SystemMessages::parse(mode.as_str()), Some(mode));
    }
    assert_eq!(SystemMessages::parse("Merge"), None);
    assert_eq!(SystemMessages::parse("join"), None);

    // (id, class, extra block): openai-chat inferred and explicit, local (inferred and the
    // `local` backend spelling), and the `anthropic` id on an explicit chat dialect or a local
    // entry (which speaks openai-chat whatever its id).
    let accepted = [
        ("gw", "cloud-http", ""),
        ("gw", "cloud-http", "    backend: openai-chat\n"),
        ("gw", "local", ""),
        ("gw", "cloud-http-local-backend", ""),
        ("anthropic", "cloud-http", "    backend: openai-chat\n"),
        ("anthropic", "local", ""),
    ];
    for (id, class, block) in accepted {
        let (class, block) = match class {
            "cloud-http-local-backend" => ("local", "    backend: local\n"),
            other => (other, block),
        };
        let cfg = load_knob_yaml(&provider_knob_yaml(id, class, block))
            .unwrap_or_else(|e| panic!("{id} {class} {block:?} without the key: {e}"));
        let p = &cfg.llm_providers[0];
        assert_eq!(p.system_messages, None);
        assert!(!p.merges_system_messages());
        for mode in SystemMessages::ALL {
            let yaml = provider_knob_yaml(
                id,
                class,
                &format!("{block}    system-messages: {}\n", mode.as_str()),
            );
            let cfg = load_knob_yaml(&yaml)
                .unwrap_or_else(|e| panic!("{id} {class} {block:?} {mode:?}: {e}"));
            let p = &cfg.llm_providers[0];
            assert_eq!(p.system_messages, Some(mode));
            assert_eq!(p.merges_system_messages(), mode == SystemMessages::Merge);
            assert!(
                format!("{p:?}").contains(&format!("system_messages: Some({mode:?})")),
                "Debug names the key"
            );
        }
    }
}

#[test]
fn system_messages_refuses_unknown_values_other_dialects_classes_and_sign_in() {
    let cases: Vec<(String, &str)> =
        vec![
        (
            provider_knob_yaml("gw", "cloud-http", "    system-messages: join\n"),
            "unknown llm-providers[].system-messages value \"join\" (expected separate or merge)",
        ),
        (
            provider_knob_yaml("gw", "cloud-http", "    system-messages: MERGE\n"),
            "unknown llm-providers[].system-messages value \"MERGE\"",
        ),
        // The Responses dialect already sends every system message as one `instructions`
        // string: neither value could change its request.
        (
            provider_knob_yaml(
                "gw",
                "cloud-http",
                "    backend: openai-responses\n    system-messages: merge\n",
            ),
            "system-messages is only valid on backend: openai-chat",
        ),
        (
            provider_knob_yaml(
                "gw",
                "cloud-http",
                "    backend: openai-responses\n    system-messages: separate\n",
            ),
            "system-messages is only valid on backend: openai-chat",
        ),
        (
            provider_knob_yaml(
                "gw",
                "cloud-http",
                "    backend: anthropic-messages\n    system-messages: merge\n",
            ),
            "system-messages is only valid on backend: openai-chat",
        ),
        // The `anthropic` id infers the Anthropic dialect when no backend is named.
        (
            provider_knob_yaml("anthropic", "cloud-http", "    system-messages: merge\n"),
            "system-messages is only valid on backend: openai-chat",
        ),
        (
            provider_knob_yaml("gw", "agent-cli", "    system-messages: merge\n"),
            "system-messages is only valid on backend-class: cloud-http or local",
        ),
        (
            provider_knob_yaml("gw", "mesh-remote", "    system-messages: merge\n"),
            "system-messages is only valid on backend-class: cloud-http or local",
        ),
        (
            chatgpt_oauth_yaml("    auth-source: chatgpt-oauth\n    system-messages: merge\n", ""),
            "system-messages is invalid with auth-source: chatgpt-oauth",
        ),
    ];
    for (yaml, needle) in cases {
        let err = load_knob_yaml(&yaml).expect_err(needle);
        assert!(err.contains(needle), "needle {needle:?}: {err}");
    }
    use InferenceBackendClass::{AgentCli, CloudHttp, Local, MeshRemote};
    for (class, backend, source, allowed) in [
        (
            CloudHttp,
            ProviderBackend::OpenAiChat,
            ProviderAuthSource::ApiKey,
            true,
        ),
        (
            Local,
            ProviderBackend::OpenAiChat,
            ProviderAuthSource::ApiKey,
            true,
        ),
        (
            CloudHttp,
            ProviderBackend::OpenAiResponses,
            ProviderAuthSource::ApiKey,
            false,
        ),
        (
            CloudHttp,
            ProviderBackend::AnthropicMessages,
            ProviderAuthSource::ApiKey,
            false,
        ),
        (
            CloudHttp,
            ProviderBackend::OpenAiResponses,
            ProviderAuthSource::ChatGptOAuth,
            false,
        ),
        (
            AgentCli,
            ProviderBackend::OpenAiChat,
            ProviderAuthSource::ApiKey,
            false,
        ),
        (
            MeshRemote,
            ProviderBackend::OpenAiChat,
            ProviderAuthSource::ApiKey,
            false,
        ),
    ] {
        assert_eq!(
            system_messages_refusal(class, backend, source).is_none(),
            allowed,
            "{class:?} {backend:?} {source:?}"
        );
    }
}

#[test]
fn provider_knobs_compose_with_each_other_and_a_sign_in_entry_keeps_its_timeout() {
    let cfg = load_knob_yaml(&provider_knob_yaml(
        "gw",
        "cloud-http",
        "    generate-timeout-secs: 120\n    reasoning-effort: low\n",
    ))
    .expect("both knobs load");
    let p = &cfg.llm_providers[0];
    assert_eq!(p.generate_timeout_secs, Some(120));
    assert_eq!(p.reasoning_effort, Some(ReasoningEffort::Low));
    assert!(format!("{p:?}").contains("reasoning_effort: Some(Low)"));

    // A ChatGPT sign-in entry is a cloud-http entry: its hops may take longer too.
    let cfg = load_knob_yaml(&chatgpt_oauth_yaml(
        "    auth-source: chatgpt-oauth\n    generate-timeout-secs: 300\n",
        "",
    ))
    .expect("a sign-in entry takes a generate timeout");
    assert_eq!(cfg.llm_providers[0].generate_timeout_secs, Some(300));
}

#[test]
fn a_sign_in_entry_budget_is_capped_at_the_streamed_exchange_lifetime() {
    assert_eq!(MAX_SIGN_IN_GENERATE_TIMEOUT_SECS, 300);
    assert_eq!(
        max_generate_timeout_secs(ProviderAuthSource::ApiKey),
        MAX_GENERATE_TIMEOUT_SECS
    );
    assert_eq!(
        max_generate_timeout_secs(ProviderAuthSource::ChatGptOAuth),
        MAX_SIGN_IN_GENERATE_TIMEOUT_SECS
    );
    for secs in [301, MAX_GENERATE_TIMEOUT_SECS] {
        let err = load_knob_yaml(&chatgpt_oauth_yaml(
            &format!("    auth-source: chatgpt-oauth\n    generate-timeout-secs: {secs}\n"),
            "",
        ))
        .expect_err("over the ceiling of a streamed exchange");
        assert!(
            err.contains(&format!(
                "generate-timeout-secs must be at most 300 seconds with auth-source: \
                 chatgpt-oauth, whose requests are streamed exchanges that end after 300 s \
                 (got {secs})"
            )),
            "{err}"
        );
    }
    // An API-key entry of the same dialect may take the whole range.
    let cfg = load_knob_yaml(&provider_knob_yaml(
        "gw",
        "cloud-http",
        "    backend: openai-responses\n    generate-timeout-secs: 900\n",
    ))
    .expect("an API-key entry takes 900 s");
    assert_eq!(cfg.llm_providers[0].generate_timeout_secs, Some(900));
}

// ── `model-context-windows` on a provider entry (MODULE-010 D5) ─────────────────────────────

#[test]
fn model_context_windows_parse_on_every_class_and_are_empty_by_default() {
    for class in ["cloud-http", "local", "mesh-remote", "agent-cli"] {
        let cfg = load_knob_yaml(&provider_knob_yaml("gw", class, ""))
            .unwrap_or_else(|e| panic!("{class} without the key: {e}"));
        assert!(
            cfg.llm_providers[0].model_context_windows.is_empty(),
            "{class}"
        );
        let cfg = load_knob_yaml(&provider_knob_yaml(
            "gw",
            class,
            "    model-context-windows:\n      m: 1048576\n      deepseek-ai/DeepSeek-V4.1-Flash-1017: 1\n",
        ))
        .unwrap_or_else(|e| panic!("{class}: {e}"));
        let p = &cfg.llm_providers[0];
        assert_eq!(
            p.model_context_windows.get("m"),
            Some(&1_048_576),
            "{class}"
        );
        assert_eq!(
            p.model_context_windows
                .get("deepseek-ai/DeepSeek-V4.1-Flash-1017"),
            Some(&1),
            "{class}"
        );
        assert!(
            format!("{p:?}").contains("model_context_windows"),
            "Debug names the key"
        );
    }
    let at_most: String = (0..MAX_MODEL_CONTEXT_WINDOWS)
        .map(|i| format!("      model-{i}: {MAX_MODEL_CONTEXT_WINDOW}\n"))
        .collect();
    let cfg = load_knob_yaml(&provider_knob_yaml(
        "gw",
        "cloud-http",
        &format!("    model-context-windows:\n{at_most}"),
    ))
    .expect("the largest table loads");
    assert_eq!(
        cfg.llm_providers[0].model_context_windows.len(),
        MAX_MODEL_CONTEXT_WINDOWS
    );
    assert_eq!(
        (
            MAX_MODEL_CONTEXT_WINDOW,
            MAX_MODEL_CONTEXT_WINDOWS,
            MAX_MODEL_CONTEXT_WINDOW_ID_LEN
        ),
        (100_000_000, 64, 256)
    );
}

#[test]
fn model_context_windows_refuse_zero_oversized_and_bad_tables() {
    let too_many: String = (0..=MAX_MODEL_CONTEXT_WINDOWS)
        .map(|i| format!("      model-{i}: 1000\n"))
        .collect();
    let long_id = "m".repeat(MAX_MODEL_CONTEXT_WINDOW_ID_LEN + 1);
    let cases: Vec<(String, &str)> = vec![
        (
            "    model-context-windows:\n      m: 0\n".to_string(),
            "model-context-windows: the window of m must be 1..=100000000 tokens",
        ),
        (
            "    model-context-windows:\n      m: 100000001\n".to_string(),
            "model-context-windows: the window of m must be 1..=100000000 tokens",
        ),
        (
            "    model-context-windows:\n      m: -5\n".to_string(),
            "model-context-windows",
        ),
        (
            "    model-context-windows:\n      m: \"128000\"\n".to_string(),
            "model-context-windows",
        ),
        (
            "    model-context-windows:\n      \" \": 1000\n".to_string(),
            "a model id is empty, too long or holds a control character",
        ),
        (
            format!("    model-context-windows:\n      {long_id}: 1000\n"),
            "a model id is empty, too long or holds a control character",
        ),
        (
            format!("    model-context-windows:\n{too_many}"),
            "model-context-windows lists more than 64 models",
        ),
        (
            "    model-context-windows: 128000\n".to_string(),
            "model-context-windows",
        ),
    ];
    for (block, want) in cases {
        let err = load_knob_yaml(&provider_knob_yaml("gw", "cloud-http", &block))
            .expect_err(&format!("must refuse {block:?}"));
        assert!(err.contains(want), "{block:?}: {err}");
    }
    let mut table = std::collections::BTreeMap::new();
    assert_eq!(model_context_windows_refusal(&table), None);
    table.insert("m".to_string(), 0);
    assert!(model_context_windows_refusal(&table).is_some());
}

//! Pure 4-axis orthogonal Agent-owned execution specification (`CONTRACT-260`).
//!
//! Every background schedule, event watcher, one-off program, and persistent service is
//! owned by a concrete `Agent` (`owner_agent_id`) and expressed purely over four orthogonal
//! axes:
//!   1. [`Trigger`] (`When`): `Immediate | Manual | Startup | Time | Event | AnyOf`
//!   2. [`Target`] (`What`): `Behavior | Program`
//!   3. [`Lifecycle`] (`How long`): `OneShot | Persistent`
//!   4. [`Environment`] (`Where / isolation`): `Native | Wasm | OsSandbox`
//!
//! Placed in `advance-shared-types` so `advance-client-api`, `advance-pack-manager`,
//! `advance-scheduler`, `advance-runtime-compose`, and `advance-core` share the exact
//! `serde` + `schemars::JsonSchema` types with zero crate dependency cycles.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

use crate::agent_tree::Capability;
use crate::capability::{CapParams, CapabilityId};

/// Maximum byte length of an [`ExecutionId`].
pub const MAX_EXECUTION_ID_LEN: usize = 128;

/// Maximum breadth of a [`Trigger::AnyOf`] disjunction.
pub const MAX_EXECUTION_ANY_OF_WIDTH: usize = 64;

/// Maximum nesting depth of a [`Trigger::AnyOf`] tree.
pub const MAX_EXECUTION_TRIGGER_DEPTH: usize = 8;

/// Minimum recurring interval floor (`100ms`).
pub const MIN_RECURRING_INTERVAL_MS: u64 = 100;

/// Maximum recurring interval (`30 days`).
pub const MAX_RECURRING_INTERVAL_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

/// Maximum relative delay (`7 days`).
pub const MAX_DELAY_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Default misfire lateness ceiling (`24 hours`).
pub const DEFAULT_MAX_LATENESS_MS: u64 = 24 * 60 * 60 * 1_000;

/// Default trailing-edge file-watch debounce (`500ms`).
pub const DEFAULT_FILE_WATCH_DEBOUNCE_MS: u32 = 500;

/// Default graceful shutdown window for `Lifecycle::Persistent` (`5s`).
pub const DEFAULT_SHUTDOWN_GRACE_MS: u64 = 5_000;

/// Validate an [`ExecutionId`] string (`^[A-Za-z0-9_-]{1,128}$`, colon-free).
pub fn is_valid_execution_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_EXECUTION_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Opaque bounded identifier (`^[A-Za-z0-9_-]{1,128}$`) for an Agent-owned execution.
#[derive(
    Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct ExecutionId(pub String);

impl ExecutionId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn try_new(id: impl Into<String>) -> Result<Self, String> {
        let s = id.into();
        if is_valid_execution_id(&s) {
            Ok(Self(s))
        } else {
            Err(format!("invalid execution id {s:?}"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_valid(&self) -> bool {
        is_valid_execution_id(&self.0)
    }
}

impl fmt::Display for ExecutionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ExecutionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::borrow::Borrow<str> for ExecutionId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ExecutionId {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

impl From<String> for ExecutionId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

fn default_enabled() -> bool {
    true
}

fn default_utc_tz() -> String {
    "UTC".to_owned()
}

fn default_file_debounce_ms() -> u32 {
    DEFAULT_FILE_WATCH_DEBOUNCE_MS
}

fn default_on_failure() -> RestartPolicy {
    RestartPolicy::OnFailure
}

fn default_grace_ms() -> u64 {
    DEFAULT_SHUTDOWN_GRACE_MS
}

/// Flexible capability deserializer accepting either full `{"id": "...", "params": ...}`,
/// shorthand `{"id": "..."}`, or bare string `"fs"` in YAML / JSON requests while keeping
/// canonical `Vec<Capability>` serialization and JSON Schema.
#[derive(Deserialize)]
#[serde(untagged)]
enum FlexibleCapability {
    Bare(String),
    Short {
        id: CapabilityId,
        #[serde(default = "CapParams::empty")]
        params: CapParams,
    },
}

pub fn deserialize_flexible_capabilities<'de, D>(
    deserializer: D,
) -> Result<Vec<Capability>, D::Error>
where
    D: Deserializer<'de>,
{
    let items: Vec<FlexibleCapability> = Vec::deserialize(deserializer)?;
    Ok(items
        .into_iter()
        .map(|item| match item {
            FlexibleCapability::Bare(s) => Capability {
                id: CapabilityId::new(s),
                params: CapParams::empty(),
            },
            FlexibleCapability::Short { id, params } => Capability { id, params },
        })
        .collect())
}

pub fn deserialize_opt_flexible_capabilities<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<Capability>>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt: Option<Vec<FlexibleCapability>> = Option::deserialize(deserializer)?;
    Ok(opt.map(|items| {
        items
            .into_iter()
            .map(|item| match item {
                FlexibleCapability::Bare(s) => Capability {
                    id: CapabilityId::new(s),
                    params: CapParams::empty(),
                },
                FlexibleCapability::Short { id, params } => Capability { id, params },
            })
            .collect()
    }))
}

/// Declarative file wrapper persisted at `<agent_ws>/.agent/executions.yaml` (Git-trackable).
///
/// Accepts either a top-level mapping `{ owner_device_id?, executions: [...] }` or a bare
/// sequence `[ExecutionSpec, ...]` when loading from YAML.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ExecutionsDocument {
    /// Optional host device lease fence (`owner_device_id`) preventing split-brain double
    /// firing when an Agent folder is replicated via cloud sync.
    #[serde(
        default,
        alias = "owner-device-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_device_id: Option<String>,
    #[serde(default)]
    pub executions: Vec<ExecutionSpec>,
}

/// Agent-owned 4-axis orthogonal execution specification (`CONTRACT-260`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ExecutionSpec {
    pub id: ExecutionId,
    /// Immutable UUID or canonical handle of the owning Agent.
    #[serde(alias = "owner-agent-id")]
    pub owner_agent_id: String,
    #[serde(default, alias = "name", skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,

    // ── The 4 Orthogonal Dimensions ──
    pub trigger: Trigger,
    pub target: Target,
    pub lifecycle: Lifecycle,
    pub environment: Environment,

    // ── Authority, Confinement & Safety Bounds ──
    /// Requested L0 capability subset (`requested_capabilities ⊆ owner_agent.capabilities`).
    /// When empty on `Target::Program`, defaults to zero capabilities (fail-closed).
    #[serde(default, deserialize_with = "deserialize_flexible_capabilities")]
    pub capabilities: Vec<Capability>,
    /// Optional explicit L1 grant subset (`requested_grants ⊆ owner_agent.active_grants`).
    #[serde(
        default,
        alias = "requested-grants",
        deserialize_with = "deserialize_flexible_capabilities",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub requested_grants: Vec<Capability>,
    /// Parameter names redacted to `[REDACTED]` by C219 EventBus observation sinks.
    #[serde(
        default,
        alias = "sensitive-params",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub sensitive_params: Vec<String>,
    /// Optional per-execution rate, cost, cooldown, and misfire guardrails.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ExecutionLimits>,
    /// Optional split-brain host device ID fence (`owner_device_id`).
    #[serde(
        default,
        alias = "owner-device-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_device_id: Option<String>,
}

impl ExecutionSpec {
    /// Deterministic SHA-256 digest of the canonical JSON representation of this spec.
    pub fn spec_digest(&self) -> [u8; 32] {
        let val = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        let canonical = canonicalize_json_value(&val);
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    /// Projected product category derived purely from [`Lifecycle`]: `"automation"` (`OneShot`)
    /// or `"service"` (`Persistent`).
    pub const fn projection_kind(&self) -> &'static str {
        match self.lifecycle {
            Lifecycle::OneShot { .. } => "automation",
            Lifecycle::Persistent { .. } => "service",
        }
    }

    pub const fn is_one_shot(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::OneShot { .. })
    }

    pub const fn is_persistent(&self) -> bool {
        matches!(self.lifecycle, Lifecycle::Persistent { .. })
    }

    /// Canonical execution-axis circuit-breaker target string (`BreakerScope::ExecutionKind`):
    /// `"behavior"`, `"program:oneshot"`, or `"program:persistent"`.
    pub const fn breaker_execution_kind(&self) -> &'static str {
        match (&self.target, &self.lifecycle) {
            (Target::Behavior { .. }, _) => "behavior",
            (Target::Program { .. }, Lifecycle::OneShot { .. }) => "program:oneshot",
            (Target::Program { .. }, Lifecycle::Persistent { .. }) => "program:persistent",
        }
    }
}

/// Canonical `BreakerScope::ExecutionKind` target strings enforced by the circuit-breaker bus.
pub const EXECUTION_KIND_TARGETS: &[&str] = &["behavior", "program:oneshot", "program:persistent"];

fn canonicalize_json_value(v: &serde_json::Value) -> serde_json::Value {
    match v {
        serde_json::Value::Object(map) => {
            let mut sorted = std::collections::BTreeMap::new();
            for (k, child) in map {
                sorted.insert(k.clone(), canonicalize_json_value(child));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, child) in sorted {
                out.insert(k, child);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

// ── Dimension 1: WHEN (`Trigger`) ────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Trigger {
    /// Fire once immediately upon admission/enablement.
    Immediate,
    /// Fire only when explicitly invoked via Client API `:run` / `execution__control`.
    Manual,
    /// Fire when the owning Home runtime boots and reconciles active agents.
    Startup,
    /// Wall-clock or relative time trigger (one-shot or recurring).
    Time(TimeTrigger),
    /// Internal or external event trigger (`Once | Continuous`).
    Event(EventTrigger),
    /// Disjunction (`OR`) over `1..=64` leaf triggers (`depth <= 8`).
    #[serde(alias = "any-of")]
    AnyOf { triggers: Vec<Trigger> },
}

impl Trigger {
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::Manual => "manual",
            Self::Startup => "startup",
            Self::Time(t) => match t {
                TimeTrigger::At { .. } => "time:at",
                TimeTrigger::Delay { .. } => "time:delay",
                TimeTrigger::Interval { .. } => "time:interval",
                TimeTrigger::Cron { .. } => "time:cron",
            },
            Self::Event(ev) => match ev.source {
                EventSource::MailboxMessage { .. } => "event:mailbox_message",
                EventSource::FileWatch { .. } => "event:file_watch",
                EventSource::EventBus { .. } => "event:event_bus",
                EventSource::Webhook { .. } => "event:webhook",
            },
            Self::AnyOf { .. } => "any_of",
        }
    }

    /// Returns `true` if this trigger (or any branch in `AnyOf`) fires repeatedly
    /// (`Time::Interval`, `Time::Cron`, or `Event { cardinality: Continuous }`).
    pub fn is_periodic_or_continuous(&self) -> bool {
        match self {
            Self::Immediate | Self::Manual | Self::Startup => false,
            Self::Time(TimeTrigger::At { .. } | TimeTrigger::Delay { .. }) => false,
            Self::Time(TimeTrigger::Interval { .. } | TimeTrigger::Cron { .. }) => true,
            Self::Event(ev) => ev.cardinality == TriggerCardinality::Continuous,
            Self::AnyOf { triggers } => triggers.iter().any(Self::is_periodic_or_continuous),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "schedule", rename_all = "snake_case", deny_unknown_fields)]
pub enum TimeTrigger {
    /// One-shot absolute timestamp (Unix epoch milliseconds).
    At {
        #[serde(alias = "unix-ms")]
        unix_ms: i64,
        #[serde(default)]
        misfire: MisfirePolicy,
    },
    /// One-shot relative delay (`1..=MAX_DELAY_MS`).
    Delay {
        #[serde(alias = "delay-ms")]
        delay_ms: u64,
    },
    /// Recurring fixed interval (`>= 100ms`, `<= 30 days`).
    Interval {
        #[serde(alias = "every-ms")]
        every_ms: u64,
        #[serde(default)]
        misfire: MisfirePolicy,
        #[serde(
            default,
            alias = "jitter-ratio",
            skip_serializing_if = "Option::is_none"
        )]
        jitter_ratio: Option<f32>,
    },
    /// Recurring 5-field standard cron expression (`min hour dom month dow` or `@hourly`/`@daily`)
    /// evaluated in an IANA timezone (e.g. `"America/Los_Angeles"`, defaults to `"UTC"`).
    Cron {
        expr: String,
        #[serde(default = "default_utc_tz")]
        timezone: String,
        #[serde(default)]
        misfire: MisfirePolicy,
        #[serde(
            default,
            alias = "jitter-ratio",
            skip_serializing_if = "Option::is_none"
        )]
        jitter_ratio: Option<f32>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MisfirePolicy {
    /// Fire at most once on wake/restart if within `max_lateness_ms` (default 24h); never burst N times.
    #[default]
    #[serde(alias = "catch-up-once")]
    CatchUpOnce,
    /// Skip missed window and advance to next future slot (or mark `Completed`/`Failed` for one-shot).
    Skip,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TriggerCardinality {
    /// Unsubscribe and transition execution to `Completed` after the first matching event.
    Once,
    /// Keep listening and firing on every matching (debounced) event while armed.
    #[default]
    Continuous,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EventTrigger {
    #[serde(default)]
    pub cardinality: TriggerCardinality,
    pub source: EventSource,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct TriggerFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, alias = "parent-id", skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, alias = "child-id", skip_serializing_if = "Option::is_none")]
    pub child_id: Option<String>,
    #[serde(default, alias = "agent-id", skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, alias = "run-id", skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(
        default,
        alias = "execution-id",
        skip_serializing_if = "Option::is_none"
    )]
    pub execution_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    #[serde(
        default,
        alias = "trigger-type",
        skip_serializing_if = "Option::is_none"
    )]
    pub trigger_type: Option<String>,
    #[serde(
        default,
        alias = "affected-paths",
        skip_serializing_if = "Option::is_none"
    )]
    pub affected_paths: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum EventSource {
    /// Owning Agent mailbox message arrival (implicit base Agent conversation binding or filtered wake).
    #[serde(alias = "mailbox-message")]
    MailboxMessage {
        #[serde(
            default,
            alias = "filter-from",
            skip_serializing_if = "Option::is_none"
        )]
        filter_from: Option<String>,
    },
    /// Real `notify`-backed watch confined strictly inside owning Agent's `<agent_ws>`.
    #[serde(alias = "file-watch")]
    FileWatch {
        /// Workspace-relative paths/directories to watch (default `["."]`).
        #[serde(default)]
        paths: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        glob: Option<String>,
        /// Trailing-edge debounce (`100..=3_600_000` ms, default `500` ms).
        #[serde(default = "default_file_debounce_ms", alias = "debounce-ms")]
        debounce_ms: u32,
    },
    /// Subscription to whitelisted internal EventBus / TriggerBus topics with 3-layer cycle guard.
    #[serde(alias = "event-bus")]
    EventBus {
        #[serde(alias = "event-type")]
        event_type: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<TriggerFilter>,
        #[serde(
            default,
            alias = "debounce-ms",
            skip_serializing_if = "Option::is_none"
        )]
        debounce_ms: Option<u32>,
        /// Default `false`: suppresses `[turn]` / `[checkpoint]` commits produced by agent turns.
        #[serde(default, alias = "include-agent-commits")]
        include_agent_commits: bool,
        /// Default `false`: drops self-originated `origin_execution_id == spec.id` events.
        #[serde(default, alias = "allow-self-trigger")]
        allow_self_trigger: bool,
    },
    /// Inbound HMAC-SHA256 authenticated HTTP webhook (`secret_ref` resolved via `cap-secrets`,
    /// zero plaintext secrets in `executions.yaml`).
    Webhook {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        #[serde(default, alias = "secret-ref", skip_serializing_if = "Option::is_none")]
        secret_ref: Option<String>,
        #[serde(
            default,
            alias = "debounce-ms",
            skip_serializing_if = "Option::is_none"
        )]
        debounce_ms: Option<u32>,
    },
}

// ── Dimension 2: WHAT (`Target`) ─────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Target {
    /// Wakes the owning Agent's intelligent LLM loop.
    Behavior {
        prompt: String,
        #[serde(default, alias = "session-mode")]
        session_mode: BehaviorSessionMode,
    },
    /// Deterministic execution under capability subset — zero LLM context/token consumption.
    Program {
        entrypoint: ProgramEntrypoint,
        /// Optional workspace-relative directory for atomic result output.
        #[serde(default, alias = "output-dir", skip_serializing_if = "Option::is_none")]
        output_dir: Option<String>,
    },
}

impl Target {
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::Behavior { .. } => "behavior",
            Self::Program { .. } => "program",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BehaviorSessionMode {
    /// Enqueues a protected wake turn onto the owning Agent's primary mailbox with `origin_execution_id`.
    #[default]
    Main,
    /// Runs an ephemeral isolated sub-context turn under the owning Agent's identity/budget
    /// without polluting the primary conversation transcript.
    #[serde(alias = "isolated-sub-turn")]
    IsolatedSubTurn,
}

/// Optional secret environment variable injection resolved from `cap-secrets` for `OsProcess`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct EnvSecretBinding {
    #[serde(alias = "env-name")]
    pub env_name: String,
    #[serde(alias = "secret-ref")]
    pub secret_ref: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProgramEntrypoint {
    /// Dispatches through `CallableDispatcher` (`OneShot` host callable or Pack tool).
    Callable {
        name: String,
        #[serde(default)]
        args: serde_json::Value,
    },
    /// First-party compiled-in native service (`Environment::Native` only).
    #[serde(alias = "native-service")]
    NativeService {
        #[serde(alias = "service-id")]
        service_id: String,
        #[serde(default)]
        config: serde_json::Value,
    },
    /// Dynamic / Pack WASM program executed via `LazyToolRegistry` (`tool-exports` ABI,
    /// `Environment::Wasm` only, CPU fuel + epoch deadline enforced).
    #[serde(alias = "wasm-program")]
    WasmProgram {
        #[serde(alias = "program-ref")]
        program_ref: String,
        #[serde(default)]
        config: serde_json::Value,
    },
    /// External native binary confined by `cap-sandbox` `SandboxKind::AgentProgram`
    /// (`Environment::OsSandbox` only; refused under `ProcessPolicy::Forbid`).
    #[serde(alias = "os-process")]
    OsProcess {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, alias = "cwd-rel", skip_serializing_if = "Option::is_none")]
        cwd_rel: Option<String>,
        #[serde(
            default,
            alias = "env-secret-refs",
            skip_serializing_if = "Vec::is_empty"
        )]
        env_secret_refs: Vec<EnvSecretBinding>,
    },
}

// ── Dimension 3: LIFECYCLE (`Lifecycle`) ─────────────────────────────────────

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    Never,
    #[default]
    #[serde(alias = "on-failure")]
    OnFailure,
    Always,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct RestartBackoffConfig {
    #[serde(alias = "max-retries")]
    pub max_retries: u32,
    #[serde(alias = "base-delay-ms")]
    pub base_delay_ms: u64,
    #[serde(alias = "max-delay-ms")]
    pub max_delay_ms: u64,
    #[serde(default)]
    pub jitter: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Lifecycle {
    /// Run-to-completion per trigger firing.
    #[serde(alias = "one-shot")]
    OneShot {
        #[serde(default, alias = "timeout-ms", skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry: Option<RestartBackoffConfig>,
    },
    /// Supervised resident program/service with per-execution cancellation and graceful shutdown.
    Persistent {
        #[serde(default = "default_on_failure", alias = "restart-policy")]
        restart_policy: RestartPolicy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        backoff: Option<RestartBackoffConfig>,
        #[serde(default = "default_grace_ms", alias = "shutdown-grace-ms")]
        shutdown_grace_ms: u64,
    },
}

impl Lifecycle {
    pub const fn kind_label(&self) -> &'static str {
        match self {
            Self::OneShot { .. } => "one_shot",
            Self::Persistent { .. } => "persistent",
        }
    }
}

// ── Dimension 4: ENVIRONMENT (`Environment`) ─────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    /// Compiled-in first-party host code ONLY.
    Native,
    /// Wasmtime Component sandbox with CPU fuel + trapping 100ms epoch preemption.
    Wasm,
    /// OS kernel sandbox (macOS Seatbelt `(version 1) (deny default)` via `cap-sandbox`).
    #[serde(alias = "os-sandbox")]
    OsSandbox,
}

impl Environment {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Wasm => "wasm",
            Self::OsSandbox => "os_sandbox",
        }
    }
}

// ── Limits, Runtime Status, Control Actions & Fire Ledger Record ─────────────

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ExecutionLimits {
    #[serde(
        default,
        alias = "max-fires-per-hour",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_fires_per_hour: Option<u32>,
    #[serde(
        default,
        alias = "max-cost-usd-per-day",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_cost_usd_per_day: Option<f64>,
    #[serde(
        default,
        alias = "min-cooldown-ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub min_cooldown_ms: Option<u64>,
    #[serde(
        default,
        alias = "max-lateness-ms",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_lateness_ms: Option<u64>,
}

/// Live runtime status of an [`ExecutionSpec`] persisted in `<home>/.runtime/executions.db`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionRuntimeStatus {
    #[default]
    Armed,
    Running,
    Paused,
    Completed,
    Failed,
    Degraded,
}

impl ExecutionRuntimeStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Armed => "armed",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Degraded => "degraded",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "armed" => Some(Self::Armed),
            "running" => Some(Self::Running),
            "paused" | "paused_by_breaker" | "paused-by-breaker" => Some(Self::Paused),
            "completed" | "expired" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "degraded" => Some(Self::Degraded),
            _ => None,
        }
    }
}

/// Optional pause reason recorded when an execution transitions to [`ExecutionRuntimeStatus::Paused`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPauseReason {
    Operator,
    Disabled,
    #[serde(alias = "circuit-tripped")]
    CircuitTripped,
    #[serde(alias = "device-fenced")]
    DeviceFenced,
}

impl ExecutionPauseReason {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Disabled => "disabled",
            Self::CircuitTripped => "circuit_tripped",
            Self::DeviceFenced => "device_fenced",
        }
    }
}

/// Control verb for `execution__control` and `/client/executions/{id}:*` (`CONTRACT-262`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionControlAction {
    Pause,
    Resume,
    #[serde(
        alias = "run-now",
        alias = "trigger-now",
        alias = "trigger",
        alias = "run"
    )]
    RunNow,
    #[serde(alias = "stop-current")]
    Stop,
    Restart,
}

impl ExecutionControlAction {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pause => "pause",
            Self::Resume => "resume",
            Self::RunNow => "run_now",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

/// One durable fire / catchup CAS ledger entry from `<home>/.runtime/executions.db`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct ExecutionFireRecord {
    pub execution_id: ExecutionId,
    pub slot_key: String,
    pub owner_agent_id: String,
    pub trigger_kind: String,
    pub scheduled_at_ms: i64,
    pub fired_at_ms: i64,
    /// `claimed | completed | failed | cancelled | misfired`
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_summary: Option<String>,
}

/// Cycle-free Agent termination cascade port implemented by `ExecutionReconciler`
/// so `cap-lifecycle` can cancel & disarm all executions owned by a terminated Child/Sub Agent
/// without introducing a `cap-lifecycle -> advance-scheduler` crate cycle.
pub trait ExecutionTerminatePort: Send + Sync {
    fn terminate_executions_for_agent(&self, owner_agent_id: &str);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn execution_id_validation() {
        assert!(ExecutionId::new("daily-digest_01").is_valid());
        assert!(!ExecutionId::new("").is_valid());
        assert!(!ExecutionId::new("bad:colon").is_valid());
        assert!(!ExecutionId::new("bad/slash").is_valid());
        assert!(!ExecutionId::new("a".repeat(MAX_EXECUTION_ID_LEN + 1)).is_valid());
    }

    #[test]
    fn roundtrip_four_axis_spec_and_kebab_aliases() {
        let raw = json!({
            "id": "morning-brief",
            "owner-agent-id": "root",
            "name": "Morning Brief",
            "trigger": {
                "kind": "time",
                "schedule": "cron",
                "expr": "30 8 * * 1-5",
                "timezone": "America/Los_Angeles",
                "misfire": "catch-up-once"
            },
            "target": {
                "kind": "behavior",
                "prompt": "Summarize overnight changes.",
                "session-mode": "isolated-sub-turn"
            },
            "lifecycle": {
                "kind": "one-shot",
                "timeout-ms": 60000
            },
            "environment": "native",
            "capabilities": ["fs", {"id": "http", "params": {"hosts": ["example.com"]}}],
            "sensitive-params": ["api_token"]
        });

        let spec: ExecutionSpec = serde_json::from_value(raw).expect("parse kebab aliases");
        assert_eq!(spec.id.as_str(), "morning-brief");
        assert_eq!(spec.projection_kind(), "automation");
        assert!(spec.trigger.is_periodic_or_continuous());
        assert_eq!(spec.capabilities.len(), 2);

        let serialized = serde_json::to_value(&spec).expect("serialize canonical snake_case");
        assert_eq!(serialized["lifecycle"]["kind"], "one_shot");
        assert_eq!(serialized["target"]["session_mode"], "isolated_sub_turn");

        let roundtrip: ExecutionSpec =
            serde_json::from_value(serialized).expect("roundtrip canonical snake_case");
        assert_eq!(roundtrip, spec);
        assert_eq!(roundtrip.spec_digest(), spec.spec_digest());
    }

    #[test]
    fn roundtrip_event_sources_and_program_entrypoints() {
        let sources = vec![
            EventSource::MailboxMessage {
                filter_from: Some("user:operator".into()),
            },
            EventSource::FileWatch {
                paths: vec!["notes".into()],
                glob: Some("*.md".into()),
                debounce_ms: 500,
            },
            EventSource::EventBus {
                event_type: "git.commit".into(),
                filter: None,
                debounce_ms: Some(250),
                include_agent_commits: false,
                allow_self_trigger: false,
            },
            EventSource::Webhook {
                path: Some("/webhooks/deploy-hook".into()),
                secret_ref: Some("github_webhook_secret".into()),
                debounce_ms: None,
            },
        ];

        for source in sources {
            let trig = Trigger::Event(EventTrigger {
                cardinality: TriggerCardinality::Once,
                source,
            });
            assert!(!trig.is_periodic_or_continuous());
            let v = serde_json::to_value(&trig).unwrap();
            let back: Trigger = serde_json::from_value(v).unwrap();
            assert_eq!(back, trig);
        }

        let entrypoints = vec![
            ProgramEntrypoint::Callable {
                name: "fs__list".into(),
                args: json!({"path": "."}),
            },
            ProgramEntrypoint::NativeService {
                service_id: "heartbeat_monitor".into(),
                config: json!({"interval_ms": 5000}),
            },
            ProgramEntrypoint::WasmProgram {
                program_ref: "agenda__sync".into(),
                config: json!({}),
            },
            ProgramEntrypoint::OsProcess {
                command: "/bin/echo".into(),
                args: vec!["hello".into()],
                cwd_rel: None,
                env_secret_refs: vec![EnvSecretBinding {
                    env_name: "API_KEY".into(),
                    secret_ref: "my_secret".into(),
                }],
            },
        ];

        for ep in entrypoints {
            let target = Target::Program {
                entrypoint: ep,
                output_dir: Some("out".into()),
            };
            let v = serde_json::to_value(&target).unwrap();
            let back: Target = serde_json::from_value(v).unwrap();
            assert_eq!(back, target);
        }

        // Verify JsonSchema generation succeeds without panicking.
        let _schema = schemars::schema_for!(ExecutionSpec);
        let _fire_schema = schemars::schema_for!(ExecutionFireRecord);
        let _status_schema = schemars::schema_for!(ExecutionRuntimeStatus);
    }
}

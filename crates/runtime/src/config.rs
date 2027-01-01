//! RuntimeConfig loader + hot-reload (CONTRACT-003).
//!
//! Parses `/.advance/runtime-config.yaml` with strict mode (`deny_unknown_fields`),
//! watches for file changes via `notify`, and publishes updates to subscribers via
//! `tokio::sync::mpsc`.

use std::collections::{hash_map::DefaultHasher, BTreeMap, HashMap};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

// `notify::Event` owns the bare `Event` name in this file; the shared-types
// event is aliased to `BusEvent` (hotreload pre-build, 2026-06-10).
pub use advance_shared_types::context::{ContextLoadingConfig, SameTaskLoadingConfig};
use advance_shared_types::event::Event as BusEvent;
use advance_shared_types::traits::EventBusEmit;
use notify::event::{DataChange, ModifyKind};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Per-subscriber channel capacity. Bounded to prevent unbounded memory growth when
/// a subscriber stalls or leaks. Drop-oldest semantics via try_send — a stalled
/// subscriber will miss updates but not starve the runtime.
pub const SUBSCRIBER_CHANNEL_CAPACITY: usize = 64;

/// Maximum number of concurrent subscribers. Prevents a hostile in-process
/// consumer from creating unbounded subscriptions that permanently inflate
/// reload fan-out cost (R15 Warning).
pub const MAX_SUBSCRIBERS: usize = 256;

/// Internal notify-event bridge channel capacity. Bounded so that a rapid-rewrite
/// attack on the watched file cannot accumulate unbounded events before the async
/// bridge task drains them. Excess events are coalesced naturally (each reload
/// re-reads the full file) so dropping is safe.
pub const EVENT_BRIDGE_CHANNEL_CAPACITY: usize = 128;

/// Maximum size of `/.advance/runtime-config.yaml` in bytes (64 KiB). Larger files are
/// rejected to prevent OOM attacks and mitigate YAML-bomb (billion-laughs) exploits.
/// Real configs are < 10 KB; 64 KiB is ~6× headroom while bounding the input surface
/// for YAML anchor/alias expansion attacks. Enforced via streaming read (not
/// `metadata().len()`) so special files (FIFOs, devices) and TOCTOU attacks cannot
/// bypass the cap.
pub const MAX_CONFIG_SIZE: u64 = 64 << 10;

// ---------------------------------------------------------------------------
// ConfigError
// ---------------------------------------------------------------------------

/// Errors from config loading and watching.
#[derive(Debug)]
pub enum ConfigError {
    ParseFailure {
        path: PathBuf,
        source: serde_yml::Error,
    },
    IoError {
        path: PathBuf,
        source: std::io::Error,
    },
    WatchError {
        source: notify::Error,
    },
    /// Config file exceeds `MAX_CONFIG_SIZE`. Prevents OOM / YAML-bomb attacks.
    FileTooLarge {
        path: PathBuf,
        size: u64,
        max: u64,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // ParseFailure intentionally does NOT include the underlying serde error
        // in Display: serde_yml::Error echoes source tokens around the failure
        // point, which could leak secrets if an operator temporarily pasted an
        // API key into the YAML (R13 finding). Use `source()` to traverse the
        // error chain when full detail is needed at a trusted boundary.
        match self {
            ConfigError::ParseFailure { path, .. } => {
                write!(
                    f,
                    "config parse failure at {} (see error source() for detail)",
                    path.display()
                )
            }
            ConfigError::IoError { path, source } => {
                write!(f, "config I/O error at {}: {}", path.display(), source)
            }
            ConfigError::WatchError { source } => {
                write!(f, "config watch error: {source}")
            }
            ConfigError::FileTooLarge { path, size, max } => write!(
                f,
                "config file {} exceeds max size: {size} bytes > {max} bytes",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::ParseFailure { source, .. } => Some(source),
            ConfigError::IoError { source, .. } => Some(source),
            ConfigError::WatchError { source } => Some(source),
            ConfigError::FileTooLarge { .. } => None,
        }
    }
}

// ---------------------------------------------------------------------------
// RuntimeConfig + sub-structs
// ---------------------------------------------------------------------------

/// Top-level runtime configuration parsed from `/.advance/runtime-config.yaml`.
///
/// `deny_unknown_fields` enforces §1.7 strict mode: any YAML key not mapped to a
/// Rust field causes a parse error. Future modules add their config sections by
/// adding fields to this struct in their respective slices.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuntimeConfig {
    pub wasm: WasmConfig,
    #[serde(rename = "llm-providers", default)]
    pub llm_providers: Vec<LlmProviderConfig>,
    pub cron: CronConfig,
    pub git: GitConfig,
    #[serde(rename = "circuit-breakers", default)]
    pub circuit_breakers: Vec<CircuitBreakerSpec>,
    pub secrets: SecretsConfig,
    #[serde(default)]
    pub users: Vec<UserMapping>,
    #[serde(rename = "post-processor")]
    pub post_processor: PostProcessorConfig,
    #[serde(rename = "auto-loop-defaults", default)]
    pub auto_loop_defaults: AutoLoopDefaults,
    /// Slice AE (2026-05-09) — per-workspace SQLite index handle config.
    /// `#[serde(default)]` for back-compat: existing runtime-config.yaml files
    /// (post `advance init` from prior slices) lack this block; omitting it
    /// produces `DatabaseConfig::default()` (`db-path: ".runtime/index.db"`,
    /// `pool-size: 4`). serde semantics for this attribute combo:
    /// `deny_unknown_fields` rejects unrecognized keys but does not require
    /// recognized keys to be present, so the field is optional in YAML.
    #[serde(default)]
    pub database: DatabaseConfig,
    /// Slice m017-B (2026-05-14) — MODULE-017 tool registry tunables
    /// (per §2.10). `#[serde(default)]` per the `database` precedent:
    /// existing YAML configs without `tools:` continue to parse, falling
    /// back to `ToolsConfig::default()` (`max-tool-instances: 20`,
    /// `lazy-load-timeout-sec: 30`, `max-result-bytes: 16777216`).
    #[serde(default)]
    pub tools: ToolsConfig,
    /// CONTRACT-240 run-mode + provider knobs. Optional YAML `web:` block.
    #[serde(default)]
    pub web: WebConfig,
    /// /dev Phase-2 Step-3 (2026-06-05) — MODULE-016 channel-system config
    /// (the shared `/hooks/{path}` webhook listener + per-channel adapter /
    /// secret / route / user-mappings). `#[serde(default)]` per the `database` /
    /// `tools` precedent: existing `runtime-config.yaml` files without a
    /// `channels:` block parse cleanly under `deny_unknown_fields`, producing
    /// `ChannelsConfig::default()` (no listener, no channels → no pump).
    #[serde(default)]
    pub channels: ChannelsConfig,
    /// /dev Phase-3 kickoff (2026-06-06) — MODULE-008 per-run budget defaults
    /// (CONTRACT-003 additive extension). `#[serde(default)]` per the
    /// `database` / `tools` / `channels` precedent: existing
    /// `runtime-config.yaml` files without a `run-budget:` block parse cleanly
    /// under `deny_unknown_fields`, producing `RunBudgetConfig::default()` (all
    /// `None` → no per-run caps, identical to prior behavior). Read only by the
    /// cli composition root to seed the live `RunManager` session budget; no
    /// existing consumer reads it, so `affected_downstream_modules` is empty.
    #[serde(rename = "run-budget", default)]
    pub run_budget: RunBudgetConfig,
    /// Wave-16 Lane-4 (2026-06-25) — MODULE-012 security tunables (AC-17,
    /// CONTRACT-003 additive extension). `#[serde(default)]` per the `database` /
    /// `tools` / `channels` / `run-budget` precedent: existing `runtime-config.yaml`
    /// files without a `security:` block parse cleanly under `deny_unknown_fields`,
    /// producing `SecurityConfig::default()` (= the cap-http compile-time constants,
    /// so prior behaviour is reproduced byte-for-byte). The cli composition root
    /// reads it and injects live closures into the production HTTP security chains;
    /// four keys hot-reload live, `action_validator.max_message_size` is a
    /// construction snapshot (CONTRACT-113 determinism). Keys are snake_case to
    /// match the MODULE-012 §1.5 AC-17 criterion text.
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub genui: GenUiConfig,
    /// Pack lane P1 — MODULE-018 pack-system config
    /// surface (`pack:` block; CONTRACT-003 additive extension). `#[serde(default)]`
    /// per the `database` / `tools` / … precedent: existing `runtime-config.yaml`
    /// files without a `pack:` block parse cleanly under `deny_unknown_fields`,
    /// producing `PackConfig::default()` (`packs-dir: ".advance/packs"`,
    /// `fetch-timeout-sec: 120`, `approval: interactive`, no trust roots, no
    /// registry). Read by the cli composition root (`packs-dir` → the boot-time
    /// pack registry) and by the `advance pack` admin commands (`packs-dir`,
    /// `fetch-timeout-sec`, `approval`).
    #[serde(default)]
    pub pack: PackConfig,
    /// The MCP client of an agent that declares the `mcp` capability (`mcp:`
    /// block; CONTRACT-003 additive extension). `#[serde(default)]` per the
    /// `database` / `tools` / … precedent: a `runtime-config.yaml` without an
    /// `mcp:` block parses cleanly under `deny_unknown_fields`, producing
    /// `McpConfig::default()` (`servers-dir: ".advance/mcp-servers"`, stdio
    /// servers allowed, a 30 s request and a 10 s startup budget, 4 MiB results,
    /// no tool-cache warm-up). Read by the composition root when the daemon
    /// starts; a home that does not declare `mcp` never reads it.
    #[serde(default)]
    pub mcp: McpConfig,
    /// Progressive context-loading and remaining-budget partition configuration
    /// (`context_loading:` or `context-loading:`; PRD §11.3.5 / MODULE-010 §2.10).
    #[serde(default, alias = "context-loading")]
    pub context_loading: ContextLoadingConfig,
}

/// /dev Phase-3 kickoff (2026-06-06) — per-run budget caps seeded into the live
/// `advance start` session `RunManager` (CONTRACT-003 additive block). All three
/// limits are optional; `None` means "no limit on that dimension" (the prior
/// default behavior). The cli composition root maps these into
/// `advance_run_manager::RunConfig` for `ensure_run`.
///
/// **Enforcement note** (MODULE-008 §2.11): on the single-LLM-call-per-turn
/// daemon path, `default-cost-limit-usd` (trailing, via the EventBus `CostTracker`)
/// and `default-rounds-limit` (universal, via `complete_round`) are the enforcing
/// gates; `default-token-limit` is mapped through for multi-step forward-compat
/// but is non-enforcing there (the gateway preflight reserves 0 tokens).
#[derive(Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct RunBudgetConfig {
    /// Default per-run token limit (`RunConfig.token_limit`). `None` = no limit.
    #[serde(rename = "default-token-limit", default)]
    pub default_token_limit: Option<u64>,
    /// Default per-run USD cost limit (`RunConfig.cost_usd_limit`). `None` = no
    /// limit. The enforcing per-session spend cap on the daemon path.
    #[serde(rename = "default-cost-limit-usd", default)]
    pub default_cost_limit_usd: Option<f64>,
    /// Default per-run rounds limit (`RunConfig.rounds_limit`). `None` = no
    /// limit. The universal per-session turn-count bound.
    #[serde(rename = "default-rounds-limit", default)]
    pub default_rounds_limit: Option<u32>,
    /// The model calls one turn of an agent makes, at most (MODULE-009): the call that reaches
    /// it goes without tools, so the model answers from the results it has, and a call past it
    /// is not made. `None` = [`DEFAULT_TURN_MODEL_CALLS`]; read through
    /// [`RunBudgetConfig::turn_model_calls`].
    #[serde(rename = "model-calls-per-turn", default)]
    pub model_calls_per_turn: Option<u32>,
}

/// The model calls a turn makes when `run-budget.model-calls-per-turn` names none.
pub const DEFAULT_TURN_MODEL_CALLS: u32 = 200;
/// The most model calls a turn makes, whatever `run-budget.model-calls-per-turn` names.
pub const MAX_TURN_MODEL_CALLS: u32 = 1000;

impl RunBudgetConfig {
    /// The model calls one turn makes: `model-calls-per-turn`, held to
    /// `1..=`[`MAX_TURN_MODEL_CALLS`], else [`DEFAULT_TURN_MODEL_CALLS`].
    pub fn turn_model_calls(&self) -> u32 {
        self.model_calls_per_turn
            .unwrap_or(DEFAULT_TURN_MODEL_CALLS)
            .clamp(1, MAX_TURN_MODEL_CALLS)
    }
}

/// /dev Phase-2 Step-3 — `channels.*` configuration section (MODULE-016 §2.10).
#[derive(Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ChannelsConfig {
    /// Bind address for the shared `/hooks/{path}` webhook listener (e.g.
    /// `127.0.0.1:8080`). `None` → no listener bound (no host-pump channels).
    #[serde(rename = "webhook-listen-addr", default)]
    pub webhook_listen_addr: Option<String>,
    /// Configured channels (each subscribes a `HostPump` subscription at boot).
    #[serde(default)]
    pub channels: Vec<ChannelEntry>,
    /// Wave-6 Lane C (2026-06-21) — OPTIONAL operator notify-channel destination for
    /// MODULE-015 auto-loop degrade/halt notifications (SYS-AC-257). `None` (absent
    /// `notify:` block) → no cap-channel notify install (the auto driver keeps its
    /// `EventBusNotifySink` → `auto.notify` default; back-compat preserved). The cli
    /// composition root sources a standalone outbound notify `Subscription` +
    /// `OutboundTarget` from this block (see `advance_cli::channel_notify_sink`). The
    /// sole consumer is the cli root; no other module reads it.
    #[serde(default)]
    pub notify: Option<NotifyChannelConfig>,
}

/// Wave-6 Lane C (2026-06-21) — `channels.notify` block (MODULE-016 §2.10). The
/// operator notify destination the auto-loop degrade/halt `CapChannelNotifySink`
/// egresses to. Built into a standalone outbound notify `Subscription` (the
/// `url_template` preset) + an `OutboundTarget::ChatReply` (`conversation_id` +
/// `reply_address` bag) by the cli `build_channel_notify_sink`.
#[derive(Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NotifyChannelConfig {
    /// Adapter type string — `telegram` (the only send-capable Step-3 adapter; the
    /// cli rejects other adapters at build).
    pub adapter: String,
    /// The outbound preset base URL (host stays preset-allowlisted; carries the bot
    /// token — credential, redacted in `Debug`). e.g.
    /// `https://api.telegram.org/bot<token>/sendMessage`.
    #[serde(rename = "url-template")]
    pub url_template: String,
    /// The operator chat/thread id the notification is delivered to
    /// (`OutboundTarget::ChatReply.conversation_id`).
    #[serde(rename = "conversation-id")]
    pub conversation_id: String,
    /// The `channel.reply_address.*` bag (e.g. `{chat_id: "98765"}`) →
    /// `OutboundTarget::ChatReply.reply_address`. Defaults empty.
    #[serde(rename = "reply-address", default)]
    pub reply_address: Vec<NotifyReplyAddr>,
}

/// Manual `Debug` (mirrors `ChannelEntry`): `url_template` carries the outbound bot
/// token — redact it so a `{:?}` of `NotifyChannelConfig` / `ChannelsConfig` /
/// `RuntimeConfig` never leaks the credential into logs.
impl std::fmt::Debug for NotifyChannelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotifyChannelConfig")
            .field("adapter", &self.adapter)
            .field("url_template", &"[redacted: contains credential]")
            .field("conversation_id", &self.conversation_id)
            .field("reply_address", &self.reply_address)
            .finish()
    }
}

/// One `channel.reply_address.*` key/value pair for `NotifyChannelConfig`. Matches
/// the `(String, String)` shape `OutboundTarget::ChatReply.reply_address` expects.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct NotifyReplyAddr {
    pub key: String,
    pub value: String,
}

/// One configured channel (Step-3 ships Telegram). The daemon `subscribe_host_pump`s
/// it at boot, registers its `/hooks/{route}` on the shared listener with a
/// channel-specific `InboundVerifier`, and wires its `user_mappings` into the
/// `IdentityResolver`.
#[derive(Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ChannelEntry {
    /// Operator-facing channel name (diagnostic).
    pub name: String,
    /// Adapter type string — `telegram` (the only send-capable Step-3 adapter).
    pub adapter: String,
    /// Inbound verification secret (Telegram secret-token; the
    /// `X-Telegram-Bot-Api-Secret-Token` header value).
    pub secret: String,
    /// The `/hooks/{route}` path segment this channel listens on.
    pub route: String,
    /// The outbound preset base URL (host stays preset-allowlisted; e.g.
    /// `https://api.telegram.org/bot<token>/sendMessage`).
    #[serde(rename = "url-template")]
    pub url_template: String,
    /// WHO map entries (`{channel_kind, sender_id} → user`) for the
    /// `IdentityResolver`. Keyed on the SENDER id (e.g. Telegram `from.id`), NOT
    /// the conversation id.
    #[serde(rename = "user-mappings", default)]
    pub user_mappings: Vec<ChannelUserMapping>,
}

/// Manual `Debug` (audit r5 Warning): `secret` (inbound verifier token) and
/// `url_template` (carries the outbound bot token) are credentials — redact them
/// so a `{:?}` of `ChannelEntry`/`ChannelsConfig`/`RuntimeConfig` never leaks the
/// token into logs. Mirrors the redaction the LLM-provider config already applies.
impl std::fmt::Debug for ChannelEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelEntry")
            .field("name", &self.name)
            .field("adapter", &self.adapter)
            .field("secret", &"[redacted]")
            .field("route", &self.route)
            .field("url_template", &"[redacted: contains credential]")
            .field("user_mappings", &self.user_mappings)
            .finish()
    }
}

/// A single channel WHO mapping: `(channel_kind, sender_id) → user`.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ChannelUserMapping {
    #[serde(rename = "channel-kind")]
    pub channel_kind: String,
    #[serde(rename = "sender-id")]
    pub sender_id: String,
    /// The unified id (`user:alice`).
    pub user: String,
}

pub const DEFAULT_TOOL_FUEL_PER_CALL: u64 = 50_000_000;

fn default_tool_fuel_per_call() -> Option<u64> {
    Some(DEFAULT_TOOL_FUEL_PER_CALL)
}

fn default_wasm_fuel_enabled() -> bool {
    true
}

/// Slice m017-B (2026-05-14) — `tools.*` configuration section.
/// Mirrors MODULE-017 §2.10. All fields are `#[serde(default)]` so a
/// `tools:` block declaring only a subset still deserializes cleanly.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolsConfig {
    /// Slice m017-B — LRU cap (per §2.10 `tools.max_tool_instances`).
    /// Default 20.
    #[serde(rename = "max-tool-instances", default = "default_max_tool_instances")]
    pub max_tool_instances: usize,
    /// Slice m017-B — WASM load timeout in seconds (per §2.10
    /// `tools.lazy_load_timeout_sec`). Default 30.
    #[serde(
        rename = "lazy-load-timeout-sec",
        default = "default_lazy_load_timeout_sec"
    )]
    pub lazy_load_timeout_sec: u64,
    /// Slice m017-B — per-invoke max bytes returned from WASM `execute`
    /// (per §2.10 `tools.max_result_bytes`). Default 16 MiB. Exceeding
    /// this fails closed with `tool-error::output-validation-failed`
    /// — no silent truncation.
    #[serde(rename = "max-result-bytes", default = "default_max_result_bytes")]
    pub max_result_bytes: usize,
    /// Slice m017-C (2026-05-16, adversarial round 1 fix for C4) —
    /// wall-clock backstop for in-WASM `execute()` calls. Default 5
    /// seconds. Bounds I/O-aware guests; does NOT bound CPU-bound
    /// infinite loops (those require `tool_fuel_per_call` + engine
    /// `consume_fuel(true)`, or a future `tool_engine` ticker —
    /// MODULE-017 §3.6 known gap (a)).
    #[serde(
        rename = "tool-invoke-timeout-sec",
        default = "default_tool_invoke_timeout_sec"
    )]
    pub tool_invoke_timeout_sec: u64,
    /// Slice m017-C (2026-05-16, adversarial round 1 fix for C4) —
    /// optional Wasmtime fuel budget per `execute()` call. `None` means
    /// fuel-based interruption is disabled (default — preserves the
    /// Slice B behaviour where fuel isn't required). Setting `Some(N)`
    /// requires the tool engine to be built with `consume_fuel(true)`
    /// (controlled by `wasm.fuel_enabled`); otherwise `Store::set_fuel`
    /// silently no-ops. With fuel + a CPU-bound guest, fuel exhaustion
    /// injects a trap point and bounds runaway execution even without
    /// epoch interruption. Recommended operator action: set this in
    /// adversarial-tool scenarios.
    #[serde(rename = "tool-fuel-per-call", default = "default_tool_fuel_per_call")]
    pub tool_fuel_per_call: Option<u64>,
    /// Slice m017-C (2026-05-16, adversarial round 1 fix for C4) —
    /// timeout for the `tool-exports.describe()` call during cold-load.
    /// Default 2 seconds — shorter than invoke because describe is
    /// expected to be a constant-time function returning a small struct.
    #[serde(
        rename = "bring-up-describe-timeout-sec",
        default = "default_bring_up_describe_timeout_sec"
    )]
    pub bring_up_describe_timeout_sec: u64,
}

fn default_max_tool_instances() -> usize {
    20
}

fn default_lazy_load_timeout_sec() -> u64 {
    30
}

fn default_max_result_bytes() -> usize {
    16 * 1024 * 1024
}

fn default_tool_invoke_timeout_sec() -> u64 {
    5
}

fn default_bring_up_describe_timeout_sec() -> u64 {
    2
}

/// CONTRACT-240 `web:` runtime-config block.
///
/// Hot-reload of `web.mode` does not un-register tools; a mode change requires
/// process restart. [`config_sections_changed`] still names `"web"` so operators
/// see the edit. Enterprise `provider-allowlist: []` is deny-all at the
/// dispatcher (not a YAML parse error).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct WebConfig {
    #[serde(default)]
    pub mode: advance_shared_types::web_search::WebRunMode,
    #[serde(default = "default_kb_index_cutoff")]
    pub kb_index_cutoff: String,
    #[serde(default = "default_web_provider")]
    pub provider: String,
    /// Enterprise-only: empty list denies every provider (deny-all).
    #[serde(default)]
    pub provider_allowlist: Vec<String>,
    #[serde(default)]
    pub pinned_hosts: Vec<String>,
    #[serde(default = "default_web_tenant")]
    pub tenant: String,
    #[serde(default = "default_web_tenant")]
    pub principal: String,
}

fn default_kb_index_cutoff() -> String {
    "local-kb".into()
}
fn default_web_provider() -> String {
    "fixture".into()
}
fn default_web_tenant() -> String {
    "default".into()
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            mode: advance_shared_types::web_search::WebRunMode::Standard,
            kb_index_cutoff: default_kb_index_cutoff(),
            provider: default_web_provider(),
            provider_allowlist: Vec::new(),
            pinned_hosts: Vec::new(),
            tenant: default_web_tenant(),
            principal: default_web_tenant(),
        }
    }
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            max_tool_instances: default_max_tool_instances(),
            lazy_load_timeout_sec: default_lazy_load_timeout_sec(),
            max_result_bytes: default_max_result_bytes(),
            tool_invoke_timeout_sec: default_tool_invoke_timeout_sec(),
            tool_fuel_per_call: default_tool_fuel_per_call(),
            bring_up_describe_timeout_sec: default_bring_up_describe_timeout_sec(),
        }
    }
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WasmConfig {
    pub max_memory_pages: u32,
    pub epoch_interruption_ms: u64,
    #[serde(default = "default_wasm_fuel_enabled")]
    pub fuel_enabled: bool,
}

impl Default for WasmConfig {
    fn default() -> Self {
        Self {
            max_memory_pages: 1024,
            epoch_interruption_ms: 100,
            fuel_enabled: true,
        }
    }
}

/// Upstream wire-protocol family for an LLM provider (per ADR 2026-07-22
/// `real-per-token-sse-streaming-three-endpoint-provider`, Decision D4).
///
/// Absent from config (`None` on `LlmProviderConfig.backend`) → the resolver
/// infers it via `backend_of` byte-compatibly with the historical id-based
/// routing: `id == "anthropic"` → `AnthropicMessages`, else `OpenAiChat`.
/// Variant renames are EXPLICIT (not `rename_all`) because the ADR pins the
/// exact wire spellings `openai-chat` / `openai-responses` /
/// `anthropic-messages`. The additive `local` backend *class* is
/// [`InferenceBackendClass`], not a fourth dialect (MODULE-009-AC-21/AC-23).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum ProviderBackend {
    #[serde(rename = "openai-chat")]
    OpenAiChat,
    #[serde(rename = "openai-responses")]
    OpenAiResponses,
    #[serde(rename = "anthropic-messages")]
    AnthropicMessages,
}

/// Backend class dimension (ADR 2026-07-29 D1). Orthogonal to [`ProviderBackend`].
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub enum InferenceBackendClass {
    #[default]
    #[serde(rename = "cloud-http")]
    CloudHttp,
    #[serde(rename = "local")]
    Local,
    #[serde(rename = "mesh-remote")]
    MeshRemote,
    /// A vendor coding-agent CLI installed on this host, driven per request as a
    /// tools-disabled, text-in/text-out subprocess on the user's own subscription
    /// (ADR 2026-09-28 agent-cli backend class). Cloud egress happens inside the
    /// vendor binary, so the gateway leak-scans before hand-off and never treats
    /// the entry as on-device.
    #[serde(rename = "agent-cli")]
    AgentCli,
}

impl InferenceBackendClass {
    pub fn uses_http_egress(self) -> bool {
        matches!(self, Self::CloudHttp)
    }

    pub fn uses_inference_port(self) -> bool {
        matches!(self, Self::Local | Self::MeshRemote | Self::AgentCli)
    }

    /// Prompt bytes leave this host through a channel the gateway does not carry
    /// itself (`agent-cli`: the vendor binary). `cloud-http` egress is scanned by
    /// the HTTP chain; `local` / `mesh-remote` stay inside the mesh.
    pub fn is_remote_egress(self) -> bool {
        matches!(self, Self::AgentCli)
    }

    /// Whether an entry of this backend class is private by default when `private-inference` is
    /// omitted: `local` and `mesh-remote` stay on the user's own devices; `cloud-http` and
    /// `agent-cli` leave them unless `cloud-http` explicitly declares `private-inference: true`.
    pub fn private_by_default(self) -> bool {
        matches!(self, Self::Local | Self::MeshRemote)
    }
}

/// Which vendor CLI an `agent-cli` entry drives. The recipe (flags, prompt
/// transport, output parser, auth probe) is fixed per vendor in `cap-llm`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum AgentCliVendor {
    /// Anthropic Claude Code (`claude -p`), Claude Pro/Max sign-in.
    Claude,
    /// OpenAI Codex CLI (`codex exec --json`), ChatGPT sign-in.
    Codex,
    /// xAI Grok Build (`grok --prompt-file`), SuperGrok / X Premium sign-in.
    Grok,
    /// Google Antigravity CLI (`agy --input-format stream-json`), Google AI Pro / Ultra
    /// sign-in (the consumer Gemini path since 2026-06-18; Gemini CLI itself serves only
    /// Code Assist Standard / Enterprise or API keys).
    Gemini,
}

impl AgentCliVendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Grok => "grok",
            Self::Gemini => "gemini",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "grok" => Some(Self::Grok),
            "gemini" => Some(Self::Gemini),
            _ => None,
        }
    }
}

/// The subprocess an `agent-cli` backend-class provider drives. `command` is the
/// absolute path of the user's own, unmodified vendor binary; `args` are appended
/// after the fixed no-tools recipe (never before it).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentCliSpec {
    pub vendor: AgentCliVendor,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

/// Supervised sidecar command for a `local` backend-class provider.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct SidecarSpec {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

/// Suffix of the internal secret name that holds the sign-in record of an
/// `auth-source: chatgpt-oauth` entry: the record lives under
/// `<api-key-secret><suffix>`, beside the access token stored under `<api-key-secret>`.
/// No provider entry may use a name with this suffix as its `api-key-secret`, and name-addressed
/// secret lookups offered to packs and guests refuse it.
pub const CHATGPT_OAUTH_RECORD_SUFFIX: &str = ".chatgpt-oauth";

/// Whether `name` is reserved for an internal sign-in record (see
/// [`CHATGPT_OAUTH_RECORD_SUFFIX`]).
pub fn is_reserved_secret_name(name: &str) -> bool {
    name.ends_with(CHATGPT_OAUTH_RECORD_SUFFIX)
}

/// The only endpoint an `auth-source: chatgpt-oauth` entry may name (one trailing `/` is
/// tolerated).
const CHATGPT_OAUTH_ENDPOINT: &str = "https://api.openai.com";

/// Credential-position scheme, orthogonal to `ProviderBackend` (ADR 2026-07-22
/// fork f). Absent → the backend's default applies (`OpenAiChat`/
/// `OpenAiResponses` → `Bearer`; `AnthropicMessages` → `XApiKey`).
/// `ApiKey` covers Azure-OpenAI-style `api-key` header deployments.
#[derive(Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub enum AuthScheme {
    #[serde(rename = "bearer")]
    Bearer,
    #[serde(rename = "x-api-key")]
    XApiKey,
    #[serde(rename = "api-key")]
    ApiKey,
}

/// Where the credential of a provider entry comes from, orthogonal to [`AuthScheme`] (which
/// header carries it). Absent → `ApiKey`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub enum ProviderAuthSource {
    /// An API key the operator entered, stored under `api-key-secret`.
    #[default]
    #[serde(rename = "api-key")]
    ApiKey,
    /// A Sign in with ChatGPT session the daemon keeps fresh: the current access token is
    /// stored under `api-key-secret` and sent as a bearer token. Only valid on a `cloud-http`
    /// entry speaking `openai-responses` to `https://api.openai.com`.
    #[serde(rename = "chatgpt-oauth")]
    ChatGptOAuth,
}

impl ProviderAuthSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api-key",
            Self::ChatGptOAuth => "chatgpt-oauth",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "api-key" => Some(Self::ApiKey),
            "chatgpt-oauth" => Some(Self::ChatGptOAuth),
            _ => None,
        }
    }
}

/// Smallest `generate-timeout-secs` an entry may set (inclusive).
pub const MIN_GENERATE_TIMEOUT_SECS: u32 = 5;
/// Largest `generate-timeout-secs` an entry may set (inclusive).
pub const MAX_GENERATE_TIMEOUT_SECS: u32 = 900;
/// Largest `generate-timeout-secs` an `auth-source: chatgpt-oauth` entry may set (inclusive).
/// Every request of such an entry is a streamed exchange, and the HTTP layer ends a streamed
/// exchange after 300 s, so a longer budget could never apply.
pub const MAX_SIGN_IN_GENERATE_TIMEOUT_SECS: u32 = 300;

/// Largest `generate-timeout-secs` an entry whose credential comes from `auth_source` may set
/// (inclusive).
pub fn max_generate_timeout_secs(auth_source: ProviderAuthSource) -> u32 {
    match auth_source {
        ProviderAuthSource::ApiKey => MAX_GENERATE_TIMEOUT_SECS,
        ProviderAuthSource::ChatGptOAuth => MAX_SIGN_IN_GENERATE_TIMEOUT_SECS,
    }
}

/// How much an OpenAI-compatible reasoning model reasons before it answers (an entry's
/// `reasoning-effort`). Sent as-is: `reasoning_effort` on `openai-chat`, `reasoning.effort` on
/// `openai-responses`. Which values a model honours is the upstream's business.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReasoningEffort {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "minimal")]
    Minimal,
    #[serde(rename = "low")]
    Low,
    #[serde(rename = "medium")]
    Medium,
    #[serde(rename = "high")]
    High,
    #[serde(rename = "xhigh")]
    XHigh,
}

impl ReasoningEffort {
    /// Every value, in increasing effort.
    pub const ALL: [ReasoningEffort; 6] = [
        Self::None,
        Self::Minimal,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::XHigh,
    ];

    /// The config and wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
        }
    }

    /// The value spelled `s`, if any.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|effort| effort.as_str() == s)
    }
}

/// How an entry sends the system messages of a chat request (an entry's `system-messages`).
///
/// Some OpenAI-compatible servers take a single system message, or a system message only at
/// the start of the conversation, while a request can carry several (the context engine's
/// tiers and cache-breakpoint markers among them). `merge` serves such servers.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemMessages {
    /// Each system message is sent where it stands: what an entry without the key sends.
    #[serde(rename = "separate")]
    Separate,
    /// The text of every system message, in order and joined by a blank line (`"\n\n"`), is
    /// sent as one system message first; the other messages keep their relative order. All of
    /// the text is kept, markers included.
    #[serde(rename = "merge")]
    Merge,
}

impl SystemMessages {
    /// Every value.
    pub const ALL: [SystemMessages; 2] = [Self::Separate, Self::Merge];

    /// The config spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Separate => "separate",
            Self::Merge => "merge",
        }
    }

    /// The value spelled `s`, if any.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|mode| mode.as_str() == s)
    }
}

/// Why `system-messages` cannot be set on an entry of `class` whose requests speak `backend`
/// with a credential from `auth_source`; `None` when it can.
///
/// Only the `openai-chat` dialect sends system messages as messages. `openai-responses`
/// already sends the text of every system message, in order and joined by a blank line, as
/// its one `instructions` string, and `anthropic-messages` lifts them into its own `system`
/// field the same way, so the setting could change neither; an `agent-cli` or `mesh-remote`
/// entry builds no request body here. The request of a `chatgpt-oauth` entry is pinned to the
/// fields its route was verified to accept.
pub fn system_messages_refusal(
    class: InferenceBackendClass,
    backend: ProviderBackend,
    auth_source: ProviderAuthSource,
) -> Option<&'static str> {
    if !matches!(
        class,
        InferenceBackendClass::CloudHttp | InferenceBackendClass::Local
    ) {
        return Some("system-messages is only valid on backend-class: cloud-http or local");
    }
    if auth_source == ProviderAuthSource::ChatGptOAuth {
        return Some("system-messages is invalid with auth-source: chatgpt-oauth");
    }
    if backend != ProviderBackend::OpenAiChat {
        return Some("system-messages is only valid on backend: openai-chat");
    }
    None
}

/// Why `generate-timeout-secs` cannot be set on an entry of `class`; `None` when it can.
/// An `agent-cli` call is bounded by the CLI call limit, and a `mesh-remote` call by the
/// serving device.
pub fn generate_timeout_refusal(class: InferenceBackendClass) -> Option<&'static str> {
    match class {
        InferenceBackendClass::CloudHttp | InferenceBackendClass::Local => None,
        InferenceBackendClass::MeshRemote | InferenceBackendClass::AgentCli => {
            Some("generate-timeout-secs is only valid on backend-class: cloud-http or local")
        }
    }
}

/// Why `reasoning-effort` cannot be set on an entry of `class` whose requests speak `backend`
/// with a credential from `auth_source`; `None` when it can. Only the OpenAI-compatible
/// dialects carry the setting. The request of a `chatgpt-oauth` entry is pinned to the fields
/// its route was verified to accept, and a reasoning setting is not one of them.
pub fn reasoning_effort_refusal(
    class: InferenceBackendClass,
    backend: ProviderBackend,
    auth_source: ProviderAuthSource,
) -> Option<&'static str> {
    if !matches!(
        class,
        InferenceBackendClass::CloudHttp | InferenceBackendClass::Local
    ) {
        return Some("reasoning-effort is only valid on backend-class: cloud-http or local");
    }
    if backend == ProviderBackend::AnthropicMessages {
        return Some("reasoning-effort is only valid on backend: openai-chat or openai-responses");
    }
    if auth_source == ProviderAuthSource::ChatGptOAuth {
        return Some("reasoning-effort is invalid with auth-source: chatgpt-oauth");
    }
    None
}

/// The wire dialect of an entry with `id` and `backend`: the configured one, else
/// `anthropic-messages` for the id `anthropic` and `openai-chat` for every other id (the
/// resolver's historical id-based routing).
pub fn effective_backend(id: &str, backend: Option<ProviderBackend>) -> ProviderBackend {
    backend.unwrap_or(if id == "anthropic" {
        ProviderBackend::AnthropicMessages
    } else {
        ProviderBackend::OpenAiChat
    })
}

#[derive(Deserialize, Clone, PartialEq)]
#[serde(try_from = "LlmProviderConfigRaw")]
pub struct LlmProviderConfig {
    pub id: String,
    /// Connect URL for `cloud-http`. Ignored as a connect target for `local`
    /// (C238 uses the supervision hand-off). Empty string is allowed on local.
    pub endpoint: String,
    /// Secret *reference name* (not the actual key). Redacted in `Debug` output to
    /// prevent accidental leakage via panic messages or log statements.
    pub api_key_secret: String,
    pub model_aliases: HashMap<String, String>,
    pub cost_per_mtoken_in: f64,
    pub cost_per_mtoken_out: f64,
    /// USD per million CACHE-READ input tokens (prompt-cache hits). `None` →
    /// billed at `cost_per_mtoken_in` (fail-conservative: never an unearned
    /// discount). Published rates: Anthropic ≈ 0.1× input, OpenAI 0.5× input.
    pub cost_per_mtoken_cache_read: Option<f64>,
    /// USD per million 5-minute-TTL CACHE-WRITE input tokens (Anthropic
    /// `cache_creation_input_tokens` minus the 1-hour share). `None` →
    /// 1.25 × `cost_per_mtoken_in` (the published premium).
    pub cost_per_mtoken_cache_write: Option<f64>,
    /// USD per million 1-hour-TTL CACHE-WRITE input tokens (Anthropic
    /// `usage.cache_creation.ephemeral_1h_input_tokens`). `None` →
    /// 2 × `cost_per_mtoken_in` (the published premium).
    pub cost_per_mtoken_cache_write_1h: Option<f64>,
    pub rate_limit: Option<RateLimit>,
    pub retry_default: Option<RetryDefaults>,
    /// Wire-protocol family (ADR 2026-07-22 D4). `None` → resolver-side
    /// inference byte-compatible with historical id-based routing.
    pub backend: Option<ProviderBackend>,
    /// Credential-position override (ADR 2026-07-22 fork f). `None` → the
    /// backend's default credential position.
    pub auth_scheme: Option<AuthScheme>,
    pub backend_class: InferenceBackendClass,
    pub embedding_model: Option<String>,
    pub sidecar: Option<SidecarSpec>,
    pub profile_id: Option<String>,
    pub device_id: Option<String>,
    /// `agent-cli` backend class only: the vendor CLI recipe target.
    pub agent_cli: Option<AgentCliSpec>,
    /// Where the entry's credential comes from. Absent → an operator-entered API key.
    pub auth_source: ProviderAuthSource,
    /// `generate-timeout-secs` (`cloud-http` and `local` only, 5..=900; at most 300 with
    /// `auth-source: chatgpt-oauth`): how long one generate hop of this entry may take, for
    /// upstreams slower than the default budget (a reasoning model decoding a long answer). It
    /// replaces the default 30 s wherever the entry's hop is bounded, the HTTP layer's own total
    /// timeout of its requests included, and is measured from the start of that hop: time
    /// earlier hops of the same request spent does not shorten it, and time it spends does not
    /// shorten the hops after it. A cloud-http hop that runs it out before releasing any text
    /// hands the request to the next candidate, like a transport timeout. `None` = the default.
    pub generate_timeout_secs: Option<u32>,
    /// `reasoning-effort` (OpenAI-compatible `cloud-http` / `local` entries only): sent with
    /// every chat request of this entry, the preflight included; never with an embedding
    /// request. `None` = nothing is sent (the upstream's default).
    pub reasoning_effort: Option<ReasoningEffort>,
    /// `system-messages` (`openai-chat` `cloud-http` / `local` entries only): how every chat,
    /// stream, image and preflight request of this entry sends its system messages. `None` and
    /// [`SystemMessages::Separate`] send them as they stand.
    pub system_messages: Option<SystemMessages>,
    /// `model-context-windows`: the context window, in tokens, of models this entry serves,
    /// keyed by model id (a value of `model-aliases`, or a name the entry takes as it stands).
    /// The context engine budgets an agent's turn with the window of the model the agent chats
    /// on: this entry's figure for that model when it gives one, else the window of the entry's
    /// catalog profile, else the model family's published window. Each window is
    /// 1..=[`MAX_MODEL_CONTEXT_WINDOW`]; at most [`MAX_MODEL_CONTEXT_WINDOWS`] models. Empty =
    /// none declared.
    pub model_context_windows: BTreeMap<String, u32>,
    /// `private-inference`: whether this entry is a private inference route that may receive
    /// knowledge handed over from another agent. `None` uses [`InferenceBackendClass::private_by_default`]
    /// (`local` and `mesh-remote` true; `cloud-http` and `agent-cli` false). `Some(true)` is
    /// refused on `agent-cli` and with `auth-source: chatgpt-oauth`.
    pub private_inference: Option<bool>,
    /// `embedding-only`: when `true`, this entry serves only `/v1/embeddings` (`serves_chat() == false`),
    /// never participates in chat/generate/stream selection, and acts as an automatic privacy-monotonic
    /// embedding route for chat providers that lack their own `embedding-model`.
    pub embedding_only: bool,
}

/// Why `private_inference` is invalid for `(class, auth_source)`, if it is.
pub fn private_inference_refusal(
    class: InferenceBackendClass,
    auth_source: ProviderAuthSource,
    private_inference: Option<bool>,
) -> Option<&'static str> {
    if private_inference != Some(true) {
        return None;
    }
    if class == InferenceBackendClass::AgentCli {
        return Some("private-inference: true is invalid on backend-class: agent-cli");
    }
    if auth_source == ProviderAuthSource::ChatGptOAuth {
        return Some("private-inference: true is invalid with auth-source: chatgpt-oauth");
    }
    None
}

/// The largest `model-context-windows` figure an entry may declare, in tokens.
pub const MAX_MODEL_CONTEXT_WINDOW: u32 = 100_000_000;
/// How many models one entry's `model-context-windows` may list.
pub const MAX_MODEL_CONTEXT_WINDOWS: usize = 64;
/// The longest model id `model-context-windows` takes, in bytes.
pub const MAX_MODEL_CONTEXT_WINDOW_ID_LEN: usize = 256;

/// Why `windows` is not a valid `model-context-windows` table, if it is not. The Client API
/// provider admin applies the same bounds (`client-api::provider_admin::
/// validate_model_context_windows`), so both refuse the same tables.
pub fn model_context_windows_refusal(windows: &BTreeMap<String, u32>) -> Option<String> {
    if windows.len() > MAX_MODEL_CONTEXT_WINDOWS {
        return Some(format!(
            "model-context-windows lists more than {MAX_MODEL_CONTEXT_WINDOWS} models"
        ));
    }
    for (model, window) in windows {
        if model.trim().is_empty()
            || model.len() > MAX_MODEL_CONTEXT_WINDOW_ID_LEN
            || model.chars().any(char::is_control)
        {
            return Some(
                "model-context-windows: a model id is empty, too long or holds a control character"
                    .into(),
            );
        }
        if *window == 0 || *window > MAX_MODEL_CONTEXT_WINDOW {
            return Some(format!(
                "model-context-windows: the window of {model} must be 1..={MAX_MODEL_CONTEXT_WINDOW} tokens"
            ));
        }
    }
    None
}

impl LlmProviderConfig {
    /// Whether the entry's credential is a Sign in with ChatGPT session
    /// (`auth-source: chatgpt-oauth`) rather than an API key.
    pub fn uses_chatgpt_sign_in(&self) -> bool {
        self.auth_source == ProviderAuthSource::ChatGptOAuth
    }

    /// The entry's `generate-timeout-secs` as a duration; `None` = the default budget.
    pub fn generate_timeout(&self) -> Option<Duration> {
        self.generate_timeout_secs
            .map(|secs| Duration::from_secs(u64::from(secs)))
    }

    /// Whether the entry sends its system messages as one (`system-messages: merge`).
    pub fn merges_system_messages(&self) -> bool {
        self.system_messages == Some(SystemMessages::Merge)
    }

    /// Whether this entry is a private inference route (`private-inference`, else the
    /// backend-class default).
    pub fn is_private(&self) -> bool {
        self.private_inference
            .unwrap_or_else(|| self.backend_class.private_by_default())
    }

    /// Whether this entry serves chat/generate/stream requests (`!self.embedding_only`).
    pub fn serves_chat(&self) -> bool {
        !self.embedding_only
    }

    /// Whether this entry is dedicated solely to embeddings (`self.embedding_only`).
    pub fn is_embedding_only(&self) -> bool {
        self.embedding_only
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LlmProviderConfigRaw {
    id: String,
    #[serde(default)]
    endpoint: String,
    #[serde(rename = "api-key-secret")]
    api_key_secret: String,
    #[serde(rename = "model-aliases")]
    model_aliases: HashMap<String, String>,
    #[serde(rename = "cost-per-mtoken-in")]
    cost_per_mtoken_in: f64,
    #[serde(rename = "cost-per-mtoken-out")]
    cost_per_mtoken_out: f64,
    #[serde(rename = "cost-per-mtoken-cache-read", default)]
    cost_per_mtoken_cache_read: Option<f64>,
    #[serde(rename = "cost-per-mtoken-cache-write", default)]
    cost_per_mtoken_cache_write: Option<f64>,
    #[serde(rename = "cost-per-mtoken-cache-write-1h", default)]
    cost_per_mtoken_cache_write_1h: Option<f64>,
    #[serde(rename = "rate-limit", default)]
    rate_limit: Option<RateLimit>,
    #[serde(rename = "retry-default", default)]
    retry_default: Option<RetryDefaults>,
    #[serde(default)]
    backend: Option<String>,
    #[serde(rename = "auth-scheme", default)]
    auth_scheme: Option<AuthScheme>,
    #[serde(rename = "backend-class", default)]
    backend_class: Option<InferenceBackendClass>,
    #[serde(rename = "embedding-model", default)]
    embedding_model: Option<String>,
    #[serde(default)]
    sidecar: Option<SidecarSpec>,
    #[serde(rename = "profile-id", default)]
    profile_id: Option<String>,
    #[serde(rename = "device-id", default)]
    device_id: Option<String>,
    #[serde(rename = "agent-cli", default)]
    agent_cli: Option<AgentCliSpec>,
    #[serde(rename = "auth-source", default)]
    auth_source: Option<ProviderAuthSource>,
    #[serde(rename = "generate-timeout-secs", default)]
    generate_timeout_secs: Option<u32>,
    #[serde(rename = "reasoning-effort", default)]
    reasoning_effort: Option<String>,
    #[serde(rename = "system-messages", default)]
    system_messages: Option<String>,
    #[serde(rename = "model-context-windows", default)]
    model_context_windows: BTreeMap<String, u32>,
    #[serde(rename = "private-inference", default)]
    private_inference: Option<bool>,
    #[serde(rename = "embedding-only", default)]
    embedding_only: bool,
}

impl TryFrom<LlmProviderConfigRaw> for LlmProviderConfig {
    type Error = String;

    fn try_from(raw: LlmProviderConfigRaw) -> Result<Self, Self::Error> {
        let mut backend_class = raw
            .backend_class
            .unwrap_or(InferenceBackendClass::CloudHttp);
        let mut backend: Option<ProviderBackend> = None;
        if let Some(s) = raw.backend.as_deref() {
            match s {
                "local" => {
                    if raw.backend_class == Some(InferenceBackendClass::CloudHttp) {
                        return Err(
                            "backend-class: cloud-http is incompatible with backend: local".into(),
                        );
                    }
                    if raw.backend_class == Some(InferenceBackendClass::MeshRemote) {
                        return Err(
                            "backend: local is incompatible with backend-class: mesh-remote".into(),
                        );
                    }
                    backend_class = InferenceBackendClass::Local;
                    backend = Some(ProviderBackend::OpenAiChat);
                }
                "openai-chat" => backend = Some(ProviderBackend::OpenAiChat),
                "openai-responses" => backend = Some(ProviderBackend::OpenAiResponses),
                "anthropic-messages" => backend = Some(ProviderBackend::AnthropicMessages),
                other => {
                    return Err(format!("unknown llm-providers[].backend value {other:?}"));
                }
            }
        }
        if backend_class == InferenceBackendClass::Local {
            if matches!(
                backend,
                Some(ProviderBackend::AnthropicMessages | ProviderBackend::OpenAiResponses)
            ) {
                return Err(
                    "backend-class: local is incompatible with backend: anthropic-messages or openai-responses"
                        .into(),
                );
            }
            if backend.is_none() {
                backend = Some(ProviderBackend::OpenAiChat);
            }
        }
        if backend_class == InferenceBackendClass::MeshRemote {
            if matches!(
                backend,
                Some(ProviderBackend::AnthropicMessages | ProviderBackend::OpenAiResponses)
            ) {
                return Err(
                    "backend-class: mesh-remote is incompatible with backend: anthropic-messages or openai-responses"
                        .into(),
                );
            }
            if backend.is_none() {
                backend = Some(ProviderBackend::OpenAiChat);
            }
            if raw.sidecar.is_some() {
                return Err("sidecar is invalid on backend-class: mesh-remote".into());
            }
            let device_id = raw.device_id.as_deref().unwrap_or("");
            if device_id.trim().is_empty() || device_id.contains('\0') {
                return Err(
                    "backend-class: mesh-remote requires a non-empty, non-whitespace device-id with no NUL bytes"
                        .into(),
                );
            }
        }
        if backend_class == InferenceBackendClass::AgentCli {
            if raw.agent_cli.is_none() {
                return Err(
                    "backend-class: agent-cli requires an agent-cli block (vendor + command)"
                        .into(),
                );
            }
            if raw.sidecar.is_some() {
                return Err("sidecar is invalid on backend-class: agent-cli".into());
            }
            if raw.device_id.is_some() {
                return Err("device-id is invalid on backend-class: agent-cli".into());
            }
            if matches!(
                backend,
                Some(ProviderBackend::AnthropicMessages | ProviderBackend::OpenAiResponses)
            ) {
                return Err(
                    "backend-class: agent-cli carries no wire dialect (omit backend)".into(),
                );
            }
            if backend.is_none() {
                backend = Some(ProviderBackend::OpenAiChat);
            }
        } else if raw.agent_cli.is_some() {
            return Err("agent-cli block is only valid on backend-class: agent-cli".into());
        }
        let auth_source = raw.auth_source.unwrap_or_default();
        if auth_source == ProviderAuthSource::ChatGptOAuth {
            if backend_class != InferenceBackendClass::CloudHttp {
                return Err(
                    "auth-source: chatgpt-oauth is only valid on backend-class: cloud-http".into(),
                );
            }
            match backend {
                None => backend = Some(ProviderBackend::OpenAiResponses),
                Some(ProviderBackend::OpenAiResponses) => {}
                Some(_) => {
                    return Err(
                        "auth-source: chatgpt-oauth requires backend: openai-responses".into(),
                    );
                }
            }
            if matches!(raw.auth_scheme, Some(scheme) if scheme != AuthScheme::Bearer) {
                return Err(
                    "auth-source: chatgpt-oauth sends a bearer token (omit auth-scheme)".into(),
                );
            }
            if raw.embedding_model.is_some() {
                return Err("embedding-model is invalid with auth-source: chatgpt-oauth".into());
            }
        }
        if let Some(secs) = raw.generate_timeout_secs {
            if !(MIN_GENERATE_TIMEOUT_SECS..=MAX_GENERATE_TIMEOUT_SECS).contains(&secs) {
                return Err(format!(
                    "generate-timeout-secs must be from {MIN_GENERATE_TIMEOUT_SECS} to \
                     {MAX_GENERATE_TIMEOUT_SECS} seconds (got {secs})"
                ));
            }
            if secs > max_generate_timeout_secs(auth_source) {
                return Err(format!(
                    "generate-timeout-secs must be at most {MAX_SIGN_IN_GENERATE_TIMEOUT_SECS} \
                     seconds with auth-source: chatgpt-oauth, whose requests are streamed \
                     exchanges that end after {MAX_SIGN_IN_GENERATE_TIMEOUT_SECS} s (got {secs})"
                ));
            }
            if let Some(why) = generate_timeout_refusal(backend_class) {
                return Err(why.into());
            }
        }
        let reasoning_effort = match raw.reasoning_effort.as_deref() {
            None => None,
            Some(s) => Some(ReasoningEffort::parse(s).ok_or_else(|| {
                format!(
                    "unknown llm-providers[].reasoning-effort value {s:?} (expected none, \
                     minimal, low, medium, high or xhigh)"
                )
            })?),
        };
        if reasoning_effort.is_some() {
            if let Some(why) = reasoning_effort_refusal(
                backend_class,
                effective_backend(&raw.id, backend),
                auth_source,
            ) {
                return Err(why.into());
            }
        }
        let system_messages = match raw.system_messages.as_deref() {
            None => None,
            Some(s) => Some(SystemMessages::parse(s).ok_or_else(|| {
                format!(
                    "unknown llm-providers[].system-messages value {s:?} (expected separate or \
                     merge)"
                )
            })?),
        };
        if system_messages.is_some() {
            if let Some(why) = system_messages_refusal(
                backend_class,
                effective_backend(&raw.id, backend),
                auth_source,
            ) {
                return Err(why.into());
            }
        }
        if let Some(why) = model_context_windows_refusal(&raw.model_context_windows) {
            return Err(why);
        }
        if let Some(why) =
            private_inference_refusal(backend_class, auth_source, raw.private_inference)
        {
            return Err(why.into());
        }
        if raw.embedding_only {
            if raw
                .embedding_model
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                return Err("embedding-only: true requires a non-empty embedding-model".into());
            }
            if auth_source == ProviderAuthSource::ChatGptOAuth
                || backend_class == InferenceBackendClass::AgentCli
                || matches!(backend, Some(ProviderBackend::AnthropicMessages))
            {
                return Err(
                    "embedding-only: true is invalid on backends without an embeddings API".into(),
                );
            }
        }
        Ok(Self {
            id: raw.id,
            endpoint: raw.endpoint,
            api_key_secret: raw.api_key_secret,
            model_aliases: raw.model_aliases,
            cost_per_mtoken_in: raw.cost_per_mtoken_in,
            cost_per_mtoken_out: raw.cost_per_mtoken_out,
            cost_per_mtoken_cache_read: raw.cost_per_mtoken_cache_read,
            cost_per_mtoken_cache_write: raw.cost_per_mtoken_cache_write,
            cost_per_mtoken_cache_write_1h: raw.cost_per_mtoken_cache_write_1h,
            rate_limit: raw.rate_limit,
            retry_default: raw.retry_default,
            backend,
            auth_scheme: raw.auth_scheme,
            backend_class,
            embedding_model: raw.embedding_model,
            sidecar: raw.sidecar,
            profile_id: raw.profile_id,
            device_id: raw.device_id,
            agent_cli: raw.agent_cli,
            auth_source,
            generate_timeout_secs: raw.generate_timeout_secs,
            reasoning_effort,
            system_messages,
            model_context_windows: raw.model_context_windows,
            private_inference: raw.private_inference,
            embedding_only: raw.embedding_only,
        })
    }
}

impl fmt::Debug for LlmProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmProviderConfig")
            .field("id", &self.id)
            .field("endpoint", &self.endpoint)
            .field("api_key_secret", &"<REDACTED>")
            .field("model_aliases", &self.model_aliases)
            .field("cost_per_mtoken_in", &self.cost_per_mtoken_in)
            .field("cost_per_mtoken_out", &self.cost_per_mtoken_out)
            .field(
                "cost_per_mtoken_cache_read",
                &self.cost_per_mtoken_cache_read,
            )
            .field(
                "cost_per_mtoken_cache_write",
                &self.cost_per_mtoken_cache_write,
            )
            .field(
                "cost_per_mtoken_cache_write_1h",
                &self.cost_per_mtoken_cache_write_1h,
            )
            .field("rate_limit", &self.rate_limit)
            .field("retry_default", &self.retry_default)
            .field("backend", &self.backend)
            .field("auth_scheme", &self.auth_scheme)
            .field("backend_class", &self.backend_class)
            .field("embedding_model", &self.embedding_model)
            .field("sidecar", &self.sidecar)
            .field("profile_id", &self.profile_id)
            .field("device_id", &self.device_id)
            .field("agent_cli", &self.agent_cli)
            .field("auth_source", &self.auth_source)
            .field("generate_timeout_secs", &self.generate_timeout_secs)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("system_messages", &self.system_messages)
            .field("model_context_windows", &self.model_context_windows)
            .field("private_inference", &self.private_inference)
            .field("embedding_only", &self.embedding_only)
            .finish()
    }
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    #[serde(rename = "requests-per-minute")]
    pub requests_per_minute: u64,
    #[serde(rename = "tokens-per-minute")]
    pub tokens_per_minute: u64,
}

#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RetryDefaults {
    pub max_retries: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CronConfig {
    pub max_jitter_ratio: f64,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GitConfig {
    pub gc_interval_hours: u64,
    pub max_tracked_file_mb: u64,
}

#[derive(Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum CircuitBreakerScope {
    Capability,
    ExecutionKind,
    Agent,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum CircuitBreakerState {
    Open,
    Closed,
    HalfOpen,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerSpec {
    pub scope: CircuitBreakerScope,
    pub target: String,
    pub state: CircuitBreakerState,
    #[serde(rename = "kill-existing", default)]
    pub kill_existing: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum MasterKeySource {
    /// The `keyring` OS credential store (legacy file keychain on macOS) with the env var
    /// as fallback; ciphertext in `<home>/.advance/secrets.json`.
    Keychain,
    /// The env var only; ciphertext in `<home>/.advance/secrets.json`.
    EnvVar,
    /// keychain-sync: master key AND every
    /// ciphertext row are synchronizable data-protection keychain items (iCloud Keychain
    /// carries them between devices); the home keeps only secret names. Env var first
    /// (unchanged contract), then the keychain master item; `master.key` / `secrets.json`
    /// are never used. Apple platforms only — elsewhere the secrets store fails closed.
    KeychainSync,
}

/// The optional `secrets.keychain` block (only valid with `master-key-source: keychain-sync`).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KeychainSyncConfig {
    /// `kSecAttrAccessGroup` of every item (`<TEAMID>.agents.advance.shared`); absent → the
    /// process's default access group.
    #[serde(rename = "access-group", default)]
    pub access_group: Option<String>,
    /// Item namespace (`agents.advance.<namespace>.{master,secrets}`); homes sharing a
    /// namespace share secret names. `^[A-Za-z0-9_-]{1,64}$`, default `default`.
    #[serde(default = "default_keychain_namespace")]
    pub namespace: String,
    /// `true` (default) → `kSecAttrSynchronizable` items (iCloud Keychain); `false` →
    /// ThisDeviceOnly items on this device (synced items are read through and never
    /// deleted).
    #[serde(default = "default_true")]
    pub synchronizable: bool,
}

fn default_keychain_namespace() -> String {
    "default".to_string()
}

fn default_true() -> bool {
    true
}

impl Default for KeychainSyncConfig {
    fn default() -> Self {
        Self {
            access_group: None,
            namespace: default_keychain_namespace(),
            synchronizable: true,
        }
    }
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    #[serde(rename = "master-key-source")]
    pub master_key_source: MasterKeySource,
    #[serde(rename = "env-var-name")]
    pub env_var_name: String,
    /// keychain-sync item settings; `None` = defaults (namespace `default`, synchronizable).
    /// Rejected by validation unless `master-key-source: keychain-sync`.
    #[serde(default)]
    pub keychain: Option<KeychainSyncConfig>,
    /// AC-15 caller-dependency allowlist (Wave-18 Lane-3, additive — CONTRACT-003).
    /// Maps a BARE cap agent-id (`HostCallContext.agent_id`, e.g. the
    /// production-stamped `root`) to the secret names that agent has
    /// declared a dependency on. When non-empty, the cli composition root
    /// (`register_secrets_capability`) registers the GATED `secret-exists`
    /// handler over a `DeclaredDependencyPolicy`, so a caller whose `agent_id`
    /// is absent (or whose requested name is not in its list) gets
    /// `secret-error::permission-denied`. Empty (the `#[serde(default)]`) →
    /// the permissive handler, byte-identical to pre-Wave-18 behaviour (the
    /// gate is operator-opt-in). Read once at boot; not hot-reloaded.
    #[serde(default)]
    pub dependencies: HashMap<String, Vec<String>>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UserMapping {
    pub id: String,
    pub channels: Vec<HashMap<String, String>>,
}

#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PostProcessorConfig {
    #[serde(rename = "llm-model")]
    pub llm_model: String,
    #[serde(rename = "llm-failure-cooldown-seconds")]
    pub llm_failure_cooldown_seconds: u64,
}

/// Auto-loop defaults (MODULE-015). Empty struct with `deny_unknown_fields` per §1.7
/// strict mode. Fields are added when MODULE-015 stabilizes its config schema.
#[derive(Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct AutoLoopDefaults {}

/// Slice AE (2026-05-09) — per-workspace SQLite index handle config.
/// Consumed by `bootstrap::RuntimeHost::new` to construct
/// `R2d2SqliteIndexHandle::with_tunables(workspace.join(db_path), pool_size, tunables)`.
///
/// Slice G (2026-05-09) extends the block with `wal-mode`, `embedding-dim`,
/// `recall-max-depth` for AC-19 hot-reload coverage. Each new field has a
/// `#[serde(default)]` function-form so omitting an individual subfield within
/// a present `database:` block yields the canonical default.
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// Path to the SQLite index database file. Resolves from the workspace
    /// root. `validate_config` rejects two specific shapes (Adversarial R1 W2 —
    /// prevents tampered-config redirection to attacker-chosen filesystem
    /// locations): (1) any path where `Path::is_absolute()` is true, and (2)
    /// any path containing a `..` segment. Other non-canonical relative
    /// shapes (e.g. paths with leading `./` or repeated separators) are
    /// accepted by the validator and resolved by `Path::join` semantics.
    /// Bootstrap rejects symlinks at this path (existing or dangling).
    #[serde(rename = "db-path")]
    pub db_path: String,
    /// r2d2 connection pool size. Range `1..=256` per `validate_config`.
    #[serde(rename = "pool-size")]
    pub pool_size: u32,
    /// Slice G (AC-19): when `true`, `R2d2SqliteIndexHandle::with_tunables`
    /// reads at pool build and threads into `PragmaCustomizer::new(true)`
    /// → `PRAGMA journal_mode = WAL`. When `false`, `PRAGMA journal_mode =
    /// MEMORY`. Hot-reload is snapshot-observable but does NOT re-pragma
    /// live connections (PragmaCustomizer is per-pool, not per-checkout) —
    /// MODULE-001 §2.10 documents this honestly.
    #[serde(rename = "wal-mode", default = "default_wal_mode")]
    pub wal_mode: bool,
    /// Slice G (AC-19): dimension count for sqlite-vec virtual tables.
    /// Range `1..=8192`. Hot-reloadable per call: all 4 R2d2 impls in the
    /// database crate read `tunables.current().embedding_dim` per write
    /// (handle.upsert_*), per query (recall, unified_search), and per
    /// rebuild (rebuild.embed_or_skip). Operator note: vec0 columns are
    /// dimension-typed at CREATE time, so changing this value at runtime
    /// requires also rebuilding the vector index.
    #[serde(rename = "embedding-dim", default = "default_embedding_dim")]
    pub embedding_dim: u32,
    /// Slice G (AC-19): max ancestor-walk depth for recall directory
    /// aggregation (PRD §8.3.4). Range `1..=10` (PRD-default 3; ceiling
    /// caps the path-explosion factor). Hot-reloadable per call:
    /// `R2d2RecallImpl::recall` reads `tunables.current().recall_max_depth`
    /// and threads through `recall_blocking` + `descend_into_dirs`.
    #[serde(rename = "recall-max-depth", default = "default_recall_max_depth")]
    pub recall_max_depth: u32,
}

fn default_wal_mode() -> bool {
    true
}
fn default_embedding_dim() -> u32 {
    768
}
fn default_recall_max_depth() -> u32 {
    3
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            db_path: ".runtime/index.db".to_string(),
            pool_size: 4,
            wal_mode: default_wal_mode(),
            embedding_dim: default_embedding_dim(),
            recall_max_depth: default_recall_max_depth(),
        }
    }
}

// ---------------------------------------------------------------------------
// PackConfig (Pack lane P1, 2026-09-15) — MODULE-018 §2.10 pack-system
// config surface (`pack:` block, CONTRACT-003 additive extension).
// ---------------------------------------------------------------------------

/// `pack:` block of `runtime-config.yaml`. Every field defaults, so the block
/// is optional (see `RuntimeConfig.pack`). Shape-validated by
/// [`PackConfig::validate`]; `load_config` applies the same rules through
/// `validate_config`, so a bad block never loads.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackConfig {
    /// Packs dir, RELATIVE to the workspace root (the composition root joins it).
    /// Same shape rules as `database.db-path`: absolute paths and `..` segments
    /// are rejected (tampered-config redirection). Default `.advance/packs`.
    #[serde(rename = "packs-dir", default = "default_packs_dir")]
    pub packs_dir: String,
    /// Wall-clock bound on the installer's step-② fetch (git clone / registry
    /// download), in seconds; `1..=3600`. Default 120 (the `Installer` default).
    #[serde(
        rename = "fetch-timeout-sec",
        default = "default_pack_fetch_timeout_sec"
    )]
    pub fetch_timeout_sec: u64,
    /// Admin approval policy for packs that declare `required-capabilities`.
    /// There is deliberately NO auto-approve variant: production never approves
    /// a capability grant unattended.
    #[serde(default)]
    pub approval: PackApprovalPolicy,
    /// Lane P3 (#6 signed manifests): ed25519 public keys, 64 hex chars each.
    /// P1 validates the shape only.
    #[serde(rename = "trust-roots", default)]
    pub trust_roots: Vec<String>,
    /// Lane P3 (#3 HTTPS registry): `https://…` for any host, or `http://` for a
    /// loopback host only (`127.0.0.0/8`, `::1`, `localhost`). P1 validates the
    /// shape only.
    #[serde(rename = "registry-url", default)]
    pub registry_url: Option<String>,
}

/// `pack.approval` policy. Kebab-case in YAML: `interactive` | `auto-reject`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum PackApprovalPolicy {
    /// Prompt the operator on stdin (`InteractiveApproval`).
    #[default]
    Interactive,
    /// Refuse any pack that needs approval (`AutoReject`) — unattended installs.
    AutoReject,
}

fn default_packs_dir() -> String {
    ".advance/packs".to_string()
}
fn default_pack_fetch_timeout_sec() -> u64 {
    120
}

impl Default for PackConfig {
    fn default() -> Self {
        Self {
            packs_dir: default_packs_dir(),
            fetch_timeout_sec: default_pack_fetch_timeout_sec(),
            approval: PackApprovalPolicy::default(),
            trust_roots: Vec::new(),
            registry_url: None,
        }
    }
}

impl PackConfig {
    /// Upper bound on `fetch-timeout-sec` (one hour).
    pub const MAX_FETCH_TIMEOUT_SEC: u64 = 3600;

    /// Shape validation (standalone form). The error names the offending
    /// field; the path is the generic `runtime-config.yaml` because this form
    /// has no file context — `load_config` reports the real path.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_message().map_err(|msg| ConfigError::IoError {
            path: PathBuf::from("runtime-config.yaml"),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, msg),
        })
    }

    /// The single source of the `pack:` shape rules; `validate_config` wraps the
    /// message under the real config path.
    pub(crate) fn validate_message(&self) -> Result<(), String> {
        let dir = &self.packs_dir;
        if dir.trim().is_empty() || dir.contains('\0') {
            return Err(
                "pack.packs-dir must be non-empty, non-whitespace, and contain no NUL bytes".into(),
            );
        }
        if std::path::Path::new(dir).is_absolute() {
            return Err("pack.packs-dir must be relative to the workspace root (absolute paths are rejected to prevent tampered-config redirection)".into());
        }
        if dir.split(['/', '\\']).any(|seg| seg == "..") {
            return Err("pack.packs-dir must not contain `..` segments (path traversal is rejected to prevent tampered-config redirection)".into());
        }
        if self.fetch_timeout_sec == 0 || self.fetch_timeout_sec > Self::MAX_FETCH_TIMEOUT_SEC {
            return Err("pack.fetch-timeout-sec must be in [1, 3600]".into());
        }
        for (i, root) in self.trust_roots.iter().enumerate() {
            let valid_composite_pk =
                root.len() == 3968 && root.bytes().all(|b| b.is_ascii_hexdigit());
            let valid_sha256_fp = root
                .strip_prefix("sha256:")
                .is_some_and(|fp| fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit()));
            if !valid_composite_pk && !valid_sha256_fp {
                return Err(format!(
                    "pack.trust-roots[{i}] must be a 3968-hex-char ed25519-mldsa65 composite public key or `sha256:<64-hex>` fingerprint"
                ));
            }
        }
        if let Some(url) = &self.registry_url {
            validate_pack_registry_url(url)?;
        }
        Ok(())
    }
}

/// `https://<host>…` for any host; `http://<host>…` only when `<host>` is a
/// loopback address (`127.0.0.0/8`, `::1`) or `localhost`. Userinfo
/// (`user:pass@`) is rejected outright (credentials never belong in config).
fn validate_pack_registry_url(url: &str) -> Result<(), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "pack.registry-url must be an http(s) URL".to_string())?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("pack.registry-url has no host".into());
    }
    if authority.contains('@') {
        return Err("pack.registry-url must not carry userinfo (`user:pass@`)".into());
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority
            .rsplit_once(':')
            .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(authority)
    };
    if host.is_empty() {
        return Err("pack.registry-url has no host".into());
    }
    match scheme {
        "https" => Ok(()),
        "http" if is_loopback_host(host) => Ok(()),
        "http" => Err(
            "pack.registry-url: plain http is allowed only for loopback hosts (127.0.0.0/8, ::1, localhost)"
                .into(),
        ),
        _ => Err("pack.registry-url must use https:// (or http:// on a loopback host)".into()),
    }
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// McpConfig — the `mcp:` block (CONTRACT-003 additive extension): where the
// operator's MCP server files live and the bounds of the MCP client.
// ---------------------------------------------------------------------------

/// `mcp:` block of `runtime-config.yaml`: the MCP client the daemon composes
/// for an agent that declares the `mcp` capability. Every field defaults, so
/// the block is optional (see `RuntimeConfig.mcp`). Shape-validated by
/// [`McpConfig::validate`]; `load_config` applies the same rules through
/// `validate_config`, so a bad block never loads.
///
/// The block is read when the daemon starts: a later edit is reported by
/// [`config_sections_changed`] as `"mcp"` and takes effect at the next start.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct McpConfig {
    /// Directory of the operator's MCP server files (`*.yaml`, one server
    /// each), RELATIVE to the workspace root and inside its `.advance/`
    /// directory. A server file can start a process on the host, so it must
    /// lie where no agent can write: cap-fs hides `.advance/` from every
    /// agent. Absolute paths and `..` segments are rejected as for
    /// `pack.packs-dir` (tampered-config redirection), and so is a directory
    /// that is not below `.advance/`. Default `.advance/mcp-servers`.
    #[serde(default = "default_mcp_servers_dir")]
    pub servers_dir: String,
    /// Whether a server file may declare a `stdio` transport (a subprocess the
    /// daemon starts). `false` refuses every stdio server. Default `true`.
    #[serde(default = "default_true")]
    pub allow_stdio: bool,
    /// Budget for one request to a server, in seconds; `1..=300`. Default 30.
    #[serde(default = "default_mcp_request_timeout_sec")]
    pub request_timeout_sec: u64,
    /// Budget for connecting a server (starting a stdio server and completing
    /// the `initialize` exchange), in seconds; `1..=120`. Default 10.
    #[serde(default = "default_mcp_startup_timeout_sec")]
    pub startup_timeout_sec: u64,
    /// Largest result a call returns, in bytes; a larger one fails the call.
    /// `1..=4194304` (the transports carry at most 4 MiB). Default 4194304.
    #[serde(default = "default_mcp_max_result_bytes")]
    pub max_result_bytes: usize,
    /// `true` connects the servers the root agent's `mcp` grants reach and
    /// lists their tools in the background once the daemon has started.
    /// `false` (the default) connects a server on its first use.
    #[serde(default)]
    pub warm_tool_cache: bool,
}

fn default_mcp_servers_dir() -> String {
    ".advance/mcp-servers".to_string()
}
fn default_mcp_request_timeout_sec() -> u64 {
    30
}
fn default_mcp_startup_timeout_sec() -> u64 {
    10
}
fn default_mcp_max_result_bytes() -> usize {
    McpConfig::MAX_RESULT_BYTES
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            servers_dir: default_mcp_servers_dir(),
            allow_stdio: true,
            request_timeout_sec: default_mcp_request_timeout_sec(),
            startup_timeout_sec: default_mcp_startup_timeout_sec(),
            max_result_bytes: default_mcp_max_result_bytes(),
            warm_tool_cache: false,
        }
    }
}

impl McpConfig {
    /// Upper bound on `request-timeout-sec` (five minutes).
    pub const MAX_REQUEST_TIMEOUT_SEC: u64 = 300;
    /// Upper bound on `startup-timeout-sec` (two minutes).
    pub const MAX_STARTUP_TIMEOUT_SEC: u64 = 120;
    /// Upper bound on `max-result-bytes`: what one stdio line or one http
    /// response body carries at most (4 MiB).
    pub const MAX_RESULT_BYTES: usize = 4 * 1024 * 1024;

    /// Shape validation (standalone form). The error names the offending
    /// field; the path is the generic `runtime-config.yaml` because this form
    /// has no file context — `load_config` reports the real path.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_message().map_err(|msg| ConfigError::IoError {
            path: PathBuf::from("runtime-config.yaml"),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, msg),
        })
    }

    /// The single source of the `mcp:` shape rules; `validate_config` wraps the
    /// message under the real config path.
    pub(crate) fn validate_message(&self) -> Result<(), String> {
        let dir = &self.servers_dir;
        if dir.trim().is_empty() || dir.contains('\0') {
            return Err(
                "mcp.servers-dir must be non-empty, non-whitespace, and contain no NUL bytes"
                    .into(),
            );
        }
        if std::path::Path::new(dir).is_absolute() {
            return Err("mcp.servers-dir must be relative to the workspace root (absolute paths are rejected to prevent tampered-config redirection)".into());
        }
        if dir.split(['/', '\\']).any(|seg| seg == "..") {
            return Err("mcp.servers-dir must not contain `..` segments (path traversal is rejected to prevent tampered-config redirection)".into());
        }
        if !is_below_advance_dir(dir) {
            return Err("mcp.servers-dir must be a directory inside `.advance/` (a server file can start a process on the host, and agents cannot write there)".into());
        }
        if self.request_timeout_sec == 0 || self.request_timeout_sec > Self::MAX_REQUEST_TIMEOUT_SEC
        {
            return Err("mcp.request-timeout-sec must be in [1, 300]".into());
        }
        if self.startup_timeout_sec == 0 || self.startup_timeout_sec > Self::MAX_STARTUP_TIMEOUT_SEC
        {
            return Err("mcp.startup-timeout-sec must be in [1, 120]".into());
        }
        if self.max_result_bytes == 0 || self.max_result_bytes > Self::MAX_RESULT_BYTES {
            return Err("mcp.max-result-bytes must be in [1, 4194304] (4 MiB)".into());
        }
        Ok(())
    }
}

/// Whether `dir`, a relative path without `..` segments, names a directory
/// below the workspace's `.advance/` directory (not `.advance` itself). The
/// name is compared exactly: `.Advance` or `.advance ` is another directory.
fn is_below_advance_dir(dir: &str) -> bool {
    use std::path::Component;
    let mut components = Path::new(dir)
        .components()
        .filter(|component| !matches!(component, Component::CurDir));
    matches!(components.next(), Some(Component::Normal(first)) if first == ".advance")
        && components.next().is_some()
}

// ---------------------------------------------------------------------------
// SecurityConfig (Wave-16 Lane-4, 2026-06-25) — MODULE-012 AC-17.
// CONTRACT-003 additive `security:` block. Snake_case keys match the §1.5 AC-17
// criterion. Each sub-struct's Default mirrors the cap-http compile-time constant
// exactly, so an absent `security:` block reproduces prior behaviour byte-for-byte.
// `validate_config` bounds every knob (lower AND upper) fail-closed.
// ---------------------------------------------------------------------------

/// `security.leak_detector.*` — LeakDetector scan cap (hot-reload **live**:
/// read per-scan via the injected `with_scan_cap_source` closure at the cli site).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LeakDetectorConfig {
    /// Max bytes scanned per input. Range `[1, 64 MiB]` (`validate_config`).
    /// Default mirrors `cap_http::leak_detector::MAX_SCAN_BYTES` (1 MiB).
    #[serde(default = "default_max_scan_bytes")]
    pub max_scan_bytes: usize,
}

fn default_max_scan_bytes() -> usize {
    1024 * 1024
}

impl Default for LeakDetectorConfig {
    fn default() -> Self {
        Self {
            max_scan_bytes: default_max_scan_bytes(),
        }
    }
}

/// `security.ssrf.*` — SSRF DNS tunables (hot-reload **live**: timeout read
/// per-resolve, ttl read per-lookup at the freshness check).
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SsrfConfig {
    /// DNS resolution cache TTL (seconds). Range `[0, 86_400]`. Default mirrors
    /// `cap_http::ssrf::DEFAULT_DNS_CACHE_TTL_SECS` (300).
    #[serde(default = "default_dns_cache_ttl_seconds")]
    pub dns_cache_ttl_seconds: u64,
    /// DNS lookup timeout (ms). Range `[1, 60_000]`. Default mirrors
    /// `cap_http::ssrf::DEFAULT_DNS_TIMEOUT_MS` (50).
    #[serde(default = "default_dns_timeout_ms")]
    pub dns_timeout_ms: u64,
}

fn default_dns_cache_ttl_seconds() -> u64 {
    300
}
fn default_dns_timeout_ms() -> u64 {
    50
}

impl Default for SsrfConfig {
    fn default() -> Self {
        Self {
            dns_cache_ttl_seconds: default_dns_cache_ttl_seconds(),
            dns_timeout_ms: default_dns_timeout_ms(),
        }
    }
}

/// `security.rate_limit.*` — per-component HTTP rate limit (hot-reload **live**:
/// read per-check). NOTE: the limiter divides by `per_component_rps`, so
/// `validate_config` requires it finite & in `(0, MAX_RPS]` (fail-closed).
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    /// Requests/sec per component. Range `(0, 1_000_000]`, must be finite.
    /// Default mirrors `cap_http::rate_limit::DEFAULT_PER_COMPONENT_RPS` (10.0).
    #[serde(default = "default_per_component_rps")]
    pub per_component_rps: f64,
}

fn default_per_component_rps() -> f64 {
    10.0
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            per_component_rps: default_per_component_rps(),
        }
    }
}

/// `security.action_validator.*` — oversized-action threshold. **SNAPSHOT**
/// (read once at agent-loop construction, NOT live) to preserve the CONTRACT-113
/// `ActionValidator` determinism invariant (same input → same output).
#[derive(Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActionValidatorConfig {
    /// Max `AgentAction.payload` bytes. Range `[1, 64 MiB]`. Default mirrors
    /// `cap_http::action_validator::DEFAULT_MAX_MESSAGE_SIZE_BYTES` (1 MiB).
    #[serde(default = "default_action_max_message_size")]
    pub max_message_size: usize,
}

fn default_action_max_message_size() -> usize {
    1024 * 1024
}

impl Default for ActionValidatorConfig {
    fn default() -> Self {
        Self {
            max_message_size: default_action_max_message_size(),
        }
    }
}

/// `security:` block — MODULE-012 AC-17 (CONTRACT-003 additive extension).
#[derive(Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    #[serde(default)]
    pub leak_detector: LeakDetectorConfig,
    #[serde(default)]
    pub ssrf: SsrfConfig,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub action_validator: ActionValidatorConfig,
}

/// MODULE-023 GenUI configuration (CONTRACT-003 additive, default-OFF).
///
/// AC-29 claims only `enabled`. The other three keys exist so product YAML
/// that uses MODULE-023 §2.10 / CONTRACT-003 names parses under
/// `deny_unknown_fields`. Snake_case is primary; kebab-case remains an alias.
#[derive(Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct GenUiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(alias = "max-document-bytes", default = "default_max_document_bytes")]
    pub max_document_bytes: usize,
    #[serde(alias = "mcp-apps-enabled", default)]
    pub mcp_apps_enabled: bool,
    /// Parse-only. No catalog-admission claim.
    #[serde(alias = "catalog-extensions", default)]
    pub catalog_extensions: Vec<serde_json::Value>,
}

fn default_max_document_bytes() -> usize {
    262_144
}

impl Default for GenUiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_document_bytes: default_max_document_bytes(),
            mcp_apps_enabled: false,
            catalog_extensions: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// RuntimeConfigProvider trait (CONTRACT-003)
// ---------------------------------------------------------------------------

// CONTRACT-003 — RuntimeConfigProvider
/// Provides access to the current runtime configuration and a subscription
/// channel for hot-reload notifications.
pub trait RuntimeConfigProvider: Send + Sync {
    /// Returns the current configuration snapshot.
    fn current(&self) -> Arc<RuntimeConfig>;

    /// Subscribes to configuration change notifications. Each time the config
    /// file is modified and successfully re-parsed with a different value, the
    /// new `Arc<RuntimeConfig>` is sent through the returned receiver.
    ///
    /// The channel is bounded (`SUBSCRIBER_CHANNEL_CAPACITY`); subscribers that
    /// fall behind will lose updates (try_send drops on full) instead of causing
    /// unbounded memory growth. Always call `current()` after receiving an update
    /// to reconcile with the latest config.
    fn subscribe(&self) -> mpsc::Receiver<Arc<RuntimeConfig>>;

    /// Returns the last load or parse error that occurred during a hot-reload
    /// attempt (or `None` if the last reload succeeded). Provides observability
    /// for adversarial tampering / corrupted config files — no more silent drops.
    ///
    /// Hotreload pre-build (2026-06-10): ALSO records a reload-event emitter
    /// panic (see `RuntimeConfigWatcher::set_event_emitter`). In that case the
    /// reload itself SUCCEEDED (the new config is applied); the record reports
    /// the emission failure, and the next clean reload clears it.
    fn last_error(&self) -> Option<String>;
}

// ---------------------------------------------------------------------------
// Reload-event emission (hotreload pre-build, 2026-06-10)
// ---------------------------------------------------------------------------

/// Canonical event type emitted on every APPLIED runtime-config hot-reload.
///
/// MUST stay byte-identical to `taxonomy::extensions::RUNTIME_CONFIG_RELOADED`
/// in `crates/event-bus/src/taxonomy.rs` (the source of truth). The constant is
/// redefined locally — NOT imported — because runtime deliberately takes no
/// dependency edge on event-bus (the `trigger_emit.rs` dependency-avoidance
/// precedent); there is no compile-time cross-crate guard, so drift would only
/// surface in the event-bus taxonomy-coverage tests.
pub const RUNTIME_CONFIG_RELOADED_EVENT_TYPE: &str = "runtime.config_reloaded";

/// Names of the top-level `runtime-config.yaml` sections that differ between
/// two parsed configs, in canonical kebab-case YAML spelling.
///
/// Exhaustively destructures [`RuntimeConfig`] so that adding a 15th section
/// without extending this diff is a COMPILE ERROR, not a silent payload gap.
pub fn config_sections_changed(old: &RuntimeConfig, new: &RuntimeConfig) -> Vec<&'static str> {
    let RuntimeConfig {
        wasm,
        llm_providers,
        cron,
        git,
        circuit_breakers,
        secrets,
        users,
        post_processor,
        auto_loop_defaults,
        database,
        tools,
        web,
        channels,
        run_budget,
        security,
        genui,
        pack,
        mcp,
        context_loading,
    } = old;
    let mut changed = Vec::new();
    if wasm != &new.wasm {
        changed.push("wasm");
    }
    if llm_providers != &new.llm_providers {
        changed.push("llm-providers");
    }
    if cron != &new.cron {
        changed.push("cron");
    }
    if git != &new.git {
        changed.push("git");
    }
    if circuit_breakers != &new.circuit_breakers {
        changed.push("circuit-breakers");
    }
    if secrets != &new.secrets {
        changed.push("secrets");
    }
    if users != &new.users {
        changed.push("users");
    }
    if post_processor != &new.post_processor {
        changed.push("post-processor");
    }
    if auto_loop_defaults != &new.auto_loop_defaults {
        changed.push("auto-loop-defaults");
    }
    if database != &new.database {
        changed.push("database");
    }
    if tools != &new.tools {
        changed.push("tools");
    }
    if web != &new.web {
        changed.push("web");
    }
    if channels != &new.channels {
        changed.push("channels");
    }
    if run_budget != &new.run_budget {
        changed.push("run-budget");
    }
    if security != &new.security {
        changed.push("security");
    }
    if genui != &new.genui {
        changed.push("genui");
    }
    if pack != &new.pack {
        changed.push("pack");
    }
    if mcp != &new.mcp {
        changed.push("mcp");
    }
    if context_loading != &new.context_loading {
        changed.push("context-loading");
    }
    changed
}

/// Convert a caught panic payload into a diagnostic message, neutralizing
/// hostile payloads: `String`/`&str` payloads are extracted and dropped
/// normally (their `Drop` cannot panic); UNKNOWN payload types are
/// `mem::forget`-ten — a `panic_any` payload whose own `Drop` panics would
/// otherwise re-panic outside the enclosing `catch_unwind` and kill the
/// bridge task. The forget leaks at most one small allocation per panicking
/// emit, rate-limited by real config-file changes (disclosed residual; the
/// no-leak property holds only for the common `String`/`&str` case).
fn panic_payload_to_message(payload: Box<dyn std::any::Any + Send>) -> String {
    match payload.downcast::<String>() {
        Ok(s) => *s,
        Err(payload) => match payload.downcast::<&'static str>() {
            Ok(s) => (*s).to_string(),
            Err(payload) => {
                std::mem::forget(payload);
                "non-string panic payload (forgotten)".to_string()
            }
        },
    }
}

// ---------------------------------------------------------------------------
// RuntimeConfigWatcher
// ---------------------------------------------------------------------------

/// Shared state between the `RuntimeConfigWatcher` owner and the bridge task.
struct WatcherInner {
    path: PathBuf,
    current: RwLock<Arc<RuntimeConfig>>,
    subscribers: Mutex<Vec<mpsc::Sender<Arc<RuntimeConfig>>>>,
    /// Last reload failure (None if the most recent reload succeeded). Surfaces
    /// adversarial tampering / corrupted config to operators via `last_error()`.
    /// Hotreload pre-build (2026-06-10): ALSO records reload-event emitter
    /// panics (an emitter panic does not fail the reload itself — the new
    /// config is already applied — but it is operator-visible here).
    last_error: Mutex<Option<String>>,
    /// Optional `runtime.config_reloaded` sink (hotreload pre-build,
    /// 2026-06-10). `None` until [`RuntimeConfigWatcher::set_event_emitter`]
    /// is called; the bridge task emits on every APPLIED reload while set.
    /// Locked with poison-RECOVERY (`unwrap_or_else(into_inner)`) — never
    /// `.expect` — so no panic path can brick the bridge through this Mutex.
    emitter: Mutex<Option<Arc<dyn EventBusEmit>>>,
    /// Drop-gate for the emitter (hotreload pre-build, 2026-06-10): set
    /// `false` by `RuntimeConfigWatcher::drop`. After the watcher owner drops,
    /// the bridge task drains up to `EVENT_BRIDGE_CHANNEL_CAPACITY` queued
    /// filesystem events before exiting; this gate keeps that post-drop drain
    /// from publishing phantom `runtime.config_reloaded` events. Check-then-act:
    /// at most ONE in-flight emit whose gate check passed before the store can
    /// still land after drop — consumers must not assert zero-post-drop events.
    emitter_live: AtomicBool,
}

/// Watches `/.advance/runtime-config.yaml` for changes and publishes updates.
///
/// The `notify::RecommendedWatcher` watches the parent directory to support
/// atomic rename/create patterns (editors that write to a temp file then rename).
///
/// Debug impl omits the watcher/task internals (not useful for diagnostics).
///
/// [`RuntimeConfigWatcher::stop`] ends every part of it (OS watcher, poll task,
/// bridge task, subscriber channels) while the owner still holds it; without
/// `stop` they end once the last `Arc` drops, as before.
pub struct RuntimeConfigWatcher {
    inner: Arc<WatcherInner>,
    /// The OS file watcher; `None` once [`RuntimeConfigWatcher::stop`] dropped it.
    watcher: Mutex<Option<RecommendedWatcher>>,
    /// The bridge task; taken and joined by [`RuntimeConfigWatcher::stop`].
    bridge: Mutex<Option<JoinHandle<()>>>,
    /// The fingerprint poll task; taken and joined by `stop`, aborted by `Drop`.
    poll: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for RuntimeConfigWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeConfigWatcher")
            .field("path", &self.inner.path)
            .finish_non_exhaustive()
    }
}

impl RuntimeConfigWatcher {
    /// Parse + validate `path` exactly as [`Self::new`] does (absolute, regular file,
    /// no ancestor symlink).
    fn open_validated(path: impl Into<PathBuf>) -> Result<(PathBuf, RuntimeConfig), ConfigError> {
        let path = path.into();

        // Must be absolute — relative paths have no stable ancestor chain to audit.
        if !path.is_absolute() {
            return Err(ConfigError::IoError {
                path: path.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "config path must be absolute",
                ),
            });
        }

        // Reject a symlink at the leaf BEFORE canonicalize (R12): canonicalize
        // would follow it and erase the evidence. This catches the leaf-swap case.
        let lmeta = std::fs::symlink_metadata(&path).map_err(io_err(&path))?;
        check_is_regular_file(&path, lmeta.file_type())?;

        // Canonicalize to resolve system-managed structural symlinks (e.g.,
        // /var → /private/var on macOS), then reject if the CANONICAL path has
        // any ancestor symlinks. This closes the parent-directory symlink-swap
        // attack (R13 Critical) while tolerating legitimate system symlinks.
        let canonical = std::fs::canonicalize(&path).map_err(io_err(&path))?;
        let path = canonical;
        check_no_ancestor_symlinks_parents(&path)?;

        let config = load_config(&path)?;
        Ok((path, config))
    }

    /// Parse the config file at `path` and start watching for changes.
    pub async fn new(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let (path, config) = Self::open_validated(path)?;

        let inner = Arc::new(WatcherInner {
            path: path.clone(),
            current: RwLock::new(Arc::new(config)),
            subscribers: Mutex::new(Vec::new()),
            last_error: Mutex::new(None),
            emitter: Mutex::new(None),
            emitter_live: AtomicBool::new(true),
        });

        // Bridge: notify callback → tokio::sync::mpsc → bridge task.
        // The callback filters events by path before enqueueing. Channel is
        // BOUNDED so a rapid-rewrite attack cannot accumulate unbounded events
        // before the bridge drains (R13 Critical). On full, events are dropped
        // and last_error is set so the operator can observe the DoS.
        let (event_tx, mut event_rx) = mpsc::channel::<Event>(EVENT_BRIDGE_CHANNEL_CAPACITY);

        let poll_tx = event_tx.clone();
        let poll_path = path.clone();
        let poll_inner = Arc::clone(&inner);
        let config_path = path.clone();
        let callback_inner = Arc::clone(&inner);
        let mut watcher = RecommendedWatcher::new(
            move |result: Result<Event, notify::Error>| match result {
                Ok(event) => {
                    if is_relevant_event(&event, &config_path) {
                        // try_send: drop on full to cap memory; record saturation.
                        if let Err(mpsc::error::TrySendError::Full(_)) = event_tx.try_send(event) {
                            *callback_inner.last_error.lock().expect("Mutex poisoned") = Some(
                                "event bridge saturated; filesystem events are being dropped"
                                    .to_string(),
                            );
                        }
                    }
                }
                Err(e) => {
                    *callback_inner.last_error.lock().expect("Mutex poisoned") =
                        Some(format!("notify backend error: {e}"));
                }
            },
            notify::Config::default(),
        )
        .map_err(|e| ConfigError::WatchError { source: e })?;

        // Watch the parent directory to catch rename/create patterns.
        let watch_dir = path.parent().unwrap_or_else(|| Path::new("/"));
        watcher
            .watch(watch_dir, RecursiveMode::NonRecursive)
            .map_err(|e| ConfigError::WatchError { source: e })?;

        // Secondary file-fingerprint poll: platform notify backends may miss
        // same-path rewrites under isolated temp dirs. Polling feeds the same
        // bounded bridge so reload validation, dedup, and fail-closed errors
        // remain single-sourced.
        let poll_handle = tokio::spawn(async move {
            let mut last = config_file_fingerprint(&poll_path);
            let mut interval = tokio::time::interval(Duration::from_millis(100));
            loop {
                interval.tick().await;
                let current = config_file_fingerprint(&poll_path);
                if current == last {
                    continue;
                }
                last = current;

                let event = Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Any)))
                    .add_path(poll_path.clone());
                match poll_tx.try_send(event) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        *poll_inner.last_error.lock().expect("Mutex poisoned") = Some(
                            "event bridge saturated; filesystem events are being dropped"
                                .to_string(),
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                }
            }
        });

        // Spawn the bridge task that processes filesystem events.
        let bridge_inner = Arc::clone(&inner);
        let bridge_handle = tokio::spawn(async move {
            while let Some(_event) = event_rx.recv().await {
                // Event already filtered by path in the notify callback.
                // Re-parse asynchronously; on failure, record the error so operators
                // can observe tampering/corruption instead of silently retaining stale config.
                // Re-check ancestor symlinks on every reload — the startup check
                // alone doesn't prevent a post-startup attacker from swapping an
                // ancestor to a symlink (R14 Critical). This uses blocking fs ops
                // inside the async task, but they're <1ms on typical filesystems
                // and bounded by ancestor count.
                let ancestor_result = {
                    let path_ref = bridge_inner.path.clone();
                    tokio::task::spawn_blocking(move || {
                        check_no_ancestor_symlinks_parents(&path_ref)
                    })
                    .await
                    .unwrap_or_else(|e| {
                        Err(ConfigError::IoError {
                            path: bridge_inner.path.clone(),
                            source: std::io::Error::other(e.to_string()),
                        })
                    })
                };
                if let Err(e) = ancestor_result {
                    *bridge_inner.last_error.lock().expect("Mutex poisoned") = Some(e.to_string());
                    continue;
                }

                let new_config = match load_config_async(&bridge_inner.path).await {
                    Ok(c) => {
                        *bridge_inner.last_error.lock().expect("Mutex poisoned") = None;
                        c
                    }
                    Err(e) => {
                        *bridge_inner.last_error.lock().expect("Mutex poisoned") =
                            Some(e.to_string());
                        continue;
                    }
                };

                let current_arc = {
                    let guard = bridge_inner.current.read().expect("RwLock poisoned");
                    Arc::clone(&guard)
                };

                if *current_arc == new_config {
                    continue;
                }

                let new_arc = Arc::new(new_config);

                // Update `current` under a short write-lock critical section,
                // then release before fan-out so subscribers iterating over N
                // channels don't block readers on `current()` (R13 Warning).
                {
                    let mut current_guard = bridge_inner.current.write().expect("RwLock poisoned");
                    *current_guard = Arc::clone(&new_arc);
                }
                // Now fan-out with only the subscribers mutex held.
                {
                    let mut subs = bridge_inner.subscribers.lock().expect("Mutex poisoned");
                    subs.retain(|tx| match tx.try_send(Arc::clone(&new_arc)) {
                        Ok(()) => true,
                        Err(mpsc::error::TrySendError::Full(_)) => true,
                        Err(mpsc::error::TrySendError::Closed(_)) => false,
                    });
                }

                // Hotreload pre-build (2026-06-10): emit `runtime.config_reloaded`
                // AFTER swap + fan-out (existing hardened logic above is
                // untouched). `current_arc` (pre-swap) and `new_arc` are both
                // in scope, and this bridge task is the SOLE `current` writer,
                // so the diff is exact. The dedup `continue` above guarantees
                // a non-empty diff in practice; the is_empty skip is defensive.
                {
                    // Clone the emitter out under the guard, then RELEASE the
                    // guard before any emit/drop — a panicking emitter must
                    // never poison this Mutex (it is also locked with poison
                    // recovery as a second line of defense).
                    let emitter = {
                        let guard = bridge_inner
                            .emitter
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        guard.clone()
                    };
                    if let Some(em) = emitter {
                        let sections = config_sections_changed(&current_arc, &new_arc);
                        // Drop-gate checked immediately before emit (see
                        // `emitter_live` field docs for the one-in-flight
                        // residual disclosure).
                        if !sections.is_empty() && bridge_inner.emitter_live.load(Ordering::Acquire)
                        {
                            let event = BusEvent::observability(
                                RUNTIME_CONFIG_RELOADED_EVENT_TYPE,
                                "runtime",
                                json!({ "sections_changed": sections }),
                                None,
                            );
                            // Catch #1: the emit itself, `em` captured by
                            // REFERENCE (emit takes &self via Arc deref).
                            // A panicking emitter is contained and recorded.
                            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| em.emit(event)))
                            {
                                let msg = format!(
                                    "config-reload event emitter panicked: {}",
                                    panic_payload_to_message(payload)
                                );
                                // Poison-RECOVERY (not .expect) on the emit
                                // path — parity with the emitter Mutex and the
                                // cap-fs watcher: nothing on this seam may
                                // brick the bridge, even via an unforeseen
                                // poison of last_error.
                                *bridge_inner
                                    .last_error
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = Some(msg);
                            }
                            // Catch #2: the possibly-LAST-REF Arc drop in its
                            // OWN catch. A concurrent set_event_emitter can
                            // make `em` the last reference; folding this drop
                            // into catch #1 would run a panicking Drop DURING
                            // the emit-panic unwind — panic-in-destructor =
                            // process abort. Sequential catches keep the drop
                            // on a normal path.
                            if let Err(payload) = catch_unwind(AssertUnwindSafe(move || drop(em))) {
                                let msg = format!(
                                    "config-reload event emitter Drop panicked: {}",
                                    panic_payload_to_message(payload)
                                );
                                *bridge_inner
                                    .last_error
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = Some(msg);
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            inner,
            watcher: Mutex::new(Some(watcher)),
            bridge: Mutex::new(Some(bridge_handle)),
            poll: Mutex::new(Some(poll_handle)),
        })
    }

    /// Parse + validate `path` exactly as [`Self::new`] does (absolute, regular file,
    /// no ancestor symlink), without watching it: no OS watcher, no fingerprint poll,
    /// no bridge task. `current()` answers the boot config for the watcher's life;
    /// `subscribe()` receivers never yield a config (they yield `None` once `stop()`
    /// closed them). (`hot_reload: false`, ADR D3.)
    pub fn new_unwatched(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let (path, config) = Self::open_validated(path)?;
        let inner = Arc::new(WatcherInner {
            path,
            current: RwLock::new(Arc::new(config)),
            subscribers: Mutex::new(Vec::new()),
            last_error: Mutex::new(None),
            emitter: Mutex::new(None),
            emitter_live: AtomicBool::new(true),
        });
        Ok(Self {
            inner,
            watcher: Mutex::new(None),
            bridge: Mutex::new(None),
            poll: Mutex::new(None),
        })
    }

    /// True while an OS watcher or the fingerprint poll is running (false for
    /// [`Self::new_unwatched`] and after [`Self::stop`]).
    pub fn is_watching(&self) -> bool {
        self.watcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
            || self
                .poll
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
    }

    /// Stop watching, while the owner still holds the watcher:
    ///
    /// 1. no `runtime.config_reloaded` event is emitted any more;
    /// 2. the OS file watcher is handed to a thread of its own that drops it (on
    ///    macOS that drop waits for the FSEvents run-loop thread to go idle and
    ///    joins it, which can take seconds);
    /// 3. meanwhile the fingerprint poll task and the bridge task are aborted and
    ///    awaited, and every subscriber channel is closed: each `subscribe()`
    ///    receiver then yields `None`, so the tasks reading them end;
    /// 4. last, the release thread is awaited (polled, so no runtime thread blocks).
    ///
    /// A caller that bounds this call (a shutdown with a deadline) therefore gets
    /// every effect but the end of the OS watcher's release, which then finishes on
    /// its own thread: the OS watcher is never dropped inside a cancelled future.
    ///
    /// [`RuntimeConfigProvider::current`] keeps answering the last applied config.
    /// A `subscribe()` after `stop` gets a receiver that never yields. Idempotent.
    pub async fn stop(&self) {
        self.inner.emitter_live.store(false, Ordering::Release);
        let watcher = self
            .watcher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let release = watcher.and_then(release_os_watcher);
        let poll = self.poll.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(poll) = poll {
            poll.abort();
            let _ = poll.await;
        }
        let bridge = self.bridge.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(bridge) = bridge {
            bridge.abort();
            let _ = bridge.await;
        }
        let subscribers = std::mem::take(
            &mut *self
                .inner
                .subscribers
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
        drop(subscribers);
        if let Some(release) = release {
            while !release.is_finished() {
                tokio::time::sleep(OS_WATCHER_RELEASE_POLL).await;
            }
            let _ = release.join();
        }
    }

    /// Install (or replace) the `runtime.config_reloaded` event sink
    /// (hotreload pre-build, 2026-06-10). On every APPLIED hot-reload the
    /// bridge task emits one `runtime.config_reloaded` event whose payload is
    /// `{"sections_changed": [..]}` — top-level section NAMES only, never
    /// config values.
    ///
    /// **Emitter contract (CONTRACT-180)**: `emit` MUST be non-blocking and
    /// MUST NOT panic. A blocking emitter wedges the serial bridge loop —
    /// stopping reload APPLICATION, not just emission — so
    /// `EventBus::new_synchronous_for_tests` buses (blocking file/SQLite I/O
    /// per emit; their own rustdoc forbids async-executor threads) are
    /// FORBIDDEN on this seam. A panicking emitter is contained (recorded in
    /// `last_error()`; the bridge survives), at the cost of a possible small
    /// payload leak for non-string `panic_any` payloads.
    ///
    /// Replacement semantics: the previously-installed emitter (if any) is
    /// dropped AFTER the internal lock is released. If the replaced Arc is
    /// the last reference and its `Drop` panics, that panic propagates in
    /// THIS caller's frame (normal unwinding path, no lock held — no poison,
    /// no bridge impact); an emitter whose `Drop` panics already violates the
    /// implementer invariants.
    ///
    /// Shutdown semantics: dropping the watcher gates further emission, but
    /// at most ONE in-flight emit may still land after `drop` returns —
    /// do not assert zero-post-drop events.
    pub fn set_event_emitter(&self, emitter: Arc<dyn EventBusEmit>) {
        let old = {
            let mut guard = self.inner.emitter.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *guard, Some(emitter))
        };
        // Replaced emitter dropped here, OUTSIDE the guard: a panicking
        // last-ref `Drop` under a held guard would poison the Mutex.
        drop(old);
    }
}

/// How often [`RuntimeConfigWatcher::stop`] checks whether the OS watcher's release
/// thread has finished.
const OS_WATCHER_RELEASE_POLL: Duration = Duration::from_millis(10);

/// Drop `watcher` on a thread of its own and return that thread. When no thread can be
/// started, `spawn` drops its closure, and with it the watcher, right here.
fn release_os_watcher(watcher: RecommendedWatcher) -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("advance-config-watch-release".to_owned())
        .spawn(move || drop(watcher))
        .ok()
}

impl Drop for RuntimeConfigWatcher {
    fn drop(&mut self) {
        // Gate the bridge task's post-drop drain (up to
        // EVENT_BRIDGE_CHANNEL_CAPACITY queued events) from publishing
        // phantom `runtime.config_reloaded` events for a dead watcher.
        // Subscriber fan-out during the drain is deliberately UNCHANGED —
        // only the new emit is gated. Runs before the automatic field drops,
        // so the gate closes before `watcher` drops `event_tx` and the
        // drain begins.
        self.inner.emitter_live.store(false, Ordering::Release);
        if let Some(poll) = self
            .poll
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            poll.abort();
        }
    }
}

impl RuntimeConfigProvider for RuntimeConfigWatcher {
    fn current(&self) -> Arc<RuntimeConfig> {
        // Recover from poisoning instead of panicking — `current` only ever holds
        // an immutable `Arc<RuntimeConfig>`, so the inner data cannot be mid-update.
        // Panicking here would cascade to every reader and brick the runtime.
        let guard = self.inner.current.read().unwrap_or_else(|e| e.into_inner());
        Arc::clone(&guard)
    }

    fn subscribe(&self) -> mpsc::Receiver<Arc<RuntimeConfig>> {
        let (tx, rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAPACITY);
        let mut subs = self
            .inner
            .subscribers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Prune closed senders opportunistically on subscribe so the vec does not
        // grow unbounded if config changes are rare (adversarial round 10 finding).
        subs.retain(|existing| !existing.is_closed());
        // Cap subscribers to prevent subscription-flood DoS (R15). If at cap,
        // record it in last_error and return an immediately-closed receiver
        // by dropping `tx` without storing it.
        if subs.len() >= MAX_SUBSCRIBERS {
            drop(subs);
            *self
                .inner
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                Some(format!("subscriber limit reached ({MAX_SUBSCRIBERS})"));
            return rx; // rx receives nothing because tx is dropped at end of function
        }
        subs.push(tx);
        rx
    }

    fn last_error(&self) -> Option<String> {
        self.inner
            .last_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Map an io::Error into ConfigError::IoError.
fn io_err(path: &Path) -> impl Fn(std::io::Error) -> ConfigError + '_ {
    move |source| ConfigError::IoError {
        path: path.to_path_buf(),
        source,
    }
}

/// Walk every parent ancestor of an already-canonicalized path and reject if
/// any parent directory is a symlink. Assumes the caller has already validated
/// the leaf is not a symlink (via `check_is_regular_file` on `symlink_metadata`).
///
/// Since the input is canonical, system-managed symlinks like `/var → /private/var`
/// are already resolved — any remaining symlinks in the ancestor chain indicate
/// user-visible tampering.
/// NOTE: consumed by `crates/cli` — do not change signature without cross-crate update.
pub fn check_no_ancestor_symlinks_parents(path: &Path) -> Result<(), ConfigError> {
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let meta = match std::fs::symlink_metadata(ancestor) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(io_err(ancestor)(e)),
        };
        if meta.file_type().is_symlink() {
            return Err(ConfigError::IoError {
                path: ancestor.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "ancestor directory is a symlink (symlink-swap attack surface)",
                ),
            });
        }
    }
    Ok(())
}

/// Reject paths that are not regular files (FIFOs, sockets, devices, symlinks).
/// `metadata().len()` returns 0 for these, which would bypass the size cap.
fn check_is_regular_file(path: &Path, file_type: std::fs::FileType) -> Result<(), ConfigError> {
    if file_type.is_file() {
        Ok(())
    } else {
        Err(ConfigError::IoError {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "config path is not a regular file",
            ),
        })
    }
}

/// Check that bytes read does not exceed MAX_CONFIG_SIZE.
fn check_size(path: &Path, read: u64) -> Result<(), ConfigError> {
    if read > MAX_CONFIG_SIZE {
        Err(ConfigError::FileTooLarge {
            path: path.to_path_buf(),
            size: read,
            max: MAX_CONFIG_SIZE,
        })
    } else {
        Ok(())
    }
}

/// Maximum number of YAML anchor definitions (`&name`) and alias references
/// (`*name`) combined. Guards against billion-laughs alias-expansion attacks
/// that bypass the 64 KiB byte cap by expanding exponentially at parse time.
/// Canonical configs use zero anchors; 16 is enough headroom for reasonable
/// uses (DRY'ing a handful of shared values) while preventing exponential
/// expansion even with nested anchors. (A single anchor referencing itself
/// N times compounds at depth; limit = N. Total expansion ≤ 2^N nodes for
/// N-level nesting; at N=16 that caps at ~65k nodes — safe.)
pub const MAX_YAML_ANCHORS_AND_ALIASES: usize = 16;

/// Reject YAML with excessive anchor/alias usage before parsing. `serde_yml`
/// 0.0.12 has no alias-depth limit, so a small file with `&a [*a,*a,...]` 20
/// levels deep expands to GBs at parse time. Pre-scan rejects that.
fn check_yaml_alias_budget(path: &Path, content: &str) -> Result<(), ConfigError> {
    let mut count = 0usize;
    let bytes = content.as_bytes();
    let mut in_string = false;
    let mut string_delim = 0u8;
    let mut prev_backslash = false;
    for &b in bytes {
        // Track whether we're inside a quoted scalar — anchors/aliases there
        // are literal characters, not YAML metadata.
        if in_string {
            if prev_backslash {
                prev_backslash = false;
            } else if b == b'\\' {
                prev_backslash = true;
            } else if b == string_delim {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' | b'\'' => {
                in_string = true;
                string_delim = b;
            }
            b'&' | b'*' => {
                count += 1;
                if count > MAX_YAML_ANCHORS_AND_ALIASES {
                    return Err(ConfigError::IoError {
                        path: path.to_path_buf(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "YAML uses >{} anchors/aliases (billion-laughs attack surface)",
                                MAX_YAML_ANCHORS_AND_ALIASES
                            ),
                        ),
                    });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Parse YAML, mapping errors to ConfigError::ParseFailure, then validate
/// numeric field ranges to reject NaN/Inf and zero/out-of-range values that
/// would cause downstream footguns (division by zero, NaN propagation,
/// oversized memory requests, disabled safety limits).
fn parse_yaml(path: &Path, content: String) -> Result<RuntimeConfig, ConfigError> {
    check_yaml_alias_budget(path, &content)?;
    let config: RuntimeConfig =
        serde_yml::from_str(&content).map_err(|source| ConfigError::ParseFailure {
            path: path.to_path_buf(),
            source,
        })?;
    validate_config(path, &config)?;
    Ok(config)
}

/// Validate parsed config values. Rejects NaN/Inf, zero-disables-safety values,
/// excessive upper bounds (u64::MAX is equivalent to disabling), duplicate IDs
/// that enable provider-shadowing, and empty/whitespace strings on load-bearing
/// identity fields.
fn validate_config(path: &Path, cfg: &RuntimeConfig) -> Result<(), ConfigError> {
    let invalid = |msg: &str| -> Result<(), ConfigError> {
        Err(ConfigError::IoError {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string()),
        })
    };
    let check_nonempty = |field: &str, v: &str| -> Result<(), ConfigError> {
        if v.trim().is_empty() || v.contains('\0') {
            return Err(ConfigError::IoError {
                path: path.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{field} must be non-empty, non-whitespace, and contain no NUL bytes"),
                ),
            });
        }
        Ok(())
    };

    // --- WasmConfig: pages/ms 0 disables; set sane upper bounds ---
    // 1M pages = 64 GiB memory cap (Wasmtime max is ~4 GiB per instance anyway).
    const WASM_MAX_PAGES_LIMIT: u32 = 1_048_576;
    // 60s upper bound on epoch interruption — longer than this is effectively "disabled".
    const EPOCH_MS_MAX: u64 = 60_000;
    if cfg.wasm.max_memory_pages == 0 || cfg.wasm.max_memory_pages > WASM_MAX_PAGES_LIMIT {
        return invalid("wasm.max_memory_pages must be in (0, 1_048_576]");
    }
    if cfg.wasm.epoch_interruption_ms == 0 || cfg.wasm.epoch_interruption_ms > EPOCH_MS_MAX {
        return invalid("wasm.epoch_interruption_ms must be in (0, 60_000]");
    }

    // --- CronConfig: jitter ratio finite in [0, 1] ---
    let j = cfg.cron.max_jitter_ratio;
    if !j.is_finite() || !(0.0..=1.0).contains(&j) {
        return invalid("cron.max_jitter_ratio must be finite in [0, 1]");
    }

    // --- LLM providers: duplicate id detection + string/numeric validation ---
    let mut seen_ids = std::collections::HashSet::new();
    for p in &cfg.llm_providers {
        check_nonempty("llm-providers[].id", &p.id)?;
        if p.backend_class.uses_http_egress() {
            check_nonempty("llm-providers[].endpoint", &p.endpoint)?;
        }
        check_nonempty("llm-providers[].api-key-secret", &p.api_key_secret)?;
        if !seen_ids.insert(&p.id) {
            return invalid("duplicate llm-providers[].id (provider-shadowing attack surface)");
        }
        // The suffixed name is where a sign-in record lives; an entry that named it as its
        // credential would have that record injected as a header value.
        if is_reserved_secret_name(&p.api_key_secret) {
            return invalid(&format!(
                "llm-providers[{}].api-key-secret must not end with the reserved suffix {CHATGPT_OAUTH_RECORD_SUFFIX}",
                p.id
            ));
        }
        if p.uses_chatgpt_sign_in() {
            // The access token is only ever valid for the vendor's public API origin; any
            // other endpoint would hand the token to a third party.
            let endpoint = p.endpoint.strip_suffix('/').unwrap_or(&p.endpoint);
            if endpoint != CHATGPT_OAUTH_ENDPOINT {
                return invalid(&format!(
                    "llm-providers[{}]: auth-source: chatgpt-oauth requires endpoint {CHATGPT_OAUTH_ENDPOINT}",
                    p.id
                ));
            }
            // The daemon rewrites the value under this name on every renewal and removes it
            // on sign-out; a second entry sharing the name would send or lose that token.
            let shared = cfg
                .llm_providers
                .iter()
                .filter(|other| other.api_key_secret == p.api_key_secret)
                .count()
                > 1;
            if shared {
                return invalid(&format!(
                    "llm-providers[{}]: auth-source: chatgpt-oauth needs an api-key-secret no other entry uses",
                    p.id
                ));
            }
        }
        // Endpoint must be https:// except for localhost/127.0.0.1 (dev proxies).
        // Local-class entries do not use endpoint as the connect target (C238
        // hand-off); skip the URL check so a placeholder or empty string is fine.
        // Cleartext http:// to external hosts would expose LLM prompts (potentially
        // PII/secrets) to on-path interception. Bare prefix matching is unsafe —
        // `http://localhost.evil.example` starts with `http://localhost` but
        // resolves to an external host (R15 finding). Parse host boundary strictly.
        if !p.backend_class.uses_http_egress() {
            // endpoint is not the connect target
            if p.backend_class == InferenceBackendClass::MeshRemote && p.sidecar.is_some() {
                return invalid("sidecar is invalid on backend-class: mesh-remote");
            }
            if p.backend_class == InferenceBackendClass::MeshRemote {
                check_nonempty(
                    "llm-providers[].device-id",
                    p.device_id.as_deref().unwrap_or(""),
                )?;
            }
            if let Some(sc) = &p.sidecar {
                if !std::path::Path::new(&sc.command).is_absolute() {
                    return invalid("llm-providers[].sidecar.command must be an absolute path");
                }
            }
            if p.backend_class == InferenceBackendClass::AgentCli {
                let Some(spec) = &p.agent_cli else {
                    return invalid(
                        "llm-providers[].agent-cli is required on backend-class: agent-cli",
                    );
                };
                if !std::path::Path::new(&spec.command).is_absolute() {
                    return invalid("llm-providers[].agent-cli.command must be an absolute path");
                }
                if spec.command.chars().any(|c| c.is_control()) {
                    return invalid(
                        "llm-providers[].agent-cli.command must not contain control characters",
                    );
                }
                if spec.args.len() > 32 {
                    return invalid("llm-providers[].agent-cli.args holds at most 32 entries");
                }
                if spec.args.iter().any(|a| a.chars().any(|c| c.is_control())) {
                    return invalid(
                        "llm-providers[].agent-cli.args must not contain control characters",
                    );
                }
            }
        } else {
            let ok = if let Some(rest) = p.endpoint.strip_prefix("https://") {
                !rest.is_empty()
            } else if let Some(rest) = p.endpoint.strip_prefix("http://") {
                // Per RFC 3986 URL semantics, `@` separates userinfo from host:
                // `http://user@realhost/path`. If `@` appears before `/`, skip past
                // it to find the real host. `http://localhost@evil.example` would
                // otherwise bypass the localhost check (R16 finding).
                let authority_end = rest.find('/').unwrap_or(rest.len());
                let authority = &rest[..authority_end];
                let host_region = match authority.rfind('@') {
                    Some(i) => &authority[i + 1..],
                    None => authority,
                };
                // Strip port (:NNNN) from host, handling IPv6 brackets.
                let host = if host_region.starts_with('[') {
                    // IPv6: [::1]:8080 → [::1]
                    match host_region.find(']') {
                        Some(i) => &host_region[..=i],
                        None => host_region, // malformed; reject below
                    }
                } else {
                    match host_region.find(':') {
                        Some(i) => &host_region[..i],
                        None => host_region,
                    }
                };
                host == "localhost" || host == "127.0.0.1" || host == "[::1]"
            } else {
                false
            };
            if !ok {
                return invalid(
                "llm-providers[].endpoint must be https:// (http:// only for bare localhost/127.0.0.1/[::1] host)",
            );
            }
        } // cloud-http URL check
        if !p.cost_per_mtoken_in.is_finite() || p.cost_per_mtoken_in <= 0.0 {
            return invalid(
                "llm-providers[].cost-per-mtoken-in must be finite and > 0 (0 disables cost caps)",
            );
        }
        if !p.cost_per_mtoken_out.is_finite() || p.cost_per_mtoken_out <= 0.0 {
            return invalid("llm-providers[].cost-per-mtoken-out must be finite and > 0");
        }
        // Cache rates are optional but, when present, must be finite and
        // non-negative — a 0 read rate is a legitimate "free cache hit" model,
        // a negative one would turn cache hits into a budget credit.
        if let Some(r) = p.cost_per_mtoken_cache_read {
            if !r.is_finite() || r < 0.0 {
                return invalid(
                    "llm-providers[].cost-per-mtoken-cache-read must be finite and >= 0",
                );
            }
        }
        if let Some(w) = p.cost_per_mtoken_cache_write {
            if !w.is_finite() || w < 0.0 {
                return invalid(
                    "llm-providers[].cost-per-mtoken-cache-write must be finite and >= 0",
                );
            }
        }
        if let Some(w) = p.cost_per_mtoken_cache_write_1h {
            if !w.is_finite() || w < 0.0 {
                return invalid(
                    "llm-providers[].cost-per-mtoken-cache-write-1h must be finite and >= 0",
                );
            }
        }
        // rate-limit is REQUIRED to prevent silent budget bypass via omission.
        match &p.rate_limit {
            None => {
                return invalid(
                    "llm-providers[].rate-limit is required (omission would disable the limiter)",
                )
            }
            Some(rl) => {
                if rl.requests_per_minute == 0 || rl.tokens_per_minute == 0 {
                    return invalid("llm-providers[].rate-limit values must be > 0");
                }
            }
        }
        // retry-default bounds (when present): operator-misconfiguration footgun guards
        // per MODULE-009 §1.4.3c. Block can be omitted entirely; if present, all three
        // subfields are required (struct deserialization enforces) and must be sensible.
        if let Some(rd) = &p.retry_default {
            if rd.max_retries == 0 {
                return invalid("llm-providers[].retry-default.max-retries must be > 0 (omitting retry-default falls back to RetryConfig::default() with max_retries=3 — there is no zero-retries setting at the provider tier; configure agent / run tiers if a different policy is needed)");
            }
            if rd.max_retries > 100 {
                return invalid("llm-providers[].retry-default.max-retries must be <= 100");
            }
            if rd.base_delay_ms == 0 {
                return invalid("llm-providers[].retry-default.base-delay-ms must be > 0 (zero would defeat exponential backoff and produce a tight retry storm)");
            }
            if rd.base_delay_ms > rd.max_delay_ms {
                return invalid(
                    "llm-providers[].retry-default.base-delay-ms must be <= max-delay-ms",
                );
            }
            if rd.max_delay_ms > 600_000 {
                return invalid("llm-providers[].retry-default.max-delay-ms must be <= 600000 (10 min upper bound)");
            }
        }
    }

    // --- Circuit breakers: duplicate (scope, target) detection ---
    let mut seen_breakers = std::collections::HashSet::new();
    for b in &cfg.circuit_breakers {
        check_nonempty("circuit-breakers[].target", &b.target)?;
        if !seen_breakers.insert((b.scope.clone(), b.target.clone())) {
            return invalid("duplicate circuit-breakers[] (scope, target) pair");
        }
    }

    // --- Run budget (Phase-3 kickoff): cost limit must be finite and >= 0 ---
    // Defense-in-depth (RunManager::ensure_run also guards a non-finite/negative
    // cost limit); a NaN/Inf/negative here would otherwise produce a meaningless
    // cost gate. token/rounds limits are Option<u64>/Option<u32> — no NaN risk.
    if let Some(c) = cfg.run_budget.default_cost_limit_usd {
        if !c.is_finite() || c < 0.0 {
            return invalid("run-budget.default-cost-limit-usd must be finite and >= 0");
        }
    }

    // --- Users: duplicate id + duplicate (channel-kind, channel-id) pairs ---
    let mut seen_users = std::collections::HashSet::new();
    let mut seen_channels = std::collections::HashSet::new();
    for u in &cfg.users {
        check_nonempty("users[].id", &u.id)?;
        if !seen_users.insert(&u.id) {
            return invalid("duplicate users[].id");
        }
        for channel_map in &u.channels {
            // Each list element must be a single-key map per the canonical YAML shape.
            if channel_map.len() != 1 {
                return invalid(
                    "users[].channels entries must be single-key maps (e.g., '- telegram: \"id\"')",
                );
            }
            for (kind, id) in channel_map {
                check_nonempty("users[].channels[].kind", kind)?;
                check_nonempty("users[].channels[].id", id)?;
                // Reject duplicate (channel_kind, channel_id) pairs across all users
                // (IdentityResolver maps these to user_id — duplicate entries let one
                // user impersonate another via overwrite semantics, R14 Warning).
                if !seen_channels.insert((kind.clone(), id.clone())) {
                    return invalid(
                        "duplicate (channel-kind, channel-id) pair across users[] (identity-spoofing attack surface)",
                    );
                }
            }
        }
    }

    // --- Secrets: env-var-name must be a plausible env var name and not OS-reserved ---
    check_nonempty("secrets.env-var-name", &cfg.secrets.env_var_name)?;
    let name = cfg.secrets.env_var_name.as_str();
    if !name
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return invalid("secrets.env-var-name must contain only A-Z, 0-9, underscore");
    }
    if name.len() > 256 {
        return invalid("secrets.env-var-name must be <= 256 characters");
    }
    // Deny OS-reserved names that an attacker could target to misdirect key lookup.
    const RESERVED: &[&str] = &[
        "PATH",
        "HOME",
        "USER",
        "SHELL",
        "PWD",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "RUST_BACKTRACE",
    ];
    if RESERVED.contains(&name) {
        return invalid("secrets.env-var-name must not be an OS-reserved name");
    }
    // keychain-sync block: only meaningful with that source; bounded identifiers.
    if let Some(kc) = &cfg.secrets.keychain {
        if cfg.secrets.master_key_source != MasterKeySource::KeychainSync {
            return invalid("secrets.keychain requires master-key-source: keychain-sync");
        }
        if kc.namespace.is_empty()
            || kc.namespace.len() > 64
            || !kc
                .namespace
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return invalid("secrets.keychain.namespace must match ^[A-Za-z0-9_-]{1,64}$");
        }
        if let Some(group) = &kc.access_group {
            if group.is_empty()
                || group.len() > 256
                || !group
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return invalid(
                    "secrets.keychain.access-group must be a non-empty [A-Za-z0-9_.-] identifier (<= 256 chars)",
                );
            }
        }
    }

    // --- PostProcessor: non-empty model + cooldown bounded ---
    check_nonempty("post-processor.llm-model", &cfg.post_processor.llm_model)?;
    if cfg.post_processor.llm_failure_cooldown_seconds > 86_400 {
        return invalid("post-processor.llm-failure-cooldown-seconds must be <= 86400 (1 day)");
    }

    // --- GitConfig: gc interval and tracked-file threshold bounded ---
    if cfg.git.gc_interval_hours == 0 || cfg.git.gc_interval_hours > 8_760 {
        return invalid("git.gc_interval_hours must be in (0, 8760] (1 year)");
    }
    if cfg.git.max_tracked_file_mb == 0 || cfg.git.max_tracked_file_mb > 4096 {
        return invalid("git.max_tracked_file_mb must be in (0, 4096]");
    }

    // --- DatabaseConfig (Slice AE): db-path non-empty/non-whitespace/no-NUL
    //     via check_nonempty + Path::is_absolute() rejection + `..` segment
    //     rejection (Adversarial R1 W2); pool-size 1..=256. ---
    // The 256 cap is a defensive ceiling. Typical SQLite advice is 4-50
    // simultaneous connections (rusqlite default pool size = 10); 256 is ~5×
    // headroom while preventing pathological config from exhausting fd limits
    // or contention. Not a PRD-imposed bound; a Slice-AE policy choice.
    check_nonempty("database.db-path", &cfg.database.db_path)?;
    // Adversarial R1 W2: reject absolute paths and `..` traversal segments.
    // A tampered runtime-config.yaml could otherwise redirect SQLite to any
    // attacker-chosen filesystem location (`/etc/index.db`, `../../../...`).
    // The bootstrap layer joins db-path onto the workspace root, but
    // `Path::join` with an absolute argument REPLACES the root, so the cap
    // must live in the validation layer.
    if std::path::Path::new(&cfg.database.db_path).is_absolute() {
        return invalid("database.db-path must be relative to the workspace root (absolute paths are rejected to prevent tampered-config redirection)");
    }
    if cfg
        .database
        .db_path
        .split(['/', '\\'])
        .any(|seg| seg == "..")
    {
        return invalid("database.db-path must not contain `..` segments (path traversal is rejected to prevent tampered-config redirection)");
    }
    if cfg.database.pool_size == 0 || cfg.database.pool_size > 256 {
        return invalid("database.pool-size must be in [1, 256]");
    }

    // Slice G (AC-19): bounds for the new tunable knobs.
    // 8192 is a defensive upper bound on embedding dimensions; production
    // models max around 4096 dims (Anthropic Voyage). 8192 is ~2× headroom
    // and far below sqlite-vec's BLOB size cap (~268M f32 components).
    if cfg.database.embedding_dim == 0 || cfg.database.embedding_dim > 8192 {
        return invalid("database.embedding-dim must be in [1, 8192]");
    }
    // 10 caps the path-explosion factor and ancestor-fold worst-case
    // allocation in recall.rs. PRD §8.3.4 default is 3.
    if cfg.database.recall_max_depth == 0 || cfg.database.recall_max_depth > 10 {
        return invalid("database.recall-max-depth must be in [1, 10]");
    }

    // --- ToolsConfig (Slice m017-B): all three numeric fields must be > 0.
    // Defense-in-depth against a tampered runtime-config.yaml supplying 0 for
    // any of these:
    //   - max-tool-instances: 0 would panic at `NonZeroUsize::new(0).expect(...)`
    //     when LazyToolRegistry constructs its LRU cache.
    //   - lazy-load-timeout-sec: 0 makes every `tokio::time::timeout` fire
    //     immediately and every WASM load surface as "load timeout".
    //   - max-result-bytes: 0 rejects every non-empty tool result with
    //     `OutputValidationFailed`, silently disabling all tool I/O.
    // Each is a config-supplied DoS knob. The upper bounds mirror per-field
    // sanity ceilings: max-tool-instances at 1024 (well above the §2.10
    // default of 20), lazy-load-timeout-sec at 600 (10 minutes — anything
    // longer breaks the runtime's responsiveness contract),
    // max-result-bytes at 1 GiB (well above the §2.10 default of 16 MiB
    // and any reasonable WASM result payload).
    if cfg.tools.max_tool_instances == 0 || cfg.tools.max_tool_instances > 1024 {
        return invalid("tools.max-tool-instances must be in [1, 1024]");
    }
    if cfg.tools.lazy_load_timeout_sec == 0 || cfg.tools.lazy_load_timeout_sec > 600 {
        return invalid("tools.lazy-load-timeout-sec must be in [1, 600]");
    }
    if cfg.tools.max_result_bytes == 0 || cfg.tools.max_result_bytes > 1024 * 1024 * 1024 {
        return invalid("tools.max-result-bytes must be in [1, 1073741824] (1 GiB)");
    }
    // Slice m017-C — bound the Slice C additive fields (adversarial round
    // 1 fix C4). `tool-invoke-timeout-sec` capped at 600 (same ceiling as
    // lazy-load); `bring-up-describe-timeout-sec` shorter at 60 (describe
    // is expected to be near-constant-time). `tool-fuel-per-call` is
    // Option<u64> — None means disabled; Some(N) must be > 0.
    if cfg.tools.tool_invoke_timeout_sec == 0 || cfg.tools.tool_invoke_timeout_sec > 600 {
        return invalid("tools.tool-invoke-timeout-sec must be in [1, 600]");
    }
    if cfg.tools.bring_up_describe_timeout_sec == 0 || cfg.tools.bring_up_describe_timeout_sec > 60
    {
        return invalid("tools.bring-up-describe-timeout-sec must be in [1, 60]");
    }
    if let Some(fuel) = cfg.tools.tool_fuel_per_call {
        if fuel == 0 {
            return invalid("tools.tool-fuel-per-call must be > 0 when set (use null to disable)");
        }
    }

    // --- SecurityConfig (Wave-16 Lane-4, MODULE-012 AC-17): bounded ranges
    // (lower AND upper) on every knob, fail-closed. These are DoS safety
    // CEILINGS — a hot-reloaded over-large value would defeat the protection,
    // so each carries a sane upper bound, not just `> 0`. Mirrors the database /
    // tools range-validation idiom above.
    //
    // 64 MiB ceiling on scan/message caps: well above the 1 MiB defaults and any
    // realistic payload, far below a memory-DoS regime.
    const SECURITY_MAX_BYTES_CEILING: usize = 64 * 1024 * 1024;
    // 60s ceiling on the DNS timeout (longer hangs every resolve).
    const SECURITY_DNS_TIMEOUT_MS_CEILING: u64 = 60_000;
    // 24h ceiling on the DNS cache TTL.
    const SECURITY_DNS_CACHE_TTL_CEILING: u64 = 86_400;
    // 1M rps ceiling — effectively unlimited but rejects absurd / overflow values.
    const SECURITY_MAX_RPS: f64 = 1_000_000.0;
    if cfg.security.leak_detector.max_scan_bytes == 0
        || cfg.security.leak_detector.max_scan_bytes > SECURITY_MAX_BYTES_CEILING
    {
        return invalid("security.leak_detector.max_scan_bytes must be in [1, 67108864] (64 MiB)");
    }
    if cfg.security.ssrf.dns_timeout_ms == 0
        || cfg.security.ssrf.dns_timeout_ms > SECURITY_DNS_TIMEOUT_MS_CEILING
    {
        return invalid("security.ssrf.dns_timeout_ms must be in [1, 60_000]");
    }
    if cfg.security.ssrf.dns_cache_ttl_seconds > SECURITY_DNS_CACHE_TTL_CEILING {
        return invalid("security.ssrf.dns_cache_ttl_seconds must be in [0, 86_400]");
    }
    // The rate limiter divides the refill interval by `per_component_rps`
    // (`rate_limit.rs`), so 0 / negative / NaN / ∞ is a panic/DoS hazard.
    let rps = cfg.security.rate_limit.per_component_rps;
    if !rps.is_finite() || rps <= 0.0 || rps > SECURITY_MAX_RPS {
        return invalid(
            "security.rate_limit.per_component_rps must be finite and in (0, 1_000_000]",
        );
    }
    if cfg.security.action_validator.max_message_size == 0
        || cfg.security.action_validator.max_message_size > SECURITY_MAX_BYTES_CEILING
    {
        return invalid(
            "security.action_validator.max_message_size must be in [1, 67108864] (64 MiB)",
        );
    }

    // genui — CONTRACT-003 / MODULE-001 §2.10 pin (`advance_genui::MAX_DOCUMENT_BYTES`).
    if !(1..=262_144).contains(&cfg.genui.max_document_bytes) {
        return invalid("genui.max_document_bytes must be in 1..=262144");
    }

    // pack — Pack lane P1: shape rules live on `PackConfig` so the
    // standalone `PackConfig::validate` and this file-path-aware gate never drift.
    if let Err(msg) = cfg.pack.validate_message() {
        return invalid(&msg);
    }

    // mcp — the shape rules live on `McpConfig`, as for `pack`.
    if let Err(msg) = cfg.mcp.validate_message() {
        return invalid(&msg);
    }

    // context_loading — ratios, similarity/retention thresholds, and token caps.
    if let Err(msg) = cfg.context_loading.validate() {
        return invalid(&msg);
    }

    Ok(())
}

/// OpenOptions with `O_NOFOLLOW` + `O_NONBLOCK` on Unix to defeat symlink-swap
/// attacks during the TOCTOU window between metadata check and open. Falls back
/// to plain read-only OpenOptions on non-Unix. Leaf-only protection; use
/// `open_file_hardened` on Linux for full-path NO_SYMLINKS resolution.
fn open_options_hardened() -> std::fs::OpenOptions {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts
}

/// Open a config file with strongest-available symlink protection.
///
/// On **Linux 5.6+**: uses `openat2(RESOLVE_NO_SYMLINKS)` which atomically refuses
/// to resolve any symlink component — leaf OR ancestor. This closes the parent-
/// directory TOCTOU window that `O_NOFOLLOW` (leaf-only) cannot cover: even if
/// an attacker swaps an ancestor directory to a symlink between the ancestor
/// check and open, the kernel refuses and returns `ELOOP`.
///
/// On **older Linux / macOS / other Unix**: falls back to `OpenOptions` with
/// `O_NOFOLLOW | O_NONBLOCK`. The residual parent-dir TOCTOU gap is documented
/// and accepted (no equivalent primitive on macOS; `openat2` returns `ENOSYS`
/// on pre-5.6 Linux and triggers the fallback).
fn open_file_hardened(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
        match openat2(
            CWD,
            path,
            // NONBLOCK preserves the macOS-fallback FIFO-don't-hang guarantee:
            // if an attacker swaps the file to a FIFO between symlink_metadata
            // and this open, open would block waiting for a writer. NOFOLLOW
            // is redundant with NO_SYMLINKS but documents intent. CLOEXEC
            // prevents fd leaking to child processes.
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(fd) => return Ok(std::fs::File::from(fd)),
            Err(e) if e.raw_os_error() == libc::ENOSYS => {
                // openat2 not supported on this kernel; fall through to fallback.
            }
            Err(e) => return Err(std::io::Error::from_raw_os_error(e.raw_os_error())),
        }
    }
    open_options_hardened().open(path)
}

/// Open a directory for use as a pinned parent fd for subsequent `*at`
/// syscalls. Uses `openat2(RESOLVE_NO_SYMLINKS)` which atomically refuses
/// any symlink anywhere in the path — including ancestors — eliminating
/// the canonicalize-follows-symlink attack surface.
///
/// Returns `Err(ErrorKind::Unsupported)` on pre-5.6 Linux (ENOSYS) so the
/// caller can detect and fall back to a pathname-based path.
///
/// NOTE: consumed by crates/cli — do not change signature without cross-
/// crate update.
#[cfg(target_os = "linux")]
pub fn open_dir_hardened(path: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
    match openat2(
        CWD,
        path,
        // NONBLOCK preserves open_file_hardened parity — if an attacker
        // swaps the target to a FIFO between symlink_metadata and this
        // open, NONBLOCK prevents the process from blocking waiting for
        // a writer. O_DIRECTORY would also refuse a FIFO with ENOTDIR,
        // but NONBLOCK makes the contract explicit and uniform.
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    ) {
        Ok(fd) => Ok(std::fs::File::from(fd)),
        Err(e) if e.raw_os_error() == libc::ENOSYS => Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "openat2 unavailable (Linux <5.6)",
        )),
        Err(e) => Err(std::io::Error::from_raw_os_error(e.raw_os_error())),
    }
}

/// Load and parse a RuntimeConfig from the given path (sync, used at startup).
///
/// Hardening against the R10–R12 adversarial findings:
///   - `symlink_metadata` (not `metadata`) so a symlink at the path is detected,
///     not followed — defeats the symlink-swap reload attack.
///   - `check_is_regular_file` on symlink_metadata rejects FIFOs/devices/symlinks
///     BEFORE open (open on FIFO blocks waiting for a writer).
///   - `O_NOFOLLOW | O_NONBLOCK` on open closes the TOCTOU window between
///     metadata check and open (symlink/FIFO injected in the race).
///   - Post-open `file.metadata()` re-verifies `is_file()` on the actual fd to
///     catch any residual race.
///   - `take(MAX+1)` streaming read bounds memory regardless of file size.
pub fn load_config(path: &Path) -> Result<RuntimeConfig, ConfigError> {
    use std::io::Read;

    let lmeta = std::fs::symlink_metadata(path).map_err(io_err(path))?;
    check_is_regular_file(path, lmeta.file_type())?;

    let file = open_file_hardened(path).map_err(io_err(path))?;
    // Re-verify on the actual fd: nothing was swapped in under us.
    let fmeta = file.metadata().map_err(io_err(path))?;
    check_is_regular_file(path, fmeta.file_type())?;

    let mut content = String::new();
    let read = file
        .take(MAX_CONFIG_SIZE + 1)
        .read_to_string(&mut content)
        .map_err(io_err(path))?;
    check_size(path, read as u64)?;
    parse_yaml(path, content)
}

/// Async version of `load_config` for use inside `tokio::spawn` tasks.
async fn load_config_async(path: &Path) -> Result<RuntimeConfig, ConfigError> {
    use tokio::io::AsyncReadExt;

    let lmeta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(io_err(path))?;
    check_is_regular_file(path, lmeta.file_type())?;

    // Use hardened open (Linux: openat2 NO_SYMLINKS; else O_NOFOLLOW) and
    // convert to tokio File to keep the kernel-level protection.
    let std_file = open_file_hardened(path).map_err(io_err(path))?;
    let file = tokio::fs::File::from_std(std_file);
    let fmeta = file.metadata().await.map_err(io_err(path))?;
    check_is_regular_file(path, fmeta.file_type())?;

    let mut content = String::new();
    let read = file
        .take(MAX_CONFIG_SIZE + 1)
        .read_to_string(&mut content)
        .await
        .map_err(io_err(path))?;
    check_size(path, read as u64)?;
    parse_yaml(path, content)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileFingerprint {
    modified: Option<SystemTime>,
    len: u64,
    content_hash: u64,
}

fn config_file_fingerprint(path: &Path) -> Option<FileFingerprint> {
    use std::io::Read;

    let lmeta = std::fs::symlink_metadata(path).ok()?;
    check_is_regular_file(path, lmeta.file_type()).ok()?;
    let canonical = std::fs::canonicalize(path).ok()?;
    check_no_ancestor_symlinks_parents(&canonical).ok()?;
    let file = open_file_hardened(&canonical).ok()?;
    let metadata = file.metadata().ok()?;
    check_is_regular_file(&canonical, metadata.file_type()).ok()?;
    let mut bytes = Vec::new();
    let _ = file
        .take(MAX_CONFIG_SIZE + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    Some(FileFingerprint {
        modified: metadata.modified().ok(),
        len: metadata.len(),
        content_hash: hasher.finish(),
    })
}

#[cfg(test)]
mod tests {
    use super::config_file_fingerprint;

    #[test]
    fn fingerprint_changes_for_same_length_content_rewrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("runtime-config.yaml");

        std::fs::write(&path, b"max_memory_pages: 512\n").expect("write first");
        let first = config_file_fingerprint(&path).expect("first fingerprint");

        std::fs::write(&path, b"max_memory_pages: 513\n").expect("write second");
        let second = config_file_fingerprint(&path).expect("second fingerprint");

        assert_eq!(first.len, second.len, "fixture must stay same-length");
        assert_ne!(
            first, second,
            "content hash must distinguish same-length rewrites even if mtime granularity is coarse"
        );
    }

    #[test]
    #[cfg(unix)]
    fn fingerprint_rejects_leaf_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real-config.yaml");
        let link = dir.path().join("runtime-config.yaml");
        std::fs::write(&real, b"max_memory_pages: 512\n").expect("write config");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        assert!(
            config_file_fingerprint(&link).is_none(),
            "poll fingerprint must not follow config-path symlinks"
        );
    }
}

/// Check whether a filesystem event is relevant to the watched config file.
fn is_relevant_event(event: &Event, config_path: &Path) -> bool {
    match event.kind {
        EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_) => {}
        _ => return false,
    }
    event.paths.iter().any(|p| p == config_path)
}

#[cfg(test)]
mod module_001_ac32_tests {
    use super::*;
    use std::time::Duration;
    use tokio::sync::mpsc::error::TryRecvError;

    const MINIMAL_YAML: &str = "\
wasm:
  max_memory_pages: 512
  epoch_interruption_ms: 100
  fuel_enabled: true

llm-providers: []

cron:
  max_jitter_ratio: 0.1

git:
  gc_interval_hours: 24
  max_tracked_file_mb: 10

secrets:
  master-key-source: keychain
  env-var-name: SECRETS_MASTER_KEY

post-processor:
  llm-model: sonnet-light
  llm-failure-cooldown-seconds: 600

database:
  db-path: \".runtime/index.db\"
  pool-size: 4
";

    #[tokio::test]
    async fn module_001_ac32_d3_unwatched_config_never_reloads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir
            .path()
            .canonicalize()
            .expect("canonicalize")
            .join("runtime-config.yaml");
        std::fs::write(&path, MINIMAL_YAML).expect("write config");

        let unwatched = RuntimeConfigWatcher::new_unwatched(&path).expect("new_unwatched");
        assert!(!unwatched.is_watching());
        let boot = unwatched.current();
        let mut rx = unwatched.subscribe();
        std::fs::write(
            &path,
            MINIMAL_YAML.replace("max_memory_pages: 512", "max_memory_pages: 1024"),
        )
        .expect("rewrite");
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            unwatched.current().wasm.max_memory_pages,
            boot.wasm.max_memory_pages
        );
        assert_eq!(rx.try_recv(), Err(TryRecvError::Empty));
        unwatched.stop().await;
        unwatched.stop().await;

        std::fs::write(&path, MINIMAL_YAML).expect("reset config");
        let watched = RuntimeConfigWatcher::new(&path).await.expect("new");
        assert!(watched.is_watching());
        assert_eq!(watched.current().wasm.max_memory_pages, 512);
        std::fs::write(
            &path,
            MINIMAL_YAML.replace("max_memory_pages: 512", "max_memory_pages: 1024"),
        )
        .expect("rewrite watched");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            if watched.current().wasm.max_memory_pages == 1024 {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                panic!(
                    "watched config did not reload within 2s: {}",
                    watched.current().wasm.max_memory_pages
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        watched.stop().await;
    }

    #[test]
    fn private_inference_defaults_by_class_and_refuses_cli_or_sign_in() {
        let with_providers = |providers_block: &str| {
            let mut lines = Vec::new();
            let mut in_providers = false;
            for line in MINIMAL_YAML.lines() {
                if line.starts_with("llm-providers:") {
                    in_providers = true;
                    lines.push(providers_block);
                    continue;
                }
                if in_providers {
                    if !line.starts_with(' ') && !line.is_empty() {
                        in_providers = false;
                        lines.push(line);
                    }
                } else {
                    lines.push(line);
                }
            }
            lines.join("\n")
        };

        let ok_yaml = with_providers(
            "llm-providers:
  - id: cloud-default
    endpoint: \"https://api.openai.com\"
    api-key-secret: \"k1\"
    model-aliases: { default: \"gpt-4o\" }
    cost-per-mtoken-in: 1.0
    cost-per-mtoken-out: 2.0
    rate-limit: { requests-per-minute: 60, tokens-per-minute: 60000 }
  - id: cloud-private
    endpoint: \"https://cloud-api.near.ai\"
    api-key-secret: \"k2\"
    model-aliases: { default: \"deepseek-ai/DeepSeek-V4.1-Flash-1017\" }
    cost-per-mtoken-in: 0.3
    cost-per-mtoken-out: 1.2
    rate-limit: { requests-per-minute: 60, tokens-per-minute: 60000 }
    private-inference: true
  - id: local-default
    backend-class: local
    endpoint: \"\"
    api-key-secret: \"\"
    model-aliases: { default: \"qwen\" }
    cost-per-mtoken-in: 0.0
    cost-per-mtoken-out: 0.0
    rate-limit: { requests-per-minute: 60, tokens-per-minute: 60000 }
  - id: mesh-default
    backend-class: mesh-remote
    device-id: \"mac-studio\"
    endpoint: \"\"
    api-key-secret: \"\"
    model-aliases: { default: \"qwen\" }
    cost-per-mtoken-in: 0.0
    cost-per-mtoken-out: 0.0
    rate-limit: { requests-per-minute: 60, tokens-per-minute: 60000 }
",
        );
        let cfg: RuntimeConfig = serde_yml::from_str(&ok_yaml).expect("valid config");
        assert!(!cfg.llm_providers[0].is_private());
        assert_eq!(cfg.llm_providers[0].private_inference, None);
        assert!(cfg.llm_providers[1].is_private());
        assert_eq!(cfg.llm_providers[1].private_inference, Some(true));
        assert!(cfg.llm_providers[2].is_private());
        assert!(cfg.llm_providers[3].is_private());

        let cli_bad = with_providers(
            "llm-providers:
  - id: claude-cli
    backend-class: agent-cli
    agent-cli:
      vendor: claude
      command: \"/usr/local/bin/claude\"
    endpoint: \"\"
    api-key-secret: \"claude-cli-api-key\"
    model-aliases: { default: \"sonnet\" }
    cost-per-mtoken-in: 0.0
    cost-per-mtoken-out: 0.0
    rate-limit: { requests-per-minute: 60, tokens-per-minute: 60000 }
    private-inference: true
",
        );
        assert!(serde_yml::from_str::<RuntimeConfig>(&cli_bad).is_err());

        let oauth_bad = with_providers(
            "llm-providers:
  - id: chatgpt
    backend: openai-responses
    auth-scheme: bearer
    auth-source: chatgpt-oauth
    endpoint: \"https://api.openai.com\"
    api-key-secret: \"chatgpt-api-key\"
    model-aliases: { default: \"gpt-5\" }
    cost-per-mtoken-in: 0.0
    cost-per-mtoken-out: 0.0
    rate-limit: { requests-per-minute: 60, tokens-per-minute: 60000 }
    private-inference: true
",
        );
        assert!(serde_yml::from_str::<RuntimeConfig>(&oauth_bad).is_err());
    }
}

//! CONTRACT-190 providers family — the operator-facing LLM provider administration surface
//! (lane providers-family, 2026-09-16).
//!
//! Routes (family `providers`; `/client/costs/providers/…` stays in the `costs` family):
//! - `GET  /client/providers`                              list, YAML order, index 0 is `selected` (`Scope::ReadInventory`)
//! - `POST /client/providers`                              create an entry, never a key (`Scope::ApproveGrants`, mutation)
//! - `GET  /client/providers/{provider_id}`                one entry
//! - `POST /client/providers/{provider_id}:update`         replace the given fields; `provider_id` is immutable
//! - `POST /client/providers/{provider_id}:delete`         refused for the last entry / a referenced entry
//! - `POST /client/providers/{provider_id}:set-key`        SENSITIVE body; loopback peers only; preflight before store
//! - `POST /client/providers/{provider_id}:clear-key`
//! - `POST /client/providers/{provider_id}:preflight`      re-check the stored key
//! - `GET  /client/providers/{provider_id}/usage`          `agent-cli`: the vendor CLI's own
//!                                                         subscription allowance (no key, no turn)
//! - `POST /client/providers/{provider_id}:select`         move to index 0
//! - `POST /client/providers/{provider_id}:sign-in`        `chatgpt-oauth`: start a browser sign-in;
//!                                                         answers the URL to open and a deadline
//! - `GET  /client/providers/{provider_id}/sign-in`        `chatgpt-oauth`: the sign-in state
//! - `POST /client/providers/{provider_id}:sign-in-cancel` `chatgpt-oauth`: abandon a pending attempt
//! - `POST /client/providers/{provider_id}:sign-out`       `chatgpt-oauth`: revoke and drop the session
//!
//! The family reuses the packs-family scopes on purpose: `Scope` is a closed enum inventoried by
//! the AC-14 compat gate, so minting `ReadProviders` / `ManageProviders` is an
//! `api_version`-incrementing change (§2.12).
//!
//! Every request is validated HERE, before the provider is consulted (id charset, bounded
//! strings, control-free strings, closed enum spellings, finite numbers). The runtime's own
//! `load_config` validation (https-only endpoints, positive costs, required rate limits, …) is the
//! provider's job; it answers `invalid_request`. Provider outcomes are projected through
//! [`ProviderError::into_client_error`] with fixed client-safe messages.
//!
//! Key hygiene: the `:set-key` body is the only place key material enters this crate. The
//! request DTO's `Debug` is redacted, the key is never copied into an error, a warning, an audit
//! record (audit carries route + family only) or a response (`ClientProviderKeyResult` reports
//! `stored` and the preflight verdict), and the idempotency layer fingerprints the body with
//! SHA-256 instead of retaining it.
//!
//! Sign-in (an entry created with `auth_source: chatgpt-oauth`): the daemon runs the browser
//! sign-in and keeps the session; no token, authorization code or verifier ever crosses this
//! crate. `:sign-in` returns promptly with the URL the user opens and the attempt's deadline, and
//! a client then polls `GET …/sign-in` until `state` leaves `pending`. Like every mutation the
//! start response is replayed for the idempotency TTL under the same key, so a client uses a
//! fresh key per attempt and treats a replayed `expires_at_ms` in the past as stale. The four
//! routes answer `invalid_state` with details `["auth_source_mismatch"]` on an entry that does
//! not sign in; `:set-key` / `:clear-key` answer the same on an entry that does. `:sign-in`
//! answers `module_unavailable` for an entry whose secret holds another installation's sign-in,
//! and for every entry while this installation's host id cannot be read (either way the state
//! reads `signed-out` with reason `unavailable`), and creating a `chatgpt-oauth`
//! entry under a named secret that already holds a value answers `already_exists`.
//!
//! Generate budget, reasoning setting and system-message mode (all optional, all echoed by the
//! summary):
//! - `generate_timeout_secs` (5–900; at most 300 on a `chatgpt-oauth` entry, whose every request
//!   is a streamed exchange that ends after 300 s) replaces the 30 s default bound of one
//!   generate hop of a `cloud-http` or `local` entry, measured from that hop's own start, so a
//!   slow model can finish its answer. It also bounds the entry's chat preflight (`:set-key`,
//!   and `:preflight` of an API-key or local entry); the `:preflight` of a `chatgpt-oauth`
//!   entry checks its sign-in instead and keeps the preflight deadline. Absent = the default.
//! - `reasoning_effort` (`none | minimal | low | medium | high | xhigh`) is sent with every chat
//!   request of a `cloud-http` or `local` entry that speaks `openai-chat` (top-level
//!   `reasoning_effort`) or `openai-responses` (`reasoning.effort`); never with an embedding
//!   request, and never by a `chatgpt-oauth` entry, whose requests carry only the fields its
//!   route accepts. Absent = no setting is sent.
//! - `system_messages` (`separate | merge`) says how every chat, stream, image and preflight
//!   request of a `cloud-http` or `local` entry that speaks `openai-chat` sends its system
//!   messages: `merge` sends the text of every system message, in order and joined by a blank
//!   line, as one system message first (the other messages keep their order), for upstreams
//!   that take a single system message or one only at the start; `separate` (or absent) sends
//!   them as they stand. Not on `openai-responses` (whose `instructions` already joins every
//!   system message the same way), `anthropic-messages`, `agent-cli`, `mesh-remote`, or a
//!   `chatgpt-oauth` entry.
//! - On `:update` an explicit JSON `null` removes any of the three from the entry and an absent
//!   field leaves it unchanged (the other update fields cannot be cleared).
//! - Refusals are `invalid_request` with details `invalid_generate_timeout` /
//!   `invalid_reasoning_effort` / `invalid_system_messages` (a value out of range / an unknown
//!   spelling, decided here) or `generate_timeout_unsupported` /
//!   `reasoning_effort_unsupported` / `system_messages_unsupported` (the entry cannot apply
//!   it: decided here for a create, and by the provider against the updated entry for an
//!   update).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api::{ClientApi, HandlerCtx, HandlerResponse, HandlerSpec};
use crate::envelope::{
    ClientError, ClientErrorCode, ClientWarning, WARNING_PREFLIGHT_SKIPPED, WARNING_RELOAD_PENDING,
    WARNING_RESTART_REQUIRED,
};
use crate::provider::{
    provider_or_unavailable, ProviderAdminSlot, ProviderError, GENERATE_TIMEOUT_UNSUPPORTED_DETAIL,
    INVALID_GENERATE_TIMEOUT_DETAIL, INVALID_REASONING_EFFORT_DETAIL,
    INVALID_SYSTEM_MESSAGES_DETAIL, REASONING_EFFORT_UNSUPPORTED_DETAIL,
    SYSTEM_MESSAGES_UNSUPPORTED_DETAIL,
};
use crate::request::Method;
use crate::routes;
use crate::session::Scope;

/// Provider id bound: `^[A-Za-z0-9_-]{1,64}$` (mirrors the agents-family id rule).
pub const MAX_PROVIDER_ID_LEN: usize = 64;
/// Bound on an endpoint URL string.
pub const MAX_ENDPOINT_LEN: usize = 2048;
/// Bound on the number of `model_aliases` entries.
pub const MAX_MODEL_ALIASES: usize = 64;
/// Bound on one alias key / value.
pub const MAX_MODEL_ALIAS_LEN: usize = 128;
/// Secret reference name bound: `^[A-Za-z0-9_.-]{1,128}$`.
pub const MAX_SECRET_NAME_LEN: usize = 128;
/// Bound on key material accepted by `:set-key` (bytes).
pub const MAX_KEY_BYTES: usize = 8 * 1024;
/// Bound on a sidecar command path.
pub const MAX_SIDECAR_COMMAND_LEN: usize = 1024;
/// Bound on the sidecar argument list / one argument.
pub const MAX_SIDECAR_ARGS: usize = 64;
pub const MAX_SIDECAR_ARG_LEN: usize = 1024;
/// Bound on the free-form optional strings (`embedding_model`, `profile_id`, `device_id`).
pub const MAX_OPTIONAL_STRING_LEN: usize = 256;

/// Closed spellings of `backend_class` (`InferenceBackendClass`).
pub const BACKEND_CLASSES: &[&str] = &["cloud-http", "local", "mesh-remote", "agent-cli"];
/// Closed spellings of `agent_cli.vendor` (`AgentCliVendor`, ADR 2026-09-28).
pub const AGENT_CLI_VENDORS: &[&str] = &["claude", "codex", "grok", "gemini"];
/// The `backend_class` of a subscription-CLI entry.
pub const AGENT_CLI_BACKEND_CLASS: &str = "agent-cli";
/// Bound on `agent_cli.args` — the runtime loader's own cap, so a create that passes here is
/// never refused at reload.
pub const MAX_AGENT_CLI_ARGS: usize = 32;
/// Closed spellings of `backend` (`ProviderBackend`).
pub const BACKENDS: &[&str] = &["openai-chat", "openai-responses", "anthropic-messages"];
/// Closed spellings of `auth_scheme` (`AuthScheme`).
pub const AUTH_SCHEMES: &[&str] = &["bearer", "x-api-key", "api-key"];
/// The `backend_class` a create defaults to.
pub const DEFAULT_BACKEND_CLASS: &str = "cloud-http";
/// Closed spellings of `auth_source` (`ProviderAuthSource`).
pub const AUTH_SOURCES: &[&str] = &["api-key", "chatgpt-oauth"];
/// The `auth_source` a create defaults to: a key the operator enters through `:set-key`.
pub const DEFAULT_AUTH_SOURCE: &str = "api-key";
/// The `auth_source` of an entry whose credential is a Sign in with ChatGPT session.
pub const CHATGPT_OAUTH_AUTH_SOURCE: &str = "chatgpt-oauth";
/// The only `backend` a `chatgpt-oauth` entry may name (also what an absent `backend` means).
pub const CHATGPT_OAUTH_BACKEND: &str = "openai-responses";
/// The only `auth_scheme` a `chatgpt-oauth` entry may name (also what an absent one means).
pub const CHATGPT_OAUTH_AUTH_SCHEME: &str = "bearer";
/// Closed spellings of [`ClientProviderSignIn::state`].
pub const SIGN_IN_STATES: &[&str] = &["signed-out", "pending", "signed-in", "failed"];
/// Suffix of the internal secret that holds a sign-in record (the runtime loader's
/// `CHATGPT_OAUTH_RECORD_SUFFIX`): no entry may name a secret ending with it.
pub const RESERVED_SECRET_SUFFIX: &str = ".chatgpt-oauth";
/// Inclusive bounds of `generate_timeout_secs` (the runtime loader's
/// `MIN_GENERATE_TIMEOUT_SECS` / `MAX_GENERATE_TIMEOUT_SECS`).
pub const MIN_GENERATE_TIMEOUT_SECS: u32 = 5;
pub const MAX_GENERATE_TIMEOUT_SECS: u32 = 900;
/// The largest `generate_timeout_secs` of a `chatgpt-oauth` entry (the runtime loader's
/// `MAX_SIGN_IN_GENERATE_TIMEOUT_SECS`): every request of such an entry is a streamed
/// exchange, which ends after 300 s.
pub const MAX_SIGN_IN_GENERATE_TIMEOUT_SECS: u32 = 300;
/// The backend classes whose generate hop an entry's own budget bounds (`generate_timeout_secs`)
/// and whose requests carry a reasoning setting (`reasoning_effort`).
pub const PROVIDER_KNOB_BACKEND_CLASSES: &[&str] = &["cloud-http", "local"];
/// Closed spellings of `reasoning_effort` (the runtime's `ReasoningEffort`).
pub const REASONING_EFFORTS: &[&str] = &["none", "minimal", "low", "medium", "high", "xhigh"];
/// The wire dialects that carry a reasoning setting.
pub const REASONING_EFFORT_BACKENDS: &[&str] = &["openai-chat", "openai-responses"];
/// Closed spellings of `system_messages` (the runtime's `SystemMessages`).
pub const SYSTEM_MESSAGES_MODES: &[&str] = &["separate", "merge"];
/// The wire dialects whose requests send system messages as messages (`system_messages`).
pub const SYSTEM_MESSAGES_BACKENDS: &[&str] = &["openai-chat"];

const RELOAD_PENDING_MESSAGE: &str =
    "runtime-config.yaml was written but the daemon has not observed the reload yet; it applies at the next watcher tick";
const RESTART_REQUIRED_MESSAGE: &str =
    "a sidecar-backed local provider is spawned at daemon start; restart the daemon to apply";
const PREFLIGHT_SKIPPED_MESSAGE: &str =
    "preflight runs only for cloud-http providers; the key was stored without verification";

// ── DTOs (CONTRACT-192 schema components) ────────────────────────────────────────────────────

/// Per-million-token prices (USD) of one provider entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientProviderCost {
    pub input_per_mtoken: f64,
    pub output_per_mtoken: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_read_per_mtoken: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_per_mtoken: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_1h_per_mtoken: Option<f64>,
}

/// The provider's rate limit (required by the runtime for every entry).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientProviderRateLimit {
    pub requests_per_minute: u64,
    pub tokens_per_minute: u64,
}

/// The provider's retry defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientProviderRetry {
    pub max_retries: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

/// A local-class provider's sidecar launch spec. Request-only: an absolute host command path is
/// never echoed back (summaries report `sidecar_present`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientProviderSidecar {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

/// An `agent-cli` entry's vendor CLI (ADR 2026-09-28): which vendor, the absolute path of the
/// user's own unmodified binary, and extra args appended after the fixed no-tools recipe.
/// Echoed in summaries (a client renders the vendor and offers the vendor's own sign-in
/// command); it carries no credential.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderAgentCli {
    /// `claude` | `codex` | `grok`.
    pub vendor: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
}

/// The provider's key reference: the secret NAME and whether a value is stored. Never a value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderKey {
    pub secret_name: String,
    pub present: bool,
}

/// One preflight verdict (`:set-key` / `:preflight`). `reason` is a fixed vocabulary: the
/// `LlmError` variant name (`model-not-available`, `provider-error`, …), `timeout`, `cancelled`,
/// `missing-key`, `missing-provider`, or `unsupported-backend-class`. For an `agent-cli` entry
/// the check is the vendor CLI's own sign-in status: ok = signed in; else `not-signed-in`,
/// `cli-not-found`, `cli-failed`, `daemon-identity-unknown`, `timeout`, `cancelled`. For a
/// `chatgpt-oauth` entry the check renews the sign-in when needed and lists the account's models
/// with it: ok = usable; else `not-signed-in` (no sign-in of this daemon), `session-ended` (sign
/// in again), `plan-usage-not-granted` (the account did not grant use of its plan; sign in again
/// to consent), `refresh-unavailable` (the credential expired and could not be renewed right
/// now), `unavailable` (the sign-in or the model list could not be reached), `timeout`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderPreflightResult {
    pub ok: bool,
    /// Unix milliseconds of the check.
    pub checked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// One allowance window an `agent-cli` vendor reported (`GET /client/providers/{id}/usage`).
/// `used_percent` is 0..=100 as the vendor states it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderUsageWindow {
    /// `session` (Claude's 5-hour window) | `week` | `week-model` | `primary` | `secondary`
    /// (Codex's rolling windows) | `period` (Grok's weekly or monthly pool) | `other`.
    pub kind: String,
    /// The vendor's own wording (`Current week (all models)`, `5-hour`, `Weekly limit`).
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub used_percent: f64,
    /// Unix milliseconds when the window resets, when the vendor states an instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_at_ms: Option<u64>,
    /// The vendor's own reset wording when only text is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resets_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_minutes: Option<u64>,
}

/// The subscription allowance behind an `agent-cli` entry, read through the vendor CLI's own
/// account surface (ADR 2026-09-28 §usage): Claude Code's `/usage`, Codex's app-server
/// `account/rateLimits/read`, Grok Build's `x.ai/billing`. Never a model turn, never a token
/// read. `reason` (when not ok) is the sign-in probe's vocabulary plus `unparsed` (the CLI
/// answered something this version does not read) and `unsupported-backend-class`. A
/// `chatgpt-oauth` entry always answers `ok: false` with `not-provided`: its plan allowance has
/// no API (a client links to the vendor's own usage page instead).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderUsage {
    pub ok: bool,
    /// Unix milliseconds of the read.
    pub checked_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The plan the vendor names (`max`, `plus`, `supergrok_heavy`, …), verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    /// The signed-in account's own label (an email) — shown back to the user, never persisted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<ClientProviderUsageWindow>,
}

/// The result of `:sign-in`: where the user signs in, and until when. It carries no secret.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderSignInStart {
    /// The URL to open in a browser on the machine the daemon runs on (the sign-in returns to
    /// a loopback address of that machine).
    pub authorize_url: String,
    /// Unix milliseconds after which the attempt is abandoned. A value in the past means the
    /// response is stale (a replay): start a new attempt under a fresh idempotency key.
    pub expires_at_ms: u64,
}

/// One model the signed-in account may use, as the provider lists it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderSignInModel {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// The sign-in state of a `chatgpt-oauth` entry (`GET /client/providers/{id}/sign-in`, the
/// result of `:sign-in-cancel`, and `sign_in` on the entry's summary). Never a token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderSignIn {
    /// `signed-out` | `pending` (an attempt is waiting for the browser) | `signed-in` |
    /// `failed` (the last attempt ended without a session; see `reason`).
    pub state: String,
    /// Unix milliseconds of the read.
    pub checked_at_ms: u64,
    /// A fixed token saying why the state is what it is, when there is something to say:
    /// `timeout`, `cancelled`, `access-denied`, `authorization-failed`, `state-mismatch`,
    /// `registration-incomplete`, `client-mismatch`, `account-mismatch`, `exchange-failed`,
    /// `id-token-invalid`, `plan-usage-not-granted`, `session-ended`, `refresh-unavailable`,
    /// `store-failed`, `unavailable`, `not-signed-in`. `signed-out` with `unavailable` means
    /// this daemon cannot sign the entry in, and `:sign-in` is refused (`module_unavailable`):
    /// either the entry's secret holds another installation's sign-in (an entry created under
    /// another secret name signs in here), or this installation's host id cannot be read (no
    /// entry signs in until it is repaired).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The signed-in account's own label (an email) — shown back to the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Once signed in: whether the account granted use of its plan for model requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_usage: Option<bool>,
    /// Unix milliseconds. `pending`: when the attempt is abandoned. `signed-in`: when the
    /// current credential lapses (the daemon renews it before then).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    /// The models the account may use, when the provider listed them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<ClientProviderSignInModel>,
}

/// The result of `:sign-out`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderSignOut {
    /// The session is gone from this daemon (true also when there was none).
    pub signed_out: bool,
    /// The provider confirmed the revocation. False when it could not be reached: the local
    /// session is dropped all the same.
    pub revocation_confirmed: bool,
}

/// One provider entry (`GET /client/providers` rows, `GET /client/providers/{id}`, and the
/// response of every entry mutation).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderSummary {
    pub provider_id: String,
    /// `cloud-http | local | mesh-remote`.
    pub backend_class: String,
    /// `openai-chat | openai-responses | anthropic-messages`; absent = resolver-side inference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// Connect URL for `cloud-http`; may be empty for other classes.
    pub endpoint: String,
    /// Alias key → concrete model id.
    pub model_aliases: BTreeMap<String, String>,
    /// The context window, in tokens, of models this entry serves, by model id (YAML
    /// `model-context-windows`): what the context engine budgets an agent's turn with when the
    /// agent chats on this entry with that model. 1..=`MAX_MODEL_CONTEXT_WINDOW` each, at most
    /// `MAX_MODEL_CONTEXT_WINDOWS` models. Empty = none declared.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub model_context_windows: BTreeMap<String, u32>,
    /// Models this provider can call right now (probe / sign-in / configured local id).
    /// Separate from `model_aliases` (operator alias table). Empty when unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_models: Vec<ClientProviderSignInModel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_model: Option<String>,
    /// `true` when this entry is dedicated solely to embeddings (`embedding-only: true`).
    #[serde(default)]
    pub embedding_only: bool,
    /// `bearer | x-api-key | api-key`; absent = the backend's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_scheme: Option<String>,
    /// Where the entry's credential comes from, when it is not an operator-entered key:
    /// `chatgpt-oauth` (a Sign in with ChatGPT session the daemon keeps fresh). Absent = an
    /// API key (`key` says whether one is stored).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_source: Option<String>,
    /// The entry's own bound on one generate hop, in seconds (5–900; at most 300 on a
    /// `chatgpt-oauth` entry). Absent = the 30 s default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate_timeout_secs: Option<u32>,
    /// The reasoning setting sent with every chat request of the entry
    /// (`none | minimal | low | medium | high | xhigh`). Absent = none is sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    /// How the entry's requests send their system messages (`separate | merge`), as configured.
    /// Absent = as they stand (`separate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_messages: Option<String>,
    /// Explicit `private-inference` setting on the entry; absent uses the backend-class default
    /// (`local` and `mesh-remote` true; `cloud-http` and `agent-cli` false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_inference: Option<bool>,
    pub cost: ClientProviderCost,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<ClientProviderRateLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_default: Option<ClientProviderRetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Whether the entry carries a sidecar launch spec (the spec itself is never echoed).
    pub sidecar_present: bool,
    /// `agent-cli` entries only: the vendor CLI this entry drives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_cli: Option<ClientProviderAgentCli>,
    pub key: ClientProviderKey,
    pub selected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_preflight: Option<ClientProviderPreflightResult>,
    /// `agent-cli` entries: the last allowance read this daemon made (in-memory).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_usage: Option<ClientProviderUsage>,
    /// `chatgpt-oauth` entries only: the sign-in state at the time of the read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<ClientProviderSignIn>,
}

/// `GET /client/providers`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderList {
    /// YAML order; exactly the first entry (if any) is `selected`.
    pub providers: Vec<ClientProviderSummary>,
}

/// The body of `POST /client/providers`. Carries NO key material — keys go through `:set-key`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientCreateProviderRequest {
    /// `^[A-Za-z0-9_-]{1,64}$`; the YAML `id`.
    pub provider_id: String,
    /// `cloud-http` (default) | `local` | `mesh-remote`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    /// Required for `cloud-http`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Non-empty.
    pub model_aliases: BTreeMap<String, String>,
    /// The context window, in tokens, of models this entry serves, by model id (YAML
    /// `model-context-windows`): what the context engine budgets an agent's turn with when the
    /// agent chats on this entry with that model. 1..=`MAX_MODEL_CONTEXT_WINDOW` each, at most
    /// `MAX_MODEL_CONTEXT_WINDOWS` models. Absent = none.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub model_context_windows: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_scheme: Option<String>,
    /// Secret reference name; defaults to `<provider_id>-api-key`, or for a `chatgpt-oauth`
    /// entry to `<provider_id>-chatgpt-<first 8 hex digits of the daemon's host id>`. A
    /// `chatgpt-oauth` entry that names a secret already holding a value (or already holding a
    /// sign-in record) is refused with `already_exists`: the sign-in writes its access token
    /// under that name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_secret: Option<String>,
    /// `api-key` (default) | `chatgpt-oauth`. Fixed at creation. `chatgpt-oauth` is only valid
    /// on `cloud-http` with `backend` absent or `openai-responses` and `auth_scheme` absent or
    /// `bearer`; such an entry takes no key (`:set-key` is refused) and signs in instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_source: Option<String>,
    /// The entry's own bound on one generate hop (and on its chat preflight), in seconds: 5–900,
    /// at most 300 with `auth_source` `chatgpt-oauth` (details `invalid_generate_timeout`
    /// otherwise). `cloud-http` and `local` only (details `generate_timeout_unsupported`).
    /// Absent = the 30 s default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate_timeout_secs: Option<u32>,
    /// `none | minimal | low | medium | high | xhigh` (details `invalid_reasoning_effort`
    /// otherwise), sent with every chat request of the entry. Only a `cloud-http` or `local`
    /// entry that speaks `openai-chat` or `openai-responses` (an absent `backend` means
    /// `openai-chat`, except on a `cloud-http` entry with the id `anthropic`, which speaks
    /// `anthropic-messages`) and does not sign in with `chatgpt-oauth` takes it (details
    /// `reasoning_effort_unsupported`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    /// `separate | merge` (details `invalid_system_messages` otherwise): how every chat, stream,
    /// image and preflight request of the entry sends its system messages. `merge` sends the
    /// text of every system message, in order and joined by a blank line, as one system message
    /// first. Only a `cloud-http` or `local` entry that speaks `openai-chat` (see
    /// `reasoning_effort` for an absent `backend`) and does not sign in with `chatgpt-oauth`
    /// takes it (details `system_messages_unsupported`). Absent = as they stand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_messages: Option<String>,
    /// Explicit `private-inference` mark (refused as `true` on `agent-cli` and `chatgpt-oauth`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_inference: Option<bool>,
    /// When `Some(true)`, marks this entry as dedicated solely to embeddings (`model_aliases` may be `{}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_only: Option<bool>,
    pub cost: ClientProviderCost,
    /// Required (the runtime refuses an entry without a rate limit).
    pub rate_limit: ClientProviderRateLimit,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_default: Option<ClientProviderRetry>,
    /// `local` class only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar: Option<ClientProviderSidecar>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    /// Required for (and only valid on) `backend_class: agent-cli`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_cli: Option<ClientProviderAgentCli>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientUpdateProviderRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_aliases: Option<BTreeMap<String, String>>,
    /// The context window, in tokens, of models this entry serves, by model id (YAML
    /// `model-context-windows`): what the context engine budgets an agent's turn with when the
    /// agent chats on this entry with that model. 1..=`MAX_MODEL_CONTEXT_WINDOW` each, at most
    /// `MAX_MODEL_CONTEXT_WINDOWS` models. Replaces the
    /// whole table; `{}` clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_context_windows: Option<BTreeMap<String, u32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<ClientProviderCost>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<ClientProviderRateLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_default: Option<ClientProviderRetry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar: Option<ClientProviderSidecar>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_cli: Option<ClientProviderAgentCli>,
    /// A value (5–900; at most 300 on a `chatgpt-oauth` entry) replaces the entry's own generate
    /// budget; an explicit `null` removes it (back to the 30 s default); absent leaves it
    /// unchanged.
    #[serde(
        default,
        deserialize_with = "explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub generate_timeout_secs: Option<Option<u32>>,
    /// A value replaces the entry's reasoning setting; an explicit `null` removes it (no setting
    /// is sent); absent leaves it unchanged.
    #[serde(
        default,
        deserialize_with = "explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub reasoning_effort: Option<Option<String>>,
    /// A value (`separate | merge`) replaces the entry's system-message mode; an explicit `null`
    /// removes it (system messages are sent as they stand); absent leaves it unchanged.
    #[serde(
        default,
        deserialize_with = "explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub system_messages: Option<Option<String>>,
    /// A boolean sets `private-inference`; an explicit `null` clears it (back to the
    /// backend-class default); absent leaves it unchanged.
    #[serde(
        default,
        deserialize_with = "explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub private_inference: Option<Option<bool>>,
    /// When `Some(true)`, marks this entry as dedicated solely to embeddings; `Some(false)` clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embedding_only: Option<bool>,
}

/// An update field that an explicit `null` clears: absent stays `None` (`#[serde(default)]`),
/// `null` is `Some(None)`, and a value is `Some(Some(value))`.
fn explicit_null<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

impl ClientUpdateProviderRequest {
    pub fn is_empty(&self) -> bool {
        self.backend_class.is_none()
            && self.backend.is_none()
            && self.endpoint.is_none()
            && self.model_aliases.is_none()
            && self.model_context_windows.is_none()
            && self.embedding_model.is_none()
            && self.auth_scheme.is_none()
            && self.api_key_secret.is_none()
            && self.cost.is_none()
            && self.rate_limit.is_none()
            && self.retry_default.is_none()
            && self.sidecar.is_none()
            && self.profile_id.is_none()
            && self.device_id.is_none()
            && self.agent_cli.is_none()
            && self.generate_timeout_secs.is_none()
            && self.reasoning_effort.is_none()
            && self.system_messages.is_none()
            && self.private_inference.is_none()
            && self.embedding_only.is_none()
    }
}

/// The body of `POST /client/providers/{provider_id}:set-key`. SENSITIVE: `Debug` is redacted
/// and the value is never echoed by any response, warning, error or audit record.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientSetProviderKeyRequest {
    pub key: String,
}

impl std::fmt::Debug for ClientSetProviderKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSetProviderKeyRequest")
            .field("key", &"<redacted>")
            .finish()
    }
}

/// The result of `:set-key`: whether the key was stored (only after a passing preflight for
/// `cloud-http`) and the preflight verdict (absent when preflight was skipped). A `cloud-http`
/// key whose entry changed while it was being checked is not stored (reason `cancelled`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderKeyResult {
    pub stored: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preflight: Option<ClientProviderPreflightResult>,
}

/// The result of `:delete`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClientProviderDeleteResult {
    pub provider_id: String,
    /// The new first entry (the provider the runtime now resolves by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_provider_id: Option<String>,
}

// ── Provider-side outcome shape (not a wire DTO) ─────────────────────────────────────────────

/// A non-fatal advisory a provider attaches to a successful mutation. The handler maps each to
/// a fixed [`ClientWarning`] (code + message); adapters never author warning text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderAdminWarning {
    /// The YAML was written but the daemon's config watcher did not report the reload in time.
    ReloadPending,
    /// A sidecar-backed local entry applies at the next daemon start.
    RestartRequired,
    /// The key was stored without a preflight (non-`cloud-http` entry).
    PreflightSkipped,
}

impl ProviderAdminWarning {
    pub fn to_client_warning(self) -> ClientWarning {
        match self {
            ProviderAdminWarning::ReloadPending => {
                ClientWarning::new(WARNING_RELOAD_PENDING, RELOAD_PENDING_MESSAGE)
            }
            ProviderAdminWarning::RestartRequired => {
                ClientWarning::new(WARNING_RESTART_REQUIRED, RESTART_REQUIRED_MESSAGE)
            }
            ProviderAdminWarning::PreflightSkipped => {
                ClientWarning::new(WARNING_PREFLIGHT_SKIPPED, PREFLIGHT_SKIPPED_MESSAGE)
            }
        }
    }
}

/// A successful provider mutation plus its advisories.
#[derive(Debug, Clone, PartialEq)]
pub struct ProviderAdminOutcome<T> {
    pub value: T,
    pub warnings: Vec<ProviderAdminWarning>,
}

impl<T> ProviderAdminOutcome<T> {
    pub fn new(value: T) -> Self {
        Self {
            value,
            warnings: Vec::new(),
        }
    }

    pub fn with_warning(mut self, warning: ProviderAdminWarning) -> Self {
        self.warnings.push(warning);
        self
    }
}

// ── Validation ───────────────────────────────────────────────────────────────────────────────

fn invalid(message: &'static str) -> ClientError {
    ClientError::new(ClientErrorCode::InvalidRequest, message)
}

/// `^[A-Za-z0-9_-]{1,64}$`.
pub fn validate_provider_id(id: &str) -> Result<(), ClientError> {
    if id.is_empty()
        || id.len() > MAX_PROVIDER_ID_LEN
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(invalid("invalid provider id"));
    }
    Ok(())
}

/// `^[A-Za-z0-9_.-]{1,128}$` — a secret reference name. A name the runtime reserves for a
/// sign-in record is refused: no entry may point its credential at one.
pub fn validate_secret_name(name: &str) -> Result<(), ClientError> {
    if name.is_empty()
        || name.len() > MAX_SECRET_NAME_LEN
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(invalid("invalid api_key_secret name"));
    }
    if name.ends_with(RESERVED_SECRET_SUFFIX) {
        return Err(invalid("api_key_secret names a reserved secret"));
    }
    Ok(())
}

/// Bounded, control-free, `https://` or `http://` (the localhost-only rule for `http://` is the
/// runtime's `load_config` check).
pub fn validate_endpoint(endpoint: &str) -> Result<(), ClientError> {
    if endpoint.is_empty()
        || endpoint.len() > MAX_ENDPOINT_LEN
        || endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || !(endpoint.starts_with("https://") || endpoint.starts_with("http://"))
    {
        return Err(invalid("invalid endpoint"));
    }
    Ok(())
}

/// Non-empty, bounded map of bounded control-free strings.
pub fn validate_model_aliases(aliases: &BTreeMap<String, String>) -> Result<(), ClientError> {
    if aliases.is_empty() || aliases.len() > MAX_MODEL_ALIASES {
        return Err(invalid("model_aliases must have 1..=64 entries"));
    }
    validate_model_alias_entries(aliases)
}

/// Bounded map of bounded control-free strings (`0..=64` entries), permitted when the entry
/// declares an explicit `embedding_model` (an embedding-only provider entry).
pub fn validate_model_aliases_allow_empty(
    aliases: &BTreeMap<String, String>,
) -> Result<(), ClientError> {
    if aliases.len() > MAX_MODEL_ALIASES {
        return Err(invalid("model_aliases must have 0..=64 entries"));
    }
    validate_model_alias_entries(aliases)
}

fn validate_model_alias_entries(aliases: &BTreeMap<String, String>) -> Result<(), ClientError> {
    for (key, value) in aliases {
        for s in [key, value] {
            if s.is_empty() || s.len() > MAX_MODEL_ALIAS_LEN || s.chars().any(|c| c.is_control()) {
                return Err(invalid("invalid model alias"));
            }
        }
    }
    Ok(())
}

/// The largest `model_context_windows` figure, in tokens (the runtime loader's
/// `MAX_MODEL_CONTEXT_WINDOW`).
pub const MAX_MODEL_CONTEXT_WINDOW: u32 = 100_000_000;
/// How many models `model_context_windows` may list (the loader's `MAX_MODEL_CONTEXT_WINDOWS`).
pub const MAX_MODEL_CONTEXT_WINDOWS: usize = 64;

/// The longest model id `model_context_windows` takes, in bytes (the loader's
/// `MAX_MODEL_CONTEXT_WINDOW_ID_LEN`).
pub const MAX_MODEL_CONTEXT_WINDOW_ID_LEN: usize = 256;

/// A `model_context_windows` table: at most [`MAX_MODEL_CONTEXT_WINDOWS`] models, each id
/// 1..=[`MAX_MODEL_CONTEXT_WINDOW_ID_LEN`] bytes without control characters and not blank, each
/// window 1..=[`MAX_MODEL_CONTEXT_WINDOW`] — the bounds the runtime loader applies.
pub fn validate_model_context_windows(windows: &BTreeMap<String, u32>) -> Result<(), ClientError> {
    if windows.len() > MAX_MODEL_CONTEXT_WINDOWS {
        return Err(invalid(
            "model_context_windows must have at most 64 entries",
        ));
    }
    for (model, window) in windows {
        if model.trim().is_empty()
            || model.len() > MAX_MODEL_CONTEXT_WINDOW_ID_LEN
            || model.chars().any(|c| c.is_control())
        {
            return Err(invalid("invalid model_context_windows model id"));
        }
        if *window == 0 || *window > MAX_MODEL_CONTEXT_WINDOW {
            return Err(invalid(
                "model_context_windows windows must be 1..=100000000",
            ));
        }
    }
    Ok(())
}

/// Key material accepted by `:set-key`: non-empty after trimming, bounded, control-free.
pub fn validate_key(key: &str) -> Result<(), ClientError> {
    if key.len() > MAX_KEY_BYTES {
        return Err(invalid("key exceeds the size bound"));
    }
    if key.trim().is_empty() {
        return Err(invalid("key must not be empty"));
    }
    if key.chars().any(|c| c.is_control()) {
        return Err(invalid("key must not contain control characters"));
    }
    Ok(())
}

fn validate_enum(value: &str, allowed: &[&str], what: &'static str) -> Result<(), ClientError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(invalid(what))
    }
}

fn validate_optional_string(value: &str, what: &'static str) -> Result<(), ClientError> {
    if value.is_empty()
        || value.len() > MAX_OPTIONAL_STRING_LEN
        || value.chars().any(|c| c.is_control())
    {
        return Err(invalid(what));
    }
    Ok(())
}

fn finite_non_negative(v: f64) -> bool {
    v.is_finite() && v >= 0.0
}

pub fn validate_cost(cost: &ClientProviderCost) -> Result<(), ClientError> {
    let ok = finite_non_negative(cost.input_per_mtoken)
        && finite_non_negative(cost.output_per_mtoken)
        && cost.cache_read_per_mtoken.is_none_or(finite_non_negative)
        && cost.cache_write_per_mtoken.is_none_or(finite_non_negative)
        && cost
            .cache_write_1h_per_mtoken
            .is_none_or(finite_non_negative);
    if ok {
        Ok(())
    } else {
        Err(invalid("cost values must be finite and non-negative"))
    }
}

pub fn validate_rate_limit(rl: &ClientProviderRateLimit) -> Result<(), ClientError> {
    if rl.requests_per_minute == 0 || rl.tokens_per_minute == 0 {
        return Err(invalid("rate_limit values must be > 0"));
    }
    Ok(())
}

pub fn validate_retry(retry: &ClientProviderRetry) -> Result<(), ClientError> {
    if retry.max_delay_ms < retry.base_delay_ms {
        return Err(invalid(
            "retry_default.max_delay_ms must be >= base_delay_ms",
        ));
    }
    Ok(())
}

pub fn validate_sidecar(sidecar: &ClientProviderSidecar) -> Result<(), ClientError> {
    if sidecar.command.is_empty()
        || sidecar.command.len() > MAX_SIDECAR_COMMAND_LEN
        || sidecar.command.chars().any(|c| c.is_control())
    {
        return Err(invalid("invalid sidecar command"));
    }
    if sidecar.args.len() > MAX_SIDECAR_ARGS {
        return Err(invalid("too many sidecar args"));
    }
    for arg in &sidecar.args {
        if arg.len() > MAX_SIDECAR_ARG_LEN || arg.chars().any(|c| c.is_control()) {
            return Err(invalid("invalid sidecar arg"));
        }
    }
    Ok(())
}

/// `agent_cli`: a known vendor, an absolute command with no control characters, bounded args.
pub fn validate_agent_cli(spec: &ClientProviderAgentCli) -> Result<(), ClientError> {
    validate_enum(&spec.vendor, AGENT_CLI_VENDORS, "invalid agent_cli.vendor")?;
    if spec.command.is_empty()
        || spec.command.len() > MAX_SIDECAR_COMMAND_LEN
        || !spec.command.starts_with('/')
        || spec.command.chars().any(|c| c.is_control())
    {
        return Err(invalid(
            "invalid agent_cli.command (absolute path required)",
        ));
    }
    if spec.args.len() > MAX_AGENT_CLI_ARGS {
        return Err(invalid("too many agent_cli args"));
    }
    for arg in &spec.args {
        if arg.len() > MAX_SIDECAR_ARG_LEN || arg.chars().any(|c| c.is_control()) {
            return Err(invalid("invalid agent_cli arg"));
        }
    }
    Ok(())
}

fn knob_refusal(message: &'static str, detail: &str) -> ClientError {
    invalid(message).with_details(vec![detail.to_string()])
}

/// `generate_timeout_secs` within the runtime loader's bounds (details
/// `invalid_generate_timeout`).
pub fn validate_generate_timeout_secs(secs: u32) -> Result<(), ClientError> {
    if (MIN_GENERATE_TIMEOUT_SECS..=MAX_GENERATE_TIMEOUT_SECS).contains(&secs) {
        Ok(())
    } else {
        Err(knob_refusal(
            "generate_timeout_secs must be from 5 to 900",
            INVALID_GENERATE_TIMEOUT_DETAIL,
        ))
    }
}

/// `reasoning_effort` is a closed spelling (details `invalid_reasoning_effort`).
pub fn validate_reasoning_effort(effort: &str) -> Result<(), ClientError> {
    if REASONING_EFFORTS.contains(&effort) {
        Ok(())
    } else {
        Err(knob_refusal(
            "invalid reasoning_effort",
            INVALID_REASONING_EFFORT_DETAIL,
        ))
    }
}

/// `system_messages` is a closed spelling (details `invalid_system_messages`).
pub fn validate_system_messages(mode: &str) -> Result<(), ClientError> {
    if SYSTEM_MESSAGES_MODES.contains(&mode) {
        Ok(())
    } else {
        Err(knob_refusal(
            "invalid system_messages",
            INVALID_SYSTEM_MESSAGES_DETAIL,
        ))
    }
}

/// The wire dialect an entry speaks: `backend`, else the resolver's id-based default
/// (`anthropic-messages` for the id `anthropic`, `openai-chat` for every other id).
pub fn effective_backend<'a>(provider_id: &str, backend: Option<&'a str>) -> &'a str {
    backend.unwrap_or(if provider_id == "anthropic" {
        "anthropic-messages"
    } else {
        "openai-chat"
    })
}

/// The wire dialect an API-key entry of `backend_class` speaks, as the runtime loader resolves
/// it: `backend` when named; else `openai-chat` on every class but `cloud-http` (a `local`,
/// `mesh-remote` or `agent-cli` entry), whatever the id; else [`effective_backend`].
pub fn entry_backend<'a>(
    provider_id: &str,
    backend_class: &str,
    backend: Option<&'a str>,
) -> &'a str {
    match backend {
        Some(backend) => backend,
        None if backend_class != DEFAULT_BACKEND_CLASS => "openai-chat",
        None => effective_backend(provider_id, None),
    }
}

/// Whether an entry of `class` can apply its own generate budget (details
/// `generate_timeout_unsupported` otherwise).
pub fn check_generate_timeout_support(class: &str) -> Result<(), ClientError> {
    if PROVIDER_KNOB_BACKEND_CLASSES.contains(&class) {
        Ok(())
    } else {
        Err(knob_refusal(
            "generate_timeout_secs is only valid for cloud-http and local providers",
            GENERATE_TIMEOUT_UNSUPPORTED_DETAIL,
        ))
    }
}

/// Whether an entry of `class` speaking `backend` with credentials from `auth_source` can send
/// a reasoning setting (details `reasoning_effort_unsupported` otherwise).
pub fn check_reasoning_effort_support(
    class: &str,
    backend: &str,
    auth_source: &str,
) -> Result<(), ClientError> {
    let message = if !PROVIDER_KNOB_BACKEND_CLASSES.contains(&class) {
        "reasoning_effort is only valid for cloud-http and local providers"
    } else if !REASONING_EFFORT_BACKENDS.contains(&backend) {
        "reasoning_effort is only valid with backend openai-chat or openai-responses"
    } else if auth_source == CHATGPT_OAUTH_AUTH_SOURCE {
        "reasoning_effort is not valid with auth_source chatgpt-oauth"
    } else {
        return Ok(());
    };
    Err(knob_refusal(message, REASONING_EFFORT_UNSUPPORTED_DETAIL))
}

/// Whether an entry of `class` speaking `backend` with credentials from `auth_source` can apply
/// a system-message mode (details `system_messages_unsupported` otherwise): the runtime
/// loader's `system_messages_refusal`.
pub fn check_system_messages_support(
    class: &str,
    backend: &str,
    auth_source: &str,
) -> Result<(), ClientError> {
    let message = if !PROVIDER_KNOB_BACKEND_CLASSES.contains(&class) {
        "system_messages is only valid for cloud-http and local providers"
    } else if auth_source == CHATGPT_OAUTH_AUTH_SOURCE {
        "system_messages is not valid with auth_source chatgpt-oauth"
    } else if !SYSTEM_MESSAGES_BACKENDS.contains(&backend) {
        "system_messages is only valid with backend openai-chat"
    } else {
        return Ok(());
    };
    Err(knob_refusal(message, SYSTEM_MESSAGES_UNSUPPORTED_DETAIL))
}

/// Validate a create request (everything the handler can decide without the runtime).
pub fn validate_create_request(req: &ClientCreateProviderRequest) -> Result<(), ClientError> {
    validate_provider_id(&req.provider_id)?;
    let class = req
        .backend_class
        .as_deref()
        .unwrap_or(DEFAULT_BACKEND_CLASS);
    validate_enum(class, BACKEND_CLASSES, "invalid backend_class")?;
    if let Some(backend) = &req.backend {
        validate_enum(backend, BACKENDS, "invalid backend")?;
    }
    match &req.endpoint {
        Some(endpoint) => validate_endpoint(endpoint)?,
        None if class == "cloud-http" => {
            return Err(invalid("endpoint is required for cloud-http providers"))
        }
        None => {}
    }
    if req.embedding_only == Some(true) {
        if req.embedding_model.is_none() {
            return Err(invalid(
                "embedding_model is required for embedding_only providers",
            ));
        }
        validate_model_aliases_allow_empty(&req.model_aliases)?;
    } else {
        validate_model_aliases(&req.model_aliases)?;
    }
    validate_model_context_windows(&req.model_context_windows)?;
    if let Some(model) = &req.embedding_model {
        validate_optional_string(model, "invalid embedding_model")?;
    }
    if let Some(scheme) = &req.auth_scheme {
        validate_enum(scheme, AUTH_SCHEMES, "invalid auth_scheme")?;
    }
    if let Some(name) = &req.api_key_secret {
        validate_secret_name(name)?;
    }
    let source = req.auth_source.as_deref().unwrap_or(DEFAULT_AUTH_SOURCE);
    validate_enum(source, AUTH_SOURCES, "invalid auth_source")?;
    if source == CHATGPT_OAUTH_AUTH_SOURCE {
        // The loader's own rules for the source, so the refusal names the field.
        if class != DEFAULT_BACKEND_CLASS {
            return Err(invalid(
                "auth_source chatgpt-oauth is only valid for cloud-http providers",
            ));
        }
        if matches!(req.backend.as_deref(), Some(b) if b != CHATGPT_OAUTH_BACKEND) {
            return Err(invalid(
                "auth_source chatgpt-oauth requires backend openai-responses (or omit backend)",
            ));
        }
        if matches!(req.auth_scheme.as_deref(), Some(s) if s != CHATGPT_OAUTH_AUTH_SCHEME) {
            return Err(invalid(
                "auth_source chatgpt-oauth sends a bearer token (omit auth_scheme)",
            ));
        }
    }
    if let Some(secs) = req.generate_timeout_secs {
        validate_generate_timeout_secs(secs)?;
        if source == CHATGPT_OAUTH_AUTH_SOURCE && secs > MAX_SIGN_IN_GENERATE_TIMEOUT_SECS {
            return Err(knob_refusal(
                "generate_timeout_secs must be at most 300 for a chatgpt-oauth provider",
                INVALID_GENERATE_TIMEOUT_DETAIL,
            ));
        }
        check_generate_timeout_support(class)?;
    }
    if let Some(effort) = &req.reasoning_effort {
        validate_reasoning_effort(effort)?;
        let backend = match source {
            // A sign-in entry speaks the Responses dialect whatever its id.
            CHATGPT_OAUTH_AUTH_SOURCE => CHATGPT_OAUTH_BACKEND,
            _ => entry_backend(&req.provider_id, class, req.backend.as_deref()),
        };
        check_reasoning_effort_support(class, backend, source)?;
    }
    if let Some(mode) = &req.system_messages {
        validate_system_messages(mode)?;
        let backend = match source {
            CHATGPT_OAUTH_AUTH_SOURCE => CHATGPT_OAUTH_BACKEND,
            _ => entry_backend(&req.provider_id, class, req.backend.as_deref()),
        };
        check_system_messages_support(class, backend, source)?;
    }
    if req.private_inference == Some(true) {
        if class == AGENT_CLI_BACKEND_CLASS {
            return Err(invalid(
                "private_inference true is invalid for agent-cli providers",
            ));
        }
        if source == CHATGPT_OAUTH_AUTH_SOURCE {
            return Err(invalid(
                "private_inference true is invalid for chatgpt-oauth providers",
            ));
        }
    }
    validate_cost(&req.cost)?;
    validate_rate_limit(&req.rate_limit)?;
    if let Some(retry) = &req.retry_default {
        validate_retry(retry)?;
    }
    if let Some(sidecar) = &req.sidecar {
        if class != "local" {
            return Err(invalid("sidecar is only valid for local providers"));
        }
        validate_sidecar(sidecar)?;
    }
    match &req.agent_cli {
        Some(spec) => {
            if class != AGENT_CLI_BACKEND_CLASS {
                return Err(invalid("agent_cli is only valid for agent-cli providers"));
            }
            validate_agent_cli(spec)?;
        }
        None if class == AGENT_CLI_BACKEND_CLASS => {
            return Err(invalid("agent_cli is required for agent-cli providers"));
        }
        None => {}
    }
    if class == AGENT_CLI_BACKEND_CLASS {
        // The loader accepts only the (unused) default dialect on this class.
        if matches!(req.backend.as_deref(), Some(b) if b != "openai-chat") {
            return Err(invalid(
                "agent-cli providers carry no wire dialect (omit backend)",
            ));
        }
        if req.sidecar.is_some() {
            return Err(invalid("sidecar is only valid for local providers"));
        }
        if req.device_id.is_some() {
            return Err(invalid("device_id is only valid for mesh-remote providers"));
        }
    }
    if let Some(profile) = &req.profile_id {
        validate_optional_string(profile, "invalid profile_id")?;
    }
    if let Some(device) = &req.device_id {
        validate_optional_string(device, "invalid device_id")?;
    }
    Ok(())
}

/// Validate an update request: at least one field, each present field well-formed.
pub fn validate_update_request(req: &ClientUpdateProviderRequest) -> Result<(), ClientError> {
    if req.is_empty() {
        return Err(invalid("empty provider update"));
    }
    if let Some(class) = &req.backend_class {
        validate_enum(class, BACKEND_CLASSES, "invalid backend_class")?;
    }
    if let Some(backend) = &req.backend {
        validate_enum(backend, BACKENDS, "invalid backend")?;
    }
    if let Some(endpoint) = &req.endpoint {
        validate_endpoint(endpoint)?;
    }
    if let Some(aliases) = &req.model_aliases {
        if req.embedding_only == Some(true) {
            validate_model_aliases_allow_empty(aliases)?;
        } else {
            validate_model_aliases(aliases)?;
        }
    }
    if let Some(windows) = &req.model_context_windows {
        validate_model_context_windows(windows)?;
    }
    if let Some(model) = &req.embedding_model {
        validate_optional_string(model, "invalid embedding_model")?;
    }
    if let Some(scheme) = &req.auth_scheme {
        validate_enum(scheme, AUTH_SCHEMES, "invalid auth_scheme")?;
    }
    if let Some(name) = &req.api_key_secret {
        validate_secret_name(name)?;
    }
    if let Some(cost) = &req.cost {
        validate_cost(cost)?;
    }
    if let Some(rl) = &req.rate_limit {
        validate_rate_limit(rl)?;
    }
    if let Some(retry) = &req.retry_default {
        validate_retry(retry)?;
    }
    if let Some(sidecar) = &req.sidecar {
        validate_sidecar(sidecar)?;
    }
    if let Some(spec) = &req.agent_cli {
        validate_agent_cli(spec)?;
    }
    if let Some(profile) = &req.profile_id {
        validate_optional_string(profile, "invalid profile_id")?;
    }
    if let Some(device) = &req.device_id {
        validate_optional_string(device, "invalid device_id")?;
    }
    // Whether the updated entry can apply a knob is the provider's check (it knows the entry).
    if let Some(Some(secs)) = req.generate_timeout_secs {
        validate_generate_timeout_secs(secs)?;
    }
    if let Some(Some(effort)) = &req.reasoning_effort {
        validate_reasoning_effort(effort)?;
    }
    if let Some(Some(mode)) = &req.system_messages {
        validate_system_messages(mode)?;
    }
    Ok(())
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &Value) -> Result<T, ClientError> {
    if !body.is_object() {
        return Err(invalid("invalid provider request body"));
    }
    serde_json::from_value(body.clone()).map_err(|_| invalid("invalid provider request body"))
}

/// Mark the irreversible provider-entry boundary (CONTRACT-190 reserve-before-execute): every
/// mutation of this family has filesystem / secret-store / network side effects, so a key never
/// re-enters the provider. Called only after validation AND after the slot resolved, so a
/// validation failure or an absent provider stays retryable under the same key.
fn mark_provider_entry(ctx: &HandlerCtx) -> Result<(), ClientError> {
    match ctx.mutation.as_ref() {
        Some(mutation) => mutation.mark_provider_entry(),
        None => Ok(()),
    }
}

fn outcome_response<T: Serialize>(outcome: ProviderAdminOutcome<T>) -> HandlerResponse {
    let data = serde_json::to_value(outcome.value).expect("provider outcome serializes");
    if outcome.warnings.is_empty() {
        HandlerResponse::data(data)
    } else {
        HandlerResponse::with_warnings(
            data,
            outcome
                .warnings
                .into_iter()
                .map(ProviderAdminWarning::to_client_warning)
                .collect(),
        )
    }
}

// ── Handlers ─────────────────────────────────────────────────────────────────────────────────

/// Register the providers routes, capturing the shared provider slot so a builder can inject
/// the concrete provider AFTER registration. Routes are always registered; an absent provider
/// yields `module_unavailable` (never `unknown_route`).
pub(crate) fn register(api: &mut ClientApi, slot: ProviderAdminSlot) {
    // GET /client/providers — every entry, YAML order.
    let s = slot.clone();
    api.register(
        Method::Get,
        routes::PATH_PROVIDERS,
        HandlerSpec::read(true, move |_ctx| {
            let provider = provider_or_unavailable(&s)?;
            let providers = provider
                .list_providers()
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(ClientProviderList { providers })
                .expect("ClientProviderList serializes"))
        })
        .with_scopes(vec![Scope::ReadInventory]),
    );

    // POST /client/providers — create an entry (no key).
    let s = slot.clone();
    api.register(
        Method::Post,
        routes::PATH_PROVIDERS,
        HandlerSpec::mutation_with_warnings(true, move |ctx| {
            let req: ClientCreateProviderRequest = parse_body(&ctx.body)?;
            validate_create_request(&req)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let outcome = provider
                .create_provider(&req)
                .map_err(ProviderError::into_client_error)?;
            Ok(outcome_response(outcome))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // GET /client/providers/{provider_id} — one entry.
    let s = slot.clone();
    api.register_templated(
        Method::Get,
        routes::TPL_PROVIDER_GET,
        HandlerSpec::read(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            let summary = provider
                .get_provider(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(summary).expect("ClientProviderSummary serializes"))
        })
        .with_scopes(vec![Scope::ReadInventory]),
    );

    // POST /client/providers/{provider_id}:update — replace the given fields.
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_UPDATE,
        HandlerSpec::mutation_with_warnings(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let req: ClientUpdateProviderRequest = parse_body(&ctx.body)?;
            validate_update_request(&req)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let outcome = provider
                .update_provider(&id, &req)
                .map_err(ProviderError::into_client_error)?;
            Ok(outcome_response(outcome))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // POST /client/providers/{provider_id}:delete.
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_DELETE,
        HandlerSpec::mutation_with_warnings(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let outcome = provider
                .delete_provider(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(outcome_response(outcome))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // POST /client/providers/{provider_id}:set-key — SENSITIVE; loopback peers only.
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_SET_KEY,
        HandlerSpec::mutation_with_warnings(true, move |ctx| {
            if !ctx.is_loopback_peer {
                return Err(ClientError::new(
                    ClientErrorCode::Forbidden,
                    "key material is accepted from loopback peers only",
                ));
            }
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let req: ClientSetProviderKeyRequest = parse_body(&ctx.body)?;
            validate_key(&req.key)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let outcome = provider
                .set_key(&id, &req.key)
                .map_err(ProviderError::into_client_error)?;
            Ok(outcome_response(outcome))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // POST /client/providers/{provider_id}:clear-key.
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_CLEAR_KEY,
        HandlerSpec::mutation(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let summary = provider
                .clear_key(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(summary).expect("ClientProviderSummary serializes"))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // POST /client/providers/{provider_id}:preflight — re-check the stored key.
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_PREFLIGHT,
        HandlerSpec::mutation(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let result = provider
                .preflight(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(result).expect("ClientProviderPreflightResult serializes"))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // GET /client/providers/{provider_id}/usage — the vendor CLI's own allowance (agent-cli).
    let s = slot.clone();
    api.register_templated(
        Method::Get,
        routes::TPL_PROVIDER_USAGE,
        HandlerSpec::read(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            let usage = provider
                .usage(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(usage).expect("ClientProviderUsage serializes"))
        })
        .with_scopes(vec![Scope::ReadInventory]),
    );

    // POST /client/providers/{provider_id}:select — move to index 0.
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_SELECT,
        HandlerSpec::mutation_with_warnings(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let outcome = provider
                .select_provider(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(outcome_response(outcome))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // POST /client/providers/{provider_id}:sign-in — start a browser sign-in. The response is
    // the URL to open and the attempt's deadline; a replay under the same key returns the same
    // (possibly lapsed) pair without starting another attempt.
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_SIGN_IN,
        HandlerSpec::mutation(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let started = provider
                .sign_in_start(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(started).expect("ClientProviderSignInStart serializes"))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // GET /client/providers/{provider_id}/sign-in — the sign-in state (what a client polls).
    let s = slot.clone();
    api.register_templated(
        Method::Get,
        routes::TPL_PROVIDER_SIGN_IN_STATUS,
        HandlerSpec::read(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            let status = provider
                .sign_in_status(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(status).expect("ClientProviderSignIn serializes"))
        })
        .with_scopes(vec![Scope::ReadInventory]),
    );

    // POST /client/providers/{provider_id}:sign-in-cancel — abandon a pending attempt.
    let s = slot.clone();
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_SIGN_IN_CANCEL,
        HandlerSpec::mutation(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let status = provider
                .sign_in_cancel(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(status).expect("ClientProviderSignIn serializes"))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );

    // POST /client/providers/{provider_id}:sign-out — revoke and drop the session.
    let s = slot;
    api.register_templated(
        Method::Post,
        routes::TPL_PROVIDER_SIGN_OUT,
        HandlerSpec::mutation(true, move |ctx| {
            let id = ctx.path_param("provider_id")?;
            validate_provider_id(&id)?;
            let provider = provider_or_unavailable(&s)?;
            mark_provider_entry(ctx)?;
            let outcome = provider
                .sign_out(&id)
                .map_err(ProviderError::into_client_error)?;
            Ok(serde_json::to_value(outcome).expect("ClientProviderSignOut serializes"))
        })
        .with_scopes(vec![Scope::ApproveGrants]),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_req() -> ClientCreateProviderRequest {
        ClientCreateProviderRequest {
            provider_id: "anthropic".into(),
            endpoint: Some("https://api.anthropic.com".into()),
            model_aliases: [("sonnet".to_string(), "claude-sonnet-4-5".to_string())]
                .into_iter()
                .collect(),
            cost: ClientProviderCost {
                input_per_mtoken: 3.0,
                output_per_mtoken: 15.0,
                ..Default::default()
            },
            rate_limit: ClientProviderRateLimit {
                requests_per_minute: 1000,
                tokens_per_minute: 400_000,
            },
            ..Default::default()
        }
    }

    /// A reasoning setting goes with the dialect the runtime loader resolves (an absent backend
    /// is `openai-chat` on every class but `cloud-http`, whatever the id; on `cloud-http` the id
    /// `anthropic` speaks `anthropic-messages`), and the generate budget of an entry that signs
    /// in stops at the lifetime of a streamed exchange.
    #[test]
    fn provider_settings_follow_the_loaders_dialect_and_sign_in_ceiling() {
        for (class, backend, expected) in [
            ("local", None, "openai-chat"),
            ("mesh-remote", None, "openai-chat"),
            ("agent-cli", None, "openai-chat"),
            ("cloud-http", None, "anthropic-messages"),
            ("cloud-http", Some("openai-chat"), "openai-chat"),
            ("local", Some("openai-chat"), "openai-chat"),
        ] {
            assert_eq!(
                entry_backend("anthropic", class, backend),
                expected,
                "{class} {backend:?}"
            );
        }
        assert_eq!(entry_backend("gw", "cloud-http", None), "openai-chat");

        // `create_req` is the id `anthropic`.
        let with_effort = |class: Option<&str>| {
            let mut req = create_req();
            req.backend_class = class.map(str::to_string);
            req.reasoning_effort = Some("low".into());
            validate_create_request(&req)
        };
        assert!(
            with_effort(Some("local")).is_ok(),
            "a local entry speaks openai-chat whatever its id"
        );
        assert_eq!(
            with_effort(None).unwrap_err().details,
            [REASONING_EFFORT_UNSUPPORTED_DETAIL]
        );

        let budget = |source: Option<&str>, secs: u32| {
            let mut req = create_req();
            req.provider_id = "gw".into();
            req.auth_source = source.map(str::to_string);
            req.generate_timeout_secs = Some(secs);
            validate_create_request(&req)
        };
        let sign_in = Some(CHATGPT_OAUTH_AUTH_SOURCE);
        assert!(budget(sign_in, MAX_SIGN_IN_GENERATE_TIMEOUT_SECS).is_ok());
        assert_eq!(
            budget(sign_in, MAX_SIGN_IN_GENERATE_TIMEOUT_SECS + 1)
                .unwrap_err()
                .details,
            [INVALID_GENERATE_TIMEOUT_DETAIL]
        );
        assert!(budget(None, MAX_GENERATE_TIMEOUT_SECS).is_ok());
        assert_eq!(MAX_SIGN_IN_GENERATE_TIMEOUT_SECS, 300);
    }

    #[test]
    fn provider_id_grammar() {
        for ok in ["a", "anthropic", "open_ai-2", &"x".repeat(64)] {
            assert!(validate_provider_id(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a b", "a/b", "a.b", "é", &"x".repeat(65)] {
            assert!(validate_provider_id(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn agent_cli_create_request_rules() {
        fn cli_req() -> ClientCreateProviderRequest {
            let mut req = create_req();
            req.backend_class = Some("agent-cli".into());
            req.endpoint = None;
            req.backend = None;
            req.auth_scheme = None;
            req.agent_cli = Some(ClientProviderAgentCli {
                vendor: "claude".into(),
                command: "/Users/me/.local/bin/claude".into(),
                args: vec![],
            });
            req
        }
        assert!(validate_create_request(&cli_req()).is_ok());
        // The block is required on the class and refused elsewhere.
        let mut headless = cli_req();
        headless.agent_cli = None;
        assert!(validate_create_request(&headless).is_err());
        let mut elsewhere = create_req();
        elsewhere.agent_cli = cli_req().agent_cli.clone();
        assert!(validate_create_request(&elsewhere).is_err());
        // Vendor, command shape, args bound.
        let mut vendor = cli_req();
        vendor.agent_cli.as_mut().unwrap().vendor = "copilot".into();
        assert!(validate_create_request(&vendor).is_err());
        let mut relative = cli_req();
        relative.agent_cli.as_mut().unwrap().command = "claude".into();
        assert!(validate_create_request(&relative).is_err());
        let mut control = cli_req();
        control.agent_cli.as_mut().unwrap().command = "/x/cl\naude".into();
        assert!(validate_create_request(&control).is_err());
        let mut many = cli_req();
        many.agent_cli.as_mut().unwrap().args = vec!["--x".to_string(); MAX_AGENT_CLI_ARGS + 1];
        assert!(
            validate_create_request(&many).is_err(),
            "33 args refused at the family"
        );
        let mut at_cap = cli_req();
        at_cap.agent_cli.as_mut().unwrap().args = vec!["--x".to_string(); MAX_AGENT_CLI_ARGS];
        assert!(validate_create_request(&at_cap).is_ok());
        // No foreign dialect, sidecar or device on the class.
        let mut dialect = cli_req();
        dialect.backend = Some("anthropic-messages".into());
        assert!(validate_create_request(&dialect).is_err());
        let mut default_dialect = cli_req();
        default_dialect.backend = Some("openai-chat".into());
        assert!(validate_create_request(&default_dialect).is_ok());
        let mut sidecar = cli_req();
        sidecar.sidecar = Some(ClientProviderSidecar {
            command: "/x/y".into(),
            args: vec![],
        });
        assert!(validate_create_request(&sidecar).is_err());
        let mut device = cli_req();
        device.device_id = Some("peer".into());
        assert!(validate_create_request(&device).is_err());
        // Updates validate the block's shape.
        let upd = ClientUpdateProviderRequest {
            agent_cli: Some(ClientProviderAgentCli {
                vendor: "codex".into(),
                command: "relative/codex".into(),
                args: vec![],
            }),
            ..Default::default()
        };
        assert!(validate_update_request(&upd).is_err());
        let upd_ok = ClientUpdateProviderRequest {
            agent_cli: Some(ClientProviderAgentCli {
                vendor: "codex".into(),
                command: "/opt/homebrew/bin/codex".into(),
                args: vec!["--profile".into(), "along".into()],
            }),
            ..Default::default()
        };
        assert!(validate_update_request(&upd_ok).is_ok());
        assert!(BACKEND_CLASSES.contains(&AGENT_CLI_BACKEND_CLASS));
    }

    #[test]
    fn create_request_rules() {
        assert!(validate_create_request(&create_req()).is_ok());
        let mut r = create_req();
        r.endpoint = None;
        assert!(
            validate_create_request(&r).is_err(),
            "cloud-http needs endpoint"
        );
        r.backend_class = Some("local".into());
        assert!(
            validate_create_request(&r).is_ok(),
            "local needs no endpoint"
        );
        r.sidecar = Some(ClientProviderSidecar {
            command: "/usr/bin/true".into(),
            args: vec![],
        });
        assert!(validate_create_request(&r).is_ok());
        r.backend_class = Some("cloud-http".into());
        r.endpoint = Some("https://x".into());
        assert!(
            validate_create_request(&r).is_err(),
            "sidecar only on local"
        );
        let mut r = create_req();
        r.model_aliases.clear();
        assert!(validate_create_request(&r).is_err());
        let mut r = create_req();
        r.endpoint = Some("ftp://x".into());
        assert!(validate_create_request(&r).is_err());
        let mut r = create_req();
        r.endpoint = Some("https://x\n".into());
        assert!(validate_create_request(&r).is_err());
        let mut r = create_req();
        r.rate_limit.tokens_per_minute = 0;
        assert!(validate_create_request(&r).is_err());
        let mut r = create_req();
        r.cost.input_per_mtoken = f64::NAN;
        assert!(validate_create_request(&r).is_err());
        let mut r = create_req();
        r.backend = Some("grpc".into());
        assert!(validate_create_request(&r).is_err());
        let mut r = create_req();
        r.auth_scheme = Some("basic".into());
        assert!(validate_create_request(&r).is_err());
        let mut r = create_req();
        r.api_key_secret = Some("bad name".into());
        assert!(validate_create_request(&r).is_err());
    }

    #[test]
    fn auth_source_create_request_rules() {
        fn sign_in_req() -> ClientCreateProviderRequest {
            let mut req = create_req();
            req.provider_id = "openai-plan".into();
            req.endpoint = Some("https://api.openai.com".into());
            req.auth_source = Some("chatgpt-oauth".into());
            req
        }
        // Absent and the explicit default are the same entry kind.
        assert!(validate_create_request(&create_req()).is_ok());
        let mut explicit = create_req();
        explicit.auth_source = Some("api-key".into());
        assert!(validate_create_request(&explicit).is_ok());
        let mut unknown = create_req();
        unknown.auth_source = Some("oauth".into());
        assert!(validate_create_request(&unknown).is_err());

        // A sign-in entry: every dependent field may be absent or spell the one legal value.
        assert!(validate_create_request(&sign_in_req()).is_ok());
        let mut spelled = sign_in_req();
        spelled.backend_class = Some("cloud-http".into());
        spelled.backend = Some("openai-responses".into());
        spelled.auth_scheme = Some("bearer".into());
        assert!(validate_create_request(&spelled).is_ok());

        for class in ["local", "mesh-remote", "agent-cli"] {
            let mut r = sign_in_req();
            r.backend_class = Some(class.into());
            assert!(validate_create_request(&r).is_err(), "{class}");
        }
        for backend in ["openai-chat", "anthropic-messages"] {
            let mut r = sign_in_req();
            r.backend = Some(backend.into());
            assert!(validate_create_request(&r).is_err(), "{backend}");
        }
        for scheme in ["x-api-key", "api-key"] {
            let mut r = sign_in_req();
            r.auth_scheme = Some(scheme.into());
            assert!(validate_create_request(&r).is_err(), "{scheme}");
        }
        // The same dialect and scheme stay legal on an API-key entry.
        let mut keyed = create_req();
        keyed.backend = Some("openai-chat".into());
        keyed.auth_scheme = Some("x-api-key".into());
        assert!(validate_create_request(&keyed).is_ok());

        // The tables agree with the constants the rules use.
        assert!(AUTH_SOURCES.contains(&DEFAULT_AUTH_SOURCE));
        assert!(AUTH_SOURCES.contains(&CHATGPT_OAUTH_AUTH_SOURCE));
        assert!(BACKENDS.contains(&CHATGPT_OAUTH_BACKEND));
        assert!(AUTH_SCHEMES.contains(&CHATGPT_OAUTH_AUTH_SCHEME));
    }

    #[test]
    fn reserved_secret_names_are_refused() {
        let reserved = format!("openai-plan{RESERVED_SECRET_SUFFIX}");
        assert!(validate_secret_name("openai-plan").is_ok());
        assert!(validate_secret_name(&reserved).is_err());
        // The suffix is reserved only at the end of a name.
        assert!(validate_secret_name(&format!("{reserved}.v2")).is_ok());
        let mut create = create_req();
        create.api_key_secret = Some(reserved.clone());
        assert!(validate_create_request(&create).is_err());
        let update = ClientUpdateProviderRequest {
            api_key_secret: Some(reserved),
            ..Default::default()
        };
        assert!(validate_update_request(&update).is_err());
    }

    #[test]
    fn update_request_rules() {
        assert!(validate_update_request(&ClientUpdateProviderRequest::default()).is_err());
        let ok = ClientUpdateProviderRequest {
            endpoint: Some("https://proxy.example".into()),
            ..Default::default()
        };
        assert!(validate_update_request(&ok).is_ok());
        let bad = ClientUpdateProviderRequest {
            model_aliases: Some(BTreeMap::new()),
            ..Default::default()
        };
        assert!(validate_update_request(&bad).is_err());
    }

    #[test]
    fn key_rules_and_redacted_debug() {
        assert!(validate_key("sk-live-123").is_ok());
        assert!(validate_key("   ").is_err());
        assert!(validate_key("sk\n").is_err());
        assert!(validate_key(&"k".repeat(MAX_KEY_BYTES)).is_ok());
        assert!(validate_key(&"k".repeat(MAX_KEY_BYTES + 1)).is_err());
        let req = ClientSetProviderKeyRequest {
            key: "sk-super-secret".into(),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("sk-super-secret"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn warnings_map_to_fixed_codes() {
        assert_eq!(
            ProviderAdminWarning::ReloadPending.to_client_warning().code,
            WARNING_RELOAD_PENDING
        );
        assert_eq!(
            ProviderAdminWarning::RestartRequired
                .to_client_warning()
                .code,
            WARNING_RESTART_REQUIRED
        );
        assert_eq!(
            ProviderAdminWarning::PreflightSkipped
                .to_client_warning()
                .code,
            WARNING_PREFLIGHT_SKIPPED
        );
    }

    /// MODULE-010 D5: an entry declares its models' windows. Create and update take the same
    /// table rules as the runtime loader (1..=100 000 000 tokens each, at most 64 models,
    /// a non-blank id without control characters); an update replaces the whole table.
    #[test]
    fn model_context_windows_follow_the_loader_rules() {
        let mut r = create_req();
        r.model_context_windows = [("claude-sonnet-4-5".to_string(), 1_000_000u32)]
            .into_iter()
            .collect();
        assert!(validate_create_request(&r).is_ok());
        for bad in [0u32, MAX_MODEL_CONTEXT_WINDOW + 1] {
            r.model_context_windows = [("m".to_string(), bad)].into_iter().collect();
            assert!(validate_create_request(&r).is_err(), "window {bad}");
        }
        for id in [" ", "a\u{7}b"] {
            r.model_context_windows = [(id.to_string(), 1000u32)].into_iter().collect();
            assert!(validate_create_request(&r).is_err(), "id {id:?}");
        }
        // An id of up to 256 bytes, the runtime loader's bound — longer than a model alias.
        for (len, ok) in [
            (MAX_MODEL_ALIAS_LEN + 1, true),
            (MAX_MODEL_CONTEXT_WINDOW_ID_LEN, true),
            (MAX_MODEL_CONTEXT_WINDOW_ID_LEN + 1, false),
        ] {
            r.model_context_windows = [("m".repeat(len), 1000u32)].into_iter().collect();
            assert_eq!(
                validate_create_request(&r).is_ok(),
                ok,
                "an id of {len} bytes"
            );
        }
        r.model_context_windows = (0..=MAX_MODEL_CONTEXT_WINDOWS)
            .map(|i| (format!("m{i}"), 1000u32))
            .collect();
        assert!(validate_create_request(&r).is_err(), "too many");
        r.model_context_windows.pop_last();
        assert!(validate_create_request(&r).is_ok(), "64 is the bound");

        let mut u = ClientUpdateProviderRequest::default();
        assert!(u.is_empty());
        u.model_context_windows = Some(std::collections::BTreeMap::new());
        assert!(
            !u.is_empty(),
            "an update that clears the table is not empty"
        );
        assert!(validate_update_request(&u).is_ok());
        u.model_context_windows = Some([("m".to_string(), 0u32)].into_iter().collect());
        assert!(validate_update_request(&u).is_err());

        // The wire form: absent when empty, a map of numbers when set.
        let mut view = ClientProviderSummary::default();
        assert!(!serde_json::to_string(&view)
            .unwrap()
            .contains("model_context_windows"));
        view.model_context_windows = [("m".to_string(), 1_048_576u32)].into_iter().collect();
        assert!(serde_json::to_string(&view)
            .unwrap()
            .contains(r#""model_context_windows":{"m":1048576}"#));
        assert_eq!(
            (MAX_MODEL_CONTEXT_WINDOW, MAX_MODEL_CONTEXT_WINDOWS),
            (100_000_000, 64)
        );
    }
}

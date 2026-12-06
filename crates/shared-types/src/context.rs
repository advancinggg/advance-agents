//! MODULE-010 context-engine canonical dependency-inversion surface.
//!
//! Canonical source: `docs/modules/MODULE-010-context-engine.md` §2.3
//! (ContextAssembler + AssemblyContext + AssemblyResult + LlmMessage +
//! TierTokenCounts + AssemblyError).
//!
//! `AgentState` is canonically declared in [`crate::agent_tree`] (MODULE-005
//! owner); this module uses it privately via `use crate::agent_tree::AgentState`
//! (NOT `pub use` — the canonical public path is
//! `advance_shared_types::agent_tree::AgentState`).
//!
//! Verbatim hoist — if the owner module's declaration changes, run
//! `/spec MODULE-010` and re-hoist via a follow-on /dev slice.
//!
//! # Security posture
//!
//! - **`AssemblyContext.prompt: String` bounded-field**: the raw user prompt
//!   before sanitization. Callers at the deserialize boundary MUST cap at
//!   ≤ 64 KiB (recommended) BEFORE materializing to prevent
//!   allocation-based DoS in the assembler.
//! - **`AssemblyResult.messages` attacker-influenced content**: the
//!   assembled `Vec<LlmMessage>` contains attacker-influenced content when
//!   the inbound `Message.payload` originates from an untrusted channel.
//!   The `ContextAssembler::assemble` implementation MUST route untrusted
//!   sections through [`crate::security_validator::PromptInjectionHelpers`]
//!   before emitting — this module's types cannot enforce that structurally.
//! - **Error payload PII policy**: [`AssemblyError`] 3 variants carry
//!   `String` payloads — operator-facing, same PII exclusion rule as
//!   [`crate::mailbox::MsgError`].

use crate::agent_tree::AgentState;
use crate::mailbox::Message;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// MODULE-010 §2.3 — minimal LLM message record for assembled Tier-N
/// context. v1 minimal: role/content pair matching industry-standard chat
/// schema. `name` / `tool_calls` / `attachments` deferred additively to
/// MODULE-010 concrete-impl slice.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmMessage {
    pub role: String,
    pub content: String,
}

/// The first line of the ⑯ section of the task's recent turns in an assembled context.
pub const RECENT_TURNS_HEADING: &str = "# Recent Turns\n";
/// The first line of the section of the task's recent-turn digests (L2).
pub const RECENT_TURN_DIGESTS_HEADING: &str = "# Recent Turn Digests\n";
/// The first line of the section of the task's epoch summary (L3).
pub const EPOCH_SUMMARY_HEADING: &str = "# Epoch Summary\n";
/// The first line of the ⑯ section of the task's earlier turns the query recalled, loaded whole.
pub const EARLIER_TURNS_HEADING: &str = "# Earlier Turns\n";
/// The first line of the ⑯ section of other tasks' turns the query recalled (PRD §11.3.5
/// "跨 Task 历史").
pub const RELATED_TURNS_HEADING: &str = "# Related Turns\n";

/// The first lines of the Tier 3 history sections of an assembled context: the task's recent
/// turns, their digests, its epoch summary, its earlier turns and other tasks' turns the query
/// recalled. The context engine opens each of these system messages with one of them, and no
/// other; the gateway takes these sections out first when a turn's request outgrows the
/// model's window (MODULE-010 S6), so Tier 1 and Tier 2, the cache prefix, stay as they were
/// sent.
pub const TIER3_HISTORY_HEADINGS: [&str; 5] = [
    RECENT_TURNS_HEADING,
    RECENT_TURN_DIGESTS_HEADING,
    EPOCH_SUMMARY_HEADING,
    EARLIER_TURNS_HEADING,
    RELATED_TURNS_HEADING,
];

/// Prefix of internal cache-breakpoint markers emitted in [`AssemblyResult::messages`]
/// (`<!-- ctx-cache-breakpoint:1b->2 -->` and `<!-- ctx-cache-breakpoint:2->3 -->`).
pub const CACHE_BREAKPOINT_PREFIX: &str = "<!-- ctx-cache-breakpoint:";
/// Cache-breakpoint marker between Tier 1b and Tier 2.
pub const TIER1B_TIER2_BREAKPOINT: &str = "<!-- ctx-cache-breakpoint:1b->2 -->";
/// Cache-breakpoint marker between Tier 2 and Tier 3.
pub const TIER2_TIER3_BREAKPOINT: &str = "<!-- ctx-cache-breakpoint:2->3 -->";

/// Whether `content` is a standalone context-assembly cache-breakpoint marker.
///
/// Provider adapters that translate cache boundaries (such as Anthropic
/// `cache_control`) convert these markers into native cache directives; all
/// other outbound provider adapters strip standalone marker messages before
/// serializing requests so raw HTML marker comments never reach models.
pub fn is_cache_breakpoint_marker(content: &str) -> bool {
    let trimmed = content.trim();
    trimmed.starts_with(CACHE_BREAKPOINT_PREFIX) && trimmed.ends_with("-->")
}

/// Whether `content` is one of the Tier 3 history sections ([`TIER3_HISTORY_HEADINGS`]).
pub fn is_tier3_history(content: &str) -> bool {
    TIER3_HISTORY_HEADINGS
        .iter()
        .any(|heading| content.starts_with(heading))
}

/// Same-task history loading thresholds (`context_loading.same_task` in PRD §11.3.5).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SameTaskLoadingConfig {
    #[serde(
        default = "default_recent_l0_turns_wide",
        alias = "recent-l0-turns",
        alias = "recent_l0_turns_wide",
        alias = "recent-l0-turns-wide"
    )]
    pub recent_l0_turns: usize,
    #[serde(
        default = "default_recent_l0_turns_medium",
        alias = "recent-l0-turns-medium"
    )]
    pub recent_l0_turns_medium: usize,
    #[serde(
        default = "default_recent_l0_turns_compact",
        alias = "recent-l0-turns-compact"
    )]
    pub recent_l0_turns_compact: usize,
    #[serde(
        default = "default_high_score_threshold",
        alias = "high-score-threshold"
    )]
    pub high_score_threshold: f32,
    #[serde(default = "default_low_score_threshold", alias = "low-score-threshold")]
    pub low_score_threshold: f32,
}

fn default_recent_l0_turns_wide() -> usize {
    5
}
fn default_recent_l0_turns_medium() -> usize {
    3
}
fn default_recent_l0_turns_compact() -> usize {
    1
}
fn default_high_score_threshold() -> f32 {
    0.5
}
fn default_low_score_threshold() -> f32 {
    0.2
}

impl Default for SameTaskLoadingConfig {
    fn default() -> Self {
        Self {
            recent_l0_turns: default_recent_l0_turns_wide(),
            recent_l0_turns_medium: default_recent_l0_turns_medium(),
            recent_l0_turns_compact: default_recent_l0_turns_compact(),
            high_score_threshold: default_high_score_threshold(),
            low_score_threshold: default_low_score_threshold(),
        }
    }
}

/// Progressive context-loading and remaining-budget partition configuration
/// (PRD §11.3.5 / MODULE-010 §2.10).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextLoadingConfig {
    #[serde(default, alias = "same-task")]
    pub same_task: SameTaskLoadingConfig,
    #[serde(
        default = "default_task_match_threshold",
        alias = "task-match-threshold"
    )]
    pub task_match_threshold: f32,
    #[serde(
        default = "default_related_task_min_threshold",
        alias = "related-task-min-threshold"
    )]
    pub related_task_min_threshold: f32,
    #[serde(default = "default_turn_budget_ratio", alias = "turn-budget-ratio")]
    pub turn_budget_ratio: f64,
    #[serde(
        default = "default_content_budget_ratio",
        alias = "content-budget-ratio"
    )]
    pub content_budget_ratio: f64,
    #[serde(default = "default_memory_budget_ratio", alias = "memory-budget-ratio")]
    pub memory_budget_ratio: f64,
    #[serde(
        default = "default_knowledge_map_max_tokens",
        alias = "knowledge-map-max-tokens"
    )]
    pub knowledge_map_max_tokens: u32,
    #[serde(default = "default_skill_budget_tokens", alias = "skill-budget-tokens")]
    pub skill_budget_tokens: u32,
}

fn default_task_match_threshold() -> f32 {
    0.5
}
fn default_related_task_min_threshold() -> f32 {
    0.3
}
fn default_turn_budget_ratio() -> f64 {
    0.40
}
fn default_content_budget_ratio() -> f64 {
    0.35
}
fn default_memory_budget_ratio() -> f64 {
    0.25
}
fn default_knowledge_map_max_tokens() -> u32 {
    500
}
fn default_skill_budget_tokens() -> u32 {
    2000
}

impl Default for ContextLoadingConfig {
    fn default() -> Self {
        Self {
            same_task: SameTaskLoadingConfig::default(),
            task_match_threshold: default_task_match_threshold(),
            related_task_min_threshold: default_related_task_min_threshold(),
            turn_budget_ratio: default_turn_budget_ratio(),
            content_budget_ratio: default_content_budget_ratio(),
            memory_budget_ratio: default_memory_budget_ratio(),
            knowledge_map_max_tokens: default_knowledge_map_max_tokens(),
            skill_budget_tokens: default_skill_budget_tokens(),
        }
    }
}

impl ContextLoadingConfig {
    /// Validate ratios, similarity/retention thresholds, and token caps.
    pub fn validate(&self) -> Result<(), String> {
        const MAX_RECENT_TURNS: usize = 256;
        if self.same_task.recent_l0_turns > MAX_RECENT_TURNS
            || self.same_task.recent_l0_turns_medium > MAX_RECENT_TURNS
            || self.same_task.recent_l0_turns_compact > MAX_RECENT_TURNS
        {
            return Err(format!(
                "context-loading.same-task recent turn counts must be <= {MAX_RECENT_TURNS}"
            ));
        }
        for (name, v) in [
            (
                "context-loading.same-task.high-score-threshold",
                self.same_task.high_score_threshold,
            ),
            (
                "context-loading.same-task.low-score-threshold",
                self.same_task.low_score_threshold,
            ),
            (
                "context-loading.task-match-threshold",
                self.task_match_threshold,
            ),
            (
                "context-loading.related-task-min-threshold",
                self.related_task_min_threshold,
            ),
        ] {
            if !v.is_finite() || !(0.0..=1.0).contains(&v) {
                return Err(format!("{name} must be finite and in [0.0, 1.0]"));
            }
        }
        if self.same_task.low_score_threshold > self.same_task.high_score_threshold {
            return Err(
                "context-loading.same-task.low-score-threshold must be <= high-score-threshold"
                    .into(),
            );
        }
        for (name, r) in [
            ("context-loading.turn-budget-ratio", self.turn_budget_ratio),
            (
                "context-loading.content-budget-ratio",
                self.content_budget_ratio,
            ),
            (
                "context-loading.memory-budget-ratio",
                self.memory_budget_ratio,
            ),
        ] {
            if !r.is_finite() || !(0.0..=1.0).contains(&r) {
                return Err(format!("{name} must be finite and in [0.0, 1.0]"));
            }
        }
        let ratio_sum =
            self.turn_budget_ratio + self.content_budget_ratio + self.memory_budget_ratio;
        if !ratio_sum.is_finite() || ratio_sum <= 0.0 || ratio_sum > 1.0 + 1e-6 {
            return Err(
                "context-loading budget ratios (turn + content + memory) must sum to (0.0, 1.0]"
                    .into(),
            );
        }
        if self.knowledge_map_max_tokens == 0 || self.knowledge_map_max_tokens > 100_000 {
            return Err("context-loading.knowledge-map-max-tokens must be in [1, 100000]".into());
        }
        if self.skill_budget_tokens == 0 || self.skill_budget_tokens > 100_000 {
            return Err("context-loading.skill-budget-tokens must be in [1, 100000]".into());
        }
        Ok(())
    }
}

/// MODULE-010 §2.3:385-394 — per-tier token accounting. Four fields mirror
/// §1.3 tier model (Tier 1a static / 1b dynamic / Tier 2 session / Tier 3
/// per-call). Tier 4 compression metadata is not materialized here —
/// MODULE-011 L-level compression emits its own events.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TierTokenCounts {
    /// Tier 1a "Static" — per-agent lifetime, aggressively cacheable.
    pub tier1a: u32,
    /// Tier 1b "Dynamic" — per-mode, still high-cacheability.
    pub tier1b: u32,
    /// Tier 2 "Session" — stable between turns within a session.
    pub tier2: u32,
    /// Tier 3 "Per-call" — changes every call; no caching.
    pub tier3: u32,
}

/// MODULE-010 §2.3:398 — ContextAssembler failure modes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssemblyError {
    BudgetExhausted(String),
    EmbeddingFailed(String),
    MemoryStoreFailure(String),
}

/// MODULE-010 §2.3:324-332 — assembly input context. Passed to
/// [`ContextAssembler::assemble`]. 7 fields matching the owner canonical form.
///
/// **Implementer Invariants**: bounded `turn_buffer` length (recommended
/// ≤ 1024 entries); bounded `prompt` (≤ 64 KiB per module-level security
/// posture above; prompts can legitimately be multi-KiB for
/// retrieval-augmented context, so a 256-byte cap would be too strict
/// for real workloads); bounded `model` (≤ 256 bytes — short identifier).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssemblyContext {
    pub agent_id: String,
    pub task_id: Option<String>,
    /// Canonical shape: MODULE-006 §2.3.
    pub message: Message,
    /// Raw user prompt (pre-sanitization); used for Tier 3 wrapping.
    pub prompt: String,
    pub model: String,
    pub turn_buffer: Vec<LlmMessage>,
    /// Canonical shape: MODULE-005 §2.3.
    pub prior_state: AgentState,
}

/// MODULE-010 §2.3:334-340 — assembly output. Delivered to MODULE-014
/// AgentLoopDriver, which forwards `messages` to MODULE-009 `llm.generate`
/// and consumes `tier_token_counts` for budget telemetry.
///
/// **Cache-breakpoint markers**: `messages` carries standalone `system` records
/// whose content satisfies [`is_cache_breakpoint_marker`] at the Tier 1b→2 and
/// Tier 2→3 boundaries. Outbound provider adapters translate them to native
/// cache directives (Anthropic `cache_control`) or strip them before sending.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssemblyResult {
    pub messages: Vec<LlmMessage>,
    /// "search" | "llm" | "follow-up" (a message no task matched stayed in the agent's current
    /// task, with no model call: it is short, or opens with a follow-up phrase) | "current" (the
    /// agent's current task: routing could not settle one).
    pub routing_method: String,
    pub routing_confidence: f32,
    pub is_new_task: bool,
    pub tier_token_counts: TierTokenCounts,
    /// The task the turn runs in (PRD §11.3.1): the one the message names, the one routing
    /// chose, one minted for a new task, or the agent's current task when routing could not
    /// settle one. `None`: the agent's default partition (a control, system or auto message
    /// that names no task, or no current task to fall back to). The agent loop binds it onto
    /// the message, so the turn is logged and post-processed under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// CONTRACT-090 — context-engine trait. MODULE-010 §2.3:309-322.
/// Mixed-async (async `assemble` + sync `inject_tier3_warning`). Consumed by
/// MODULE-014 agent-loop driver (pre-turn assembly) and MODULE-008
/// RepetitionGuard (Tier 3 repetition-warn inject path).
///
/// # Implementer Invariants
///
/// 1. **Cache-aware**: Tier 1a static content cached across calls; Tier 2
///    session-scoped; Tier 3 per-call. Implementer MUST honor cache
///    breakpoints per MODULE-010 §1.3.
/// 2. **No LLM call inside `inject_tier3_warning`**: this method is a pure
///    buffer append — no network, no LLM generate. Bounded mutation.
/// 3. **Bounded turn-buffer mutation**: `inject_tier3_warning` MUST NOT
///    grow the internal Tier 3 buffer past MODULE-010's cap (recommended
///    ≤ 1024 entries).
/// 4. **Identifier validation**: `agent_id` must be whitelist-validated.
#[async_trait]
pub trait ContextAssembler: Send + Sync {
    async fn assemble(&self, ctx: AssemblyContext) -> Result<AssemblyResult, AssemblyError>;
    fn inject_tier3_warning(&self, agent_id: &str, msg: &str);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_breakpoint_marker_recognition() {
        assert!(is_cache_breakpoint_marker(TIER1B_TIER2_BREAKPOINT));
        assert!(is_cache_breakpoint_marker(TIER2_TIER3_BREAKPOINT));
        assert!(is_cache_breakpoint_marker(
            "  <!-- ctx-cache-breakpoint:custom -->\n"
        ));
        assert!(!is_cache_breakpoint_marker("regular system instructions"));
        assert!(!is_cache_breakpoint_marker(
            "prefix <!-- ctx-cache-breakpoint:1b-2 -->"
        ));
    }

    #[test]
    fn context_loading_config_defaults_and_validation() {
        let def = ContextLoadingConfig::default();
        assert!(def.validate().is_ok());
        assert!(
            (def.turn_budget_ratio + def.content_budget_ratio + def.memory_budget_ratio - 1.0)
                .abs()
                < 1e-9
        );

        let mut bad_sum = def.clone();
        bad_sum.turn_budget_ratio = 0.60;
        assert!(bad_sum.validate().is_err());

        let mut bad_order = def;
        bad_order.same_task.high_score_threshold = 0.2;
        bad_order.same_task.low_score_threshold = 0.5;
        assert!(bad_order.validate().is_err());
    }
}

//! Cycle-free turn-cancellation port and live Agent activity posture (`CONTRACT-259`).
//!
//! Placed in `advance-shared-types` so `advance-client-api`, `advance-run-manager`,
//! `cap-llm`, `cap-tools`, `advance-runtime-compose`, and `advance-embedded-runtime-bridge`
//! share a single acyclic cancellation & activity vocabulary without depending on
//! `advance-scheduler`.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// Live runtime activity posture projected onto `ClientAgentSummary` (`CONTRACT-190` / `CONTRACT-259`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientAgentActivityState {
    #[default]
    Idle,
    Working,
    AwaitingApproval,
    AwaitingChildren,
    Paused,
    Degraded,
}

impl ClientAgentActivityState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Working => "working",
            Self::AwaitingApproval => "awaiting_approval",
            Self::AwaitingChildren => "awaiting_children",
            Self::Paused => "paused",
            Self::Degraded => "degraded",
        }
    }
}

/// Operator / client live agent control action (`:stop`, `:pause`, `:resume`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentControlAction {
    Stop,
    Pause,
    Resume,
}

impl AgentControlAction {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Pause => "pause",
            Self::Resume => "resume",
        }
    }
}

/// Cycle-free mid-turn cancellation and agent pause/resume port (`CONTRACT-259`).
///
/// Implemented by `TurnControlRegistry` in `advance-scheduler`.
pub trait TurnCancelPort: Send + Sync {
    /// Signal cancellation on the currently active turn for `agent_id` (optionally
    /// requiring `expected_turn_id` to match). Returns `Some(turn_id)` if an in-flight
    /// turn was cancelled, or `None` if no matching turn was active.
    fn cancel_active_turn(
        &self,
        agent_id: &str,
        expected_turn_id: Option<&str>,
        reason: &str,
    ) -> Option<String>;

    /// Return the active `turn_id` currently executing for `agent_id`, if any.
    fn active_turn_id(&self, agent_id: &str) -> Option<String>;

    /// Non-blocking poll of whether the active turn (or `expected_turn_id`) for `agent_id`
    /// has been cancelled. Safe to call from synchronous callbacks such as Wasmtime's
    /// `epoch_deadline_callback`.
    fn is_turn_cancelled(&self, agent_id: &str, expected_turn_id: Option<&str>) -> bool;

    /// Subscribe to a `watch::Receiver<bool>` that transitions to `true` when the active
    /// turn (optionally matching `expected_turn_id`) for `agent_id` is cancelled.
    /// Returns `None` if no matching turn is currently registered.
    fn subscribe_turn_cancel(
        &self,
        agent_id: &str,
        expected_turn_id: Option<&str>,
    ) -> Option<watch::Receiver<bool>>;

    /// Gate (`paused = true`) or ungate (`paused = false`) mailbox dequeue / turn dispatch
    /// for `agent_id`.
    fn set_agent_paused(&self, agent_id: &str, paused: bool);

    /// Return whether `agent_id` is currently paused.
    fn is_agent_paused(&self, agent_id: &str) -> bool;
}

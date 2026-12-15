//! Per-turn cancellation registry and agent pause/resume gating (`CONTRACT-259`).
//!
//! [`TurnControlRegistry`] implements [`TurnCancelPort`] (`advance-shared-types`) so
//! `advance-client-api`, `advance-run-manager`, `cap-llm`, `cap-tools`,
//! `advance-runtime-compose`, and `advance-embedded-runtime-bridge` can query active
//! turns, trigger mid-turn `:stop`, and pause/resume agent turn dispatch with zero
//! crate dependency cycles.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use advance_shared_types::turn_cancel::TurnCancelPort;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

struct ActiveTurnRecord {
    turn_id: String,
    #[allow(dead_code)]
    message_id: String,
    token: CancellationToken,
    watch_tx: watch::Sender<bool>,
}

#[derive(Default)]
struct RegistryState {
    /// Maps any registered agent alias (bare UUID, handle, or `agent:<handle>`) to a
    /// canonical bare key so `serve` (`agent:root`), `cap-*` (`root` / UUID), and
    /// `ClientApi` (`root`) hit the exact same slot.
    aliases: HashMap<String, String>,
    active_turns: HashMap<String, ActiveTurnRecord>,
    paused: HashMap<String, watch::Sender<bool>>,
}

impl RegistryState {
    fn resolve_key(&self, agent_id: &str) -> String {
        if let Some(canon) = self.aliases.get(agent_id) {
            return canon.clone();
        }
        let stripped = agent_id.strip_prefix("agent:").unwrap_or(agent_id);
        if let Some(canon) = self.aliases.get(stripped) {
            return canon.clone();
        }
        stripped.to_string()
    }

    fn pause_receiver(&mut self, canon_key: &str) -> watch::Receiver<bool> {
        self.paused
            .entry(canon_key.to_string())
            .or_insert_with(|| watch::channel(false).0)
            .subscribe()
    }
}

/// Shared per-home turn cancellation and pause/resume registry (`CONTRACT-259`).
pub struct TurnControlRegistry {
    root_cancel: CancellationToken,
    inner: RwLock<RegistryState>,
}

impl std::fmt::Debug for TurnControlRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnControlRegistry")
            .finish_non_exhaustive()
    }
}

impl Default for TurnControlRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TurnControlRegistry {
    pub fn new() -> Self {
        Self::with_root_cancel(CancellationToken::new())
    }

    pub fn with_root_cancel(root_cancel: CancellationToken) -> Self {
        Self {
            root_cancel,
            inner: RwLock::new(RegistryState::default()),
        }
    }

    /// Bind all `aliases` (e.g. `[uuid, handle, "agent:handle"]`) to a single canonical
    /// slot, migrating any pre-existing active turn or pause state onto that slot.
    pub fn register_aliases<S: AsRef<str>>(&self, aliases: &[S]) {
        let mut cleaned: Vec<String> = Vec::new();
        for raw in aliases {
            let s = raw.as_ref().trim();
            if s.is_empty() {
                continue;
            }
            cleaned.push(s.to_string());
            if let Some(bare) = s.strip_prefix("agent:") {
                if !bare.is_empty() {
                    cleaned.push(bare.to_string());
                }
            }
        }
        let Some(first) = cleaned.first() else {
            return;
        };
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let canonical = cleaned
            .iter()
            .find_map(|a| state.aliases.get(a).cloned())
            .unwrap_or_else(|| first.strip_prefix("agent:").unwrap_or(first).to_string());

        for alias in &cleaned {
            let prev = state.resolve_key(alias);
            if prev != canonical {
                if let Some(rec) = state.active_turns.remove(&prev) {
                    state.active_turns.entry(canonical.clone()).or_insert(rec);
                }
                if let Some(old_tx) = state.paused.remove(&prev) {
                    let was_paused = *old_tx.borrow();
                    let tx = state
                        .paused
                        .entry(canonical.clone())
                        .or_insert_with(|| watch::channel(false).0);
                    if was_paused {
                        let _ = tx.send_replace(true);
                    }
                }
            }
            state.aliases.insert(alias.clone(), canonical.clone());
            state
                .aliases
                .insert(format!("agent:{alias}"), canonical.clone());
        }
        state.aliases.insert(canonical.clone(), canonical.clone());
        state
            .aliases
            .insert(format!("agent:{canonical}"), canonical);
    }

    /// Register a newly admitted turn for `agent_id` and return an RAII guard that
    /// removes the active turn entry when the turn completes, fails, cancels, or drops.
    pub fn begin_turn(
        self: &Arc<Self>,
        agent_id: &str,
        turn_id: String,
        message_id: String,
    ) -> ActiveTurnGuard {
        let token = self.root_cancel.child_token();
        let (watch_tx, _) = watch::channel(false);
        let canonical = {
            let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let key = state.resolve_key(agent_id);
            if let Some(stale) = state.active_turns.remove(&key) {
                stale.token.cancel();
                let _ = stale.watch_tx.send_replace(true);
            }
            state.active_turns.insert(
                key.clone(),
                ActiveTurnRecord {
                    turn_id: turn_id.clone(),
                    message_id,
                    token: token.clone(),
                    watch_tx,
                },
            );
            key
        };
        ActiveTurnGuard {
            registry: Arc::clone(self),
            canonical_key: canonical,
            turn_id,
            token,
        }
    }

    /// Level-triggered gate: returns immediately when `agent_id` is unpaused, or waits
    /// until `set_agent_paused(agent_id, false)` is called.
    pub async fn wait_until_unpaused(&self, agent_id: &str) {
        let mut rx = {
            let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let key = state.resolve_key(agent_id);
            if !state.paused.get(&key).is_some_and(|tx| *tx.borrow()) {
                return;
            }
            state.pause_receiver(&key)
        };
        let _ = rx.wait_for(|paused| !*paused).await;
    }

    /// Level-triggered notification: resolves when `agent_id` enters the `paused` state.
    pub async fn wait_until_paused(&self, agent_id: &str) {
        let mut rx = {
            let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let key = state.resolve_key(agent_id);
            state.pause_receiver(&key)
        };
        let _ = rx.wait_for(|paused| *paused).await;
    }
}

impl TurnCancelPort for TurnControlRegistry {
    fn cancel_active_turn(
        &self,
        agent_id: &str,
        expected_turn_id: Option<&str>,
        _reason: &str,
    ) -> Option<String> {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let key = state.resolve_key(agent_id);
        let rec = state.active_turns.get(&key)?;
        if let Some(expected) = expected_turn_id {
            if rec.turn_id != expected {
                return None;
            }
        }
        rec.token.cancel();
        let _ = rec.watch_tx.send_replace(true);
        Some(rec.turn_id.clone())
    }

    fn active_turn_id(&self, agent_id: &str) -> Option<String> {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let key = state.resolve_key(agent_id);
        state.active_turns.get(&key).map(|rec| rec.turn_id.clone())
    }

    fn is_turn_cancelled(&self, agent_id: &str, expected_turn_id: Option<&str>) -> bool {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let key = state.resolve_key(agent_id);
        let Some(rec) = state.active_turns.get(&key) else {
            return false;
        };
        if let Some(expected) = expected_turn_id {
            if rec.turn_id != expected {
                return false;
            }
        }
        rec.token.is_cancelled()
    }

    fn subscribe_turn_cancel(
        &self,
        agent_id: &str,
        expected_turn_id: Option<&str>,
    ) -> Option<watch::Receiver<bool>> {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let key = state.resolve_key(agent_id);
        let rec = state.active_turns.get(&key)?;
        if let Some(expected) = expected_turn_id {
            if rec.turn_id != expected {
                return None;
            }
        }
        Some(rec.watch_tx.subscribe())
    }

    fn set_agent_paused(&self, agent_id: &str, paused: bool) {
        let mut state = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let key = state.resolve_key(agent_id);
        let tx = state
            .paused
            .entry(key)
            .or_insert_with(|| watch::channel(false).0);
        let _ = tx.send_replace(paused);
    }

    fn is_agent_paused(&self, agent_id: &str) -> bool {
        let state = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let key = state.resolve_key(agent_id);
        state.paused.get(&key).is_some_and(|tx| *tx.borrow())
    }
}

/// RAII handle for an active turn inside `AgentLoopDriverImpl::run_turn_once`.
pub struct ActiveTurnGuard {
    registry: Arc<TurnControlRegistry>,
    canonical_key: String,
    turn_id: String,
    token: CancellationToken,
}

impl ActiveTurnGuard {
    pub fn turn_id(&self) -> &str {
        &self.turn_id
    }

    pub fn token(&self) -> &CancellationToken {
        &self.token
    }

    pub fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }
}

impl Drop for ActiveTurnGuard {
    fn drop(&mut self) {
        let mut state = self
            .registry
            .inner
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if state
            .active_turns
            .get(&self.canonical_key)
            .is_some_and(|rec| rec.turn_id == self.turn_id)
        {
            state.active_turns.remove(&self.canonical_key);
        }
    }
}

//! L6 single-flight lease (AC-13; PRD §11.3.3 L6 stage 1). MODULE-011 §1.3.6 / §2.10
//! `memory.l6.lease_timeout_min` (10 min). Internal cap-memory seam.
//!
//! Two phases: `begin_acquire` sets a `Pending` lease (it stops a second trigger),
//! `confirm_acquire` makes it `Active` once `memory.l6_consolidation_due` is out, and the
//! timeout counts from then (PRD: "仅 active 状态计时") — a `Pending` lease does not time
//! out; the caller clears it when the emit fails. A live lease (Pending, or Active within
//! its timeout) blocks a second `begin_acquire` (`AlreadyHeld`). `release` is
//! token-checked — a stale-token release is a no-op (the primitive the L6 runnable's
//! late-`component.finished` mis-clearing defense builds on). The store holds the leases of
//! the L6 component only, so the PRD's `component_id` is implied.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use uuid::Uuid;

/// Default lease TTL — 10 min per §2.10 `memory.l6.lease_timeout_min`.
pub const DEFAULT_LEASE_TTL_SECS: u64 = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseState {
    Pending,
    Active,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LeaseDecision {
    Acquired { token: String },
    AlreadyHeld,
}

pub trait LeaseStore: Send + Sync {
    /// Phase 1 — set a `Pending` lease whose timeout, once it is `Active`, is `ttl`.
    /// `Acquired{token}` iff `agent_id` holds no live lease at `now`.
    fn begin_acquire(&self, agent_id: &str, now: SystemTime, ttl: Duration) -> LeaseDecision;
    /// Phase 2 — `Pending` → `Active` for a matching token; the timeout counts from `now`.
    /// Returns `false` (no-op) if the token does not match a `Pending` lease.
    fn confirm_acquire(&self, agent_id: &str, token: &str, now: SystemTime) -> bool;
    /// Clear the lease ONLY if `token` matches the current lease's token.
    /// Stale-token release is a no-op (returns `false`).
    fn release(&self, agent_id: &str, token: &str) -> bool;
    /// Current lease token if a live lease exists.
    fn current_token(&self, agent_id: &str, now: SystemTime) -> Option<String>;
    /// Observable lease state (AC-13 two-phase visibility).
    fn state(&self, agent_id: &str, now: SystemTime) -> Option<LeaseState>;
}

#[derive(Clone, Debug)]
struct LeaseSlot {
    token: String,
    state: LeaseState,
    /// When it became `Active` (`None` while `Pending`).
    started_at: Option<SystemTime>,
    timeout: Duration,
}

#[derive(Default)]
pub struct InMemoryLeaseStore {
    inner: Mutex<HashMap<String, LeaseSlot>>,
}

impl InMemoryLeaseStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// A slot is live iff present and `Pending`, or `Active` with `now` before
    /// `started_at + timeout`. Expired slots are treated as free.
    fn live(slot: Option<&LeaseSlot>, now: SystemTime) -> Option<&LeaseSlot> {
        let s = slot?;
        match (s.state, s.started_at) {
            (LeaseState::Pending, _) => Some(s),
            (LeaseState::Active, Some(started)) => match started.checked_add(s.timeout) {
                Some(deadline) if now < deadline => Some(s),
                Some(_) => None,
                None => Some(s),
            },
            (LeaseState::Active, None) => None,
        }
    }
}

impl LeaseStore for InMemoryLeaseStore {
    fn begin_acquire(&self, agent_id: &str, now: SystemTime, ttl: Duration) -> LeaseDecision {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if Self::live(guard.get(agent_id), now).is_some() {
            return LeaseDecision::AlreadyHeld;
        }
        let token = Uuid::new_v4().simple().to_string();
        guard.insert(
            agent_id.to_string(),
            LeaseSlot {
                token: token.clone(),
                state: LeaseState::Pending,
                started_at: None,
                timeout: ttl,
            },
        );
        LeaseDecision::Acquired { token }
    }

    fn confirm_acquire(&self, agent_id: &str, token: &str, now: SystemTime) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.get_mut(agent_id) {
            Some(slot) if slot.token == token && slot.state == LeaseState::Pending => {
                slot.state = LeaseState::Active;
                slot.started_at = Some(now);
                true
            }
            _ => false,
        }
    }

    fn release(&self, agent_id: &str, token: &str) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.get(agent_id) {
            Some(slot) if slot.token == token => {
                guard.remove(agent_id);
                true
            }
            _ => false,
        }
    }

    fn current_token(&self, agent_id: &str, now: SystemTime) -> Option<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::live(guard.get(agent_id), now).map(|s| s.token.clone())
    }

    fn state(&self, agent_id: &str, now: SystemTime) -> Option<LeaseState> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::live(guard.get(agent_id), now).map(|s| s.state)
    }
}

impl std::fmt::Debug for InMemoryLeaseStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.inner.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("InMemoryLeaseStore")
            .field("tracked_agents", &n)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(s)
    }
    fn ttl() -> Duration {
        Duration::from_secs(DEFAULT_LEASE_TTL_SECS)
    }

    #[test]
    fn two_phase_pending_then_active() {
        let ls = InMemoryLeaseStore::new();
        let t0 = at(1000);
        let token = match ls.begin_acquire("a", t0, ttl()) {
            LeaseDecision::Acquired { token } => token,
            other => panic!("expected Acquired, got {other:?}"),
        };
        assert_eq!(ls.state("a", t0), Some(LeaseState::Pending));
        assert!(ls.confirm_acquire("a", &token, t0));
        assert_eq!(ls.state("a", t0), Some(LeaseState::Active));
        assert!(
            !ls.confirm_acquire("a", &token, t0),
            "an Active lease is not confirmed twice"
        );
    }

    #[test]
    fn second_begin_while_live_is_already_held() {
        let ls = InMemoryLeaseStore::new();
        let t0 = at(1000);
        let _ = ls.begin_acquire("a", t0, ttl());
        // Pending blocks.
        assert_eq!(ls.begin_acquire("a", t0, ttl()), LeaseDecision::AlreadyHeld);
        let tok = ls.current_token("a", t0).unwrap();
        ls.confirm_acquire("a", &tok, t0);
        // Active also blocks.
        assert_eq!(ls.begin_acquire("a", t0, ttl()), LeaseDecision::AlreadyHeld);
    }

    #[test]
    fn the_timeout_counts_from_active_only() {
        let ls = InMemoryLeaseStore::new();
        let t0 = at(1000);
        let LeaseDecision::Acquired { token: t1 } = ls.begin_acquire("a", t0, ttl()) else {
            panic!()
        };
        // A Pending lease does not time out.
        let much_later = at(1000 + 10 * DEFAULT_LEASE_TTL_SECS);
        assert_eq!(ls.state("a", much_later), Some(LeaseState::Pending));
        assert_eq!(
            ls.begin_acquire("a", much_later, ttl()),
            LeaseDecision::AlreadyHeld
        );
        // Active from `much_later`: live until much_later + TTL.
        assert!(ls.confirm_acquire("a", &t1, much_later));
        let just_before = much_later + ttl() - Duration::from_secs(1);
        assert_eq!(ls.state("a", just_before), Some(LeaseState::Active));
        let after = much_later + ttl();
        assert_eq!(ls.state("a", after), None);
        let LeaseDecision::Acquired { token: t2 } = ls.begin_acquire("a", after, ttl()) else {
            panic!("an expired lease must be re-acquirable")
        };
        assert_ne!(t1, t2);
        assert!(
            !ls.release("a", &t1),
            "the expired run's token no longer clears"
        );
    }

    #[test]
    fn release_only_on_token_match() {
        let ls = InMemoryLeaseStore::new();
        let t0 = at(1000);
        let LeaseDecision::Acquired { token } = ls.begin_acquire("a", t0, ttl()) else {
            panic!()
        };
        ls.confirm_acquire("a", &token, t0);
        assert!(!ls.release("a", "stale-token"), "stale release is a no-op");
        assert_eq!(
            ls.state("a", t0),
            Some(LeaseState::Active),
            "lease still held after stale release"
        );
        assert!(ls.release("a", &token), "matching release clears");
        assert_eq!(ls.state("a", t0), None);
    }

    #[test]
    fn per_agent_isolation() {
        let ls = InMemoryLeaseStore::new();
        let t0 = at(1000);
        let _ = ls.begin_acquire("a", t0, ttl());
        // agent b is unaffected by a's held lease.
        assert!(matches!(
            ls.begin_acquire("b", t0, ttl()),
            LeaseDecision::Acquired { .. }
        ));
    }
}

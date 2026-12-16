//! Engine-agnostic CONTRACT-216 turn execution context (`TurnExecutionContext<E>`)
//! and RAII drop-before-clear turn guard (`InFlightTurnGuard<'a, E>`).
//!
//! Generalizes `WasmMessageHandler`'s protected-Store lifecycle across both
//! `Environment::Wasm` (`WasmInstancePair`) and `Environment::Native`
//! (`NativeEngineSlot`), preserving byte-identical C216 incarnation/epoch
//! transitions, lock ordering (`slot` -> `active_turn` -> `incarnation`), and
//! synchronous cancellation / destruction attestation (`StoreDestroyed` vs
//! `Drained { store_epoch }`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use advance_scheduler::hook::HookError;

/// Revocable capability lease bound to a single `TurnExecutionContext` slot
/// incarnation. When a native turn exits abruptly (cancellation, timeout, trap,
/// error, or contained panic), [`InFlightTurnGuard::drop`] severs this lease
/// strictly before clearing `in_flight`, so any lingering reference immediately
/// fails closed with `HostTrap::ContextDestroyed`.
#[derive(Clone, Debug)]
pub struct TurnCapabilityLease {
    alive: Arc<AtomicBool>,
}

impl TurnCapabilityLease {
    pub fn new_alive() -> Self {
        Self {
            alive: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    pub fn sever(&self) {
        self.alive.store(false, Ordering::Release);
    }
}

impl Default for TurnCapabilityLease {
    fn default() -> Self {
        Self::new_alive()
    }
}

/// Engine-specific per-instance turn slot managed by [`TurnExecutionContext<E>`].
pub trait TurnEngineSlot: Send + 'static {
    /// Invoked synchronously inside [`InFlightTurnGuard::drop`] whenever a turn
    /// leaves without calling [`InFlightTurnGuard::return_to`] (outer abort,
    /// mid-turn cancellation, timeout, trap, error, or caught panic). Runs
    /// strictly before `self` is dropped and before `in_flight` clears to `false`.
    fn sever_on_abrupt_drop(&mut self) {}

    /// True iff no C216 `turn_id` remains stamped on the idle slot when the
    /// scheduler finalizer calls `clear_trusted_turn`.
    fn is_trusted_turn_clear(&self) -> bool;
}

/// RAII owner of `E` across one async turn execution.
///
/// No mutex guard crosses `.await`: `checkout` extracts `E` from the idle slot
/// synchronously. If the outer future is aborted or returns early without
/// [`Self::return_to`], `Drop` severs and drops `E` first, marks `poisoned`, and
/// only then clears `in_flight`, allowing `destroy_trusted_turn_now` to
/// truthfully attest `StoreDestroyed`.
pub struct InFlightTurnGuard<'a, E: TurnEngineSlot> {
    value: Option<E>,
    in_flight: &'a AtomicBool,
    poisoned: &'a AtomicBool,
}

impl<'a, E: TurnEngineSlot> InFlightTurnGuard<'a, E> {
    fn acquire(
        value: E,
        in_flight: &'a AtomicBool,
        poisoned: &'a AtomicBool,
    ) -> Result<Self, HookError> {
        in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| HookError::Failure("guest Store already in flight".into()))?;
        Ok(Self {
            value: Some(value),
            in_flight,
            poisoned,
        })
    }

    pub fn get_mut(&mut self) -> &mut E {
        self.value
            .as_mut()
            .expect("in-flight turn slot remains present until return_to or drop")
    }

    pub fn get_ref(&self) -> &E {
        self.value
            .as_ref()
            .expect("in-flight turn slot remains present until return_to or drop")
    }

    pub fn return_to(mut self, ctx: &TurnExecutionContext<E>) -> Result<(), HookError> {
        if ctx.poisoned.load(Ordering::Acquire) {
            return Err(HookError::Failure("guest Store is poisoned".into()));
        }
        let mut val = self
            .value
            .take()
            .expect("in-flight turn slot remains present until return_to or drop");
        let mut idle = ctx
            .slot
            .lock()
            .map_err(|_| HookError::Failure("guest Store slot poisoned".into()))?;
        if ctx.poisoned.load(Ordering::Acquire) || idle.is_some() {
            drop(idle);
            val.sever_on_abrupt_drop();
            drop(val);
            self.in_flight.store(false, Ordering::Release);
            return Err(HookError::Failure("guest Store return rejected".into()));
        }
        *idle = Some(val);
        self.in_flight.store(false, Ordering::Release);
        Ok(())
    }
}

impl<E: TurnEngineSlot> Drop for InFlightTurnGuard<'_, E> {
    fn drop(&mut self) {
        if let Some(mut val) = self.value.take() {
            val.sever_on_abrupt_drop();
            self.poisoned.store(true, Ordering::Release);
            drop(val);
        }
        self.in_flight.store(false, Ordering::Release);
    }
}

/// Engine-agnostic CONTRACT-216 turn execution context shared by
/// `WasmMessageHandler` and `NativeMessageHandler`.
pub struct TurnExecutionContext<E: TurnEngineSlot> {
    slot: StdMutex<Option<E>>,
    in_flight: AtomicBool,
    incarnation: StdMutex<[u8; 16]>,
    epoch: AtomicU64,
    poisoned: AtomicBool,
    active_turn: StdMutex<Option<String>>,
}

impl<E: TurnEngineSlot> Default for TurnExecutionContext<E> {
    fn default() -> Self {
        Self::new()
    }
}

impl<E: TurnEngineSlot> TurnExecutionContext<E> {
    pub fn new() -> Self {
        Self {
            slot: StdMutex::new(None),
            in_flight: AtomicBool::new(false),
            incarnation: StdMutex::new(*uuid::Uuid::new_v4().as_bytes()),
            epoch: AtomicU64::new(0),
            poisoned: AtomicBool::new(false),
            active_turn: StdMutex::new(None),
        }
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::Acquire)
    }

    pub fn mark_poisoned(&self) {
        self.poisoned.store(true, Ordering::Release);
    }

    pub fn is_in_flight(&self) -> bool {
        self.in_flight.load(Ordering::Acquire)
    }

    pub fn has_idle_slot(&self) -> bool {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    #[cfg(test)]
    pub(crate) fn with_idle_slot<R>(&self, f: impl FnOnce(Option<&E>) -> R) -> R {
        let guard = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(guard.as_ref())
    }

    /// Publish a freshly initialized engine slot (`init`), rotating the C216
    /// incarnation and resetting the drain epoch to `0` whenever replacing a
    /// prior idle slot or recovering after a destroyed/poisoned turn.
    pub fn install_initialized(&self, engine_slot: E) -> Result<(), HookError> {
        let mut idle = self
            .slot
            .lock()
            .map_err(|_| HookError::Failure("guest Store slot poisoned".into()))?;
        if self.in_flight.load(Ordering::Acquire) {
            return Err(HookError::Failure(
                "guest Store initialized more than once".into(),
            ));
        }
        let active = self
            .active_turn
            .lock()
            .map_err(|_| HookError::Failure("trusted turn state poisoned".into()))?;
        if active.is_some() {
            return Err(HookError::Failure(
                "guest Store initialized during an active turn".into(),
            ));
        }
        let recovering_destroyed = self.poisoned.load(Ordering::Acquire);
        if recovering_destroyed && idle.is_some() {
            return Err(HookError::Failure(
                "poisoned guest Store was not destroyed".into(),
            ));
        }
        let replacing_idle = idle.is_some();
        if replacing_idle || recovering_destroyed {
            let mut incarnation = self
                .incarnation
                .lock()
                .map_err(|_| HookError::Failure("guest Store incarnation poisoned".into()))?;
            *incarnation = *uuid::Uuid::new_v4().as_bytes();
            self.epoch.store(0, Ordering::Release);
        }
        let mut prior = idle.replace(engine_slot);
        if let Some(old) = prior.as_mut() {
            old.sever_on_abrupt_drop();
        }
        if recovering_destroyed {
            self.poisoned.store(false, Ordering::Release);
        }
        drop(active);
        drop(prior);
        Ok(())
    }

    /// Extract the idle engine slot into an [`InFlightTurnGuard`] before
    /// constructing any async turn future.
    pub fn checkout(&self) -> Result<InFlightTurnGuard<'_, E>, HookError> {
        if self.poisoned.load(Ordering::Acquire) {
            return Err(HookError::Failure("guest Store is poisoned".into()));
        }
        let val = {
            let mut idle = self
                .slot
                .lock()
                .map_err(|_| HookError::Failure("guest Store slot poisoned".into()))?;
            if self.poisoned.load(Ordering::Acquire) {
                return Err(HookError::Failure("guest Store is poisoned".into()));
            }
            idle.take()
                .ok_or_else(|| HookError::Failure("handle_message called before init".into()))?
        };
        InFlightTurnGuard::acquire(val, &self.in_flight, &self.poisoned)
    }

    pub fn active_turn_id(&self) -> Result<Option<String>, HookError> {
        self.active_turn
            .lock()
            .map(|g| g.clone())
            .map_err(|_| HookError::Failure("trusted turn state poisoned".into()))
    }

    pub fn trusted_incarnation(&self) -> Option<[u8; 16]> {
        if self.poisoned.load(Ordering::Acquire) {
            return None;
        }
        let _idle = self.slot.lock().ok()?;
        let incarnation = *self.incarnation.lock().ok()?;
        Some(incarnation)
    }

    pub fn stamp_trusted_turn(&self, turn_id: &str) -> Result<(), HookError> {
        if turn_id.is_empty() || self.poisoned.load(Ordering::Acquire) {
            return Err(HookError::Failure("trusted turn stamp rejected".into()));
        }
        if self.in_flight.load(Ordering::Acquire)
            || self
                .slot
                .lock()
                .map_err(|_| HookError::Failure("guest Store slot poisoned".into()))?
                .is_none()
        {
            return Err(HookError::Failure("guest Store unavailable".into()));
        }
        let mut active = self
            .active_turn
            .lock()
            .map_err(|_| HookError::Failure("trusted turn state poisoned".into()))?;
        if active.is_some() {
            return Err(HookError::Failure("trusted turn already active".into()));
        }
        *active = Some(turn_id.to_string());
        Ok(())
    }

    pub fn clear_trusted_turn(
        &self,
        turn_id: &str,
        drop_transcript: impl FnOnce(&str),
    ) -> Result<u64, HookError> {
        if self.poisoned.load(Ordering::Acquire) || self.in_flight.load(Ordering::Acquire) {
            return Err(HookError::Failure("guest Store unavailable".into()));
        }
        let idle = self
            .slot
            .lock()
            .map_err(|_| HookError::Failure("guest Store slot poisoned".into()))?;
        let val = idle
            .as_ref()
            .ok_or_else(|| HookError::Failure("guest Store unavailable".into()))?;
        if !val.is_trusted_turn_clear() {
            return Err(HookError::Failure("trusted turn Store not clear".into()));
        }
        drop(idle);
        {
            let mut active = self
                .active_turn
                .lock()
                .map_err(|_| HookError::Failure("trusted turn state poisoned".into()))?;
            if active.as_deref() != Some(turn_id) {
                return Err(HookError::Failure("trusted turn identity mismatch".into()));
            }
            *active = None;
        }
        drop_transcript(turn_id);
        self.epoch
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |epoch| {
                epoch.checked_add(1)
            })
            .map(|previous| previous + 1)
            .map_err(|_| {
                self.poisoned.store(true, Ordering::Release);
                HookError::Failure("trusted Store epoch exhausted".into())
            })
    }

    pub fn destroy_trusted_turn_now(
        &self,
        turn_id: &str,
        drop_transcript: impl FnOnce(&str),
    ) -> Result<(), HookError> {
        self.poisoned.store(true, Ordering::Release);
        let mut destroyed = self
            .slot
            .lock()
            .map_err(|_| HookError::Failure("guest Store slot poisoned".into()))?
            .take();
        if let Some(val) = destroyed.as_mut() {
            val.sever_on_abrupt_drop();
        }
        drop(destroyed);
        if self.in_flight.load(Ordering::Acquire) {
            return Err(HookError::Failure("guest Store still in flight".into()));
        }
        {
            let mut active = self
                .active_turn
                .lock()
                .map_err(|_| HookError::Failure("trusted turn state poisoned".into()))?;
            if active.as_deref().is_some_and(|cur| cur != turn_id) {
                return Err(HookError::Failure("trusted turn identity mismatch".into()));
            }
            *active = None;
        }
        drop_transcript(turn_id);
        Ok(())
    }
}

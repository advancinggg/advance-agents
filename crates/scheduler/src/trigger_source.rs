//! Slice C `TriggerSource` trait + 5 concrete impls + `resolve_trigger`
//! pure router + `parse_schedule_string` minimal parser. Implements AC-14
//! (5 trigger-config variants route correctly).
//!
//! Each `TriggerConfig` variant from PRD §9.5 (Schedule / FileWatch /
//! Webhook / AnyOf / TriggerEvent) maps to a `Box<dyn TriggerSource>` via
//! the pure `resolve_trigger` router. The unified `WatcherDriver
//! ::run_with_trigger_source` (see `watcher.rs`) drives the resolved
//! source, sending each `TriggerFireEvent` through to the runnable hook.
//!
//! Iron Rule §3 scope discipline: Slice C ships the trait surfaces +
//! mock-driven verification only. Real notify-crate-backed FileWatch +
//! real HTTP-listener-backed Webhook + full 5-field cron-expression
//! parser are all formally declared in `waived_scope`.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::contracts::TriggerBusDispatch;
use crate::hook::{FileWatchSource, HookError, WebhookSource};
use crate::trigger_bus::TriggerBusDispatchImpl;
use crate::types::{SubscriptionId, TriggerContext, TriggerSubscription, WebhookConfig};

/// Event delivered by a `TriggerSource` to the watcher's drain loop.
/// `trigger_type` is one of "schedule" / "file-watch" / "webhook" /
/// "trigger-event" (used by observability + downstream emit telemetry).
/// `trigger_context` is None for Schedule (no event-payload context);
/// FileWatch / Webhook / TriggerEvent producer impls populate it with
/// the originating-event metadata when available (Slice C: test mocks
/// can leave as None).
#[derive(Debug, Clone)]
pub struct TriggerFireEvent {
    pub trigger_type: &'static str,
    pub trigger_context: Option<TriggerContext>,
}

/// Slice C scheduler-local trait. Each `TriggerConfig` variant has a
/// concrete impl that runs a producer task sending `TriggerFireEvent`
/// records to `tx`. Cancellation via the shared `CancellationToken`.
/// Returns `Err(HookError)` on non-cancel terminal failure (e.g.
/// non-whitelisted subscription rejection in `TriggerEventSource`).
#[async_trait]
pub trait TriggerSource: Send + Sync {
    async fn run(
        &self,
        tx: mpsc::Sender<TriggerFireEvent>,
        cancel: CancellationToken,
    ) -> Result<(), HookError>;
}

// ---- 5 concrete impls ----

/// Schedule variant: real `tokio::time::interval` periodic firing. The
/// `Duration` is parsed from the `Schedule(string)` config by
/// `parse_schedule_string` (Slice C accepts every-Nms/Ns/Nm/Nh literals;
/// 5-field cron strings are explicitly rejected at parse time).
pub struct ScheduleTriggerSource {
    pub interval: Duration,
}

#[async_trait]
impl TriggerSource for ScheduleTriggerSource {
    async fn run(
        &self,
        tx: mpsc::Sender<TriggerFireEvent>,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        // `parse_schedule_string` rejects zero-duration at parse time;
        // defense in depth: also reject here so direct construction
        // doesn't panic `tokio::time::interval`.
        if self.interval.is_zero() {
            return Err(HookError::Failure(
                "ScheduleTriggerSource interval must be > Duration::ZERO".into(),
            ));
        }
        let mut ticker = tokio::time::interval(self.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // First tick fires immediately; consume so callers see delay-then-fire.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                _ = ticker.tick() => {
                    let evt = TriggerFireEvent {
                        trigger_type: "schedule",
                        trigger_context: None,
                    };
                    if tx.send(evt).await.is_err() {
                        // Receiver dropped — watcher exited; we're done.
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// FileWatch variant: delegates to a `FileWatchSource` plug-in. Slice C
/// ships only the trait + this thin adapter; real notify-crate impl is
/// formally declared in `waived_scope`. Production callers inject a
/// concrete `Arc<dyn FileWatchSource>` (test code uses a synthetic mock
/// that emits canned events).
pub struct FileWatchTriggerSource {
    pub glob: String,
    pub source: Arc<dyn FileWatchSource>,
}

#[async_trait]
impl TriggerSource for FileWatchTriggerSource {
    async fn run(
        &self,
        tx: mpsc::Sender<TriggerFireEvent>,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        self.source.run(self.glob.clone(), tx, cancel).await
    }
}

/// Webhook variant: delegates to a `WebhookSource` plug-in. Slice C ships
/// only the trait + this thin adapter; real HTTP-listener impl is
/// formally declared in `waived_scope`.
pub struct WebhookTriggerSource {
    pub cfg: WebhookConfig,
    pub source: Arc<dyn WebhookSource>,
}

#[async_trait]
impl TriggerSource for WebhookTriggerSource {
    async fn run(
        &self,
        tx: mpsc::Sender<TriggerFireEvent>,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        self.source.run(self.cfg.clone(), tx, cancel).await
    }
}

/// AnyOf variant: composes N child sources. Each child runs in its own
/// `tokio::spawn`-ed task with a clone of the shared `tx`; any child's
/// fire reaches the watcher's drain loop.
///
/// **Semantics** (Slice C):
/// - Sibling children run independently — one child's error does NOT
///   terminate siblings; the producer side stays alive as long as at
///   least one child is alive.
/// - When ALL children have completed (Ok or Err), AnyOf::run also
///   returns. If at least one child returned `Err(HookError)`, the
///   first observed child error is propagated to the caller; otherwise
///   `Ok(())`. This closes the silent-stuck-watcher bug that an empty
///   AnyOf or an AnyOf of all-failing children would otherwise create
///   (every child Err → silent infinite cancel-await).
/// - On caller cancel, all child handles are aborted and AnyOf::run
///   returns `Ok(())`.
///
/// Children are `Arc<dyn TriggerSource>` (NOT `Box`) so the spawned task
/// can satisfy `'static` lifetime without consuming `&self`. The
/// `resolve_trigger` router constructs `Arc::from(boxed)` per child.
pub struct AnyOfTriggerSource {
    pub children: Vec<Arc<dyn TriggerSource>>,
}

#[async_trait]
impl TriggerSource for AnyOfTriggerSource {
    async fn run(
        &self,
        tx: mpsc::Sender<TriggerFireEvent>,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        // Empty AnyOf: nothing to do; return Ok immediately.
        if self.children.is_empty() {
            return Ok(());
        }
        // Spawn children with a one-shot result channel each so the
        // parent can observe completions + collect terminal errors.
        let mut handles = Vec::with_capacity(self.children.len());
        let (result_tx, mut result_rx) =
            mpsc::channel::<Result<(), HookError>>(self.children.len());
        for child in &self.children {
            let child = Arc::clone(child);
            let tx = tx.clone();
            let cancel = cancel.clone();
            let result_tx = result_tx.clone();
            let handle = tokio::spawn(async move {
                let outcome = child.run(tx, cancel).await;
                let _ = result_tx.send(outcome).await; // best-effort
            });
            handles.push(handle);
        }
        // Drop our own clone so result_rx closes once all children exit.
        drop(result_tx);
        let mut first_err: Option<HookError> = None;
        let mut completed = 0usize;
        let total = self.children.len();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                next = result_rx.recv() => {
                    match next {
                        Some(Ok(())) => {
                            completed += 1;
                            if completed >= total { break; }
                        }
                        Some(Err(e)) => {
                            // Sibling continues running; record first
                            // error so the caller can surface it when
                            // all siblings have exited.
                            if first_err.is_none() {
                                first_err = Some(e);
                            }
                            completed += 1;
                            if completed >= total { break; }
                        }
                        None => break, // all child senders dropped
                    }
                }
            }
        }
        // Slice C adversarial round 1 fix: surface child panics by
        // checking JoinHandle::Err(is_panic) after abort. A panicked
        // child's `result_tx.send` never fires (the task unwinds before
        // reaching it), so the result-channel path silently drops the
        // panic. We catch it via the JoinHandle's terminal state here.
        // - Aborted siblings → JoinError::is_cancelled (ignored).
        // - Panicked siblings → JoinError::is_panic (record as
        //   first_err if not already set).
        // - Normally-completed siblings → Ok (their result_tx send
        //   already surfaced via the loop above).
        for h in handles {
            h.abort();
            match h.await {
                Err(join_err) if join_err.is_panic() => {
                    if first_err.is_none() {
                        first_err = Some(HookError::Failure(format!(
                            "AnyOfTriggerSource child panicked: {join_err}"
                        )));
                    }
                }
                _ => {}
            }
        }
        // Surface any error observed during the lifetime (whether
        // pre-cancel or post-loop). Cancel-only-no-error → Ok. Cancel
        // with a prior error recorded → Err (closes the
        // adversarial-round Warning that hid in-flight rejections).
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// TriggerEvent variant: wraps an existing Slice B
/// `TriggerBusDispatchImpl` subscription. On REJECTED (non-whitelisted
/// event or over-cap), returns `Err(HookError::Failure(...))` so the
/// watcher caller can surface admission failures.
pub struct TriggerEventSource {
    pub sub: TriggerSubscription,
    pub dispatcher: Arc<TriggerBusDispatchImpl>,
}

#[async_trait]
impl TriggerSource for TriggerEventSource {
    async fn run(
        &self,
        tx: mpsc::Sender<TriggerFireEvent>,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        let sub_id = self.dispatcher.subscribe(self.sub.clone());
        if sub_id == SubscriptionId::REJECTED {
            return Err(HookError::Failure(
                "TriggerEventSource subscription rejected (non-whitelisted event_type or over-cap)"
                    .into(),
            ));
        }
        // RAII unsubscribe on drop (any exit path).
        let _guard = UnsubscribeOnDrop {
            dispatcher: Arc::clone(&self.dispatcher),
            sub_id,
        };
        let poll_interval = Duration::from_millis(25);
        loop {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let drained = self.dispatcher.drain_for_subscription(sub_id);
            for entry in drained {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                let evt = TriggerFireEvent {
                    trigger_type: "trigger-event",
                    // sched-harvest 1B (SYS-AC-101): the drained entry's
                    // chain context now flows through the unified watcher
                    // path into the runnable's `ComponentConfig`
                    // (run_with_trigger_source passes it verbatim). See
                    // `DispatchedEntry::to_trigger_context` for the
                    // bounded-echo payload discipline.
                    trigger_context: Some(entry.to_trigger_context()),
                };
                if tx.send(evt).await.is_err() {
                    return Ok(()); // receiver dropped
                }
            }
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(poll_interval) => {}
            }
        }
    }
}

/// RAII unsubscribe guard for `TriggerEventSource`. On any exit path
/// (Ok, Err, panic unwind, cancel), the subscription is cleaned up.
struct UnsubscribeOnDrop {
    dispatcher: Arc<TriggerBusDispatchImpl>,
    sub_id: SubscriptionId,
}

impl Drop for UnsubscribeOnDrop {
    fn drop(&mut self) {
        self.dispatcher.unsubscribe(self.sub_id);
    }
}

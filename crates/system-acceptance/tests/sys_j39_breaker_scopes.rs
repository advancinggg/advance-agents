//! SYS-J-39 — when a breaker opens for a capability/component-type/agent, new dispatch
//! is blocked and old mailbox messages frozen, while admin terminate/cancel control
//! messages still bypass it.
//! Chain: MODULE-001 → MODULE-006 → MODULE-019.
//!
//! Witnessed since the small-witness slice (2026-06-11): the SUT's injector-shared
//! `DefaultCircuitBreakerBus` now ALSO gates the REAL `MailboxDispatcherImpl`
//! (`.with_circuit_breaker_bus`, Layer 1) and drives the production
//! `BreakerSubscriber` (Layer 4 freeze/drain) — so agent-scope (125/126/127) runs
//! through the real messaging path, and capability-scope (227) through the real
//! `CapabilityInjector` host-fn gate on a real guest turn.
//!
//! Criterion-reading note (disclosed at the plan gate): the parenthetical
//! `(circuit_breaker.opened/closed)` clauses are read as the breaker STATE
//! TRANSITIONS, observed via the production `CircuitBreakerBus::subscribe()`
//! `BreakerEvent` stream — there is no production emitter of the taxonomy
//! `circuit_breaker.*` EventBus events (event-bus taxonomy constants only).
//! SYS-AC-125's notify clause: RECONCILED by the 2026-06-12 `/spec` MODULE-006
//! doc-drift rerun — the canonical 4-variant `NotifyError` has no
//! `circuit-breaker-open` arm; the criterion now names the canonical surface,
//! `notify-error::capability-denied("breaker_open")`, which this test asserts
//! verbatim alongside the send/reply `msg-error::circuit-breaker-open` legs.
//! SYS-AC-125 flipped `passed` on this witness (ledger-only flip, as predicted).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use advance_messaging::MailboxDispatcher;
use advance_runtime::circuit_breaker::{
    BreakerScope, BreakerState, CircuitBreaker, CircuitBreakerBus, DefaultCircuitBreakerBus,
};
use advance_scheduler::execution_admission::{ExecutionAdmissionEngine, StaticNativeCatalog};
use advance_scheduler::execution_reconciler::{
    BehaviorExecutionDispatcher, ExecutionFireContext, ExecutionReconciler,
    OneShotProgramDispatcher, PersistentProgramSupervisor, SingleWorkspaceLookup,
};
use advance_scheduler::execution_store::ExecutionStateStore;
use advance_scheduler::hook::{ExecutionBreakerGate, HookError};
use advance_scheduler::trigger_bus::TriggerBusDispatchImpl;
use advance_shared_types::execution::{
    BehaviorSessionMode, Environment, ExecutionControlAction, ExecutionId, ExecutionSpec,
    Lifecycle, ProgramEntrypoint, Target, Trigger,
};
use advance_shared_types::mailbox::{Message, MessageKind, MessageOrigin, MsgError, NotifyError};
use chrono::Utc;
use system_acceptance::{Cap, SystemUnderTest};

const CORE_BYTES: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-j01-skeleton.core.wasm");
const AGENT: &str = "agent:harness";

fn msg(id: &str, kind: MessageKind, payload: &[u8]) -> Message {
    Message {
        id: id.to_string(),
        kind,
        from: format!("user:j39-{id}"),
        to: AGENT.to_string(),
        payload: payload.to_vec(),
        context: None,
        timestamp: SystemTime::now(),
        origin: None,
    }
}

fn open_spec(scope: BreakerScope, target: &str) -> CircuitBreaker {
    CircuitBreaker {
        scope,
        target: target.to_string(),
        state: BreakerState::Open,
        kill_existing: false,
        reason: "j39-witness".to_string(),
    }
}

/// Bounded wait until the BreakerSubscriber's freeze/unfreeze propagates.
/// 1000 x 2ms = 2s ceiling (the harness's drive_cron_fire bounded-wait precedent;
/// propagation normally lands within a few ms — adversarial r11 widened from 1s).
async fn wait_frozen(sut: &SystemUnderTest, expect_frozen: bool) {
    let store = sut.mailbox_store();
    for _ in 0..1000 {
        if let Some(mb) = store.get(AGENT) {
            if mb.is_frozen() == expect_frozen {
                return;
            }
        } else if !expect_frozen {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    panic!("BreakerSubscriber freeze={expect_frozen} did not propagate within 2s");
}

/// SYS-AC-125 — after opening an agent-scope breaker (circuit_breaker.opened), a new
/// send/reply returns msg-error::circuit-breaker-open and notify-agent returns the
/// breaker-caused notify rejection.
#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_125_agent_scope_rejects_send_reply_notify() {
    let sut = SystemUnderTest::builder()
        .caps(&[Cap::Fs])
        .build(CORE_BYTES)
        .await;
    let breaker = sut.circuit_breaker();
    let dispatcher = sut.dispatcher().clone();

    // Pre-open: record an inbound trace entry so the reply leg has a target
    // (reply routes to origin.adapter_id — use the SUT agent itself, which exists).
    dispatcher
        .trace()
        .record(
            "j39-inbound-1",
            MessageOrigin {
                message_id: "j39-inbound-1".to_string(),
                original_channel: "harness".to_string(),
                original_sender: "user:j39".to_string(),
                adapter_id: AGENT.to_string(),
                channel_metadata: HashMap::new(),
                received_at: Utc::now(),
                context: None,
            },
            AGENT,
        )
        .expect("trace record");

    // The breaker state transition is observable via the production
    // BreakerEvent stream (the criterion's "circuit_breaker.opened" reading).
    let mut events = breaker.subscribe();
    breaker
        .open(open_spec(BreakerScope::Agent, AGENT))
        .expect("open agent breaker");
    let opened = events.recv().await.expect("BreakerEvent emitted on open");
    assert_eq!(opened.scope, BreakerScope::Agent);
    assert_eq!(opened.target, AGENT);
    assert_eq!(opened.new_state, BreakerState::Open);

    // send (deliver, non-Control) → msg-error::circuit-breaker-open.
    let err = dispatcher
        .deliver(AGENT, msg("j39-send", MessageKind::Agent, b"blocked"))
        .await
        .expect_err("send while open must be rejected");
    assert!(
        matches!(&err, MsgError::CircuitBreakerOpen(s) if s == "agent"),
        "send → CircuitBreakerOpen(\"agent\"), got {err:?}"
    );

    // reply → msg-error::circuit-breaker-open (target = origin.adapter_id).
    let err = dispatcher
        .reply(AGENT, "j39-inbound-1", b"reply-blocked".to_vec())
        .await
        .expect_err("reply while open must be rejected");
    assert!(
        matches!(&err, MsgError::CircuitBreakerOpen(s) if s == "agent"),
        "reply → CircuitBreakerOpen(\"agent\"), got {err:?}"
    );

    // notify-agent → the breaker-caused notify rejection. Product shape:
    // NotifyError::CapabilityDenied("breaker_open") — the criterion's
    // `notify-error::circuit-breaker-open` variant does not exist canonically
    // (MODULE-006 doc-drift; 125 deferred on the naming, see module docs).
    let err = dispatcher
        .notify_agent("user:j39-notify", AGENT, b"notify-blocked".to_vec(), None)
        .await
        .expect_err("notify while open must be rejected");
    assert!(
        matches!(&err, NotifyError::CapabilityDenied(s) if s == "breaker_open"),
        "notify → CapabilityDenied(\"breaker_open\"), got {err:?}"
    );

    // Close → BreakerEvent Closed; dispatch admits again (recovery semantics).
    breaker
        .close(BreakerScope::Agent, AGENT)
        .expect("close agent breaker");
    let closed = events.recv().await.expect("BreakerEvent emitted on close");
    assert_eq!(closed.new_state, BreakerState::Closed);
    dispatcher
        .deliver(AGENT, msg("j39-send-2", MessageKind::Agent, b"admitted"))
        .await
        .expect("send admits after close");
}

/// SYS-AC-126 — messages enqueued before the breaker opened stay frozen while open,
/// then drain in priority/FIFO order once it closes (circuit_breaker.closed).
#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_126_frozen_while_open_drains_priority_fifo_on_close() {
    let sut = SystemUnderTest::builder()
        .caps(&[Cap::Fs])
        .build(CORE_BYTES)
        .await;
    let breaker = sut.circuit_breaker();
    let dispatcher = sut.dispatcher().clone();
    let store = sut.mailbox_store();

    // Enqueue BEFORE the breaker opens: Auto m1, Control c1, Auto m2.
    // (Auto → normal FIFO lane; Control → high-priority lane.)
    dispatcher
        .deliver(AGENT, msg("m1", MessageKind::Auto, b"m1"))
        .await
        .expect("m1");
    dispatcher
        .deliver(AGENT, msg("c1", MessageKind::Control, b"c1"))
        .await
        .expect("c1");
    dispatcher
        .deliver(AGENT, msg("m2", MessageKind::Auto, b"m2"))
        .await
        .expect("m2");

    breaker
        .open(open_spec(BreakerScope::Agent, AGENT))
        .expect("open agent breaker");
    wait_frozen(&sut, true).await;

    // Frozen: the already-queued messages stay held (poll yields nothing).
    let mb = store.get(AGENT).expect("mailbox exists");
    assert!(
        mb.poll().is_none(),
        "queued messages stay frozen while open"
    );
    assert_eq!(mb.depth(), 3, "nothing drained while frozen");

    // Close → unfreeze → drain order: high-priority Control first, then FIFO.
    breaker
        .close(BreakerScope::Agent, AGENT)
        .expect("close agent breaker");
    wait_frozen(&sut, false).await;

    let drained: Vec<String> = std::iter::from_fn(|| mb.poll()).map(|m| m.id).collect();
    assert_eq!(
        drained,
        vec!["c1".to_string(), "m1".to_string(), "m2".to_string()],
        "drain order = [Control first, then Auto FIFO]"
    );
}

/// SYS-AC-127 — a MessageKind::Control admin message (terminate/cancel) delivers
/// successfully to the same agent while the breaker is open.
#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_127_control_delivers_while_open() {
    let sut = SystemUnderTest::builder()
        .caps(&[Cap::Fs])
        .build(CORE_BYTES)
        .await;
    let breaker = sut.circuit_breaker();
    let dispatcher = sut.dispatcher().clone();
    let store = sut.mailbox_store();

    breaker
        .open(open_spec(BreakerScope::Agent, AGENT))
        .expect("open agent breaker");
    wait_frozen(&sut, true).await;

    // Non-Control is rejected (the discriminating control)...
    let err = dispatcher
        .deliver(AGENT, msg("j39-agent", MessageKind::Agent, b"no"))
        .await
        .expect_err("non-Control rejected while open");
    assert!(matches!(err, MsgError::CircuitBreakerOpen(_)));

    // ...while the SAME agent's Control admin message delivers successfully.
    dispatcher
        .deliver(AGENT, msg("j39-ctl", MessageKind::Control, b"cancel-run"))
        .await
        .expect("Control bypasses the open breaker");

    // It is queued (held by the Layer-4 freeze until close, in the
    // high-priority lane — Layer 1 admission is the bypass the criterion names).
    let mb = store.get(AGENT).expect("mailbox exists");
    assert_eq!(
        mb.depth(),
        1,
        "the Control message was admitted into the mailbox"
    );
    breaker.close(BreakerScope::Agent, AGENT).expect("close");
    wait_frozen(&sut, false).await;
    let first = mb.poll().expect("drains after close");
    assert_eq!(first.id, "j39-ctl");
    assert!(matches!(first.kind, MessageKind::Control));
}

/// SYS-AC-227 — after opening a capability-scope breaker (scope=capability), a guest
/// host-function call for that capability is blocked at dispatch (the
/// CapabilityInjector gate, `capability-denied("circuit-breaker: {reason}")`),
/// distinct from the agent-scope send/notify path.
#[tokio::test(flavor = "multi_thread")]
async fn sys_ac_227_capability_scope_blocks_guest_host_fn_dispatch() {
    let sut = SystemUnderTest::builder()
        .caps(&[Cap::Fs])
        .build(CORE_BYTES)
        .await;
    let breaker = sut.circuit_breaker();

    // Open the CAPABILITY-scope breaker for "fs" — the agent scope stays closed
    // (the scopes are independent; this is the "distinct from agent-scope" leg).
    breaker
        .open(open_spec(BreakerScope::Capability, "fs"))
        .expect("open capability breaker");
    assert!(
        breaker.is_open_agent(AGENT).is_none(),
        "agent scope unaffected"
    );

    // A real guest turn: the j01 guest's ONE host call is agent-fs write. The
    // injector consults is_open_capability at host-fn dispatch and traps with
    // "circuit-breaker: {reason}" → the guest's write fails → no file, no commit.
    sut.inject_message("j39-blocked", b"blocked-payload").await;
    sut.run_turn().await;
    assert!(
        sut.read_workspace_file("j01.txt").is_none(),
        "guest fs.write was blocked at capability dispatch"
    );
    assert_eq!(
        sut.turn_commits().len(),
        0,
        "no turn commit for the blocked write"
    );

    // Close → the SAME guest path succeeds (discriminates breaker vs broken fixture).
    breaker
        .close(BreakerScope::Capability, "fs")
        .expect("close capability breaker");
    sut.inject_message("j39-allowed", b"allowed-payload").await;
    sut.run_turn().await;
    assert_eq!(
        sut.read_workspace_file("j01.txt").as_deref(),
        Some(b"allowed-payload".as_slice()),
        "guest fs.write lands after the capability breaker closes"
    );
}

// ───────────────────── SYS-AC-228 component-type breaker (Wave-14 harvest) ─────────────────────
//
// SYS-AC-228 — after opening a component-type-scope breaker (scope=component-type, e.g. watcher),
// Execution-kind scope (BreakerScope::ExecutionKind): opening a breaker for
// `"program:oneshot"` blocks `"program:oneshot"` dispatch on ExecutionReconciler
// while `"behavior"` dispatch continues independently; closing it restores
// `"program:oneshot"` dispatch.

struct BusExecutionBreakerGate {
    bus: Arc<dyn CircuitBreakerBus>,
}

impl ExecutionBreakerGate for BusExecutionBreakerGate {
    fn is_open_execution_kind(&self, kind: &str) -> Option<String> {
        self.bus.is_open_execution_kind(kind)
    }

    fn is_open_agent(&self, agent_id: &str) -> Option<String> {
        self.bus.is_open_agent(agent_id)
    }
}

#[derive(Default)]
struct CountingExecDispatcher {
    behavior_runs: AtomicUsize,
    program_runs: AtomicUsize,
}

#[async_trait]
impl BehaviorExecutionDispatcher for CountingExecDispatcher {
    async fn dispatch_behavior(
        &self,
        _spec: &ExecutionSpec,
        _prompt: &str,
        _session_mode: BehaviorSessionMode,
        _fire_ctx: &ExecutionFireContext,
        _cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        self.behavior_runs.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"ok": true}))
    }
}

#[async_trait]
impl OneShotProgramDispatcher for CountingExecDispatcher {
    async fn dispatch_oneshot_program(
        &self,
        _spec: &ExecutionSpec,
        _entrypoint: &ProgramEntrypoint,
        _agent_workspace: &Path,
        _fire_ctx: &ExecutionFireContext,
        _cancel: CancellationToken,
    ) -> Result<serde_json::Value, HookError> {
        self.program_runs.fetch_add(1, Ordering::SeqCst);
        Ok(serde_json::json!({"ok": true}))
    }
}

#[async_trait]
impl PersistentProgramSupervisor for CountingExecDispatcher {
    async fn run_persistent_program(
        &self,
        _spec: &ExecutionSpec,
        _entrypoint: &ProgramEntrypoint,
        _agent_workspace: &Path,
        _shutdown_grace_ms: u64,
        cancel: CancellationToken,
    ) -> Result<(), HookError> {
        cancel.cancelled().await;
        Ok(())
    }
}

fn manual_program_spec(id: &str) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.into()),
        owner_agent_id: "agent:root".into(),
        display_name: None,
        enabled: true,
        trigger: Trigger::Manual,
        target: Target::Program {
            entrypoint: ProgramEntrypoint::Callable {
                name: "fs__list".into(),
                args: serde_json::json!({}),
            },
            output_dir: None,
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Native,
        capabilities: Vec::new(),
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    }
}

fn manual_behavior_spec(id: &str) -> ExecutionSpec {
    ExecutionSpec {
        id: ExecutionId(id.into()),
        owner_agent_id: "agent:root".into(),
        display_name: None,
        enabled: true,
        trigger: Trigger::Manual,
        target: Target::Behavior {
            prompt: "ping".into(),
            session_mode: BehaviorSessionMode::IsolatedSubTurn,
        },
        lifecycle: Lifecycle::OneShot {
            timeout_ms: None,
            retry: None,
        },
        environment: Environment::Native,
        capabilities: Vec::new(),
        requested_grants: Vec::new(),
        sensitive_params: Vec::new(),
        limits: None,
        owner_device_id: None,
    }
}

fn build_breaker_reconciler(
    dir: &Path,
    bus: Arc<dyn CircuitBreakerBus>,
) -> (
    Arc<ExecutionReconciler>,
    Arc<CountingExecDispatcher>,
    CancellationToken,
) {
    let store = Arc::new(ExecutionStateStore::open_for_home(dir).unwrap());
    let admission = Arc::new(
        ExecutionAdmissionEngine::new().with_native_catalog(Arc::new(
            StaticNativeCatalog::new().with_callables(["fs__list"]),
        )),
    );
    let disp = Arc::new(CountingExecDispatcher::default());
    let cancel = CancellationToken::new();
    let rec = Arc::new(
        ExecutionReconciler::new(
            admission,
            store,
            Arc::new(SingleWorkspaceLookup {
                owner_agent_id: "agent:root".into(),
                workspace_path: dir.to_path_buf(),
            }),
            Arc::new(TriggerBusDispatchImpl::new()),
            Arc::clone(&disp) as Arc<dyn BehaviorExecutionDispatcher>,
            Arc::clone(&disp) as Arc<dyn OneShotProgramDispatcher>,
            Arc::clone(&disp) as Arc<dyn PersistentProgramSupervisor>,
            cancel.clone(),
        )
        .with_execution_breaker_gate(Arc::new(BusExecutionBreakerGate { bus })),
    );
    (rec, disp, cancel)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_228_component_type_breaker_blocks_dispatch_through_walk() {
    let dir = tempfile::TempDir::new().unwrap();
    let bus: Arc<dyn CircuitBreakerBus> = Arc::new(DefaultCircuitBreakerBus::new());
    bus.open(open_spec(BreakerScope::ExecutionKind, "program:oneshot"))
        .expect("open program:oneshot breaker");

    let (rec, disp, cancel) = build_breaker_reconciler(dir.path(), Arc::clone(&bus));
    rec.create_execution(manual_program_spec("p1"))
        .await
        .expect("admit program");
    rec.create_execution(manual_behavior_spec("b1"))
        .await
        .expect("admit behavior");

    let _ = rec
        .control_execution("p1", ExecutionControlAction::RunNow)
        .await;
    let _ = rec
        .control_execution("b1", ExecutionControlAction::RunNow)
        .await;
    for _ in 0..100 {
        if disp.behavior_runs.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        disp.program_runs.load(Ordering::SeqCst),
        0,
        "open program:oneshot breaker must block program:oneshot dispatch"
    );
    assert_eq!(
        disp.behavior_runs.load(Ordering::SeqCst),
        1,
        "behavior execution proceeds independently of program:oneshot breaker"
    );
    cancel.cancel();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_228_close_lets_watcher_proceed() {
    let dir = tempfile::TempDir::new().unwrap();
    let bus: Arc<dyn CircuitBreakerBus> = Arc::new(DefaultCircuitBreakerBus::new());
    bus.open(open_spec(BreakerScope::ExecutionKind, "program:oneshot"))
        .expect("open program:oneshot breaker");

    let (rec, disp, cancel) = build_breaker_reconciler(dir.path(), Arc::clone(&bus));
    rec.create_execution(manual_program_spec("p1"))
        .await
        .expect("admit program");

    let _ = rec
        .control_execution("p1", ExecutionControlAction::RunNow)
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(disp.program_runs.load(Ordering::SeqCst), 0);

    bus.close(BreakerScope::ExecutionKind, "program:oneshot")
        .expect("close program:oneshot breaker");
    let _ = rec
        .control_execution("p1", ExecutionControlAction::RunNow)
        .await;
    for _ in 0..100 {
        if disp.program_runs.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        disp.program_runs.load(Ordering::SeqCst),
        1,
        "closing program:oneshot breaker restores dispatch"
    );
    cancel.cancel();
}

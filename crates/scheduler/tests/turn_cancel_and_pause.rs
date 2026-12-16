//! Unit tests for `CONTRACT-259` `TurnControlRegistry`, mid-turn `:stop` cancellation,
//! `TurnOutcome::Cancelled` non-crash settlement (skipping `CrashCascadeSink` and
//! `WorkspaceRollbackSink`), and agent `paused` turn-dispatch gating.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use advance_scheduler::agent_loop::AgentLoopDriverImpl;
use advance_scheduler::hook::{
    BootstrapError, CrashCascadeSink, HookError, MessageHandler, ProtectedTurnExecutionBoundary,
    RunBootstrap, TurnEnd, TurnObserver, TurnOutcome, WorkspaceRollbackSink,
};
use advance_scheduler::turn_control::TurnControlRegistry;
use advance_scheduler::types::{ComponentConfig, ComponentId, WasmInstance};
use advance_shared_types::context::{
    AssemblyContext, AssemblyError, AssemblyResult, ContextAssembler, TierTokenCounts,
};
use advance_shared_types::mailbox::{
    ActionResult, AgentActionDispatcher, DequeuedTurnGuard, DispatchError, MailboxReader,
    MailboxTurnEnvelope, MailboxTurnIdentity, Message, MessageKind,
};
use advance_shared_types::memory::{PostProcessorError, PostProcessorHook};
use advance_shared_types::turn_attribution::{TurnMailboxError, TurnStartOutcome};
use advance_shared_types::turn_cancel::TurnCancelPort;
use advance_shared_types::DeliveryReport;
use async_trait::async_trait;
use tokio::sync::Notify;

struct QueueMailbox {
    queue: Mutex<VecDeque<Message>>,
    notify: Notify,
}

impl QueueMailbox {
    fn new() -> Self {
        Self {
            queue: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
        }
    }

    fn push(&self, id: &str, payload: &str) {
        self.queue.lock().unwrap().push_back(Message {
            id: id.to_string(),
            from: "user:alice".into(),
            to: "agent:root".into(),
            kind: MessageKind::User,
            payload: payload.as_bytes().to_vec(),
            timestamp: std::time::SystemTime::now(),
            context: None,
            origin: None,
        });
        self.notify.notify_waiters();
    }
}

#[async_trait]
impl MailboxReader for QueueMailbox {
    async fn recv(&self, _agent_id: &str) -> Message {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(msg) = self.queue.lock().unwrap().pop_front() {
                return msg;
            }
            notified.await;
        }
    }

    async fn recv_turn(&self, agent_id: &str) -> Result<MailboxTurnEnvelope, TurnMailboxError> {
        Ok(MailboxTurnEnvelope::legacy(self.recv(agent_id).await))
    }

    fn poll(&self, _agent_id: &str) -> Option<Message> {
        self.queue.lock().unwrap().pop_front()
    }

    fn depth(&self, _agent_id: &str) -> usize {
        self.queue.lock().unwrap().len()
    }

    fn freeze(&self, _agent_id: &str) {}
    fn unfreeze(&self, _agent_id: &str) {}
}

struct StubAssembler;
#[async_trait]
impl ContextAssembler for StubAssembler {
    async fn assemble(&self, _ctx: AssemblyContext) -> Result<AssemblyResult, AssemblyError> {
        Ok(AssemblyResult {
            messages: Vec::new(),
            routing_method: "search".into(),
            routing_confidence: 1.0,
            is_new_task: false,
            tier_token_counts: TierTokenCounts {
                tier1a: 0,
                tier1b: 0,
                tier2: 0,
                tier3: 0,
            },
            task_id: None,
        })
    }
    fn inject_tier3_warning(&self, _agent_id: &str, _msg: &str) {}
}

struct StubPostProcessor;
#[async_trait]
impl PostProcessorHook for StubPostProcessor {
    async fn run(
        &self,
        _agent_id: &str,
        _msg: &Message,
        _result: &ActionResult,
    ) -> Result<(), PostProcessorError> {
        Ok(())
    }
}

struct StubDispatcher;
#[async_trait]
impl AgentActionDispatcher for StubDispatcher {
    async fn dispatch(
        &self,
        _agent_id: &str,
        _source_msg: &Message,
        _actions: &[advance_shared_types::mailbox::AgentAction],
    ) -> Result<DeliveryReport, DispatchError> {
        Ok(DeliveryReport::delivered())
    }
}

struct StubBootstrap;
#[async_trait]
impl RunBootstrap for StubBootstrap {
    async fn ensure_run(&self, _controller_agent: &str) -> Result<String, BootstrapError> {
        Ok("run-1".into())
    }
}

#[derive(Default)]
struct SpyCrashAndRollback {
    crashes: AtomicUsize,
    pre_turn_marks: AtomicUsize,
    rollbacks: AtomicUsize,
}

impl CrashCascadeSink for SpyCrashAndRollback {
    fn handle_crash(&self, _agent_id: &str, _reason: &str) {
        self.crashes.fetch_add(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl WorkspaceRollbackSink for SpyCrashAndRollback {
    fn mark_pre_turn(&self, _agent_id: &str) {
        self.pre_turn_marks.fetch_add(1, Ordering::SeqCst);
    }

    async fn rollback_on_crash(&self, _agent_id: &str) {
        self.rollbacks.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct RecordingObserver {
    ends: Mutex<Vec<TurnEnd>>,
    notify: Notify,
}

impl TurnObserver for RecordingObserver {
    fn on_turn_complete(&self, _agent_id: &str) {
        self.notify.notify_waiters();
    }

    fn on_turn_end(&self, _agent_id: &str, end: &TurnEnd) {
        self.ends.lock().unwrap().push(end.clone());
    }
}

struct BlockingFirstTurnHandler {
    entered_first: Notify,
    call_count: AtomicUsize,
}

#[async_trait]
impl MessageHandler for BlockingFirstTurnHandler {
    async fn init(&self, _config: ComponentConfig) -> Result<Vec<u8>, HookError> {
        Ok(vec![1])
    }

    async fn handle_message(
        &self,
        msg: &Message,
        mut state: Vec<u8>,
    ) -> Result<ActionResult, HookError> {
        let idx = self.call_count.fetch_add(1, Ordering::SeqCst);
        if idx == 0 && msg.id == "msg-stop-me" {
            self.entered_first.notify_waiters();
            // Simulate a long-running in-flight LLM stream / tool wait.
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        state.push(2);
        Ok(ActionResult {
            new_state: state,
            actions: Vec::new(),
        })
    }
}

fn cfg_and_inst() -> (ComponentConfig, WasmInstance) {
    (
        ComponentConfig {
            id: "root".into(),
            config_data: None,
            trigger_context: None,
        },
        WasmInstance::new(ComponentId::new("agent-root-inst".into()).unwrap()),
    )
}

#[tokio::test]
async fn user_stop_resolves_as_turn_outcome_cancelled_without_crash_or_rollback_and_serves_next_turn(
) {
    let mailbox = Arc::new(QueueMailbox::new());
    let spy = Arc::new(SpyCrashAndRollback::default());
    let observer = Arc::new(RecordingObserver::default());
    let turn_control = Arc::new(TurnControlRegistry::new());
    turn_control.register_aliases(&["00000000-0000-4000-8000-000000000001", "root", "agent:root"]);

    let handler = Arc::new(BlockingFirstTurnHandler {
        entered_first: Notify::new(),
        call_count: AtomicUsize::new(0),
    });

    let driver = Arc::new(
        AgentLoopDriverImpl::new(
            mailbox.clone(),
            Arc::new(StubAssembler),
            Arc::new(StubPostProcessor),
            Arc::new(StubDispatcher),
            Arc::new(StubBootstrap),
            handler.clone(),
        )
        .with_crash_cascade(spy.clone())
        .with_workspace_rollback(spy.clone())
        .with_turn_observer(observer.clone())
        .with_turn_control(turn_control.clone()),
    );

    let (cfg, inst) = cfg_and_inst();
    let driver_task = {
        let driver = Arc::clone(&driver);
        tokio::spawn(async move {
            driver.serve("agent:root", cfg, inst).await;
        })
    };

    // Enqueue turn 1 and wait until it is mid-flight inside `handle_message`.
    let entered = handler.entered_first.notified();
    tokio::pin!(entered);
    entered.as_mut().enable();
    mailbox.push("msg-stop-me", "stream forever");
    entered.await;

    // Active turn is discoverable across all aliases ("root", UUID, "agent:root").
    assert_eq!(
        turn_control.active_turn_id("root").as_deref(),
        Some("msg-stop-me")
    );
    assert_eq!(
        turn_control
            .active_turn_id("00000000-0000-4000-8000-000000000001")
            .as_deref(),
        Some("msg-stop-me")
    );
    // Mismatched expected_turn_id must NOT cancel the turn.
    assert_eq!(
        turn_control.cancel_active_turn("root", Some("stale-turn"), "stop"),
        None
    );

    // Real user Stop cancels the active turn promptly (< 250ms).
    let done1 = observer.notify.notified();
    tokio::pin!(done1);
    done1.as_mut().enable();
    let started = std::time::Instant::now();
    let stopped = turn_control.cancel_active_turn("root", None, "operator stop");
    assert_eq!(stopped.as_deref(), Some("msg-stop-me"));
    tokio::time::timeout(Duration::from_millis(250), done1)
        .await
        .expect("turn must settle within 250ms");
    assert!(started.elapsed() < Duration::from_millis(250));

    // Verify TurnOutcome::Cancelled, active turn cleared, and ZERO crash cascade / rollback!
    assert_eq!(turn_control.active_turn_id("root"), None);
    assert_eq!(spy.pre_turn_marks.load(Ordering::SeqCst), 1);
    assert_eq!(
        spy.crashes.load(Ordering::SeqCst),
        0,
        "user Stop must NOT invoke CrashCascadeSink"
    );
    assert_eq!(
        spy.rollbacks.load(Ordering::SeqCst),
        0,
        "user Stop must NOT invoke WorkspaceRollbackSink"
    );
    {
        let ends = observer.ends.lock().unwrap();
        assert_eq!(
            ends.as_slice(),
            &[TurnEnd {
                message_id: "msg-stop-me".into(),
                outcome: TurnOutcome::Cancelled,
            }]
        );
    }

    // Prove the serve loop survived cleanly and executes turn 2 to Completed!
    let done2 = observer.notify.notified();
    tokio::pin!(done2);
    done2.as_mut().enable();
    mailbox.push("msg-next", "hello after stop");
    tokio::time::timeout(Duration::from_secs(1), done2)
        .await
        .expect("next turn must complete");
    {
        let ends = observer.ends.lock().unwrap();
        assert_eq!(ends.len(), 2);
        assert_eq!(
            ends[1],
            TurnEnd {
                message_id: "msg-next".into(),
                outcome: TurnOutcome::Completed,
            }
        );
    }

    driver_task.abort();
}

#[tokio::test]
async fn agent_pause_gates_mailbox_dequeue_until_resume() {
    let mailbox = Arc::new(QueueMailbox::new());
    let observer = Arc::new(RecordingObserver::default());
    let turn_control = Arc::new(TurnControlRegistry::new());
    turn_control.register_aliases(&["root", "agent:root"]);

    let handler = Arc::new(BlockingFirstTurnHandler {
        entered_first: Notify::new(),
        call_count: AtomicUsize::new(0),
    });

    let driver = Arc::new(
        AgentLoopDriverImpl::new(
            mailbox.clone(),
            Arc::new(StubAssembler),
            Arc::new(StubPostProcessor),
            Arc::new(StubDispatcher),
            Arc::new(StubBootstrap),
            handler.clone(),
        )
        .with_turn_observer(observer.clone())
        .with_turn_control(turn_control.clone()),
    );

    // Pause before sending message.
    turn_control.set_agent_paused("root", true);
    assert!(turn_control.is_agent_paused("agent:root"));

    let (cfg, inst) = cfg_and_inst();
    let driver_task = {
        let driver = Arc::clone(&driver);
        tokio::spawn(async move {
            driver.serve("agent:root", cfg, inst).await;
        })
    };

    mailbox.push("msg-while-paused", "hold me");
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        mailbox.depth("agent:root"),
        1,
        "paused agent must NOT dequeue mailbox messages"
    );
    assert_eq!(handler.call_count.load(Ordering::SeqCst), 0);

    // Resume unblocks dispatch immediately.
    let done = observer.notify.notified();
    tokio::pin!(done);
    done.as_mut().enable();
    turn_control.set_agent_paused("root", false);
    tokio::time::timeout(Duration::from_secs(1), done)
        .await
        .expect("resumed agent must process queued message");
    assert_eq!(mailbox.depth("agent:root"), 0);
    assert_eq!(handler.call_count.load(Ordering::SeqCst), 1);

    driver_task.abort();
}

#[allow(dead_code)]
struct UnusedBoundaryCheck(
    Option<Arc<dyn ProtectedTurnExecutionBoundary>>,
    Option<DequeuedTurnGuard>,
    Option<MailboxTurnIdentity>,
    Option<TurnStartOutcome>,
);

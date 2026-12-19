//! Post-processor Step 9 (PRD §11.3.3 L6 stage 1) through `PostProcessor::run` with a
//! recording `L6Dispatch` double: the trigger reads the agent's cursor, a due run takes the
//! runtime's slot, sets the lease, emits `memory.l6_consolidation_due` and is started —
//! never awaited. Deterministic stubs, in-memory backing.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use advance_shared_types::mailbox::{ActionResult, Message, MessageKind};
use advance_shared_types::memory::{L6Cursor, PostProcessorHook};

use cap_memory::clock::MutableClock;
use cap_memory::knowledge::{MemoryEntry, MemoryStatus, MemoryType};
use cap_memory::l6::{
    InMemoryEmitter, InMemoryLeaseStore, L6Emitter, L6TriggerEvaluator, LeaseDecision, LeaseState,
    LeaseStore,
};
use cap_memory::store::MemoryStore;
use cap_memory::{
    Components, Extraction, FailureCooldown, InMemorySimilarityIndex, InMemorySqliteIndex,
    L6CursorStore, L6Dispatch, L6Start, NoopEventBus, PostProcessor, Reconciler,
    StubBatchExtractor, StubEmbedder, DEFAULT_THRESHOLD,
};

/// 2026-11-14T22:13:20Z.
fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_694_400)
}

fn fixture_msg() -> Message {
    Message {
        id: "msg-dsp".into(),
        kind: MessageKind::User,
        from: "user:test".into(),
        to: "agent:r".into(),
        payload: vec![],
        context: None,
        timestamp: SystemTime::UNIX_EPOCH,
        origin: None,
    }
}

fn fixture_result() -> ActionResult {
    ActionResult {
        new_state: vec![],
        actions: vec![],
    }
}

fn row(agent: &str, id: &str, created_at: &str, tags: &[&str]) -> MemoryEntry {
    MemoryEntry {
        id: id.into(),
        agent_id: agent.into(),
        entry_type: MemoryType::Fact,
        content: format!("fact {id}"),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        created_at: created_at.into(),
        task_origin: None,
        is_active: true,
        superseded_by: None,
        status: MemoryStatus::Active,
        supersession_reason: None,
        cluster_id: None,
        sources: vec![],
    }
}

/// A recording `L6Dispatch` double: the slot is free unless `busy`; a started run records
/// `(agent_id, lease_token)` and runs nothing.
#[derive(Default)]
struct RecordingDispatch {
    busy: Mutex<bool>,
    started: Arc<Mutex<Vec<(String, String)>>>,
}

struct RecordingStart {
    agent_id: String,
    started: Arc<Mutex<Vec<(String, String)>>>,
}

impl L6Dispatch for RecordingDispatch {
    fn try_reserve(&self, agent_id: &str) -> Option<Box<dyn L6Start>> {
        if *self.busy.lock().unwrap() {
            return None;
        }
        Some(Box::new(RecordingStart {
            agent_id: agent_id.to_string(),
            started: Arc::clone(&self.started),
        }))
    }
}

impl L6Start for RecordingStart {
    fn start(self: Box<Self>, lease_token: String) {
        self.started
            .lock()
            .unwrap()
            .push((self.agent_id, lease_token));
    }
}

struct Fixture {
    store: Arc<MemoryStore>,
    lease: Arc<InMemoryLeaseStore>,
    emitter: Arc<InMemoryEmitter>,
    cursors: Arc<L6CursorStore>,
    clock: Arc<MutableClock>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            store: Arc::new(MemoryStore::new()),
            lease: Arc::new(InMemoryLeaseStore::new()),
            emitter: Arc::new(InMemoryEmitter::new()),
            cursors: Arc::new(L6CursorStore::new()),
            clock: Arc::new(MutableClock::new(t0())),
        }
    }

    fn components(&self, extraction: Extraction) -> Components {
        let lease_dyn: Arc<dyn LeaseStore + Send + Sync> = self.lease.clone();
        let emitter_dyn: Arc<dyn L6Emitter + Send + Sync> = self.emitter.clone();
        Components {
            extractor: Arc::new(StubBatchExtractor::with_extraction(extraction)),
            reconciler: Reconciler::from_concrete(
                Arc::new(InMemorySimilarityIndex::new()),
                DEFAULT_THRESHOLD,
            ),
            store: Arc::clone(&self.store),
            cooldown: Arc::new(FailureCooldown::new(600)),
            clock: self.clock.clone(),
            trigger: Arc::new(L6TriggerEvaluator::new()),
            lease: lease_dyn,
            l6_emitter: emitter_dyn,
            event_bus: Arc::new(NoopEventBus),
            sqlite_index: Arc::new(InMemorySqliteIndex::default()),
            embedder: Arc::new(StubEmbedder),
            embedding_upkeep: Arc::default(),
            read_failures: Arc::default(),
            cursor_store: Arc::clone(&self.cursors),
            tasks_root: None,
            workspace_root: None,
            transcript_source: None,
            write_agent_id: None,
            l6_handler: None,
            description_indexer: None,
            relation_judge: None,
            epoch_generator: None,
            settlement_source: None,
        }
    }

    /// A cursor whose last run was `ago` before t0.
    fn ran(&self, agent: &str, ago: Duration) {
        self.cursors
            .flush(
                agent,
                L6Cursor {
                    last_l6_at: t0() - ago,
                    ..L6Cursor::initial()
                },
            )
            .unwrap();
    }
}

async fn turn(pp: &PostProcessor, agent: &str) {
    pp.run(agent, &fixture_msg(), &fixture_result())
        .await
        .expect("run ok");
}

/// DSP-01 — a due cursor: Step 9 takes the slot, emits `consolidation_due`, makes the lease
/// Active and starts the run with the live lease token.
#[tokio::test]
async fn dsp_01_a_due_cursor_starts_a_run() {
    let f = Fixture::new();
    f.cursors.reset_to_epoch("agent:r").unwrap();
    let dispatch = Arc::new(RecordingDispatch::default());
    let pp = PostProcessor::with_components(
        f.components(Extraction::default())
            .with_l6_handler(dispatch.clone()),
    );
    turn(&pp, "agent:r").await;
    let started = dispatch.started.lock().unwrap().clone();
    assert_eq!(started.len(), 1, "one run started");
    assert_eq!(started[0].0, "agent:r");
    assert_eq!(
        f.lease.current_token("agent:r", t0()).as_deref(),
        Some(started[0].1.as_str()),
        "the run holds the live lease"
    );
    assert_eq!(f.lease.state("agent:r", t0()), Some(LeaseState::Active));
    assert_eq!(f.emitter.consolidation_due(), vec!["agent:r".to_string()]);
}

/// DSP-02 — a lease already held: no second run, no second `consolidation_due`.
#[tokio::test]
async fn dsp_02_a_held_lease_starts_nothing() {
    let f = Fixture::new();
    f.cursors.reset_to_epoch("agent:r").unwrap();
    let LeaseDecision::Acquired { token } =
        f.lease
            .begin_acquire("agent:r", t0(), Duration::from_secs(600))
    else {
        panic!("expected Acquired")
    };
    assert!(f.lease.confirm_acquire("agent:r", &token, t0()));
    let dispatch = Arc::new(RecordingDispatch::default());
    let pp = PostProcessor::with_components(
        f.components(Extraction::default())
            .with_l6_handler(dispatch.clone()),
    );
    turn(&pp, "agent:r").await;
    assert!(dispatch.started.lock().unwrap().is_empty());
    assert!(f.emitter.consolidation_due().is_empty());
}

/// DSP-03 — an agent with no cursor gets one that starts now: no run at its first turn end,
/// nor at the next one (neither 24 h nor 20 rows have passed).
#[tokio::test]
async fn dsp_03_no_cursor_starts_the_clock_without_a_run() {
    let f = Fixture::new();
    let dispatch = Arc::new(RecordingDispatch::default());
    let pp = PostProcessor::with_components(
        f.components(Extraction::default())
            .with_l6_handler(dispatch.clone()),
    );
    turn(&pp, "agent:r").await;
    let cursor = f.cursors.read("agent:r").expect("a cursor was started");
    assert_eq!(cursor.last_l6_at, t0());
    assert_eq!(cursor.pending_batch_id, None);
    turn(&pp, "agent:r").await;
    assert!(dispatch.started.lock().unwrap().is_empty());
    assert!(f.emitter.consolidation_due().is_empty());
    // 24 h later the time condition holds.
    f.clock.advance(Duration::from_secs(24 * 3600));
    turn(&pp, "agent:r").await;
    assert_eq!(dispatch.started.lock().unwrap().len(), 1);
}

/// DSP-04 — the slot is taken (another agent's run): no lease, no event, no run; a later
/// turn end, with the slot free, starts it.
#[tokio::test]
async fn dsp_04_a_taken_slot_leaves_l6_to_a_later_turn_end() {
    let f = Fixture::new();
    f.cursors.reset_to_epoch("agent:r").unwrap();
    let dispatch = Arc::new(RecordingDispatch::default());
    *dispatch.busy.lock().unwrap() = true;
    let pp = PostProcessor::with_components(
        f.components(Extraction::default())
            .with_l6_handler(dispatch.clone()),
    );
    turn(&pp, "agent:r").await;
    assert!(dispatch.started.lock().unwrap().is_empty());
    assert!(f.emitter.consolidation_due().is_empty());
    assert_eq!(f.lease.state("agent:r", t0()), None, "no lease left behind");
    *dispatch.busy.lock().unwrap() = false;
    turn(&pp, "agent:r").await;
    assert_eq!(dispatch.started.lock().unwrap().len(), 1);
}

/// DSP-05 — condition 2: 20 knowledge rows created since the last run make L6 due; rows
/// handed over, file descriptions and the rows of the run itself do not count.
#[tokio::test]
async fn dsp_05_twenty_new_rows_make_l6_due() {
    let f = Fixture::new();
    f.ran("agent:r", Duration::from_secs(3600));
    // Before the last run: never counted.
    f.store
        .insert(
            "agent:r",
            row("agent:r", "old", "2025-01-01T00:00:00Z", &[]),
        )
        .unwrap();
    for i in 0..19 {
        f.store
            .insert(
                "agent:r",
                row("agent:r", &format!("n{i}"), "2026-11-14T22:30:00Z", &[]),
            )
            .unwrap();
    }
    f.store
        .insert(
            "agent:r",
            row(
                "agent:r",
                "fd",
                "2026-11-14T22:31:00Z",
                &["file-description"],
            ),
        )
        .unwrap();
    let dispatch = Arc::new(RecordingDispatch::default());
    let pp = PostProcessor::with_components(
        f.components(Extraction::default())
            .with_l6_handler(dispatch.clone()),
    );
    turn(&pp, "agent:r").await;
    assert!(
        dispatch.started.lock().unwrap().is_empty(),
        "19 rows and a file description: not due"
    );
    assert_eq!(
        f.store
            .rows_created_after("agent:r", t0() - Duration::from_secs(3600)),
        19
    );
    f.store
        .insert(
            "agent:r",
            row("agent:r", "n19", "2026-11-14T22:32:00Z", &[]),
        )
        .unwrap();
    turn(&pp, "agent:r").await;
    assert_eq!(dispatch.started.lock().unwrap().len(), 1, "20 rows: due");
}

/// DSP-06 — with no L6 handler, Step 9 still emits `consolidation_due` for a due cursor and
/// holds the lease (no panic, the 9-step trace preserved).
#[tokio::test]
async fn dsp_06_no_handler_emits_consolidation_due() {
    let f = Fixture::new();
    f.cursors.reset_to_epoch("agent:r").unwrap();
    let pp = PostProcessor::with_components(f.components(Extraction::default()));
    turn(&pp, "agent:r").await;
    assert_eq!(f.emitter.consolidation_due(), vec!["agent:r".to_string()]);
    assert_eq!(f.lease.state("agent:r", t0()), Some(LeaseState::Active));
    assert_eq!(
        pp.trace_snapshot().len(),
        9,
        "the 9-step canonical trace is preserved"
    );
}

/// DSP-07 — the event does not go out: the Pending lease is cleared and nothing starts; the
/// next turn end tries again.
#[tokio::test]
async fn dsp_07_a_failed_emit_clears_the_pending_lease() {
    let f = Fixture::new();
    f.cursors.reset_to_epoch("agent:r").unwrap();
    f.emitter.set_fail_consolidation_due(true);
    let dispatch = Arc::new(RecordingDispatch::default());
    let pp = PostProcessor::with_components(
        f.components(Extraction::default())
            .with_l6_handler(dispatch.clone()),
    );
    turn(&pp, "agent:r").await;
    assert!(dispatch.started.lock().unwrap().is_empty());
    assert_eq!(
        f.lease.state("agent:r", t0()),
        None,
        "the Pending lease is cleared"
    );
    f.emitter.set_fail_consolidation_due(false);
    turn(&pp, "agent:r").await;
    assert_eq!(
        dispatch.started.lock().unwrap().len(),
        1,
        "the next turn end retries"
    );
}

/// DSP-08 — Step 9 runs under the BARE write id (`with_write_agent_id`), not the run()
/// messaging id: the memory bucket, the cursor, the lease and the event all use it.
#[tokio::test]
async fn dsp_08_the_bare_write_id_is_used() {
    let f = Fixture::new();
    f.cursors.reset_to_epoch("root").unwrap();
    let dispatch = Arc::new(RecordingDispatch::default());
    let pp = PostProcessor::with_components(
        f.components(Extraction::default())
            .with_write_agent_id("root")
            .with_l6_handler(dispatch.clone()),
    );
    turn(&pp, "agent:root").await;
    let started = dispatch.started.lock().unwrap().clone();
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].0, "root");
    assert_eq!(f.emitter.consolidation_due(), vec!["root".to_string()]);
    assert!(
        f.cursors.read("agent:root").is_none(),
        "no cursor under the messaging id"
    );
}

/// DSP-09 — after a failed run the cursor waits: nothing is due before `next_attempt_at`,
/// and a batch left pending by a failed commit is retried once the wait is over.
#[tokio::test]
async fn dsp_09_a_wait_holds_then_a_pending_batch_is_retried() {
    let f = Fixture::new();
    f.ran("agent:r", Duration::from_secs(60));
    f.cursors
        .record_failure("agent:r", t0(), Some("batch-1"))
        .unwrap();
    let dispatch = Arc::new(RecordingDispatch::default());
    let pp = PostProcessor::with_components(
        f.components(Extraction::default())
            .with_l6_handler(dispatch.clone()),
    );
    turn(&pp, "agent:r").await;
    assert!(
        dispatch.started.lock().unwrap().is_empty(),
        "the wait holds"
    );
    f.clock.advance(Duration::from_secs(600));
    turn(&pp, "agent:r").await;
    assert_eq!(
        dispatch.started.lock().unwrap().len(),
        1,
        "the pending batch is retried after the wait"
    );
}

//! MODULE-011 slice satC-l6 (SAT-C) — cli L6 production-wiring integration
//! tests: the REAL `GitQueueL6Committer` (a real on-disk `CommitType::L6`
//! commit through `DefaultGitCommitQueue`) + the `L6Spawner` (a run in a task of its
//! own over the home's `L6Runs`: 216 component.error + 070 l6_completed shapes), and the runs'
//! control: a held agent's run is cancelled and none of its runs starts until the hold is let
//! go, a closed home starts none, a run past its time is stopped, a run that panics gives its
//! place up. These prove the production construction end-to-end; the satellite flips no AC,
//! so they gate via `cargo test`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use advance_cli::l6_wiring::{GitQueueL6Committer, L6Runs, L6Spawner};
use advance_git::{bootstrap_repo_at, DefaultGitCommitQueue, GitCommitQueue};
use advance_shared_types::event::Event;
use advance_shared_types::traits::EventBusEmit;

use advance_shared_types::memory::L6Error;
use cap_memory::clock::MutableClock;
use cap_memory::knowledge::{MemoryEntry, MemorySource, MemoryStatus, MemoryType};
use cap_memory::l6::{
    CommitFile, ContentKind, FailingCommitter, InMemoryCommitter, InMemoryEmitter,
    InMemoryLeaseStore, InMemoryStalenessProbe, L6ClassificationInput, L6ClassificationOutput,
    L6Classifier, L6ClusterBuilder, L6CommitError, L6Committer, L6CursorStore, L6Emitter,
    L6Runnable, LeaseDecision, LeaseStore, StubL6Classifier, StubSynthesisGenerator,
    UuidBatchIdSource,
};
use cap_memory::store::MemoryStore;
use cap_memory::L6Dispatch;

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
}

/// File-ref- or task-turn-sourced fact (mirrors integration_l6.rs::fact) so a
/// seeded cluster passes the L6 synthesis 5-gate (≥1 file-ref source).
fn fact(id: &str, content: &str, file_ref: bool) -> MemoryEntry {
    let sources = if file_ref {
        vec![MemorySource::FileRef {
            agent_id: "agent:r".into(),
            vpath: format!("data/{id}.csv"),
            commit_ish: "abc".into(),
            blob_id: format!("blob-{id}"),
            line_range: None,
        }]
    } else {
        vec![MemorySource::TaskTurn {
            task_id: "task-1".into(),
            turn: 1,
        }]
    };
    MemoryEntry {
        id: id.into(),
        agent_id: "agent:r".into(),
        entry_type: MemoryType::Fact,
        content: content.into(),
        tags: vec!["pricing".into()],
        created_at: "2026-01-01T00:00:00Z".into(),
        task_origin: None,
        is_active: true,
        superseded_by: None,
        status: MemoryStatus::Active,
        supersession_reason: None,
        cluster_id: None,
        sources,
    }
}

/// Capturing `EventBusEmit` double — records every emitted event so a test can
/// assert presence/absence of `component.error`.
#[derive(Default)]
struct CapturingBus {
    events: Mutex<Vec<Event>>,
}

impl EventBusEmit for CapturingBus {
    fn emit(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

/// CLI-01 — a REAL on-disk `CommitType::L6` commit through the live
/// `DefaultGitCommitQueue`: the committed git TREE contains the staged L6 files
/// with their contents, and the commit message carries the `[l6]` type prefix.
/// (069 real-git hard requirement; the off-runtime `blocking_recv` bridge under
/// the current-thread runtime.)
#[tokio::test]
async fn cli_01_git_queue_l6_committer_real_commit() {
    let td = tempfile::tempdir().unwrap();
    let workdir = td.path().to_path_buf();
    bootstrap_repo_at(&workdir).unwrap();

    // The L6 artifacts must exist on disk before the commit (the rooted runnable
    // would have written them; here we write them directly to isolate the
    // committer). Absolute vpaths, as the rooted runnable emits.
    std::fs::write(workdir.join("knowledge.jsonl"), b"{\"id\":\"k1\"}\n").unwrap();
    std::fs::write(
        workdir.join("_knowledge_map.yaml"),
        b"generated_at: '2026-11-14T22:13:20Z'\ntopics: []\ntask_syntheses: []\n",
    )
    .unwrap();
    std::fs::create_dir_all(workdir.join("syntheses")).unwrap();
    std::fs::write(workdir.join("syntheses/topic.md"), b"# topic\n").unwrap();

    let queue: Arc<dyn GitCommitQueue> =
        Arc::new(DefaultGitCommitQueue::spawn(workdir.clone()).unwrap());
    let committer = GitQueueL6Committer::new(queue, workdir.clone());

    let files = vec![
        CommitFile {
            vpath: workdir
                .join("knowledge.jsonl")
                .to_string_lossy()
                .into_owned(),
            content_kind: ContentKind::KnowledgeJsonl,
        },
        CommitFile {
            vpath: workdir
                .join("_knowledge_map.yaml")
                .to_string_lossy()
                .into_owned(),
            content_kind: ContentKind::KnowledgeMapYaml,
        },
        CommitFile {
            vpath: workdir
                .join("syntheses/topic.md")
                .to_string_lossy()
                .into_owned(),
            content_kind: ContentKind::Synthesis {
                path: "syntheses/topic.md".into(),
            },
        },
    ];

    let oid_str = committer
        .commit("agent:r", "b0c1d2e3", &files)
        .await
        .expect("real L6 commit succeeds");
    assert!(
        !oid_str.is_empty(),
        "committer returns the commit Oid string"
    );

    // Inspect the committed tree on disk via git2 — the files are really there.
    let repo = git2::Repository::open(&workdir).unwrap();
    let head = repo.head().unwrap().peel_to_commit().unwrap();
    assert_eq!(
        head.id().to_string(),
        oid_str,
        "returned Oid == HEAD commit"
    );
    let tree = head.tree().unwrap();
    assert!(
        tree.get_path(std::path::Path::new("knowledge.jsonl"))
            .is_ok(),
        "knowledge.jsonl committed"
    );
    assert!(
        tree.get_path(std::path::Path::new("_knowledge_map.yaml"))
            .is_ok(),
        "_knowledge_map.yaml committed"
    );
    assert!(
        tree.get_path(std::path::Path::new("syntheses/topic.md"))
            .is_ok(),
        "syntheses/topic.md committed"
    );
    let msg = head.message().unwrap_or("");
    assert!(
        msg.contains("[l6]"),
        "commit carries the CommitType::L6 prefix, got: {msg}"
    );
    assert!(
        msg.contains("runtime:l6"),
        "commit carries the runtime:l6 initiator, got: {msg}"
    );
}

/// CLI-02 — a path outside the git workdir → the queue rejects it → the
/// committer maps the GitError to `L6CommitError::Failed`.
#[tokio::test]
async fn cli_02_git_queue_l6_committer_maps_error() {
    let td = tempfile::tempdir().unwrap();
    let workdir = td.path().to_path_buf();
    bootstrap_repo_at(&workdir).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_file = outside.path().join("escape.md");
    std::fs::write(&outside_file, b"x").unwrap();

    let queue: Arc<dyn GitCommitQueue> =
        Arc::new(DefaultGitCommitQueue::spawn(workdir.clone()).unwrap());
    let committer = GitQueueL6Committer::new(queue, workdir.clone());

    let files = vec![CommitFile {
        vpath: outside_file.to_string_lossy().into_owned(),
        content_kind: ContentKind::Synthesis {
            path: "escape.md".into(),
        },
    }];
    let err = committer
        .commit("agent:r", "b0c1d2e3", &files)
        .await
        .expect_err("a path outside the workdir must fail");
    assert!(
        matches!(err, L6CommitError::Failed(_)),
        "GitError maps to L6CommitError::Failed, got {err:?}"
    );
}

/// Build an `L6Runnable` (NOT rooted) sharing the given clock/lease, with the
/// given committer + emitter, seeded for one synthesis-eligible cluster.
fn build_runnable_for_spawner(
    store: Arc<MemoryStore>,
    clock: Arc<dyn cap_memory::Clock + Send + Sync>,
    lease: Arc<dyn LeaseStore + Send + Sync>,
    committer: Arc<dyn L6Committer + Send + Sync>,
    emitter: Arc<dyn L6Emitter + Send + Sync>,
    cursors: Arc<L6CursorStore>,
) -> L6Runnable {
    L6Runnable::new(
        "memory.l6",
        clock,
        Arc::new(UuidBatchIdSource),
        store,
        lease,
        Arc::new(InMemoryStalenessProbe::new()),
        Arc::new(L6ClusterBuilder::new()),
        Arc::new(StubL6Classifier::new()),
        committer,
        emitter,
        cursors,
    )
    .with_synthesis(Arc::new(StubSynthesisGenerator))
}

/// Run `agent:r`'s L6 through a spawner over its own `L6Runs`, holding `token`, and wait
/// until the run ended.
async fn run_through_spawner(runnable: L6Runnable, bus: Arc<dyn EventBusEmit>, token: &str) {
    let runs = L6Runs::new();
    let spawner = L6Spawner::new(Arc::clone(&runs), Arc::new(runnable), bus);
    spawner
        .try_reserve("agent:r")
        .expect("the home's slot is free")
        .start(token.to_string());
    assert!(
        runs.is_running("agent:r"),
        "the run is going in a task of its own"
    );
    runs.wait("agent:r").await;
    assert!(!runs.is_running("agent:r"));
    assert!(
        spawner.try_reserve("agent:r").is_some(),
        "the run gave the home's slot back"
    );
}

/// CLI-03 — a mid-run commit failure (FailingCommitter) surfaces as `component.error`
/// on the bus and NO `memory.l6_completed` is emitted. The lease is KEPT and the cursor
/// keeps the batch for its retry (PRD §11.3.3 failure compensation: a 4b failure keeps the
/// lease), after a wait.
#[tokio::test]
async fn cli_03_spawner_failure_emits_component_error_keeps_lease_no_completed() {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    let clock: Arc<dyn cap_memory::Clock + Send + Sync> = Arc::new(MutableClock::new(t0()));
    let lease = Arc::new(InMemoryLeaseStore::new());
    let tok = match lease.begin_acquire("agent:r", t0(), Duration::from_secs(600)) {
        LeaseDecision::Acquired { token } => token,
        other => panic!("expected Acquired, got {other:?}"),
    };
    assert!(lease.confirm_acquire("agent:r", &tok, t0()));
    let lease_dyn: Arc<dyn LeaseStore + Send + Sync> = lease.clone();

    let inmem_emitter = Arc::new(InMemoryEmitter::new());
    let emitter_dyn: Arc<dyn L6Emitter + Send + Sync> = inmem_emitter.clone();
    let cursors = Arc::new(L6CursorStore::new());

    let runnable = build_runnable_for_spawner(
        Arc::clone(&store),
        Arc::clone(&clock),
        lease_dyn,
        Arc::new(FailingCommitter::new()),
        emitter_dyn,
        Arc::clone(&cursors),
    );
    let bus_concrete = Arc::new(CapturingBus::default());
    run_through_spawner(runnable, bus_concrete.clone(), &tok).await;

    let events = bus_concrete.events.lock().unwrap();
    assert!(
        events.iter().any(|e| e.event_type == "component.error"),
        "a mid-run failure emits component.error on the bus"
    );
    assert!(
        inmem_emitter.emitted_l6_completed().is_empty(),
        "no memory.l6_completed on the failure path"
    );
    assert_eq!(
        lease.current_token("agent:r", t0()),
        Some(tok),
        "a failed commit keeps the lease"
    );
    let cursor = cursors.read("agent:r").expect("the run wrote the cursor");
    assert!(
        cursor.pending_batch_id.is_some(),
        "the batch waits for its retry"
    );
    assert_eq!(cursor.consecutive_failures, 1);
    assert!(cursor.next_attempt_at.is_some_and(|t| t > t0()));
}

/// CLI-04 — a successful consolidation (InMemoryCommitter) emits
/// `memory.l6_completed` (delta + snapshot) via the shared emitter and
/// `component.finished` on the bus, clears the lease, and emits NO `component.error`
/// (070 shape).
#[tokio::test]
async fn cli_04_spawner_success_emits_l6_completed_no_component_error() {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    let clock: Arc<dyn cap_memory::Clock + Send + Sync> = Arc::new(MutableClock::new(t0()));
    let lease = Arc::new(InMemoryLeaseStore::new());
    let tok = match lease.begin_acquire("agent:r", t0(), Duration::from_secs(600)) {
        LeaseDecision::Acquired { token } => token,
        other => panic!("expected Acquired, got {other:?}"),
    };
    assert!(lease.confirm_acquire("agent:r", &tok, t0()));
    let lease_dyn: Arc<dyn LeaseStore + Send + Sync> = lease.clone();

    let inmem_emitter = Arc::new(InMemoryEmitter::new());
    let emitter_dyn: Arc<dyn L6Emitter + Send + Sync> = inmem_emitter.clone();

    let runnable = build_runnable_for_spawner(
        Arc::clone(&store),
        Arc::clone(&clock),
        lease_dyn,
        Arc::new(InMemoryCommitter::new()),
        emitter_dyn,
        Arc::new(L6CursorStore::new()),
    );
    let bus_concrete = Arc::new(CapturingBus::default());
    run_through_spawner(runnable, bus_concrete.clone(), &tok).await;
    assert_eq!(
        lease.current_token("agent:r", t0()),
        None,
        "the lease is cleared after the commit"
    );

    let completed = inmem_emitter.emitted_l6_completed();
    assert_eq!(
        completed.len(),
        1,
        "exactly one memory.l6_completed emitted on success"
    );
    let events = bus_concrete.events.lock().unwrap();
    assert!(
        !events.iter().any(|e| e.event_type == "component.error"),
        "no component.error on the success path"
    );
    assert!(
        events.iter().any(|e| e.event_type == "component.finished"),
        "the run's end is on the bus"
    );
}

/// Tells `asked` when it is asked, then waits for `go` — never opened here — before it
/// answers as the stub does.
struct HeldClassifier {
    asked: Arc<tokio::sync::Notify>,
    go: Arc<tokio::sync::Semaphore>,
}

#[async_trait::async_trait]
impl L6Classifier for HeldClassifier {
    async fn classify(
        &self,
        input: &L6ClassificationInput,
    ) -> Result<L6ClassificationOutput, L6Error> {
        self.asked.notify_one();
        let _open = self.go.acquire().await.expect("the gate is never closed");
        StubL6Classifier::new().classify(input).await
    }
}

/// Panics when it is asked.
struct PanickingClassifier;

#[async_trait::async_trait]
impl L6Classifier for PanickingClassifier {
    async fn classify(
        &self,
        _input: &L6ClassificationInput,
    ) -> Result<L6ClassificationOutput, L6Error> {
        panic!("a classifier that fails hard");
    }
}

/// `agent:r`'s L6 over a spawner of its own `L6Runs`, classifying with `classifier`.
struct Home {
    lease: Arc<InMemoryLeaseStore>,
    cursors: Arc<L6CursorStore>,
    bus: Arc<CapturingBus>,
    runs: Arc<L6Runs>,
    spawner: L6Spawner,
}

fn home_classifying(classifier: impl L6Classifier + 'static, ttl: Option<Duration>) -> Home {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    let lease = Arc::new(InMemoryLeaseStore::new());
    let cursors = Arc::new(L6CursorStore::new());
    let runnable = L6Runnable::new(
        "memory.l6",
        Arc::new(MutableClock::new(t0())),
        Arc::new(UuidBatchIdSource),
        store,
        Arc::clone(&lease) as Arc<dyn LeaseStore + Send + Sync>,
        Arc::new(InMemoryStalenessProbe::new()),
        Arc::new(L6ClusterBuilder::new()),
        Arc::new(classifier),
        Arc::new(InMemoryCommitter::new()),
        Arc::new(InMemoryEmitter::new()),
        Arc::clone(&cursors),
    );
    let bus = Arc::new(CapturingBus::default());
    let runs = L6Runs::new();
    let mut spawner = L6Spawner::new(
        Arc::clone(&runs),
        Arc::new(runnable),
        Arc::clone(&bus) as Arc<dyn EventBusEmit>,
    );
    if let Some(ttl) = ttl {
        spawner = spawner.with_ttl(ttl);
    }
    Home {
        lease,
        cursors,
        bus,
        runs,
        spawner,
    }
}

impl Home {
    /// Take agent:r's lease, as Step 9 does.
    fn lease(&self) -> String {
        let token = match self
            .lease
            .begin_acquire("agent:r", t0(), Duration::from_secs(600))
        {
            LeaseDecision::Acquired { token } => token,
            other => panic!("expected Acquired, got {other:?}"),
        };
        assert!(self.lease.confirm_acquire("agent:r", &token, t0()));
        token
    }

    /// Start agent:r's run, as Step 9 does.
    fn start(&self) {
        let slot = self
            .spawner
            .try_reserve("agent:r")
            .expect("the home's slot is free");
        slot.start(self.lease());
    }

    fn errors(&self) -> Vec<serde_json::Value> {
        self.bus
            .events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_type == "component.error")
            .map(|e| e.payload.clone())
            .collect()
    }
}

/// A hold on an agent's runs cancels its run going on, which ends `killed` with its lease
/// cleared; none of its runs starts while the hold is kept (another agent's may), and one
/// may once it is let go.
#[tokio::test]
async fn a_hold_stops_the_agents_run_and_starts_none_until_it_is_let_go() {
    let asked = Arc::new(tokio::sync::Notify::new());
    let home = home_classifying(
        HeldClassifier {
            asked: Arc::clone(&asked),
            go: Arc::new(tokio::sync::Semaphore::new(0)),
        },
        None,
    );
    home.start();
    asked.notified().await;
    let hold = home.runs.hold_now("agent:r");
    home.runs.wait("agent:r").await;
    assert!(!home.runs.is_running("agent:r"));
    let errors = home.errors();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["error_type"], "killed", "{errors:?}");
    assert_eq!(
        home.lease.current_token("agent:r", t0()),
        None,
        "the lease is cleared"
    );
    assert!(
        home.spawner.try_reserve("agent:r").is_none(),
        "no run of a held agent starts"
    );
    assert!(
        home.spawner.try_reserve("agent:other").is_some(),
        "another agent's may"
    );
    drop(hold);
    assert!(
        home.spawner.try_reserve("agent:r").is_some(),
        "the hold let go, its runs may start again"
    );
}

/// The slot a run took before its agent's runs were held, or before the home closed, starts
/// nothing: its lease is cleared. A closed home takes no slot.
#[tokio::test]
async fn a_run_reserved_before_a_hold_or_the_close_does_not_start() {
    let home = home_classifying(StubL6Classifier::new(), None);
    let slot = home.spawner.try_reserve("agent:r").unwrap();
    let hold = home.runs.hold_now("agent:r");
    slot.start(home.lease());
    assert!(!home.runs.is_running("agent:r"));
    assert_eq!(home.lease.current_token("agent:r", t0()), None);
    drop(hold);

    let slot = home
        .spawner
        .try_reserve("agent:r")
        .expect("the slot is free again");
    assert!(home.runs.cancel_all_and_wait(Duration::from_secs(5)).await);
    slot.start(home.lease());
    assert!(!home.runs.is_running("agent:r"));
    assert_eq!(home.lease.current_token("agent:r", t0()), None);
    assert!(
        home.spawner.try_reserve("agent:r").is_none(),
        "a closed home starts no run"
    );
    assert!(
        home.errors().is_empty(),
        "a run that did not start reports nothing"
    );
}

/// Closing the home cancels the runs going on and waits for them.
#[tokio::test]
async fn the_close_stops_the_runs_going_on() {
    let asked = Arc::new(tokio::sync::Notify::new());
    let home = home_classifying(
        HeldClassifier {
            asked: Arc::clone(&asked),
            go: Arc::new(tokio::sync::Semaphore::new(0)),
        },
        None,
    );
    home.start();
    asked.notified().await;
    assert!(home.runs.cancel_all_and_wait(Duration::from_secs(5)).await);
    assert!(!home.runs.is_running("agent:r"));
    assert_eq!(home.errors()[0]["error_type"], "killed");
    assert_eq!(home.lease.current_token("agent:r", t0()), None);
}

/// A run past its time is stopped: `timeout`, its lease cleared, its failure noted so the
/// next waits, the slot free.
#[tokio::test]
async fn a_run_past_its_time_is_stopped_and_the_next_waits() {
    let home = home_classifying(
        HeldClassifier {
            asked: Arc::new(tokio::sync::Notify::new()),
            go: Arc::new(tokio::sync::Semaphore::new(0)),
        },
        Some(Duration::from_millis(200)),
    );
    home.start();
    home.runs.wait("agent:r").await;
    let errors = home.errors();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["error_type"], "timeout", "{errors:?}");
    assert_eq!(home.lease.current_token("agent:r", t0()), None);
    let cursor = home.cursors.read("agent:r").expect("the failure is noted");
    assert_eq!(cursor.consecutive_failures, 1);
    assert_eq!(
        cursor.next_attempt_at,
        Some(t0() + Duration::from_secs(600))
    );
    assert!(
        home.spawner.try_reserve("agent:r").is_some(),
        "the slot is free"
    );
}

/// A run whose task is dropped without a panic — the runtime stopped under it — gives its
/// place up as a stopped run does: its lease cleared and `killed` reported, no failure noted.
#[test]
fn a_run_dropped_with_its_runtime_is_stopped_not_failed() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime");
    let asked = Arc::new(tokio::sync::Notify::new());
    let home = home_classifying(
        HeldClassifier {
            asked: Arc::clone(&asked),
            go: Arc::new(tokio::sync::Semaphore::new(0)),
        },
        None,
    );
    runtime.block_on(async {
        home.start();
        asked.notified().await;
    });
    drop(runtime);
    assert!(!home.runs.is_running("agent:r"));
    assert_eq!(home.lease.current_token("agent:r", t0()), None);
    let failures = home
        .cursors
        .read("agent:r")
        .map_or(0, |cursor| cursor.consecutive_failures);
    assert_eq!(failures, 0, "no failure is noted");
    let errors = home.errors();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["error_type"], "killed", "{errors:?}");
}

/// A run whose task is dropped before it ever ran — the runtime stopped as the run was
/// spawned — gives its place up too: not running, its lease cleared, `killed` reported, no
/// failure noted.
#[test]
fn a_run_dropped_before_it_ran_gives_its_place_up() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let home = home_classifying(PanickingClassifier, None);
    // A runtime of one thread runs a task spawned in `block_on` only while the block waits;
    // this block does not.
    runtime.block_on(async { home.start() });
    assert!(home.runs.is_running("agent:r"), "registered, not yet run");
    drop(runtime);
    assert!(!home.runs.is_running("agent:r"));
    assert_eq!(home.lease.current_token("agent:r", t0()), None);
    let failures = home
        .cursors
        .read("agent:r")
        .map_or(0, |cursor| cursor.consecutive_failures);
    assert_eq!(failures, 0, "no failure is noted");
    let errors = home.errors();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0]["error_type"], "killed", "{errors:?}");
}

/// A run that panics gives its place up: not running, its lease cleared, its failure noted
/// and reported, the slot free.
#[tokio::test]
async fn a_run_that_panics_gives_its_place_up() {
    let home = home_classifying(PanickingClassifier, None);
    home.start();
    home.runs.wait("agent:r").await;
    assert!(!home.runs.is_running("agent:r"));
    assert_eq!(home.lease.current_token("agent:r", t0()), None);
    assert_eq!(
        home.cursors
            .read("agent:r")
            .expect("the failure is noted")
            .consecutive_failures,
        1
    );
    assert_eq!(home.errors().len(), 1);
    assert!(
        home.spawner.try_reserve("agent:r").is_some(),
        "the slot is free"
    );
}

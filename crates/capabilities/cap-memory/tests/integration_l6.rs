//! MODULE-011 Slice C — L6 cross-task consolidation integration tests.
//! In-scope ACs: AC-12/13/14/15/16/32/33/34/35/36. Deterministic stubs;
//! in-memory backing. See the /dev plan §3 test design (L6-I-01..10 +
//! L6-I-01b + L6-I-08b) and MODULE-011 §3.3 T12..T16 + T32..T36.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use advance_shared_types::memory::{L6Context, L6Cursor, L6Error, L6Handler};
use cap_memory::clock::MutableClock;
use cap_memory::knowledge::{MemoryEntry, MemorySource, MemoryStatus, MemoryType};
use cap_memory::l6::{
    ComponentFinished, FailingCommitter, FixedBatchIdSource, InMemoryCommitter, InMemoryEmitter,
    InMemoryLeaseStore, InMemoryStalenessProbe, L6ClusterBuilder, L6CursorStore, L6Runnable,
    LeaseDecision, LeaseState, LeaseStore, MapRead, StubL6Classifier, StubSynthesisGenerator,
    L6_CANONICAL_STEPS,
};
use cap_memory::store::MemoryStore;

fn t0() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
}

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

/// Build an `L6Runnable` with all stub seams (the stub synthesis generator set) + a fixed
/// batch id. Returns the runnable, the shared lease, committer and emitter.
fn build_runnable(
    store: Arc<MemoryStore>,
    classifier: StubL6Classifier,
    staleness: InMemoryStalenessProbe,
) -> (
    L6Runnable,
    Arc<InMemoryLeaseStore>,
    Arc<InMemoryCommitter>,
    Arc<InMemoryEmitter>,
) {
    let lease = Arc::new(InMemoryLeaseStore::new());
    let committer = Arc::new(InMemoryCommitter::new());
    let emitter = Arc::new(InMemoryEmitter::new());
    let runnable = L6Runnable::new(
        "memory.l6",
        Arc::new(MutableClock::new(t0())),
        Arc::new(FixedBatchIdSource("b0c1d2e3".into())),
        Arc::clone(&store),
        Arc::clone(&lease) as Arc<dyn LeaseStore + Send + Sync>,
        Arc::new(staleness),
        Arc::new(L6ClusterBuilder::new()),
        Arc::new(classifier),
        Arc::clone(&committer) as Arc<InMemoryCommitter> as Arc<_>,
        Arc::clone(&emitter) as Arc<InMemoryEmitter> as Arc<_>,
        Arc::new(cap_memory::l6::L6CursorStore::new()),
    )
    .with_synthesis(Arc::new(StubSynthesisGenerator));
    (runnable, lease, committer, emitter)
}

/// Acquire+confirm a lease for the agent and return the token.
fn lease_token(lease: &InMemoryLeaseStore) -> String {
    let tok = match lease.begin_acquire("agent:r", t0(), Duration::from_secs(600)) {
        LeaseDecision::Acquired { token } => token,
        other => panic!("expected Acquired, got {other:?}"),
    };
    assert!(lease.confirm_acquire("agent:r", &tok, t0()));
    tok
}

fn ctx(token: &str) -> L6Context {
    L6Context {
        agent_id: "agent:r".into(),
        triggered_at: t0(),
        cursor: None,
        lease_token: token.into(),
    }
}

// ───────────────────────────── AC-14 / AC-15 ─────────────────────────────

/// L6-I-01 — full runnable lifecycle trace == L6_CANONICAL_STEPS in order
/// across handle()[1-5] + on_component_finished()[6].
#[tokio::test]
async fn l6_i_01_six_step_lifecycle_trace() {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    let (runnable, lease, _c, _e) = build_runnable(
        Arc::clone(&store),
        StubL6Classifier::new(),
        InMemoryStalenessProbe::new(),
    );
    let tok = lease_token(&lease);
    runnable.handle(ctx(&tok)).await.expect("handle ok");
    // Step 6 fires on the matching component.finished.
    let cleared = runnable.on_component_finished(
        "agent:r",
        &ComponentFinished {
            component_id: "memory.l6".into(),
            lease_id: tok.clone(),
        },
    );
    assert!(cleared, "matching lease_id must clear");
    assert_eq!(
        runnable.trace_snapshot(),
        L6_CANONICAL_STEPS.to_vec(),
        "runnable lifecycle trace must equal the 6 canonical labels in order"
    );
}

/// L6-I-01b — CONTRACT-102 L6Outcome 5-field return contract.
#[tokio::test]
async fn l6_i_01b_l6outcome_return_contract() {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    let classifier = StubL6Classifier::new().with_consolidated_preference("prefer-concise");
    // e1's file-ref must resolve so it is NOT stale→orphaned (else synthesis
    // gate (e) correctly fails).
    let probe = InMemoryStalenessProbe::new().with_present("agent:r", "data/e1.csv", "blob-e1");
    let (runnable, lease, _c, emitter) = build_runnable(Arc::clone(&store), classifier, probe);
    let tok = lease_token(&lease);
    let outcome = runnable.handle(ctx(&tok)).await.expect("handle ok");
    assert_eq!(
        outcome.entries_written, 1,
        "one consolidated_preference appended"
    );
    assert_eq!(outcome.syntheses_written, 1, "one synthesis (gates pass)");
    assert!(
        !outcome.knowledge_map_updated,
        "a rootless run writes no _knowledge_map.yaml"
    );
    assert_eq!(outcome.cluster_deltas, 1, "one multi-entry cluster");
    let payload = &emitter.emitted_l6_completed()[0];
    assert_eq!(
        outcome.health_snapshot, payload.snapshot,
        "L6Outcome.health_snapshot must equal the emitted payload snapshot (one computation)"
    );

    // Negative: empty store ⇒ all-zero/false outcome.
    let empty = Arc::new(MemoryStore::new());
    let (empty_run, empty_lease, _empty_cursors, _empty_events) = build_runnable(
        Arc::clone(&empty),
        StubL6Classifier::new(),
        InMemoryStalenessProbe::new(),
    );
    let empty_token = lease_token(&empty_lease);
    let none = empty_run
        .handle(ctx(&empty_token))
        .await
        .expect("handle ok");
    assert_eq!(none.entries_written, 0);
    assert_eq!(none.syntheses_written, 0);
    assert!(!none.knowledge_map_updated);
    assert_eq!(none.cluster_deltas, 0);
}

/// L6-I-02 / AC-15 — persistence sub-step order 5a → 5b → 5c.
#[tokio::test]
async fn l6_i_02_persistence_phase_order() {
    let store = Arc::new(MemoryStore::new());
    store
        .insert("agent:r", fact("e1", "a b c d e", true))
        .unwrap();
    let (runnable, lease, committer, emitter) = build_runnable(
        Arc::clone(&store),
        StubL6Classifier::new(),
        InMemoryStalenessProbe::new(),
    );
    let tok = lease_token(&lease);
    runnable.handle(ctx(&tok)).await.expect("handle ok");
    assert_eq!(
        runnable.sub_trace_5(),
        vec!["5a flush", "5b commit", "5c emit"]
    );
    assert_eq!(committer.commits().len(), 1, "exactly one commit at 5b");
    assert_eq!(emitter.emitted_l6_completed().len(), 1, "one payload at 5c");
}

// ───────────────────────────── AC-34 ─────────────────────────────

/// L6-I-03 — cluster_id writeback + group_by_cluster + journal rollback.
#[tokio::test]
async fn l6_i_03_cluster_id_writeback_and_rollback() {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    let (runnable, lease, _c, _e) = build_runnable(
        Arc::clone(&store),
        StubL6Classifier::new(),
        InMemoryStalenessProbe::new(),
    );
    let tok = lease_token(&lease);
    runnable.handle(ctx(&tok)).await.expect("handle ok");

    let after = store.list("agent:r");
    let cids: Vec<_> = after.iter().filter_map(|e| e.cluster_id.clone()).collect();
    assert_eq!(cids.len(), 3, "all 3 entries got a cluster_id");
    assert!(cids.iter().all(|c| c == &cids[0]), "identical cluster_id");
    assert!(regex_like(&cids[0]), "cluster_id {} shape", cids[0]);
    let groups = store.group_by_cluster("agent:r");
    assert_eq!(groups.get(&cids[0]).map(|v| v.len()), Some(3));

    // Journal rollback restores cluster_id → None.
    store
        .rollback_l6("agent:r", t0() - Duration::from_secs(1))
        .expect("rollback_l6 ok");
    assert!(
        store.list("agent:r").iter().all(|e| e.cluster_id.is_none()),
        "post-rollback all cluster_id == None"
    );
}

// ───────────────────────────── AC-32 ─────────────────────────────

/// L6-I-04 — consolidated_preferences appended with the l6_batch:{id} tag.
#[tokio::test]
async fn l6_i_04_consolidated_preference_batch_tag() {
    let store = Arc::new(MemoryStore::new());
    store.insert("agent:r", fact("e1", "x", false)).unwrap();
    let classifier = StubL6Classifier::new().with_consolidated_preference("prefer-concise");
    let (runnable, lease, _c, _e) = build_runnable(
        Arc::clone(&store),
        classifier,
        InMemoryStalenessProbe::new(),
    );
    let tok = lease_token(&lease);
    runnable.handle(ctx(&tok)).await.expect("handle ok");
    let prefs: Vec<_> = store
        .list("agent:r")
        .into_iter()
        .filter(|e| e.entry_type == MemoryType::UserPreference)
        .collect();
    assert_eq!(prefs.len(), 1);
    let p = &prefs[0];
    assert!(p.is_active);
    assert_eq!(p.status, MemoryStatus::Active);
    assert!(p.task_origin.is_none());
    assert!(
        p.tags.iter().any(|t| t == "l6_batch:b0c1d2e3"),
        "must carry the fixed l6_batch tag, tags={:?}",
        p.tags
    );
}

// ───────────────────────────── AC-33 ─────────────────────────────

/// L6-I-05 — synthesis 5-gate end-to-end (contested ⇒ no synthesis).
#[tokio::test]
async fn l6_i_05_synthesis_gating_contested_skips() {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    // Mark the cluster contested via the classifier ⇒ gate (b) fails.
    let classifier = StubL6Classifier::new().with_contested("cl-pricing-b0c1d2e3");
    let (runnable, lease, _c, _e) = build_runnable(
        Arc::clone(&store),
        classifier,
        InMemoryStalenessProbe::new(),
    );
    let tok = lease_token(&lease);
    let outcome = runnable.handle(ctx(&tok)).await.expect("handle ok");
    assert_eq!(
        outcome.syntheses_written, 0,
        "contested cluster must NOT synthesize"
    );

    // Positive control: consistent ⇒ one synthesis.
    let store2 = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store2
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    let probe2 = InMemoryStalenessProbe::new().with_present("agent:r", "data/e1.csv", "blob-e1");
    let (clean_run, clean_lease, _clean_cursors, _clean_events) =
        build_runnable(Arc::clone(&store2), StubL6Classifier::new(), probe2);
    let clean_token = lease_token(&clean_lease);
    let clean = clean_run
        .handle(ctx(&clean_token))
        .await
        .expect("handle ok");
    assert_eq!(clean.syntheses_written, 1, "consistent ⇒ synthesize");
}

// ───────────────────────────── AC-35 ─────────────────────────────

/// L6-I-06 — emitted payload delta + snapshot exactness.
#[tokio::test]
async fn l6_i_06_payload_delta_and_snapshot() {
    let store = Arc::new(MemoryStore::new());
    // 3-entry cluster, all file-ref. Mark all 3 blobs present so none is
    // stale→orphaned and the synthesis 5-gate passes.
    for id in ["e1", "e2", "e3"] {
        store
            .insert("agent:r", fact(id, "rust is memory safe and fast", true))
            .unwrap();
    }
    let probe = InMemoryStalenessProbe::new()
        .with_present("agent:r", "data/e1.csv", "blob-e1")
        .with_present("agent:r", "data/e2.csv", "blob-e2")
        .with_present("agent:r", "data/e3.csv", "blob-e3");
    let (runnable, lease, _c, emitter) =
        build_runnable(Arc::clone(&store), StubL6Classifier::new(), probe);
    let tok = lease_token(&lease);
    runnable.handle(ctx(&tok)).await.expect("handle ok");
    let p = &emitter.emitted_l6_completed()[0];
    assert_eq!(p.delta.clusters_merged, 1);
    assert_eq!(p.delta.entries_pruned, 0, "no prune op in the 6-step flow");
    assert_eq!(p.delta.syntheses_generated, 1);
    assert_eq!(p.delta.contested_clusters, 0);
    assert_eq!(p.delta.orphaned_entries, 0);
    // delta/snapshot cross-check.
    assert_eq!(p.delta.contested_clusters, p.snapshot.clusters_contested);
    assert_eq!(p.snapshot.clusters_total, 1);
    assert_eq!(p.snapshot.total_active, 3);
}

// ───────────────────────────── AC-36 ─────────────────────────────

/// L6-I-07 — admin list helpers + < 50 ms latency on 1000 entries.
#[tokio::test]
async fn l6_i_07_admin_helpers_and_latency() {
    use cap_memory::l6::{list_contested, list_orphaned, list_partial_stale};
    use std::collections::HashSet;
    let store = Arc::new(MemoryStore::new());
    // 2 contested in 1 cluster + 1 orphaned + 1 partial-stale.
    let mut c1 = fact("c1", "x", false);
    c1.status = MemoryStatus::Contested;
    c1.cluster_id = Some("cl-x-b0c1d2e3".into());
    let mut c2 = fact("c2", "y", false);
    c2.status = MemoryStatus::Contested;
    c2.cluster_id = Some("cl-x-b0c1d2e3".into());
    let mut o1 = fact("o1", "z", false);
    o1.status = MemoryStatus::Orphaned;
    store.insert("agent:r", c1).unwrap();
    store.insert("agent:r", c2).unwrap();
    store.insert("agent:r", o1).unwrap();
    store.insert("agent:r", fact("p1", "p", false)).unwrap();
    let partial: HashSet<String> = ["p1".to_string()].into_iter().collect();

    let contested = list_contested(&store, "agent:r");
    assert_eq!(contested.len(), 1);
    assert_eq!(contested["cl-x-b0c1d2e3"].len(), 2);
    assert_eq!(list_orphaned(&store, "agent:r").len(), 1);
    assert_eq!(list_partial_stale(&store, "agent:r", &partial).len(), 1);

    let big = Arc::new(MemoryStore::new());
    for i in 0..1000 {
        big.insert("agent:r", fact(&format!("e{i}"), "c", false))
            .unwrap();
    }
    let now = SystemTime::UNIX_EPOCH;
    let started = std::time::Instant::now();
    let _ = list_contested(&big, "agent:r");
    let _ = list_orphaned(&big, "agent:r");
    let _ = list_partial_stale(&big, "agent:r", &HashSet::new());
    let _ = cap_memory::l6::compute_health_snapshot(&big, "agent:r", &HashSet::new(), now);
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "AC-36 §1.4 normative threshold (<50ms, NOT relaxed); took {elapsed:?}"
    );
}

// ───────────────────────────── AC-13 ─────────────────────────────

/// L6-I-08 — two-phase acquire; Step 6 clears on matching lease_id.
#[tokio::test]
async fn l6_i_08_two_phase_and_step6_clear() {
    let store = Arc::new(MemoryStore::new());
    store.insert("agent:r", fact("e1", "x", false)).unwrap();
    let (runnable, lease, _c, _e) = build_runnable(
        Arc::clone(&store),
        StubL6Classifier::new(),
        InMemoryStalenessProbe::new(),
    );
    let tok = lease_token(&lease);
    assert_eq!(lease.state("agent:r", t0()), Some(LeaseState::Active));
    assert_eq!(
        lease.begin_acquire("agent:r", t0(), Duration::from_secs(600)),
        LeaseDecision::AlreadyHeld
    );
    runnable.handle(ctx(&tok)).await.expect("handle ok");
    assert!(runnable.on_component_finished(
        "agent:r",
        &ComponentFinished {
            component_id: "memory.l6".into(),
            lease_id: tok.clone()
        }
    ));
    // Third acquire succeeds after Step 6 cleared it.
    assert!(matches!(
        lease.begin_acquire("agent:r", t0(), Duration::from_secs(600)),
        LeaseDecision::Acquired { .. }
    ));
    // Per-agent isolation: agent:b unaffected.
    assert!(matches!(
        lease.begin_acquire("agent:b", t0(), Duration::from_secs(600)),
        LeaseDecision::Acquired { .. }
    ));
}

/// L6-I-08b — Step 6 late-event mis-clearing defense.
#[tokio::test]
async fn l6_i_08b_step6_misclear_defense() {
    let store = Arc::new(MemoryStore::new());
    store.insert("agent:r", fact("e1", "x", false)).unwrap();
    let (runnable, lease, _c, _e) = build_runnable(
        Arc::clone(&store),
        StubL6Classifier::new(),
        InMemoryStalenessProbe::new(),
    );
    let t1 = lease_token(&lease);
    // A previously-aborted run delivers a stale lease_id t0 ≠ t1.
    let cleared_stale = runnable.on_component_finished(
        "agent:r",
        &ComponentFinished {
            component_id: "memory.l6".into(),
            lease_id: "stale-token-t0".into(),
        },
    );
    assert!(!cleared_stale, "stale lease_id must be a no-op");
    assert_eq!(
        lease.state("agent:r", t0()),
        Some(LeaseState::Active),
        "live lease t1 must survive the stale late event"
    );
    // The matching event clears it.
    assert!(runnable.on_component_finished(
        "agent:r",
        &ComponentFinished {
            component_id: "memory.l6".into(),
            lease_id: t1.clone()
        }
    ));
    assert_eq!(lease.state("agent:r", t0()), None);
}

// ───────────────────────────── AC-14 lease-loss ─────────────────────────────

/// L6-I-09 — lease-loss gate (before-5a) ⇒ zero side effects.
#[tokio::test]
async fn l6_i_09_lease_loss_atomic_abort() {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    let classifier = StubL6Classifier::new().with_consolidated_preference("prefer-concise");
    let (runnable, lease, committer, emitter) = build_runnable(
        Arc::clone(&store),
        classifier,
        InMemoryStalenessProbe::new(),
    );
    let tok = lease_token(&lease);
    // Invalidate the lease BEFORE handle: release t1, re-acquire a fresh one
    // so current_token != tok.
    assert!(lease.release("agent:r", &tok));
    let _other = lease.begin_acquire("agent:r", t0(), Duration::from_secs(600));

    assert_eq!(runnable.cursor_store.read("agent:r"), None);
    let err = runnable
        .handle(ctx(&tok))
        .await
        .expect_err("must LeaseLost");
    assert!(matches!(err, L6Error::LeaseLost));
    // Zero side effects.
    assert!(committer.commits().is_empty(), "no commit");
    assert!(emitter.emitted_l6_completed().is_empty(), "no emit");
    assert!(
        store.list("agent:r").iter().all(|e| e.cluster_id.is_none()),
        "no cluster_id writeback"
    );
    assert!(
        store
            .list("agent:r")
            .iter()
            .all(|e| e.entry_type != MemoryType::UserPreference),
        "no consolidated_preference appended"
    );
    // 5a never ran (the gate is before it): the cursor's marks are where they were. The
    // failure is noted, so the next run waits rather than pay for a classification each
    // time a lease ends.
    let cursor = runnable
        .cursor_store
        .read("agent:r")
        .expect("the failure is noted");
    assert_eq!(cursor.last_l6_at, SystemTime::UNIX_EPOCH);
    assert_eq!(cursor.last_l6_knowledge_offset, 0);
    assert_eq!(cursor.pending_batch_id, None);
    assert_eq!(cursor.consecutive_failures, 1);
    assert_eq!(
        cursor.next_attempt_at,
        Some(t0() + Duration::from_secs(600))
    );
}

// ───────────────────────────── AC-12 (Step 9 via PostProcessor) ─────────────

/// L6-I-10 — the 9-step trace stays intact, and Step 9 emits for a due cursor.
#[tokio::test]
async fn l6_i_10_post_processor_step9_emit() {
    use advance_shared_types::mailbox::{ActionResult, Message, MessageKind};
    use advance_shared_types::memory::PostProcessorHook;
    use cap_memory::l6::{InMemoryEmitter, L6TriggerEvaluator};
    use cap_memory::post_processor::{Components, PostProcessor};
    use cap_memory::{
        FailureCooldown, InMemorySimilarityIndex, Reconciler, StubBatchExtractor, DEFAULT_THRESHOLD,
    };

    let store = Arc::new(MemoryStore::new());
    let emitter = Arc::new(InMemoryEmitter::new());
    // A cursor that never ran (epoch): the 24 h condition holds, so Step 9 fires.
    let cursors = Arc::new(L6CursorStore::new());
    cursors.reset_to_epoch("agent:r").unwrap();
    let components = Components {
        extractor: Arc::new(StubBatchExtractor::with_extraction(Default::default())),
        reconciler: Reconciler::from_concrete(
            Arc::new(InMemorySimilarityIndex::new()),
            DEFAULT_THRESHOLD,
        ),
        store: Arc::clone(&store),
        cooldown: Arc::new(FailureCooldown::new(600)),
        clock: Arc::new(MutableClock::new(t0())),
        trigger: Arc::new(L6TriggerEvaluator::new()),
        lease: Arc::new(InMemoryLeaseStore::new()),
        l6_emitter: Arc::clone(&emitter) as Arc<InMemoryEmitter> as Arc<_>,
        // Slice D: this test exercises Step-9 emit via the InMemoryEmitter
        // l6_emitter above (Seam B test double); the WIT-handler bus (Seam A)
        // is unused here, so a NoopEventBus keeps the slice-C contract intact.
        event_bus: Arc::new(cap_memory::NoopEventBus),
        sqlite_index: Arc::new(cap_memory::InMemorySqliteIndex::default()),
        embedder: Arc::new(cap_memory::StubEmbedder),
        embedding_upkeep: Arc::default(),
        read_failures: Arc::default(),
        cursor_store: Arc::clone(&cursors),
        tasks_root: None,
        workspace_root: None,
        transcript_source: None,
        write_agent_id: None,
        // No L6 run is started (this test asserts the Step 9 emit only).
        l6_handler: None,
        description_indexer: None,
        relation_judge: None,
        epoch_generator: None,
    };
    let pp = PostProcessor::with_components(components);
    let msg = Message {
        id: "msg-l6".into(),
        kind: MessageKind::User,
        from: "user:test".into(),
        to: "agent:r".into(),
        payload: vec![],
        context: None,
        timestamp: SystemTime::UNIX_EPOCH,
        origin: None,
    };
    let res = ActionResult {
        new_state: vec![],
        actions: vec![],
    };
    pp.run("agent:r", &msg, &res).await.expect("run ok");
    assert_eq!(
        pp.trace_snapshot().len(),
        9,
        "Slice B 9-step contract intact"
    );
    assert_eq!(
        emitter.consolidation_due(),
        vec!["agent:r"],
        "Step 9 fired ⇒ emit_consolidation_due exactly once"
    );
}

fn seeded_store() -> Arc<MemoryStore> {
    let store = Arc::new(MemoryStore::new());
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    store
}

fn runnable_with(
    store: &Arc<MemoryStore>,
    lease: &Arc<InMemoryLeaseStore>,
    cursors: &Arc<L6CursorStore>,
    batch: &str,
    committer: Arc<dyn cap_memory::L6Committer + Send + Sync>,
) -> L6Runnable {
    runnable_classifying(
        store,
        lease,
        cursors,
        batch,
        committer,
        StubL6Classifier::new(),
    )
}

fn runnable_classifying(
    store: &Arc<MemoryStore>,
    lease: &Arc<InMemoryLeaseStore>,
    cursors: &Arc<L6CursorStore>,
    batch: &str,
    committer: Arc<dyn cap_memory::L6Committer + Send + Sync>,
    classifier: StubL6Classifier,
) -> L6Runnable {
    L6Runnable::new(
        "memory.l6",
        Arc::new(MutableClock::new(t0())),
        Arc::new(FixedBatchIdSource(batch.into())),
        Arc::clone(store),
        Arc::clone(lease) as Arc<dyn LeaseStore + Send + Sync>,
        Arc::new(InMemoryStalenessProbe::new()),
        Arc::new(L6ClusterBuilder::new()),
        Arc::new(classifier),
        committer,
        Arc::new(InMemoryEmitter::new()),
        Arc::clone(cursors),
    )
}

fn preferences(store: &MemoryStore) -> Vec<String> {
    let mut contents: Vec<String> = store
        .list("agent:r")
        .into_iter()
        .filter(|e| e.entry_type == MemoryType::UserPreference)
        .map(|e| e.content)
        .collect();
    contents.sort();
    contents
}

/// PRD §11.3.3 4b (AC-32): each consolidated preference a run is given is written, once —
/// two that begin alike are two, one given twice is one —, and the retry of the batch, whose
/// preferences the knowledge holds already, writes none again.
#[tokio::test]
async fn l6_a_each_preference_is_written_once_and_a_retry_writes_none() {
    let store = seeded_store();
    let lease = Arc::new(InMemoryLeaseStore::new());
    let cursors = Arc::new(L6CursorStore::new());
    let classifier = StubL6Classifier::new()
        .with_consolidated_preference("Answers are short, with the figure first")
        .with_consolidated_preference("Answers are short, with the source named")
        .with_consolidated_preference("Answers are short, with the figure first");
    let runnable = runnable_classifying(
        &store,
        &lease,
        &cursors,
        "b0c1d2e3",
        Arc::new(FailingCommitter::new()),
        classifier.clone(),
    );
    let tok = lease_token(&lease);
    runnable
        .handle(ctx(&tok))
        .await
        .expect_err("the commit fails");
    let written = vec![
        "Answers are short, with the figure first".to_string(),
        "Answers are short, with the source named".to_string(),
    ];
    assert_eq!(preferences(&store), written);

    // The retry classifies again and is answered otherwise: the batch is in the knowledge
    // already, so none of its preferences is written (PRD §11.5: the batch is skipped).
    let lease2 = Arc::new(InMemoryLeaseStore::new());
    let retry = runnable_classifying(
        &store,
        &lease2,
        &cursors,
        "ffffffff",
        Arc::new(InMemoryCommitter::new()),
        StubL6Classifier::new()
            .with_consolidated_preference("Answers are long, with every step shown"),
    );
    let tok2 = lease_token(&lease2);
    let mut c = ctx(&tok2);
    c.cursor = cursors.read("agent:r");
    let outcome = retry.handle(c).await.expect("the retry commits");
    assert_eq!(
        outcome.entries_written, 0,
        "the batch is in the knowledge already"
    );
    assert_eq!(preferences(&store), written);

    // A new batch writes its own.
    let fresh = seeded_store();
    let lease3 = Arc::new(InMemoryLeaseStore::new());
    let run = runnable_classifying(
        &fresh,
        &lease3,
        &Arc::new(L6CursorStore::new()),
        "b0c1d2e3",
        Arc::new(InMemoryCommitter::new()),
        classifier,
    );
    let tok3 = lease_token(&lease3);
    let outcome = run.handle(ctx(&tok3)).await.expect("the run commits");
    assert_eq!(outcome.entries_written, 2);
    assert_eq!(preferences(&fresh), written);
}

/// PRD §11.3.3 failure compensation (4a): a cursor that cannot be written stops the run
/// before the knowledge changes, and the failure is noted in the cursor in memory, so the
/// next run waits.
#[tokio::test]
async fn l6_a_failed_flush_is_a_failure_the_next_run_waits_after() {
    let td = tempfile::tempdir().unwrap();
    let cursors = Arc::new(L6CursorStore::with_root(td.path().to_path_buf()));
    // A folder where the cursor's file goes.
    std::fs::create_dir_all(cursors.cursor_file_path("agent:r").unwrap()).unwrap();
    let store = seeded_store();
    let lease = Arc::new(InMemoryLeaseStore::new());
    let committer = Arc::new(InMemoryCommitter::new());
    let runnable = runnable_with(
        &store,
        &lease,
        &cursors,
        "b0c1d2e3",
        Arc::clone(&committer) as Arc<InMemoryCommitter> as Arc<_>,
    );
    let tok = lease_token(&lease);
    let err = runnable
        .handle(ctx(&tok))
        .await
        .expect_err("the flush fails");
    assert!(matches!(err, L6Error::StorageError(_)), "{err:?}");
    assert!(committer.commits().is_empty());
    assert!(store.list("agent:r").iter().all(|e| e.cluster_id.is_none()));
    let cursor = cursors
        .read("agent:r")
        .expect("the failure is noted in memory");
    assert_eq!(cursor.consecutive_failures, 1);
    assert_eq!(
        cursor.next_attempt_at,
        Some(t0() + Duration::from_secs(600))
    );
    assert_eq!(cursor.pending_batch_id, None);
}

/// PRD §11.3.3 failure compensation (4b): a failed commit keeps the lease (it times out 10 min
/// after it went Active), and the cursor keeps the run's batch id pending with a wait; the
/// retry after the wait reuses the batch id, and its success clears the failure.
#[tokio::test]
async fn l6_a_failed_commit_keeps_the_lease_and_the_batch() {
    let store = seeded_store();
    let lease = Arc::new(InMemoryLeaseStore::new());
    let cursors = Arc::new(L6CursorStore::new());
    let runnable = runnable_with(
        &store,
        &lease,
        &cursors,
        "b0c1d2e3",
        Arc::new(FailingCommitter::new()),
    );
    let tok = lease_token(&lease);
    let err = runnable.handle(ctx(&tok)).await.expect_err("commit fails");
    assert!(
        matches!(err, L6Error::GitCommitFailed(_)),
        "mid-run commit failure surfaces as GitCommitFailed, got {err:?}"
    );
    assert_eq!(
        lease.current_token("agent:r", t0()).as_deref(),
        Some(tok.as_str()),
        "a failed commit keeps the lease"
    );
    assert_eq!(
        lease.current_token("agent:r", t0() + Duration::from_secs(600)),
        None,
        "the kept lease times out 10 min after it went Active"
    );
    let cursor = cursors.read("agent:r").expect("the cursor was written");
    assert_eq!(cursor.pending_batch_id.as_deref(), Some("b0c1d2e3"));
    assert_eq!(cursor.consecutive_failures, 1);
    assert_eq!(
        cursor.next_attempt_at,
        Some(t0() + Duration::from_secs(600)),
        "the first retry waits 10 min"
    );

    // The retry, after the lease timed out: a new run with a working committer. It reuses
    // the pending batch id, not the one its source would give.
    let lease2 = Arc::new(InMemoryLeaseStore::new());
    let committer = Arc::new(InMemoryCommitter::new());
    let retry = runnable_with(
        &store,
        &lease2,
        &cursors,
        "ffffffff",
        Arc::clone(&committer) as Arc<InMemoryCommitter> as Arc<_>,
    );
    let tok2 = lease_token(&lease2);
    let mut c = ctx(&tok2);
    c.cursor = cursors.read("agent:r");
    retry.handle(c).await.expect("the retry commits");
    assert_eq!(committer.commits()[0].batch_id, "b0c1d2e3");
    assert!(
        store
            .list("agent:r")
            .iter()
            .filter_map(|e| e.cluster_id.as_deref())
            .all(|id| id.ends_with("-b0c1d2e3")),
        "the retry writes under the same batch"
    );
    let cursor = cursors.read("agent:r").unwrap();
    assert_eq!(cursor.pending_batch_id, None);
    assert_eq!(cursor.consecutive_failures, 0);
    assert_eq!(cursor.next_attempt_at, None);
    assert_eq!(cursor.last_l6_at, t0());
    assert_eq!(cursor.last_l6_knowledge_offset, 3);
}

/// PRD §11.3.3 failure compensation (3): a failed classification writes nothing, clears the
/// lease and leaves the cursor waiting with no batch pending.
#[tokio::test]
async fn l6_a_failed_classification_clears_the_lease() {
    use cap_memory::l6::{L6ClassificationInput, L6ClassificationOutput, L6Classifier};
    struct Failing;
    #[async_trait::async_trait]
    impl L6Classifier for Failing {
        async fn classify(
            &self,
            _input: &L6ClassificationInput,
        ) -> Result<L6ClassificationOutput, L6Error> {
            Err(L6Error::LlmFailure("injected".into()))
        }
    }
    let store = seeded_store();
    let lease = Arc::new(InMemoryLeaseStore::new());
    let cursors = Arc::new(L6CursorStore::new());
    let committer = Arc::new(InMemoryCommitter::new());
    let mut runnable = runnable_with(
        &store,
        &lease,
        &cursors,
        "b0c1d2e3",
        Arc::clone(&committer) as Arc<InMemoryCommitter> as Arc<_>,
    );
    runnable.classifier = Arc::new(Failing);
    let tok = lease_token(&lease);
    runnable
        .handle(ctx(&tok))
        .await
        .expect_err("classify fails");
    assert_eq!(
        lease.current_token("agent:r", t0()),
        None,
        "the lease is cleared"
    );
    assert!(committer.commits().is_empty());
    let cursor = cursors.read("agent:r").expect("the failure is noted");
    assert_eq!(cursor.pending_batch_id, None);
    assert_eq!(cursor.consecutive_failures, 1);
    assert!(store.list("agent:r").iter().all(|e| e.cluster_id.is_none()));
    let _ = L6Cursor::initial();
}

/// Mimic `^cl-[a-z0-9][a-z0-9-]*-[0-9a-f]{1,16}$` without a regex dep.
fn regex_like(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("cl-") else {
        return false;
    };
    let Some(d) = rest.rfind('-') else {
        return false;
    };
    let (slug, suffix) = (&rest[..d], &rest[d + 1..]);
    if slug.is_empty() || suffix.is_empty() || suffix.len() > 16 {
        return false;
    }
    if !slug.chars().next().unwrap().is_ascii_alphanumeric() {
        return false;
    }
    slug.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && suffix
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// DSP-07 (slice satC-l6) — a ROOTED `L6Runnable` (`with_fs_root`) serializes
/// `_knowledge_map.yaml` + the accepted `syntheses/*.md` to disk under
/// `<fs_root>/<agent-slug>/` and hands the committer ABSOLUTE on-disk CommitFile
/// vpaths. (The rootless path — unchanged — is exercised by every other
/// `l6_i_*` test.) The in-memory committer just records, so this asserts the
/// runnable's OWN disk writes (the SAT-C serialization fix for SYS-AC-069).
#[tokio::test]
async fn dsp_07_rooted_runnable_serializes_map_and_syntheses_to_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::new());
    // l6_i_01 seeding: one high-overlap cluster with ≥1 file-ref source → the
    // 5-gate synthesis check passes (default StubL6Classifier = all consistent).
    for id in ["e1", "e2", "e3"] {
        store
            .insert(
                "agent:r",
                fact(id, "rust is memory safe and fast", id == "e1"),
            )
            .unwrap();
    }
    // Mark e1's file-ref blob present so it is NOT stale→orphaned → the
    // synthesis 5-gate passes (mirrors l6_i_05's positive control).
    let probe = InMemoryStalenessProbe::new().with_present("agent:r", "data/e1.csv", "blob-e1");
    let (runnable, lease, committer, _e) =
        build_runnable(Arc::clone(&store), StubL6Classifier::new(), probe);
    let runnable = runnable.with_fs_root(tmp.path().to_path_buf());
    let tok = lease_token(&lease);
    let outcome = runnable.handle(ctx(&tok)).await.expect("handle ok");
    assert!(
        outcome.syntheses_written >= 1,
        "the seeded cluster must generate at least one synthesis (got {})",
        outcome.syntheses_written
    );
    assert!(outcome.knowledge_map_updated, "a rooted run writes the map");

    // The runnable wrote real files under a single per-agent slug dir.
    let agent_dir = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .expect("a per-agent slug dir must exist under fs_root");
    let text = std::fs::read_to_string(agent_dir.join("_knowledge_map.yaml"))
        .expect("_knowledge_map.yaml must be serialized to disk under the slug dir");
    // The PRD layout (§11.3.3 4b): one topic for the cluster, with its synthesis.
    let MapRead::Map(map) = cap_memory::l6::parse_map(&text) else {
        panic!("a map in the PRD layout: {text}")
    };
    assert!(map.generated_at.is_some());
    assert_eq!(map.topics.len(), 1, "{text}");
    let topic = &map.topics[0];
    assert_eq!(topic.slug, "pricing");
    assert_eq!(topic.entries, 3);
    assert_eq!(topic.summary, "rust is memory safe and fast");
    assert_eq!(topic.issues, None);
    assert_eq!(topic.path.as_deref(), Some("syntheses/pricing.md"));
    assert!(agent_dir.join("syntheses/pricing.md").is_file());
    assert!(map.task_syntheses.is_empty());
    let md_count = std::fs::read_dir(agent_dir.join("syntheses"))
        .expect("syntheses/ dir must exist")
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("md"))
        .count();
    assert!(md_count >= 1, "at least one syntheses/*.md must be on disk");

    // The CommitFile vpaths handed to the committer are ABSOLUTE on-disk paths
    // under fs_root (the rooted-path fix — NOT the flat `.agent/memory/...`).
    let commits = committer.commits();
    assert_eq!(commits.len(), 1, "exactly one L6 commit");
    for f in &commits[0].files {
        let p = std::path::Path::new(&f.vpath);
        assert!(
            p.is_absolute(),
            "rooted vpath must be absolute: {}",
            f.vpath
        );
        assert!(
            p.starts_with(tmp.path()),
            "rooted vpath must live under fs_root: {}",
            f.vpath
        );
    }
}

#[tokio::test]
async fn l6_invalidates_existing_topic_synthesis_when_cluster_becomes_contested_and_advances_completed_tasks(
) {
    use cap_memory::l6::{
        CompletedTaskRecord, Synthesis, SynthesisGenerator, SynthesisInput, TaskSynthesisInput,
        TaskSynthesisOutput,
    };
    use cap_memory::summary::{Confidence, Finding, Summary, SummaryMeta};

    struct TaskAndTopicGen;
    #[async_trait::async_trait]
    impl SynthesisGenerator for TaskAndTopicGen {
        async fn generate(&self, input: &SynthesisInput) -> Result<Synthesis, String> {
            Ok(Synthesis {
                path: format!("syntheses/{}.md", input.topic_slug),
                content: format!("# {}\n\nBody.\n", input.topic_slug),
            })
        }
        async fn generate_task(
            &self,
            input: &TaskSynthesisInput,
        ) -> Result<Option<TaskSynthesisOutput>, String> {
            Ok(Some(TaskSynthesisOutput {
                task_id: input.task_id.clone(),
                path: cap_memory::l6::task_synthesis_path(&input.task_id, &input.title),
                summary: "Task synthesis summary".into(),
                content: "# Task Synthesis\n\nFindings.\n".into(),
                generated_at: input.generated_at.clone(),
                derived_topics: input.derived_topics.clone(),
                has_handed_over: input.has_handed_over,
            }))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let fs_root = tmp.path().join("mem");
    let tasks_root = tmp.path().join("tasks");
    std::fs::create_dir_all(tasks_root.join("task-alpha")).unwrap();
    let eligible_summary = Summary {
        meta: SummaryMeta {
            task_id: "task-alpha".into(),
            agent_id: "agent:r".into(),
            title: "Alpha Review".into(),
            status: "completed".into(),
            profile: "default".into(),
            turns_total: 4,
            last_updated: "2026-12-06T00:00:00Z".into(),
            last_turn_at: "2026-12-06T00:00:00Z".into(),
            last_brief_update: 1,
            last_decisions_update: 1,
            last_state_update: 0,
            completed_at: Some("2026-12-06T00:00:00Z".into()),
        },
        brief: "Comprehensive review of system latency and throughput under load. ".repeat(8),
        key_decisions: vec![],
        findings: vec![
            Finding {
                content: "f1".into(),
                confidence: Confidence::High,
                turn: 1,
            },
            Finding {
                content: "f2".into(),
                confidence: Confidence::High,
                turn: 2,
            },
            Finding {
                content: "f3".into(),
                confidence: Confidence::High,
                turn: 3,
            },
        ],
        open_questions: vec![],
        current_state: String::new(),
        errors_and_corrections: vec![],
        workflow: String::new(),
    };
    std::fs::write(
        tasks_root.join("task-alpha/summary.yaml"),
        serde_yml::to_string(&eligible_summary).unwrap(),
    )
    .unwrap();

    let store = seeded_store();
    let cursors = Arc::new(L6CursorStore::with_root(fs_root.clone()));
    for i in 1..=7 {
        let tid = if i == 1 {
            "task-alpha".to_string()
        } else {
            format!("task-extra-{i}")
        };
        cursors.record_task_completed(
            "agent:r",
            CompletedTaskRecord {
                task_id: tid,
                total_turns: 4,
                completed_at: "2026-12-06T00:00:00Z".into(),
            },
        );
    }

    // Run 1: Consistent -> writes syntheses/pricing.md AND syntheses/task-alpha-alpha-review.md,
    // and advances last_l6_completed_tasks from 0 -> 5 (MAX_TASK_EXTRACTS).
    let lease = Arc::new(InMemoryLeaseStore::new());
    let committer = Arc::new(InMemoryCommitter::new());
    let emitter = Arc::new(InMemoryEmitter::new());
    let runnable1 = L6Runnable::new(
        "memory.l6",
        Arc::new(MutableClock::new(t0())),
        Arc::new(FixedBatchIdSource("b0c1d2e3".into())),
        Arc::clone(&store),
        Arc::clone(&lease) as Arc<dyn LeaseStore + Send + Sync>,
        Arc::new(InMemoryStalenessProbe::new().with_present("agent:r", "data/e1.csv", "blob-e1")),
        Arc::new(L6ClusterBuilder::new()),
        Arc::new(StubL6Classifier::new()),
        Arc::clone(&committer) as Arc<InMemoryCommitter> as Arc<_>,
        Arc::clone(&emitter) as Arc<InMemoryEmitter> as Arc<_>,
        Arc::clone(&cursors),
    )
    .with_fs_root(&fs_root)
    .with_tasks_root(&tasks_root)
    .with_synthesis(Arc::new(TaskAndTopicGen));

    let tok1 = lease_token(&lease);
    let out1 = runnable1.handle(ctx(&tok1)).await.unwrap();
    assert_eq!(out1.syntheses_written, 2);
    assert_eq!(cursors.read("agent:r").unwrap().last_l6_completed_tasks, 5);
    let agent_dir = fs_root.join(cap_memory::agent_dir_slug("agent:r"));
    assert!(agent_dir.join("syntheses/pricing.md").is_file());
    assert!(agent_dir
        .join("syntheses/task-alpha-alpha-review.md")
        .is_file());
    runnable1.on_component_finished(
        "agent:r",
        &ComponentFinished {
            component_id: "memory.l6".into(),
            lease_id: tok1,
        },
    );

    // Run 2: Classifier marks `cl-pricing-b0c1d2e3` Contested -> entries marked Contested,
    // syntheses/pricing.md deleted from disk and staged for removal, and watermark moves 5 -> 7!
    let runnable2 = L6Runnable::new(
        "memory.l6",
        Arc::new(MutableClock::new(t0())),
        Arc::new(FixedBatchIdSource("b0c1d2e3".into())),
        Arc::clone(&store),
        Arc::clone(&lease) as Arc<dyn LeaseStore + Send + Sync>,
        Arc::new(InMemoryStalenessProbe::new().with_present("agent:r", "data/e1.csv", "blob-e1")),
        Arc::new(L6ClusterBuilder::new()),
        Arc::new(StubL6Classifier::new().with_contested("cl-pricing-b0c1d2e3")),
        Arc::clone(&committer) as Arc<InMemoryCommitter> as Arc<_>,
        Arc::clone(&emitter) as Arc<InMemoryEmitter> as Arc<_>,
        Arc::clone(&cursors),
    )
    .with_fs_root(&fs_root)
    .with_tasks_root(&tasks_root)
    .with_synthesis(Arc::new(TaskAndTopicGen));

    let tok2 = lease_token(&lease);
    let out2 = runnable2.handle(ctx(&tok2)).await.unwrap();
    assert_eq!(out2.syntheses_written, 0);
    assert_eq!(cursors.read("agent:r").unwrap().last_l6_completed_tasks, 7);
    assert!(
        !agent_dir.join("syntheses/pricing.md").exists(),
        "stale topic synthesis must be deleted when cluster becomes contested"
    );
    assert!(
        store
            .list("agent:r")
            .iter()
            .all(|e| e.status == MemoryStatus::Contested),
        "contested cluster members must be marked Contested in store"
    );
}

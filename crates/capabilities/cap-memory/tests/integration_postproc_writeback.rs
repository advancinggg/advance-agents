//! SAT-B (slice satB-postproc) — PostProcessor on-disk writeback + gating tests.
//!
//! T54 writeback-on-disk · T55 rootless/derived gating · T56 security
//! (traversal / symlink / present-malicious) · T57 durable rusqlite · T58
//! fallback path · T59 colon/bare write-bucket normalization · T60 YAML DoS +
//! invalid-index guard. AC-43/44 (extractor + composition gate) are unit-tested
//! in `crates/cli/src/memory_extractor.rs` + the cli gate test.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use advance_shared_types::mailbox::{ActionResult, Message, MessageContext, MessageKind};
use advance_shared_types::memory::PostProcessorHook;
use advance_shared_types::turn_log::{TranscriptMessage, TranscriptToolCall, TurnTranscriptSource};
use cap_memory::{
    post_processor::{CANONICAL_STEPS, MAX_TASK_YAML_BYTES},
    BatchExtractor, BatchExtractorError, Components, Confidence, Extraction, FailureCooldown,
    Importance, InMemorySimilarityIndex, KeyDecision, LogOffset, MemoryEntry, MemorySource,
    MemoryStatus, MemoryStore, MemoryType, MutableClock, PostProcessor, Reconciler,
    RusqliteSqliteIndex, SqliteIndex, StubBatchExtractor, Summary, TurnEntry, TurnIndex,
    TurnIndexMeta, DEFAULT_MAX_ACTIVE_PER_AGENT, DEFAULT_THRESHOLD, MECHANICAL_TURN_DIGEST,
};

// ── fixtures ──

fn clock() -> Arc<MutableClock> {
    Arc::new(MutableClock::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000),
    ))
}

/// `task_id == None` ⇒ `context: None` (true absence). `Some(t)` ⇒ a context
/// carrying that task_id.
fn message(task_id: Option<&str>) -> Message {
    Message {
        id: "msg-satb-1".into(),
        kind: MessageKind::User,
        from: "user:test".into(),
        to: "agent:root".into(),
        payload: b"hello from the user".to_vec(),
        context: task_id.map(|t| MessageContext {
            task_id: Some(t.to_string()),
            run_id: None,
            execution_id: None,
            trace_id: None,
            in_reply_to: None,
            correlation_id: None,
        }),
        timestamp: SystemTime::UNIX_EPOCH,
        origin: None,
    }
}

fn result() -> ActionResult {
    ActionResult {
        new_state: vec![1, 2, 3],
        actions: vec![],
    }
}

fn mem_entry(agent_id: &str, id: &str, content: &str) -> MemoryEntry {
    MemoryEntry {
        id: id.into(),
        agent_id: agent_id.into(),
        entry_type: MemoryType::Fact,
        content: content.into(),
        tags: vec![],
        created_at: "2026-06-16T00:00:00Z".into(),
        task_origin: None,
        is_active: true,
        superseded_by: None,
        status: MemoryStatus::Active,
        supersession_reason: None,
        cluster_id: None,
        sources: vec![],
    }
}

/// An `Extraction` with one knowledge entry (agent_id as given) + an optional digest.
fn extraction(entry_agent_id: &str, digest: Option<&str>) -> Extraction {
    Extraction {
        descriptions: vec![],
        knowledge: vec![mem_entry(
            entry_agent_id,
            "k-1",
            "the parser was refactored",
        )],
        digest: digest.map(str::to_string),
        ..Default::default()
    }
}

fn ok_components(
    store: Arc<MemoryStore>,
    extr: Arc<dyn BatchExtractor + Send + Sync>,
) -> Components {
    let reconciler =
        Reconciler::from_concrete(Arc::new(InMemorySimilarityIndex::new()), DEFAULT_THRESHOLD);
    Components::with_l6_defaults(
        extr,
        reconciler,
        store,
        Arc::new(FailureCooldown::new(600)),
        clock(),
    )
}

fn read_turn_index(p: &std::path::Path) -> TurnIndex {
    serde_yml::from_str(&std::fs::read_to_string(p).expect("read turn-index.yaml")).expect("parse")
}

// ── T54: writeback on disk ──

#[tokio::test]
async fn t54_writeback_to_disk_under_task_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("Refactored the tokenizer"),
    )));
    let components = ok_components(Arc::clone(&store), extr)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("a");
    let pp = PostProcessor::with_components(components);

    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");

    let task_dir = root.join("tasks").join("t1");
    let summary_path = task_dir.join("summary.yaml");
    let ti_path = task_dir.join("turn-index.yaml");
    assert!(
        summary_path.exists(),
        "summary.yaml written under tasks/t1/"
    );
    assert!(ti_path.exists(), "turn-index.yaml written under tasks/t1/");

    let ti = read_turn_index(&ti_path);
    assert_eq!(ti.turns.len(), 1, "one TurnEntry appended");
    assert_eq!(ti.turns[0].turn, 1);
    assert_eq!(ti.turns[0].agent_id, "a", "keyed by the write_agent_id");
    assert_eq!(ti.turns[0].task_id, "t1");
    assert_eq!(
        ti.turns[0].digest, "Refactored the tokenizer",
        "digest comes verbatim from the extraction"
    );

    let s = std::fs::read_to_string(&summary_path).unwrap();
    assert!(s.contains("turns_total: 1"), "summary turns_total==1: {s}");
    assert!(
        !s.contains("title: ''") && !s.contains("title: \"\""),
        "non-empty title"
    );

    // No .meta.yaml (Step 3 deferred for SAT-B).
    assert!(
        !task_dir.join(".meta.yaml").exists(),
        "Step 3 .meta.yaml deferred"
    );
}

/// SYS-J-03 / SYS-AC-008 producer regression: Step-7 populates `summary.brief` from the
/// turn digest on the AC-28 brief cadence + a first-turn bootstrap, and does NOT overwrite
/// within the 3-turn cadence window. Drives a wired Step-7 directly (no SUT).
#[tokio::test]
async fn t54b_summary_brief_bootstrap_then_cadence_holds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "agent:research",
        Some("brief-d1"),
    )));
    // Keep the typed `StubBatchExtractor` handle to vary the digest between turns; pass a
    // trait-object clone into Components (x.clone() + typed let — the coercion-safe form).
    let extr_dyn: Arc<dyn BatchExtractor + Send + Sync> = extr.clone();
    let components = ok_components(Arc::clone(&store), extr_dyn)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("agent:research");
    let pp = PostProcessor::with_components(components);
    let summary_path = root.join("tasks").join("tb").join("summary.yaml");

    // Turn 1: empty brief → BOOTSTRAP → brief = "brief-d1", last_brief_update = 1.
    pp.run("agent:research", &message(Some("tb")), &result())
        .await
        .expect("turn-1 run Ok");
    let s1: cap_memory::Summary =
        serde_yml::from_str(&std::fs::read_to_string(&summary_path).unwrap()).unwrap();
    assert_eq!(
        s1.brief, "brief-d1",
        "turn-1 bootstraps the brief from the digest"
    );
    assert_eq!(s1.meta.turns_total, 1);
    assert_eq!(
        s1.meta.last_brief_update, 1,
        "the brief cursor advances on the bootstrap refresh"
    );

    // Turn 2: a DIFFERENT digest, but the cadence delta = 2 - 1 = 1 < 3 → NO overwrite.
    extr.set_response_ok(extraction("agent:research", Some("brief-d2")));
    pp.run("agent:research", &message(Some("tb")), &result())
        .await
        .expect("turn-2 run Ok");
    let s2: cap_memory::Summary =
        serde_yml::from_str(&std::fs::read_to_string(&summary_path).unwrap()).unwrap();
    assert_eq!(
        s2.brief, "brief-d1",
        "turn-2 keeps the turn-1 brief (cadence delta 1 < 3 → no refresh), proving the \
         producer is cadence-gated, not eager"
    );
    assert_eq!(s2.meta.turns_total, 2);
    assert_eq!(
        s2.meta.last_brief_update, 1,
        "the cursor is unchanged when no refresh occurs"
    );
}

// ── T55: rootless + derived-partition gating ──

#[tokio::test]
async fn t55a_rootless_is_trace_only_with_counters() {
    let store = Arc::new(MemoryStore::new());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "agent:research",
        Some("d"),
    )));
    // NO with_tasks_root → Steps 0/7/8 stay trace-only.
    let pp = PostProcessor::with_components(ok_components(store, extr));

    pp.run("agent:research", &message(Some("t1")), &result())
        .await
        .expect("run Ok");

    let trace: Vec<String> = CANONICAL_STEPS.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        pp.trace_snapshot(),
        trace,
        "9-step canonical trace preserved"
    );
    assert_eq!(pp.summary_calls(), 1, "Step-7 summary counter still bumped");
    assert_eq!(
        pp.turn_index_calls(),
        1,
        "Step-7 turn-index counter still bumped"
    );
}

#[tokio::test]
async fn t55b_absent_task_id_derives_agent_partition() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "agentX",
        Some("d"),
    )));
    let components = ok_components(Arc::clone(&store), extr)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("agentX");
    let pp = PostProcessor::with_components(components);

    // context: None ⇒ derive `_agent-agentX`.
    pp.run("agent:root", &message(None), &result())
        .await
        .expect("run Ok");

    let derived = root.join("tasks").join("_agent-agentX");
    assert!(
        derived.join("summary.yaml").exists(),
        "derived partition summary.yaml"
    );
    assert!(
        derived.join("turn-index.yaml").exists(),
        "derived partition turn-index.yaml"
    );
}

// ── T56: security — traversal / symlink / present-malicious ──

#[tokio::test]
async fn t56_security_traversal_symlink_and_present_malicious() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    std::fs::create_dir_all(&root).unwrap();

    // (a) traversal task_id — sanitize rejects (contains '/'); no write.
    {
        let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
        let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
            "a",
            Some("d"),
        )));
        let pp = PostProcessor::with_components(
            ok_components(store, extr)
                .with_tasks_root(root.join("tasks"))
                .with_write_agent_id("a"),
        );
        pp.run("a", &message(Some("../../etc/evil")), &result())
            .await
            .expect("turn survives a malicious task_id");
    }

    // (b) symlinked task dir → outside the root; must be refused.
    {
        let outside = tmp.path().join("outside_escape");
        std::fs::create_dir_all(&outside).unwrap();
        let tasks = root.join("tasks");
        std::fs::create_dir_all(&tasks).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, tasks.join("linked")).unwrap();
        #[cfg(unix)]
        {
            let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
            let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
                "a",
                Some("d"),
            )));
            let pp = PostProcessor::with_components(
                ok_components(store, extr)
                    .with_tasks_root(root.join("tasks"))
                    .with_write_agent_id("a"),
            );
            pp.run("a", &message(Some("linked")), &result())
                .await
                .expect("turn survives a symlinked task dir");
            assert!(
                !outside.join("summary.yaml").exists(),
                "MUST NOT write through the symlink to outside the root"
            );
        }
    }

    // (c) present-but-malicious task_id → SKIP, NOT redirected to `_agent-*`.
    {
        let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
        let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
            "a",
            Some("d"),
        )));
        let pp = PostProcessor::with_components(
            ok_components(store, extr)
                .with_tasks_root(root.join("tasks"))
                .with_write_agent_id("a"),
        );
        pp.run("a", &message(Some("bad/seg")), &result())
            .await
            .expect("turn survives a present-but-malicious task_id");
        // No `_agent-*` fallback dir created (proves SKIP, not silent redirect).
        let tasks = root.join("tasks");
        if tasks.exists() {
            for ent in std::fs::read_dir(&tasks).unwrap() {
                let name = ent.unwrap().file_name();
                assert!(
                    !name.to_string_lossy().starts_with("_agent-"),
                    "malicious present task_id must NOT fall back to a _agent-* partition"
                );
            }
        }
    }

    // No file escaped the tmp root in any branch.
    assert!(!tmp.path().join("outside_escape/summary.yaml").exists());
}

// ── T57: durable rusqlite index ──

#[tokio::test]
async fn t57_durable_rusqlite_index_round_trips_across_reopen() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    std::fs::create_dir_all(&root).unwrap();
    let db = root.join("index.sqlite");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let idx = Arc::new(RusqliteSqliteIndex::open(&db).expect("open rusqlite index"));

    let components = ok_components(Arc::clone(&store), extr)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("a")
        .with_sqlite_index(idx.clone());
    let pp = PostProcessor::with_components(components);

    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");

    assert_eq!(
        idx.list_turns_for_agent("a").len(),
        1,
        "Step-8 upserted a turn row"
    );
    assert_eq!(
        idx.list_tasks_for_agent("a").len(),
        1,
        "Step-8 upserted a task row"
    );
    drop(idx);

    // Reopen the same on-disk file: rows persist (durable).
    let idx2 = RusqliteSqliteIndex::open(&db).expect("reopen rusqlite index");
    assert_eq!(
        idx2.list_turns_for_agent("a").len(),
        1,
        "turn row durable across reopen"
    );
    assert_eq!(
        idx2.list_tasks_for_agent("a").len(),
        1,
        "task row durable across reopen"
    );
}

// ── T58: fail-capable extractor → mechanical-digest fallback, still writes ──

#[tokio::test]
async fn t58_llm_failure_fallback_still_writes_mechanical_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::fail_with(
        BatchExtractorError::LlmFailure("upstream 503".into()),
    ));
    let components = ok_components(Arc::clone(&store), extr)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("a");
    let pp = PostProcessor::with_components(components);

    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("turn NOT hard-failed on LLM failure");

    assert_eq!(
        pp.trace_snapshot().len(),
        9,
        "9-step trace preserved on the fallback path"
    );
    let ti = read_turn_index(&root.join("tasks/t1/turn-index.yaml"));
    assert_eq!(ti.turns.len(), 1);
    assert_eq!(
        ti.turns[0].digest, MECHANICAL_TURN_DIGEST,
        "fallback (digest: None) → mechanical single-sentence digest"
    );
}

// ── T59: colon/bare write-bucket normalization ──

#[tokio::test]
async fn t59_writes_under_bare_id_not_colon_id() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    // Extractor yields a knowledge entry whose own agent_id is the COLON id.
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "agent:colon",
        Some("d"),
    )));
    let components = ok_components(Arc::clone(&store), extr)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("bare");
    let pp = PostProcessor::with_components(components);

    // run() receives the COLON messaging id; the composition supplies the bare id.
    pp.run("agent:colon", &message(Some("t1")), &result())
        .await
        .expect("Step 5 normalizes entry.agent_id to the bare id → no apply_action mismatch");

    assert_eq!(
        store.list("bare").len(),
        1,
        "entries land under the bare write id"
    );
    assert!(
        store.list("agent:colon").is_empty(),
        "nothing under the colon id"
    );
    // recall under the bare id finds the normalized entry.
    assert_eq!(
        store.recall("bare", "parser", 10).len(),
        1,
        "recall under bare id finds it"
    );
}

// ── T60: YAML DoS guard + invalid-index guard ──

#[tokio::test]
async fn t60a_oversize_turn_index_is_capped_not_deserialized() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks/t1");
    std::fs::create_dir_all(&task_dir).unwrap();
    // Pre-seed an oversize turn-index.yaml (> MAX_TASK_YAML_BYTES).
    let big = vec![b'x'; (MAX_TASK_YAML_BYTES as usize) + 1024];
    std::fs::write(task_dir.join("turn-index.yaml"), &big).unwrap();

    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );

    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("oversize existing index does not DoS the turn");

    // The oversize file was capped (not parsed) → a fresh, small, valid index written.
    let ti_bytes = std::fs::metadata(task_dir.join("turn-index.yaml"))
        .unwrap()
        .len();
    assert!(
        ti_bytes < MAX_TASK_YAML_BYTES,
        "rewritten index is bounded ({ti_bytes} bytes)"
    );
    let ti = read_turn_index(&task_dir.join("turn-index.yaml"));
    assert_eq!(ti.turns.len(), 1, "fresh index started; one new turn");
    // What it could not read is set aside, as it was, never overwritten.
    let aside = set_aside(&task_dir, "turn-index.yaml");
    assert_eq!(aside.len(), 1, "the oversize index is set aside: {aside:?}");
    assert_eq!(
        std::fs::metadata(&aside[0]).unwrap().len(),
        big.len() as u64,
        "the set-aside file is the index as it was"
    );
}

#[tokio::test]
async fn t60b_invalid_turn_index_starts_fresh() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks/t2");
    std::fs::create_dir_all(&task_dir).unwrap();
    // A structurally-invalid (but small + parseable) index: inverted log_offset
    // (start_line > end_line) → fails validate_invariants.
    let invalid = TurnIndex {
        meta: TurnIndexMeta {
            last_epoch_turn: 0,
            last_epoch_at: String::new(),
        },
        turns: vec![bad_turn_entry()],
        epochs: vec![],
    };
    std::fs::write(
        task_dir.join("turn-index.yaml"),
        serde_yml::to_string(&invalid).unwrap(),
    )
    .unwrap();

    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );

    pp.run("a", &message(Some("t2")), &result())
        .await
        .expect("invalid existing index does not corrupt the turn");

    // validate_invariants rejected the old index → fresh started (1 turn, valid).
    let ti = read_turn_index(&task_dir.join("turn-index.yaml"));
    assert_eq!(
        ti.turns.len(),
        1,
        "fresh index started (the old invalid one set aside)"
    );
    ti.validate_invariants()
        .expect("written index satisfies invariants");
    let aside = set_aside(&task_dir, "turn-index.yaml");
    assert_eq!(aside.len(), 1, "the invalid index is set aside: {aside:?}");
    let kept: TurnIndex =
        serde_yml::from_str(&std::fs::read_to_string(&aside[0]).unwrap()).unwrap();
    assert_eq!(
        kept.turns[0].turn, 7,
        "the set-aside file is the index as it was"
    );
}

fn bad_turn_entry() -> TurnEntry {
    TurnEntry {
        turn: 7,
        timestamp: "2026-06-16T00:00:00Z".into(),
        agent_id: "a".into(),
        task_id: "t2".into(),
        // Inverted range — validate_invariants rejects this.
        log_offset: LogOffset {
            start_line: 100,
            end_line: 50,
        },
        has_user_instruction: false,
        has_user_correction: false,
        has_tool_use: false,
        has_decision: false,
        importance: cap_memory::Importance::Normal,
        digest: "stale".into(),
        collapsed_view: String::new(),
        git_commit: String::new(),
        git_diff_summary: String::new(),
        git_checkpoints: vec![],
        reference_count: 0,
        content_identifiers: vec![],
        read_file_versions: vec![],
        tokens_digest: 0,
        tokens_collapse_excerpt: 0,
        tokens_l0_processed: 0,
        ..Default::default()
    }
}

// ── audit r6 (C1/C2): symlink hardening — write-escape + read-DoS ──

/// Audit r6 C1: a pre-planted `<task_dir>/turn-index.yaml.tmp` SYMLINK pointing
/// outside the tasks root must NOT be followed by the atomic writer — the outside
/// target stays untouched and a real (regular-file) turn-index.yaml is written.
#[cfg(unix)]
#[tokio::test]
async fn t56b_tmp_symlink_write_escape_is_neutralized() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let outside = tmp.path().join("outside_secret.txt");
    std::fs::write(&outside, b"SENTINEL-MUST-NOT-BE-CLOBBERED").unwrap();

    let task_dir = root.join("tasks").join("tsym");
    std::fs::create_dir_all(&task_dir).unwrap();
    // Plant the malicious `.tmp` symlink the atomic writer would otherwise follow.
    std::os::unix::fs::symlink(&outside, task_dir.join("turn-index.yaml.tmp")).unwrap();

    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let components = ok_components(Arc::clone(&store), extr)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("a");
    let pp = PostProcessor::with_components(components);

    pp.run("a", &message(Some("tsym")), &result())
        .await
        .expect("run Ok");

    // The outside target is UNTOUCHED — the planted `.tmp` symlink was removed
    // (not followed) before the O_EXCL create.
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        "SENTINEL-MUST-NOT-BE-CLOBBERED",
        "atomic write must not follow the planted .tmp symlink"
    );
    let ti_path = task_dir.join("turn-index.yaml");
    assert!(
        !std::fs::symlink_metadata(&ti_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "turn-index.yaml is a regular file"
    );
    assert_eq!(read_turn_index(&ti_path).turns.len(), 1);
}

/// Audit r6 C2: an EXISTING `turn-index.yaml` that is a SYMLINK to an outside
/// file must be refused by the bounded reader (not followed) — Step 7 starts
/// fresh, replaces the symlink with a real index, and the outside file is not
/// read-amplified or clobbered.
#[cfg(unix)]
#[tokio::test]
async fn t60c_symlink_yaml_leaf_is_refused_and_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let outside = tmp.path().join("outside.yaml");
    std::fs::write(
        &outside,
        b"_meta:\n  last_epoch_turn: 0\n  last_epoch_at: ''\nturns: []\nepochs: []\n",
    )
    .unwrap();

    let task_dir = root.join("tasks").join("tleaf");
    std::fs::create_dir_all(&task_dir).unwrap();
    std::os::unix::fs::symlink(&outside, task_dir.join("turn-index.yaml")).unwrap();

    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let components = ok_components(Arc::clone(&store), extr)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("a");
    let pp = PostProcessor::with_components(components);

    pp.run("a", &message(Some("tleaf")), &result())
        .await
        .expect("run Ok (symlink refused, starts fresh)");

    let ti_path = task_dir.join("turn-index.yaml");
    // The symlink was REPLACED (tmp+rename) with a real regular file.
    assert!(
        !std::fs::symlink_metadata(&ti_path)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlinked turn-index.yaml replaced by a regular file"
    );
    // Started fresh (symlinked content NOT read in) ⇒ exactly the one new turn.
    assert_eq!(
        read_turn_index(&ti_path).turns.len(),
        1,
        "fresh index, one new turn"
    );
    // The outside file is unchanged (rename replaced the link, didn't write through it).
    assert!(std::fs::read_to_string(&outside)
        .unwrap()
        .contains("turns: []"));
}

/// Audit r7: a non-symlink SPECIAL file (FIFO) at the read leaf must be refused
/// by the non-regular-file gate — `File::open`+`read_to_string` on a writer-less
/// FIFO would otherwise BLOCK and hang the per-agent turn. The `timeout` turns a
/// regression (a hang) into a test failure instead of an indefinite block.
#[cfg(unix)]
#[tokio::test]
async fn t60d_fifo_yaml_leaf_is_refused_not_blocked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks").join("tfifo");
    std::fs::create_dir_all(&task_dir).unwrap();
    let ti = task_dir.join("turn-index.yaml");
    let st = std::process::Command::new("mkfifo").arg(&ti).status();
    if !matches!(st, Ok(s) if s.success()) {
        eprintln!("t60d skipped: mkfifo unavailable");
        return;
    }

    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let components = ok_components(Arc::clone(&store), extr)
        .with_tasks_root(root.join("tasks"))
        .with_write_agent_id("a");
    let pp = PostProcessor::with_components(components);

    let r = tokio::time::timeout(
        Duration::from_secs(10),
        pp.run("a", &message(Some("tfifo")), &result()),
    )
    .await;
    assert!(
        r.is_ok(),
        "run must NOT block on a FIFO yaml leaf (read_capped_yaml is_file gate)"
    );
    r.unwrap().expect("run Ok");

    // FIFO refused on read (start fresh) + replaced by a real regular file on write.
    assert!(
        std::fs::symlink_metadata(&ti)
            .unwrap()
            .file_type()
            .is_file(),
        "FIFO leaf replaced by a regular file"
    );
    assert_eq!(read_turn_index(&ti).turns.len(), 1);
}

// ── B1 S2: Step 0 logs the turn under its task; Step 7 indexes it by line ──

/// A gateway stand-in holding one turn's transcript.
struct HeldTranscript(Mutex<Vec<TranscriptMessage>>);

impl TurnTranscriptSource for HeldTranscript {
    fn take_turn_transcript(&self, agent_id: &str) -> Vec<TranscriptMessage> {
        assert_eq!(
            agent_id, "a",
            "the transcript is taken under the bare write id"
        );
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

fn read_then_answer() -> Vec<TranscriptMessage> {
    vec![
        TranscriptMessage {
            role: "assistant".into(),
            content: String::new(),
            tool_calls: vec![TranscriptToolCall {
                id: "c1".into(),
                name: "read".into(),
                arguments: r#"{"path":"a.txt"}"#.into(),
            }],
            tool_call_id: None,
            is_error: false,
        },
        TranscriptMessage {
            role: "tool".into(),
            content: "hello".into(),
            tool_calls: Vec::new(),
            tool_call_id: Some("c1".into()),
            is_error: false,
        },
        TranscriptMessage::new("assistant", "It says hello."),
    ]
}

#[tokio::test]
async fn t61_step0_logs_each_turn_and_step7_indexes_it_by_line() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path();
    std::fs::write(ws.join("a.txt"), b"hello\n").unwrap();
    let root = ws.join(".agent/memory");
    let tasks = ws.join(".agent/tasks/active");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("Read a.txt"),
    )));
    let source = Arc::new(HeldTranscript(Mutex::new(read_then_answer())));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(&tasks)
            .with_workspace_root(ws)
            .with_transcript_source(source.clone())
            .with_write_agent_id("a"),
    );
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");
    // The transcript was taken: the next turn logs its own message only.
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");
    assert!(source.0.lock().unwrap().is_empty());

    let dir = tasks.join("t1");
    let log = std::fs::read_to_string(dir.join("llm-turns.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let shape: Vec<(u64, &str)> = lines
        .iter()
        .map(|l| (l["turn"].as_u64().unwrap(), l["role"].as_str().unwrap()))
        .collect();
    assert_eq!(
        shape,
        [
            (1, "user"),
            (1, "assistant"),
            (1, "tool"),
            (1, "assistant"),
            (2, "user"),
        ],
        "{log}"
    );
    assert_eq!(lines[0]["content"], "hello from the user", "{log}");

    let ti = read_turn_index(&dir.join("turn-index.yaml"));
    assert_eq!(ti.turns.len(), 2);
    assert_eq!(
        ti.turns[0].log_offset,
        LogOffset {
            start_line: 1,
            end_line: 4
        }
    );
    assert_eq!(
        ti.turns[1].log_offset,
        LogOffset {
            start_line: 5,
            end_line: 5
        }
    );
    assert!(ti.turns[0].has_user_instruction && ti.turns[0].has_tool_use);
    assert!(!ti.turns[1].has_tool_use);
    assert_eq!(ti.turns[0].content_identifiers, ["a.txt"]);
    assert_eq!(ti.turns[0].read_file_versions.len(), 1);
    assert_eq!(
        ti.turns[0].read_file_versions[0].blob_id,
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
    assert!(ti.turns[0].tokens_digest > 0 && ti.turns[0].tokens_l0_processed > 0);
    // Nothing was written under the memory directory's old task layout.
    assert!(!root.join("tasks").exists());
}

#[tokio::test]
async fn t62_a_refused_task_id_logs_nothing_and_still_takes_the_transcript() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let tasks = tmp.path().join(".agent/tasks/active");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let source = Arc::new(HeldTranscript(Mutex::new(read_then_answer())));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(&tasks)
            .with_transcript_source(source.clone())
            .with_write_agent_id("a"),
    );
    pp.run("a", &message(Some("../escape")), &result())
        .await
        .expect("run Ok");
    assert!(
        source.0.lock().unwrap().is_empty(),
        "a refused turn's transcript is never left for the next turn"
    );
    assert!(
        std::fs::read_dir(&tasks).map_or(true, |mut d| d.next().is_none()),
        "no task directory"
    );
}

/// MODULE-010 B1: a turn that failed is logged too — what the host recorded, then the failure
/// note — and gets no index entry; the next turn is numbered after it.
#[tokio::test]
async fn t63_a_failed_turn_is_logged_with_its_note_and_not_indexed() {
    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path();
    let root = ws.join(".agent/memory");
    let tasks = ws.join(".agent/tasks/active");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("Read a.txt"),
    )));
    let source = Arc::new(HeldTranscript(Mutex::new(read_then_answer())));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(&tasks)
            .with_transcript_source(source.clone())
            .with_write_agent_id("a"),
    );
    pp.turn_failed("a", &message(Some("t1"))).await;
    assert!(
        source.0.lock().unwrap().is_empty(),
        "the failed turn's transcript was taken"
    );
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");

    let dir = tasks.join("t1");
    let log = std::fs::read_to_string(dir.join("llm-turns.jsonl")).unwrap();
    let lines: Vec<serde_json::Value> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let shape: Vec<(u64, &str)> = lines
        .iter()
        .map(|l| (l["turn"].as_u64().unwrap(), l["role"].as_str().unwrap()))
        .collect();
    assert_eq!(
        shape,
        [
            (1, "user"),
            (1, "assistant"),
            (1, "tool"),
            (1, "assistant"),
            (1, "system"),
            (2, "user"),
        ],
        "{log}"
    );
    assert_eq!(
        lines[4]["content"],
        cap_memory::turn_log::FAILED_TURN_NOTE,
        "{log}"
    );
    let ti = read_turn_index(&dir.join("turn-index.yaml"));
    assert_eq!(ti.turns.len(), 1, "the failed turn gets no index entry");
    assert_eq!(ti.turns[0].turn, 2);
    assert_eq!(
        ti.turns[0].log_offset,
        LogOffset {
            start_line: 6,
            end_line: 6
        }
    );
}

/// A seeded index entry of task `t1`, with a view of 500 bytes.
fn seeded_entry(turn: u32) -> TurnEntry {
    TurnEntry {
        turn,
        task_id: "t1".into(),
        log_offset: LogOffset {
            start_line: 0,
            end_line: 0,
        },
        digest: format!("digest of turn {turn}"),
        collapsed_view: "v".repeat(500),
        ..bad_turn_entry()
    }
}

/// An index of `t1` whose YAML is just over three quarters of the read cap.
fn index_past_three_quarters() -> (TurnIndex, String) {
    let mut index = TurnIndex {
        meta: TurnIndexMeta {
            last_epoch_turn: 0,
            last_epoch_at: String::new(),
        },
        turns: vec![seeded_entry(1)],
        epochs: Vec::new(),
    };
    let one = serde_yml::to_string(&index).unwrap().len() as u64;
    index.turns.push(seeded_entry(2));
    let per_entry = serde_yml::to_string(&index).unwrap().len() as u64 - one;
    let count = MAX_TASK_YAML_BYTES / 4 * 3 / per_entry + 20;
    index.turns = (1..=u32::try_from(count).unwrap())
        .map(seeded_entry)
        .collect();
    let yaml = serde_yml::to_string(&index).unwrap();
    let len = yaml.len() as u64;
    assert!(
        len > MAX_TASK_YAML_BYTES / 4 * 3 && len < MAX_TASK_YAML_BYTES,
        "{len}"
    );
    (index, yaml)
}

fn archive_components(ws: &std::path::Path) -> PostProcessor {
    let store = Arc::new(
        MemoryStore::open(&ws.join(".agent/memory"), DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap(),
    );
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("Read a.txt"),
    )));
    PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(ws.join(".agent/tasks/active"))
            .with_write_agent_id("a"),
    )
}

/// MODULE-010 B1: `turn-index.yaml` stays under its read cap by moving its oldest tenth to
/// `turn-index-archive.jsonl` beside it. The index and its archive hold every entry between
/// them, oldest first.
#[tokio::test]
async fn t64_an_index_past_three_quarters_of_its_cap_moves_its_oldest_tenth_to_its_archive() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".agent/tasks/active/t1");
    std::fs::create_dir_all(&dir).unwrap();
    let (index, yaml) = index_past_three_quarters();
    std::fs::write(dir.join("turn-index.yaml"), &yaml).unwrap();
    let seeded = index.turns.len();

    archive_components(tmp.path())
        .run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");

    let archived = cap_memory::task_storage::load_turn_index_archive(
        &dir.join(cap_memory::task_storage::TASK_TURN_INDEX_ARCHIVE_FILENAME),
    );
    assert_eq!(archived.len(), (seeded + 1) / 10, "the oldest tenth");
    let archived_turns: Vec<u32> = archived.iter().map(|t| t.turn).collect();
    let oldest: Vec<u32> = (1..=u32::try_from(archived.len()).unwrap()).collect();
    assert_eq!(archived_turns, oldest);
    assert_eq!(archived[0].digest, "digest of turn 1");
    assert_eq!(archived[0].collapsed_view, "v".repeat(500));
    let ti = read_turn_index(&dir.join("turn-index.yaml"));
    assert_eq!(ti.turns.len() + archived.len(), seeded + 1);
    assert_eq!(
        ti.turns[0].turn as usize,
        archived.len() + 1,
        "the index goes on where its archive stops"
    );
    assert_eq!(ti.turns.last().unwrap().turn as usize, seeded + 1);
    assert!(
        std::fs::metadata(dir.join("turn-index.yaml"))
            .unwrap()
            .len()
            <= MAX_TASK_YAML_BYTES / 4 * 3
    );
}

/// PRD §11.3.3 L3: Step 7 holds a task's epochs to the newest hundred at every turn end, not
/// only when it adds one: an index written with more is brought within the cap, the oldest
/// going first, and its turns stay.
#[tokio::test]
async fn t69_an_indexs_epochs_are_held_to_their_cap_at_every_turn_end() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".agent/tasks/active/t1");
    std::fs::create_dir_all(&dir).unwrap();
    let index = TurnIndex {
        meta: TurnIndexMeta {
            // No generator is wired, so no epoch is made: the hold runs all the same.
            last_epoch_turn: 150,
            last_epoch_at: String::new(),
        },
        turns: vec![seeded_entry(150)],
        epochs: (1..=150u32)
            .map(|n| cap_memory::Epoch {
                id: format!("epoch-{n:03}"),
                turns: (n, n),
                generated_at: "2026-12-01T10:00:00+00:00".into(),
                summary: format!("Stretch {n}."),
                key_turns: vec![],
                tokens: 1,
                recurring_patterns: vec![],
                preference_signals: vec![],
                correction_drift: vec![],
            })
            .collect(),
    };
    std::fs::write(
        dir.join("turn-index.yaml"),
        serde_yml::to_string(&index).unwrap(),
    )
    .unwrap();

    archive_components(tmp.path())
        .run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");

    let ti = read_turn_index(&dir.join("turn-index.yaml"));
    assert_eq!(ti.epochs.len(), cap_memory::epoch::MAX_EPOCHS_KEPT);
    assert_eq!(ti.epochs[0].id, "epoch-051", "the oldest went first");
    assert_eq!(ti.epochs.last().unwrap().id, "epoch-150");
    assert_eq!(ti.turns.len(), 2, "the turns stay, the turn's own added");
    assert_eq!(ti.meta.last_epoch_turn, 150);
}

/// An epoch generator that answers every request with one summary and notes the turns asked
/// about.
struct OneSummary(Mutex<Vec<(u32, u32)>>);

#[async_trait::async_trait]
impl cap_memory::EpochGenerator for OneSummary {
    async fn generate(
        &self,
        request: &cap_memory::EpochRequest,
    ) -> Result<cap_memory::EpochDraft, cap_memory::EpochGeneratorError> {
        self.0
            .lock()
            .unwrap()
            .push((request.first_turn(), request.last_turn()));
        Ok(cap_memory::EpochDraft {
            summary: "A stretch of the task.".into(),
            ..cap_memory::EpochDraft::default()
        })
    }
}

/// PRD §11.3.3 L3: Step 7 moves the epoch cursor only to the last turn of an epoch it makes, so
/// an index whose cursor lies past its newest turn, with an epoch there too, was written
/// elsewhere. At the turn end the cursor is set back, the stray epoch dropped, and the epoch now
/// due made.
#[tokio::test]
async fn t70_an_index_whose_epochs_run_past_its_turns_is_set_right_at_the_turn_end() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".agent/tasks/active/t1");
    std::fs::create_dir_all(&dir).unwrap();
    let epoch = |id: &str, turns: (u32, u32)| cap_memory::Epoch {
        id: id.into(),
        turns,
        generated_at: "2026-12-01T10:00:00+00:00".into(),
        summary: "An earlier stretch.".into(),
        key_turns: vec![],
        tokens: 1,
        recurring_patterns: vec![],
        preference_signals: vec![],
        correction_drift: vec![],
    };
    let index = TurnIndex {
        meta: TurnIndexMeta {
            last_epoch_turn: 10_000,
            last_epoch_at: String::new(),
        },
        turns: (1..=25).map(seeded_entry).collect(),
        epochs: vec![epoch("epoch-001", (1, 5)), epoch("epoch-002", (900, 920))],
    };
    std::fs::write(
        dir.join("turn-index.yaml"),
        serde_yml::to_string(&index).unwrap(),
    )
    .unwrap();
    let generator = Arc::new(OneSummary(Mutex::new(Vec::new())));
    let store = Arc::new(
        MemoryStore::open(
            &tmp.path().join(".agent/memory"),
            DEFAULT_MAX_ACTIVE_PER_AGENT,
        )
        .unwrap(),
    );
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("Read a.txt"),
    )));
    PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(tmp.path().join(".agent/tasks/active"))
            .with_write_agent_id("a")
            .with_epoch_generator(generator.clone()),
    )
    .run("a", &message(Some("t1")), &result())
    .await
    .expect("run Ok");

    assert_eq!(
        *generator.0.lock().unwrap(),
        vec![(6, 25)],
        "asked about the twenty turns after the epoch that ends within the turns"
    );
    let ti = read_turn_index(&dir.join("turn-index.yaml"));
    assert_eq!(ti.meta.last_epoch_turn, 25);
    let held: Vec<(&str, (u32, u32))> = ti
        .epochs
        .iter()
        .map(|epoch| (epoch.id.as_str(), epoch.turns))
        .collect();
    assert_eq!(
        held,
        vec![("epoch-001", (1, 5)), ("epoch-003", (6, 25))],
        "the epoch past the turns is gone"
    );
    assert_eq!(ti.epochs[1].summary, "A stretch of the task.");
    assert_eq!(ti.turns.len(), 26);
}

/// An epoch generator that never answers: a service that hangs.
struct NeverAnswers;

#[async_trait::async_trait]
impl cap_memory::EpochGenerator for NeverAnswers {
    async fn generate(
        &self,
        _request: &cap_memory::EpochRequest,
    ) -> Result<cap_memory::EpochDraft, cap_memory::EpochGeneratorError> {
        std::future::pending().await
    }
}

/// An epoch generator that answers with one summary after a while: a slow service.
struct AnswersAfter(Duration);

#[async_trait::async_trait]
impl cap_memory::EpochGenerator for AnswersAfter {
    async fn generate(
        &self,
        _request: &cap_memory::EpochRequest,
    ) -> Result<cap_memory::EpochDraft, cap_memory::EpochGeneratorError> {
        tokio::time::sleep(self.0).await;
        Ok(cap_memory::EpochDraft {
            summary: "A stretch of the task.".into(),
            ..cap_memory::EpochDraft::default()
        })
    }
}

/// A task of 19 indexed turns, whose next turn end makes its first epoch, and a post-processor
/// that asks `generator` for it; with the task's directory and the home that holds it.
fn a_task_due_its_first_epoch(
    generator: Arc<dyn cap_memory::EpochGenerator>,
) -> (tempfile::TempDir, std::path::PathBuf, PostProcessor) {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".agent/tasks/active/t1");
    std::fs::create_dir_all(&dir).unwrap();
    let index = TurnIndex {
        meta: TurnIndexMeta {
            last_epoch_turn: 0,
            last_epoch_at: String::new(),
        },
        turns: (1..=19).map(seeded_entry).collect(),
        epochs: Vec::new(),
    };
    std::fs::write(
        dir.join("turn-index.yaml"),
        serde_yml::to_string(&index).unwrap(),
    )
    .unwrap();
    let store = Arc::new(
        MemoryStore::open(
            &tmp.path().join(".agent/memory"),
            DEFAULT_MAX_ACTIVE_PER_AGENT,
        )
        .unwrap(),
    );
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("Read a.txt"),
    )));
    let processor = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(tmp.path().join(".agent/tasks/active"))
            .with_write_agent_id("a")
            .with_epoch_generator(generator),
    );
    (tmp, dir, processor)
}

/// PRD §11.3.3 L3: the epoch call has `EPOCH_CALL_TIME`. One still unanswered then gives a
/// mechanical epoch of the turns' digests, and the cursor moves past the turns, so they are not
/// asked about again.
#[tokio::test(start_paused = true)]
async fn t71_an_epoch_call_unanswered_in_its_time_gives_a_mechanical_epoch() {
    let (_tmp, dir, processor) = a_task_due_its_first_epoch(Arc::new(NeverAnswers));

    let began = tokio::time::Instant::now();
    // (Bounded here too, so that a call with no deadline fails the test, not hangs it.)
    tokio::time::timeout(
        2 * cap_memory::EPOCH_CALL_TIME,
        processor.run("a", &message(Some("t1")), &result()),
    )
    .await
    .expect("the turn end ends by the epoch call's deadline")
    .expect("run Ok");
    assert!(
        began.elapsed() >= cap_memory::EPOCH_CALL_TIME,
        "the call had all of its time: {:?}",
        began.elapsed()
    );

    let ti = read_turn_index(&dir.join("turn-index.yaml"));
    assert_eq!(ti.epochs.len(), 1);
    assert_eq!(ti.epochs[0].id, "epoch-001");
    assert_eq!(ti.epochs[0].turns, (1, 20));
    assert!(
        ti.epochs[0]
            .summary
            .starts_with("Turns 1–20, by their digests — 1: digest of turn 1; 2: digest of turn 2"),
        "{}",
        ti.epochs[0].summary
    );
    assert_eq!(
        ti.meta.last_epoch_turn, 20,
        "the cursor moves past the turns"
    );
}

/// The epoch call's time leaves room for a reasoning model on a hosted service, which can take
/// half a minute over twenty turns: an answer after 50 s is kept.
#[tokio::test(start_paused = true)]
async fn t72_an_epoch_answer_within_the_calls_time_is_kept() {
    let (_tmp, dir, processor) =
        a_task_due_its_first_epoch(Arc::new(AnswersAfter(Duration::from_secs(50))));

    let began = tokio::time::Instant::now();
    processor
        .run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");
    assert!(
        began.elapsed() >= Duration::from_secs(50),
        "the turn end waited for the answer: {:?}",
        began.elapsed()
    );

    let ti = read_turn_index(&dir.join("turn-index.yaml"));
    assert_eq!(ti.epochs.len(), 1);
    assert_eq!(ti.epochs[0].turns, (1, 20));
    assert_eq!(
        ti.epochs[0].summary, "A stretch of the task.",
        "the answer is kept, not a mechanical epoch"
    );
    assert_eq!(ti.meta.last_epoch_turn, 20);
}

/// When the archive cannot take the entries, the index keeps them while it still reads back
/// whole.
#[tokio::test]
async fn t65_an_index_whose_archive_fails_keeps_its_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join(".agent/tasks/active/t1");
    let archive = dir.join(cap_memory::task_storage::TASK_TURN_INDEX_ARCHIVE_FILENAME);
    std::fs::create_dir_all(&archive).unwrap();
    let (index, yaml) = index_past_three_quarters();
    std::fs::write(dir.join("turn-index.yaml"), &yaml).unwrap();

    archive_components(tmp.path())
        .run("a", &message(Some("t1")), &result())
        .await
        .expect("run Ok");

    assert!(archive.is_dir(), "nothing was archived");
    let ti = read_turn_index(&dir.join("turn-index.yaml"));
    assert_eq!(ti.turns.len(), index.turns.len() + 1);
    assert_eq!(ti.turns[0].turn, 1);
}

/// The files `name` was set aside as in `dir` (`<name>.unreadable-<stamp>[-n]`), sorted.
fn set_aside(dir: &std::path::Path, name: &str) -> Vec<std::path::PathBuf> {
    let prefix = format!("{name}.unreadable-");
    let mut found: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
        })
        .collect();
    found.sort();
    found
}

fn read_summary(p: &std::path::Path) -> Summary {
    serde_yml::from_str(&std::fs::read_to_string(p).expect("read summary.yaml")).expect("parse")
}

/// A summary.yaml that does not parse is set aside, never overwritten, and a fresh one is
/// written for the turn. Set aside again in the same second, it gets a file of its own.
#[tokio::test]
async fn t60e_unparseable_summary_is_set_aside() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks/t3");
    std::fs::create_dir_all(&task_dir).unwrap();
    std::fs::write(task_dir.join("summary.yaml"), "brief: [unclosed\n").unwrap();

    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );
    pp.run("a", &message(Some("t3")), &result())
        .await
        .expect("an unparseable summary does not fail the turn");

    let s = read_summary(&task_dir.join("summary.yaml"));
    assert_eq!(s.meta.turns_total, 1, "a fresh summary holds this turn");
    let aside = set_aside(&task_dir, "summary.yaml");
    assert_eq!(aside.len(), 1, "set aside, not overwritten: {aside:?}");
    assert_eq!(
        std::fs::read_to_string(&aside[0]).unwrap(),
        "brief: [unclosed\n",
        "the set-aside file is the summary as it was"
    );

    // The clock stands still: the same stamp again, and the first file is kept.
    std::fs::write(task_dir.join("summary.yaml"), "brief: [unclosed again\n").unwrap();
    pp.run("a", &message(Some("t3")), &result())
        .await
        .expect("run Ok");
    let aside = set_aside(&task_dir, "summary.yaml");
    assert_eq!(
        aside.len(),
        2,
        "each set-aside keeps its own file: {aside:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&aside[0]).unwrap(),
        "brief: [unclosed\n"
    );
    assert_eq!(
        std::fs::read_to_string(&aside[1]).unwrap(),
        "brief: [unclosed again\n"
    );
}

/// A task file that cannot be read just now (here: no permission to read it) is neither set
/// aside nor overwritten, and the other task file is not written either: the turn end goes
/// on without them — the turn's knowledge and the workspace's files are indexed (Step 8) —,
/// and a later one, able to read them again, adds its turn.
#[cfg(unix)]
#[tokio::test]
async fn t60g_a_task_file_that_cannot_be_read_now_is_left_as_it_is() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks/t5");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let workspace = tmp.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let components = ok_components(Arc::clone(&store), extr.clone())
        .with_tasks_root(root.join("tasks"))
        .with_workspace_root(workspace.clone())
        .with_write_agent_id("a");
    let index = components.sqlite_index();
    let pp = PostProcessor::with_components(components);
    pp.run("a", &message(Some("t5")), &result())
        .await
        .expect("turn 1");
    let index_path = task_dir.join("turn-index.yaml");
    let summary_path = task_dir.join("summary.yaml");
    let index_before = std::fs::read(&index_path).expect("turn 1's index");
    let summary_before = std::fs::read(&summary_path).expect("turn 1's summary");

    // Turn 2 brings a fact of its own, and finds a new file in the workspace.
    std::fs::write(workspace.join("notes.md"), "Notes on the lexer.").unwrap();
    extr.set_response_ok(Extraction {
        knowledge: vec![mem_entry("a", "k-2", "the lexer was split in two")],
        digest: Some("d2".into()),
        ..Default::default()
    });
    std::fs::set_permissions(&index_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::File::open(&index_path).is_ok();
    if !readable_anyway {
        pp.run("a", &message(Some("t5")), &result())
            .await
            .expect("the turn end goes on");
    }
    std::fs::set_permissions(&index_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    if readable_anyway {
        // Run with the power to read any file (as root): nothing to witness here.
        return;
    }
    assert!(set_aside(&task_dir, "turn-index.yaml").is_empty());
    assert!(set_aside(&task_dir, "summary.yaml").is_empty());
    assert_eq!(
        std::fs::read(&index_path).unwrap(),
        index_before,
        "left as it is"
    );
    assert_eq!(
        std::fs::read(&summary_path).unwrap(),
        summary_before,
        "the summary is not written either"
    );
    let rows = index.try_list_memory_rows("a").expect("the memory rows");
    assert!(
        rows.iter().any(|row| row.memory_id == "k-2"),
        "the rest of the turn end went on: turn 2's fact is indexed: {rows:?}"
    );
    let files = index.list_content_stamps("a").expect("the file rows");
    assert!(
        files.iter().any(|file| file.path == "notes.md"),
        "and the workspace's new file: {files:?}"
    );

    // Readable again: the next turn end adds its turn, the third.
    pp.run("a", &message(Some("t5")), &result())
        .await
        .expect("turn 3");
    let turns: Vec<u32> = read_turn_index(&index_path)
        .turns
        .iter()
        .map(|entry| entry.turn)
        .collect();
    assert_eq!(turns, [1, 3]);
    assert_eq!(read_summary(&summary_path).meta.turns_total, 2);
}

/// A summary.yaml that cannot be read just now while the turn-index.yaml can: the index is
/// not written either, as both task files are read before either is written.
#[cfg(unix)]
#[tokio::test]
async fn t60h_a_summary_that_cannot_be_read_now_keeps_the_index_as_it_is_too() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks/t6");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );
    pp.run("a", &message(Some("t6")), &result())
        .await
        .expect("turn 1");
    let index_path = task_dir.join("turn-index.yaml");
    let summary_path = task_dir.join("summary.yaml");
    let index_before = std::fs::read(&index_path).expect("turn 1's index");

    std::fs::set_permissions(&summary_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::File::open(&summary_path).is_ok();
    if !readable_anyway {
        pp.run("a", &message(Some("t6")), &result())
            .await
            .expect("the turn end goes on");
    }
    std::fs::set_permissions(&summary_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    if readable_anyway {
        // Run with the power to read any file (as root): nothing to witness here.
        return;
    }
    assert_eq!(
        std::fs::read(&index_path).unwrap(),
        index_before,
        "the index is not written either"
    );
    assert!(set_aside(&task_dir, "turn-index.yaml").is_empty());
    assert!(set_aside(&task_dir, "summary.yaml").is_empty());
}

/// A turn-index.yaml that cannot be used while the summary.yaml cannot be read just now:
/// that turn end moves nothing aside and writes nothing. The next one, able to read the
/// summary, moves the index aside and starts it afresh with its turn.
#[cfg(unix)]
#[tokio::test]
async fn t60i_an_unusable_index_waits_for_a_summary_that_cannot_be_read_now() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks/t7");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );
    pp.run("a", &message(Some("t7")), &result())
        .await
        .expect("turn 1");
    let index_path = task_dir.join("turn-index.yaml");
    let summary_path = task_dir.join("summary.yaml");
    let summary_before = std::fs::read(&summary_path).expect("turn 1's summary");
    std::fs::write(&index_path, "turns: [unclosed\n").unwrap();

    std::fs::set_permissions(&summary_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable_anyway = std::fs::File::open(&summary_path).is_ok();
    if !readable_anyway {
        pp.run("a", &message(Some("t7")), &result())
            .await
            .expect("the turn end goes on");
    }
    std::fs::set_permissions(&summary_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    if readable_anyway {
        // Run with the power to read any file (as root): nothing to witness here.
        return;
    }
    assert!(
        set_aside(&task_dir, "turn-index.yaml").is_empty(),
        "not moved aside while nothing is written"
    );
    assert_eq!(
        std::fs::read_to_string(&index_path).unwrap(),
        "turns: [unclosed\n"
    );
    assert_eq!(std::fs::read(&summary_path).unwrap(), summary_before);

    pp.run("a", &message(Some("t7")), &result())
        .await
        .expect("turn 3");
    let aside = set_aside(&task_dir, "turn-index.yaml");
    assert_eq!(aside.len(), 1, "{aside:?}");
    assert_eq!(
        std::fs::read_to_string(&aside[0]).unwrap(),
        "turns: [unclosed\n"
    );
    let turns: Vec<u32> = read_turn_index(&index_path)
        .turns
        .iter()
        .map(|entry| entry.turn)
        .collect();
    assert_eq!(turns, [3], "started afresh with its turn");
    assert_eq!(read_summary(&summary_path).meta.turns_total, 2);
}

/// A turn-index.yaml and a summary.yaml that a later build wrote, with keys this build
/// does not know (at the top, in `_meta`, in a turn entry), still read: the turn is added
/// to them, nothing is set aside, and the rewrite leaves the unknown keys out.
#[tokio::test]
async fn t60f_files_with_keys_this_build_does_not_know_still_read() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks/t4");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let pp = PostProcessor::with_components(
        ok_components(store, extr)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );
    pp.run("a", &message(Some("t4")), &result())
        .await
        .expect("turn 1");

    let ti_path = task_dir.join("turn-index.yaml");
    let s_path = task_dir.join("summary.yaml");
    let ti_text = std::fs::read_to_string(&ti_path).unwrap();
    assert!(
        ti_text.contains("_meta:\n") && ti_text.contains("- turn: 1\n"),
        "{ti_text}"
    );
    let ti_text = ti_text
        .replacen("_meta:\n", "_meta:\n  future_meta: x\n", 1)
        .replacen("- turn: 1\n", "- turn: 1\n  future_entry: y\n", 1)
        + "future_top: z\n";
    std::fs::write(&ti_path, ti_text).unwrap();
    let s_text = std::fs::read_to_string(&s_path).unwrap();
    assert!(s_text.contains("_meta:\n"), "{s_text}");
    let s_text = s_text.replacen("_meta:\n", "_meta:\n  future_meta: x\n", 1) + "future_top: z\n";
    std::fs::write(&s_path, s_text).unwrap();

    pp.run("a", &message(Some("t4")), &result())
        .await
        .expect("turn 2");

    assert!(set_aside(&task_dir, "turn-index.yaml").is_empty());
    assert!(set_aside(&task_dir, "summary.yaml").is_empty());
    let ti = read_turn_index(&ti_path);
    assert_eq!(
        ti.turns.iter().map(|t| t.turn).collect::<Vec<_>>(),
        vec![1, 2],
        "the earlier entry is kept"
    );
    assert_eq!(read_summary(&s_path).meta.turns_total, 2);
    for p in [&ti_path, &s_path] {
        let text = std::fs::read_to_string(p).unwrap();
        assert!(
            !text.contains("future_"),
            "the rewrite leaves unknown keys out: {text}"
        );
    }
}

// ── MODULE-011-T74: the turn's judgement, its decisions and its findings (PRD §11.2.1, §11.4 step 6) ──

fn judged(decisions: &[&str], findings: &[&str]) -> Extraction {
    Extraction {
        importance: Some(Importance::Critical),
        has_user_correction: true,
        key_decisions: decisions.iter().map(|s| s.to_string()).collect(),
        findings: findings.iter().map(|s| s.to_string()).collect(),
        ..extraction("a", Some("Switched the report to YAML"))
    }
}

#[tokio::test]
async fn t66_the_turns_judgement_decisions_and_findings_are_written() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let task_dir = root.join("tasks/t1");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(judged(
        &["Report in YAML from now on"],
        &["The CSV export has 12 rows"],
    )));
    let extr_dyn: Arc<dyn BatchExtractor + Send + Sync> = extr.clone();
    let pp = PostProcessor::with_components(
        ok_components(Arc::clone(&store), extr_dyn)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("turn 1");

    let ti = read_turn_index(&task_dir.join("turn-index.yaml"));
    assert_eq!(ti.turns[0].importance, Importance::Critical);
    assert!(ti.turns[0].has_user_correction);
    assert!(
        ti.turns[0].has_decision,
        "a turn with a decision in key_decisions settled one"
    );
    let s = read_summary(&task_dir.join("summary.yaml"));
    assert_eq!(
        s.key_decisions,
        vec![KeyDecision {
            turn: 1,
            content: "Report in YAML from now on".into()
        }]
    );
    assert_eq!(s.findings.len(), 1);
    assert_eq!(s.findings[0].content, "The CSV export has 12 rows");
    assert_eq!(s.findings[0].confidence, Confidence::Medium);
    assert_eq!(s.findings[0].turn, 1);
    assert_eq!(s.meta.last_decisions_update, 1);
    assert!(
        store
            .list("a")
            .iter()
            .all(|e| e.content != "The CSV export has 12 rows"),
        "a task_specific finding never becomes a knowledge entry"
    );

    // Turn 2 says the same again (its whitespace differs): nothing is added twice, and
    // the cursor stays where it was.
    extr.set_response_ok(judged(
        &["Report  in YAML\tfrom now on "],
        &[" The CSV export has 12 rows"],
    ));
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("turn 2");
    let s = read_summary(&task_dir.join("summary.yaml"));
    assert_eq!(s.key_decisions.len(), 1, "{:?}", s.key_decisions);
    assert_eq!(s.findings.len(), 1, "{:?}", s.findings);
    assert_eq!(s.meta.last_decisions_update, 1);
    assert_eq!(s.meta.turns_total, 2);

    // Turn 3 has no judgement (the fallback's shape): `normal`, no flags, nothing added.
    extr.set_response_ok(extraction("a", Some("d3")));
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("turn 3");
    let ti = read_turn_index(&task_dir.join("turn-index.yaml"));
    let third = ti.turns.last().unwrap();
    assert_eq!(third.importance, Importance::Normal);
    assert!(!third.has_user_correction && !third.has_decision);
}

// ── MODULE-011-T74: what a turn adds is traced to it (PRD §11.1.2) ──

#[tokio::test]
async fn t67_extracted_entries_are_traced_to_their_turn() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(extraction(
        "a",
        Some("d"),
    )));
    let extr_dyn: Arc<dyn BatchExtractor + Send + Sync> = extr.clone();
    let pp = PostProcessor::with_components(
        ok_components(Arc::clone(&store), extr_dyn)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );

    // In a task: the task is its origin, and the source names the task and the turn.
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("run in a task");
    let in_task = store.get("a", "k-1").expect("the extracted entry");
    assert_eq!(in_task.task_origin.as_deref(), Some("t1"));
    assert_eq!(
        in_task.sources,
        vec![MemorySource::TaskTurn {
            task_id: "t1".into(),
            turn: 1
        }]
    );

    // Outside a task: no origin; the source names the agent's partition and the turn.
    let mut second = extraction("a", Some("d"));
    second.knowledge[0].id = "k-2".into();
    second.knowledge[0].content = "the lexer keeps line numbers".into();
    extr.set_response_ok(second);
    pp.run("a", &message(None), &result())
        .await
        .expect("run outside a task");
    let outside = store.get("a", "k-2").expect("the second entry");
    assert_eq!(outside.task_origin, None);
    assert_eq!(
        outside.sources,
        vec![MemorySource::TaskTurn {
            task_id: "_agent-a".into(),
            turn: 1
        }]
    );

    // The provenance is on disk: a store opened afresh reads it back.
    drop(pp);
    drop(store);
    let reopened = MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap();
    assert_eq!(reopened.get("a", "k-1").unwrap().sources, in_task.sources);
}

// ── MODULE-011-T74: what remember() wrote during a turn is traced to that turn (PRD §11.1.2) ──

fn remembered(store: &MemoryStore, id: &str, content: &str) {
    let mut e = mem_entry("a", id, content);
    e.sources = vec![MemorySource::manual()];
    store.insert("a", e).expect("insert");
    store.note_remembered("a", id);
}

#[tokio::test]
async fn t68_remembered_entries_take_the_turn_they_were_written_in() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap());
    let extr = Arc::new(StubBatchExtractor::with_extraction(Extraction {
        digest: Some("d".into()),
        ..Default::default()
    }));
    let pp = PostProcessor::with_components(
        ok_components(Arc::clone(&store), extr)
            .with_tasks_root(root.join("tasks"))
            .with_write_agent_id("a"),
    );

    // Written during a turn in a task: traced to it at the turn's end.
    remembered(&store, "m-1", "the user's name for the build is nightly");
    // Noted, then forgotten before the turn ended: left as it is.
    remembered(&store, "m-2", "the staging host is slow on Mondays");
    store.forget("a", "m-2").expect("forget");
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("turn 1 of t1");
    let m1 = store.get("a", "m-1").unwrap();
    assert_eq!(m1.task_origin.as_deref(), Some("t1"));
    assert_eq!(
        m1.sources,
        vec![MemorySource::TaskTurn {
            task_id: "t1".into(),
            turn: 1
        }]
    );
    let m2 = store.get("a", "m-2").unwrap();
    assert_eq!(
        m2.sources,
        vec![MemorySource::manual()],
        "a forgotten entry is left alone"
    );
    assert_eq!(m2.task_origin, None);

    // Written during a turn outside a task: it keeps `_manual`, turn 0 (the PRD's rule
    // for a write outside a task).
    remembered(&store, "m-3", "the user writes dates day first");
    pp.run("a", &message(None), &result())
        .await
        .expect("a turn outside a task");
    let m3 = store.get("a", "m-3").unwrap();
    assert_eq!(m3.sources, vec![MemorySource::manual()]);
    assert_eq!(m3.task_origin, None);

    // Written during a turn that failed, in a task: traced to the failed turn, which is
    // logged as the task's turn 2.
    remembered(&store, "m-4", "the deploy key rotates monthly");
    pp.turn_failed("a", &message(Some("t1"))).await;
    let m4 = store.get("a", "m-4").unwrap();
    assert_eq!(
        m4.sources,
        vec![MemorySource::TaskTurn {
            task_id: "t1".into(),
            turn: 2
        }]
    );

    // A turn's end takes only what was written since the last one: m-1 is not traced
    // again to t1's turn 3, nor is m-3, written during the turn outside a task.
    pp.run("a", &message(Some("t1")), &result())
        .await
        .expect("turn 3 of t1");
    assert_eq!(
        store.get("a", "m-1").unwrap().sources[0],
        MemorySource::TaskTurn {
            task_id: "t1".into(),
            turn: 1
        }
    );
    let m3 = store.get("a", "m-3").unwrap();
    assert_eq!(m3.sources, vec![MemorySource::manual()]);
    assert_eq!(m3.task_origin, None);

    // On disk.
    drop(pp);
    drop(store);
    let reopened = MemoryStore::open(&root, DEFAULT_MAX_ACTIVE_PER_AGENT).unwrap();
    assert_eq!(
        reopened.get("a", "m-1").unwrap().task_origin.as_deref(),
        Some("t1")
    );
    assert_eq!(
        reopened.get("a", "m-4").unwrap().sources,
        vec![MemorySource::TaskTurn {
            task_id: "t1".into(),
            turn: 2
        }]
    );
}

#[tokio::test]
async fn topic_title_evolves_on_3_turn_cadence_and_respects_user_rename_lock() {
    use advance_shared_types::turn_log::{
        TranscriptMessage, TranscriptToolCall, TurnLogLine, TurnReplyLog, TurnUsageRecord,
        CANCELLED_TURN_NOTE,
    };
    use cap_memory::{
        Importance, RusqliteSqliteIndex, SqliteIndex, Summary, TitleSource, TurnSettlement,
        TurnSettlementSource, MAX_TOPIC_TITLE_CJK_CHARS,
    };
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FakeSettlements(Mutex<HashMap<String, TurnSettlement>>);
    impl TurnSettlementSource for FakeSettlements {
        fn take_turn_settlement(
            &self,
            _agent_id: &str,
            message_id: &str,
        ) -> Option<TurnSettlement> {
            self.0.lock().unwrap().remove(message_id)
        }
    }

    struct FakeTranscripts(Mutex<Vec<TranscriptMessage>>);
    impl advance_shared_types::turn_log::TurnTranscriptSource for FakeTranscripts {
        fn take_turn_transcript(&self, _agent_id: &str) -> Vec<TranscriptMessage> {
            std::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let tasks_root = tmp.path().join("tasks");
    let db_path = tmp.path().join("index.sqlite");
    let sqlite = Arc::new(RusqliteSqliteIndex::open(&db_path).unwrap());
    let store = Arc::new(MemoryStore::new());
    let stub = Arc::new(StubBatchExtractor::with_extraction(Extraction {
        digest: Some("Initial investigation into missing chat history on launch.".into()),
        topic_title: Some("客户端历史对话恢复与分页加载方案细节补充超长截断验证".into()),
        importance: Some(Importance::Normal),
        ..Default::default()
    }));
    let settlements = Arc::new(FakeSettlements(Mutex::new(HashMap::new())));
    let transcripts = Arc::new(FakeTranscripts(Mutex::new(Vec::new())));

    let pp = PostProcessor::with_components(
        ok_components(store, stub.clone())
            .with_tasks_root(&tasks_root)
            .with_sqlite_index(sqlite.clone())
            .with_write_agent_id("root")
            .with_settlement_source(settlements.clone())
            .with_transcript_source(transcripts.clone()),
    );

    let mk_msg = |id: &str, text: &str| {
        let mut m = message(Some("task-20261218-a1b2c3d4"));
        m.id = id.to_string();
        m.payload = text.as_bytes().to_vec();
        m
    };

    // Turn 1: initial title generated & capped <= 16 CJK chars, tool preview + reply_to + usage stored.
    settlements.0.lock().unwrap().insert(
        "cmsg-1".into(),
        TurnSettlement {
            usage: Some(TurnUsageRecord::new(120, 45, 0.0025)),
            failure_class: None,
            reply_to: Some(TurnReplyLog {
                turn_key: "task-20261218-a1b2c3d4:0".into(),
                message_id: Some("cmsg-0".into()),
                role: "assistant".into(),
                excerpt: "Earlier point".into(),
            }),
        },
    );
    *transcripts.0.lock().unwrap() = vec![
        TranscriptMessage {
            role: "assistant".into(),
            content: String::new(),
            tool_calls: vec![TranscriptToolCall {
                id: "call-1".into(),
                name: "fs.read".into(),
                arguments: r#"{"path":"docs/PRD.md"}"#.into(),
            }],
            tool_call_id: None,
            is_error: false,
        },
        TranscriptMessage {
            role: "tool".into(),
            content: "PRD text".into(),
            tool_calls: vec![],
            tool_call_id: Some("call-1".into()),
            is_error: false,
        },
        TranscriptMessage::new("assistant", "Checked PRD."),
    ];
    pp.run("agent:root", &mk_msg("cmsg-1", "检查历史记录"), &result())
        .await
        .unwrap();

    let summary_path = tasks_root
        .join("task-20261218-a1b2c3d4")
        .join("summary.yaml");
    let ti_path = tasks_root
        .join("task-20261218-a1b2c3d4")
        .join("turn-index.yaml");
    let read_summary = || -> Summary {
        serde_yml::from_str(&std::fs::read_to_string(&summary_path).unwrap()).unwrap()
    };

    let s1 = read_summary();
    assert_eq!(s1.meta.title_source, TitleSource::Auto);
    assert_eq!(s1.meta.last_title_update, 1);
    assert!(s1.meta.title.chars().count() <= MAX_TOPIC_TITLE_CJK_CHARS);
    let title_t1 = s1.meta.title.clone();

    let ti1 = read_turn_index(&ti_path);
    assert_eq!(ti1.turns[0].message_id.as_deref(), Some("cmsg-1"));
    assert_eq!(ti1.turns[0].tool_calls.len(), 1);
    assert_eq!(ti1.turns[0].tool_calls[0].brief_arg, "docs/PRD.md");
    assert!(ti1.turns[0].reply_to.is_some());
    assert_eq!(
        ti1.turns[0].usage,
        Some(TurnUsageRecord::new(120, 45, 0.0025))
    );
    let task_row1 = sqlite.get_task("root", "task-20261218-a1b2c3d4").unwrap();
    assert_eq!(task_row1.title, title_t1);
    assert_eq!(task_row1.title_source, "auto");

    // Turn 2 & Turn 3 (Normal): title stays fixed at Turn 1's condensed title.
    stub.set_response_ok(Extraction {
        digest: Some("Turn 2 follow-up detail.".into()),
        topic_title: Some("话题演进二轮候选".into()),
        importance: Some(Importance::Normal),
        ..Default::default()
    });
    pp.run("agent:root", &mk_msg("cmsg-2", "继续讨论"), &result())
        .await
        .unwrap();
    assert_eq!(read_summary().meta.title, title_t1);

    pp.run("agent:root", &mk_msg("cmsg-3", "再补充一点"), &result())
        .await
        .unwrap();
    assert_eq!(read_summary().meta.title, title_t1);

    // Turn 4 (delta = 4 - 1 = 3): auto title evolves!
    stub.set_response_ok(Extraction {
        digest: Some("Shifted focus to semantic topic filtering and quote reply.".into()),
        topic_title: Some("话题筛选与引用回复设计".into()),
        importance: Some(Importance::Normal),
        ..Default::default()
    });
    pp.run("agent:root", &mk_msg("cmsg-4", "加上引用回复"), &result())
        .await
        .unwrap();
    let s4 = read_summary();
    assert_eq!(s4.meta.title, "话题筛选与引用回复设计");
    assert_eq!(s4.meta.last_title_update, 4);

    // User manual rename locks `title_source: User` against Critical automatic overwrites.
    let mut locked = s4;
    locked.meta.title = "我的自定义话题名".into();
    locked.meta.title_source = TitleSource::User;
    std::fs::write(&summary_path, serde_yml::to_string(&locked).unwrap()).unwrap();

    stub.set_response_ok(Extraction {
        digest: Some("Critical architectural pivot.".into()),
        topic_title: Some("不应覆盖用户命名".into()),
        importance: Some(Importance::Critical),
        ..Default::default()
    });
    pp.run("agent:root", &mk_msg("cmsg-5", "关键变更"), &result())
        .await
        .unwrap();
    let s5 = read_summary();
    assert_eq!(s5.meta.title, "我的自定义话题名");
    assert_eq!(s5.meta.title_source, TitleSource::User);
    assert_eq!(s5.brief, "Critical architectural pivot.");
    let task_row5 = sqlite.get_task("root", "task-20261218-a1b2c3d4").unwrap();
    assert_eq!(task_row5.title, "我的自定义话题名");
    assert_eq!(task_row5.title_source, "user");

    // Cancelled turn logs CANCELLED_TURN_NOTE + failure_class to llm-turns.jsonl without indexing.
    settlements.0.lock().unwrap().insert(
        "cmsg-cancel".into(),
        TurnSettlement {
            usage: None,
            failure_class: Some("cancelled".into()),
            reply_to: None,
        },
    );
    pp.turn_cancelled("agent:root", &mk_msg("cmsg-cancel", "中断这轮"))
        .await;
    assert_eq!(
        read_turn_index(&ti_path).turns.len(),
        5,
        "cancelled turn gets no turn-index entry"
    );
    let log_raw = std::fs::read_to_string(
        tasks_root
            .join("task-20261218-a1b2c3d4")
            .join("llm-turns.jsonl"),
    )
    .unwrap();
    let last_line: TurnLogLine =
        serde_json::from_str(log_raw.lines().last().unwrap()).expect("parse last log line");
    assert_eq!(last_line.message.role, "system");
    assert_eq!(last_line.message.content, CANCELLED_TURN_NOTE);
    assert_eq!(last_line.failure_class.as_deref(), Some("cancelled"));
}

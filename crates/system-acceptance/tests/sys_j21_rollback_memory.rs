//! SYS-J-21 rollback-memory witnesses (SYS-AC-062, 063, 064).
//!
//! Real chain, no module mocked: the REAL `RollbackMemoryHandler` (registered with the
//! harness's rollback ports) does, in order (PRD §11.6):
//!   1. stops the agent's L6 run (the harness's `L6Runs`; none is going here),
//!   2. reads history through the REAL MODULE-003 read — `GitMemoryRestore` (the
//!      production composition-root adapter) over `DefaultWorkspaceRollback::
//!      memory_files_at`: the agent's memory folder as the latest commit at or before the
//!      time held it (a TIME-sorted revwalk),
//!   3. hands that `knowledge.jsonl` to the REAL `MemoryStore` (which writes the file
//!      itself, under its lock), then puts the views — `_knowledge_map.yaml` and
//!      `syntheses/*.md` — back as that commit held them,
//!   4. commits what it wrote as a turn of the agent, through the harness's commit queue
//!      (`git.commit`: rollback-memory is not one of the `git.rollback` sources, PRD §15.3),
//!   5. resets the REAL `L6CursorStore`: `_knowledge_cursor.yaml` is written at its initial
//!      state, never checked out from history.
//!
//! Drive surface: `call_host_fn` (the properties witnessed here are all below the handler
//! boundary). Git history is hand-seeded (direct git2 commits, the sys_j50 crib) so the
//! commit at or before the time is known; the restore side is the real product under test.
//!
//! Two-clock note (MODULE-011 §3.8): knowledge `created_at` stamps and git
//! commit times are different clocks at second granularity — the witness
//! sleeps across second boundaries so the rollback timestamp cleanly
//! separates v1 (at/before) from v2 (after) on BOTH clocks.

use std::path::Path;

use git2::{Repository, Signature};
use wasmtime::component::Val;

use advance_shared_types::memory::L6Cursor;
use cap_memory::{CAPABILITY, NAMESPACE};
use system_acceptance::{Cap, SystemUnderTest, AGENT_ID};

const J01_SKELETON: &[u8] =
    include_bytes!("../../runtime/tests/fixtures/guest-rust-j01-skeleton.core.wasm");

/// Direct git2 commit helper (the sys_j50 crib): write files, stage by
/// relative path, advance HEAD (creating the branch on the first call).
fn seed_commit(p: &Path, files: &[(&str, &str)], msg: &str) -> git2::Oid {
    let repo = Repository::open(p).unwrap();
    for (rel, content) in files {
        if let Some(parent) = Path::new(rel).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(p.join(parent)).unwrap();
            }
        }
        std::fs::write(p.join(rel), content).unwrap();
    }
    let mut idx = repo.index().unwrap();
    for (rel, _) in files {
        idx.add_path(Path::new(rel)).unwrap();
    }
    idx.write().unwrap();
    let tree_id = idx.write_tree().unwrap();
    let tree = repo.find_tree(tree_id).unwrap();
    let sig = Signature::now("t", "t@x").unwrap();
    let parents: Vec<git2::Commit> = match repo.head() {
        Ok(h) => vec![h.peel_to_commit().unwrap()],
        Err(_) => vec![],
    };
    let parent_refs: Vec<&git2::Commit> = parents.iter().collect();
    repo.commit(Some("HEAD"), &sig, &sig, msg, &tree, &parent_refs)
        .unwrap()
}

/// Decode `remember`'s `result<string, memory-error>` ok arm.
fn expect_ok(results: &[Val], what: &str) {
    match results {
        [Val::Result(Ok(_))] => {}
        other => panic!("{what} must return the ok arm; got {other:?}"),
    }
}

/// Drive `remember(content, [])` through the registered handler.
async fn remember(sut: &SystemUnderTest, content: &str) {
    let res = sut
        .call_host_fn_n(
            CAPABILITY,
            NAMESPACE,
            "remember",
            vec![Val::String(content.to_string()), Val::List(vec![])],
            1,
        )
        .await
        .expect("remember host fn dispatches");
    expect_ok(&res, "remember");
}

/// Drive `recall(query, limit)` and return the decoded entry contents.
async fn recall_contents(sut: &SystemUnderTest, query: &str) -> Vec<String> {
    let res = sut
        .call_host_fn_n(
            CAPABILITY,
            NAMESPACE,
            "recall",
            vec![Val::String(query.to_string()), Val::U32(0)],
            1,
        )
        .await
        .expect("recall host fn dispatches");
    let Some(Val::Result(Ok(Some(list)))) = res.first() else {
        panic!("recall must return ok(list); got {res:?}");
    };
    let Val::List(entries) = list.as_ref() else {
        panic!("recall ok arm must be a list; got {list:?}");
    };
    entries
        .iter()
        .filter_map(|e| match e {
            Val::Record(fields) => fields.iter().find_map(|(k, v)| match (k.as_str(), v) {
                ("content", Val::String(c)) => Some(c.clone()),
                _ => None,
            }),
            _ => None,
        })
        .collect()
}

/// The on-disk `knowledge.jsonl` the store persists in `<memory_dir>/knowledge.jsonl`.
fn knowledge_file(sut: &SystemUnderTest) -> std::path::PathBuf {
    let file = sut.memory_dir().join("knowledge.jsonl");
    assert!(
        file.is_file(),
        "agent knowledge.jsonl persisted at {}",
        file.display()
    );
    file
}

fn now_rfc3339_z() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// The agent's memory folder, relative to the workspace (`<memory_dir>/<slug>`).
fn memory_folder_rel(sut: &SystemUnderTest) -> String {
    knowledge_file(sut)
        .parent()
        .expect("the knowledge file is in the agent's folder")
        .strip_prefix(sut.workspace_root())
        .expect("the memory folder is under the workspace")
        .to_string_lossy()
        .to_string()
}

async fn rollback_memory(sut: &SystemUnderTest, ts: &str) {
    let res = sut
        .call_host_fn_n(
            CAPABILITY,
            NAMESPACE,
            "rollback-memory",
            vec![Val::String(ts.to_string())],
            1,
        )
        .await
        .expect("rollback-memory host fn dispatches");
    expect_ok(&res, "rollback-memory");
}

// SYS-AC-062 + 063 + 064 — one coherent scenario: build memory state v1 (knowledge + map +
// synthesis, committed), advance to state v2, then roll back to a time between them:
//   062: memory.rollback{entries_deactivated} emitted; knowledge.jsonl, _knowledge_map.yaml
//        and syntheses/* are all back at their v1 state (knowledge.jsonl written by the
//        store — byte-identical to the captured v1 file; the map and the synthesis as the
//        at-or-before commit held them; the synthesis that commit did not hold removed), and
//        what the rollback wrote is committed as a turn of the agent (git.commit).
//   063: _knowledge_cursor.yaml lands at its initial state after holding a later one —
//        written by the reset, NOT checked out (the cursor is never restored).
//   064: recall returns the v1 set only (the post-T1 entry is absent).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sys_ac_062_063_064_rollback_memory_full_chain() {
    let sut = SystemUnderTest::builder()
        .caps(&[Cap::Fs, Cap::Memory])
        .build(J01_SKELETON)
        .await;
    let ws = sut.workspace_root().to_path_buf();

    // ── state v1 ──────────────────────────────────────────────────────────
    remember(&sut, "alpha entry (v1)").await;
    let knowledge_path = knowledge_file(&sut);
    let folder = memory_folder_rel(&sut);
    let knowledge_rel = format!("{folder}/knowledge.jsonl");
    let map_rel = format!("{folder}/_knowledge_map.yaml");
    let s1_rel = format!("{folder}/syntheses/s1.md");
    let s2_rel = format!("{folder}/syntheses/s2.md");
    let knowledge_v1 = std::fs::read_to_string(&knowledge_path).expect("v1 knowledge");
    seed_commit(
        &ws,
        &[
            (map_rel.as_str(), "clusters: v1\n"),
            (s1_rel.as_str(), "# synthesis v1\n"),
            (knowledge_rel.as_str(), knowledge_v1.as_str()),
        ],
        "memory state v1",
    );

    // T1 sits strictly after every v1 stamp and strictly before every v2
    // stamp on BOTH clocks (second granularity).
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let t1 = now_rfc3339_z();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    // ── state v2 ──────────────────────────────────────────────────────────
    remember(&sut, "beta entry (v2)").await;
    seed_commit(
        &ws,
        &[
            (map_rel.as_str(), "clusters: v2\n"),
            (s1_rel.as_str(), "# synthesis v2\n"),
            (s2_rel.as_str(), "# synthesis only in v2\n"),
        ],
        "memory state v2",
    );
    // Both entries are live pre-rollback (control: the v2 write genuinely landed).
    let pre = recall_contents(&sut, "entry").await;
    assert_eq!(
        pre.len(),
        2,
        "both entries recallable pre-rollback: {pre:?}"
    );

    // 063 precondition: a cursor past its initial state, visible in the file.
    let cursor = sut
        .cursor_store()
        .expect("Cap::Memory wires the cursor store");
    cursor
        .flush(
            AGENT_ID,
            L6Cursor {
                last_l6_at: std::time::SystemTime::now(),
                last_l6_knowledge_offset: 99,
                ..L6Cursor::initial()
            },
        )
        .expect("the cursor is written");
    let cursor_file = cursor
        .cursor_file_path(AGENT_ID)
        .expect("with_root store exposes the file path");
    let watermark = std::fs::read_to_string(&cursor_file).expect("cursor file written");
    assert!(
        watermark.contains("last_l6_knowledge_offset: 99"),
        "a cursor past its initial state on disk pre-rollback; got {watermark:?}"
    );

    // ── rollback-memory(T1) through the registered handler ───────────────
    rollback_memory(&sut, &t1).await;

    // ── 064: recall returns the earlier set only ──────────────────────────
    let post = recall_contents(&sut, "entry").await;
    assert_eq!(
        post,
        vec!["alpha entry (v1)".to_string()],
        "post-T1 entries are absent from recall"
    );

    // ── 062: the knowledge and its views are back at the v1 state ────────
    let knowledge_after = std::fs::read_to_string(&knowledge_path).expect("knowledge after");
    assert_eq!(
        knowledge_after, knowledge_v1,
        "knowledge.jsonl is byte-identical to the captured v1 state"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join(&map_rel)).unwrap(),
        "clusters: v1\n",
        "_knowledge_map.yaml as the at-or-before commit held it"
    );
    assert_eq!(
        std::fs::read_to_string(ws.join(&s1_rel)).unwrap(),
        "# synthesis v1\n",
        "syntheses/*.md as the at-or-before commit held them"
    );
    assert!(
        !ws.join(&s2_rel).exists(),
        "a synthesis the at-or-before commit did not hold is removed"
    );
    let rb = sut.assert_event("memory.rollback", |e| {
        e.payload
            .get("entries_deactivated")
            .and_then(|v| v.as_u64())
            == Some(1)
    });
    assert_eq!(
        rb.agent_id, AGENT_ID,
        "memory.rollback attributed to the caller"
    );
    let committed = sut.assert_event("git.commit", |e| {
        e.payload.get("initiator").and_then(|v| v.as_str()) == Some(AGENT_ID)
    });
    let paths: Vec<String> = committed.payload["affected_paths"]
        .as_array()
        .expect("git.commit lists its paths")
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect();
    for name in [
        "knowledge.jsonl",
        "_knowledge_map.yaml",
        "syntheses/s1.md",
        "syntheses/s2.md",
    ] {
        assert!(
            paths.iter().any(|p| p.ends_with(name)),
            "the rollback's commit carries {name}: {paths:?}"
        );
    }

    // ── 063: the cursor file at its initial state, not a checkout ────────
    let cursor_after = std::fs::read_to_string(&cursor_file).expect("cursor file present");
    for line in [
        "last_l6_at: \"1970-01-01T00:00:00Z\"",
        "last_l6_knowledge_offset: 0",
        "last_l6_completed_tasks: 0",
        "pending_batch_id: null",
    ] {
        assert!(
            cursor_after.contains(line),
            "_knowledge_cursor.yaml written at its initial state ({line}); got {cursor_after:?}"
        );
    }
    assert_eq!(cursor.read(AGENT_ID), Some(L6Cursor::initial()));
}

// Direction control — a rollback to a time before any commit of the agent's memory takes
// nothing from a LATER commit: the folder held nothing then, so the map written and
// committed after the time is removed (not restored from the later commit), and the entry
// written after the time is dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_before_history_takes_nothing_from_a_later_commit() {
    let sut = SystemUnderTest::builder()
        .caps(&[Cap::Fs, Cap::Memory])
        .build(J01_SKELETON)
        .await;
    let ws = sut.workspace_root().to_path_buf();

    // T0 predates every write of the agent's memory.
    let t0 = now_rfc3339_z();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    remember(&sut, "gamma entry").await;
    let map_rel = format!("{}/_knowledge_map.yaml", memory_folder_rel(&sut));
    seed_commit(
        &ws,
        &[(map_rel.as_str(), "clusters: post-t0\n")],
        "post-t0 state",
    );

    rollback_memory(&sut, &t0).await;

    assert!(
        !ws.join(&map_rel).exists(),
        "the folder held no map at T0: the later commit's map is not restored"
    );
    let post = recall_contents(&sut, "gamma").await;
    assert!(post.is_empty(), "post-T0 entry dropped: {post:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rollback_across_pre_move_commit_restores_legacy_slug_bucket_into_workspace_folder() {
    let sut = SystemUnderTest::builder()
        .caps(&[Cap::Fs, Cap::Memory])
        .build(J01_SKELETON)
        .await;
    let ws = sut.workspace_root().to_path_buf();
    let legacy_slug = cap_memory::agent_dir_slug(AGENT_ID);
    let legacy_kj = format!(".agent/memory/{legacy_slug}/knowledge.jsonl");
    let legacy_map = format!(".agent/memory/{legacy_slug}/_knowledge_map.yaml");
    let v1_line = format!(
        "{{\"id\":\"pre-1\",\"agent_id\":\"{AGENT_ID}\",\"type\":\"fact\",\"content\":\"pre-move legacy fact\",\"tags\":[],\"created_at\":\"2026-10-01T00:00:00Z\",\"task_origin\":null,\"is_active\":true,\"superseded_by\":null,\"status\":\"active\",\"supersession_reason\":null,\"cluster_id\":null,\"sources\":[]}}\n"
    );

    // Pre-move commit has BOTH a 0-byte spawn placeholder at `.agent/memory/knowledge.jsonl`
    // AND the real bucket under `.agent/memory/<slug>/`.
    seed_commit(
        &ws,
        &[
            (".agent/memory/knowledge.jsonl", ""),
            (legacy_kj.as_str(), v1_line.as_str()),
            (legacy_map.as_str(), "topics: []\n"),
        ],
        "pre-move memory commit",
    );
    std::fs::remove_dir_all(ws.join(".agent/memory").join(&legacy_slug)).unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let t_pre = now_rfc3339_z();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;

    remember(&sut, "post-move newer fact").await;
    seed_commit(
        &ws,
        &[(
            ".agent/memory/knowledge.jsonl",
            &std::fs::read_to_string(ws.join(".agent/memory/knowledge.jsonl")).unwrap(),
        )],
        "post-move memory commit",
    );

    rollback_memory(&sut, &t_pre).await;

    let recalled = recall_contents(&sut, "pre-move").await;
    assert_eq!(recalled, vec!["pre-move legacy fact".to_string()]);
    assert!(
        ws.join(".agent/memory/_knowledge_map.yaml").is_file(),
        "legacy map restored into workspace .agent/memory"
    );
}

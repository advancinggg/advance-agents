//! The rows recall's ⑮ reads (MODULE-010): the post-processor mirrors the agent's knowledge
//! entries into its memory rows and the files of its workspace into its content index at
//! every turn end, and the vector catch-up gives both their vectors — after the task briefs
//! and the turn digests, the entries before the files.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use cap_memory::{
    Components, Embedder, EmbedderError, FailureCooldown, InMemorySimilarityIndex,
    InMemorySqliteIndex, IndexUnavailable, MemoryEntry, MemoryIndexRow, MemorySource, MemoryStatus,
    MemoryStore, MemoryType, MutableClock, Reconciler, SqliteIndex, StubBatchExtractor,
    TaskIndexRow, TurnIndexRow, CONTENT_READS_PER_SCAN, DEFAULT_THRESHOLD,
};

/// Embeds with `embed-a`, recording every text it is asked about.
#[derive(Default)]
struct Recording {
    requested: Mutex<Vec<String>>,
}

impl Recording {
    fn requested(&self) -> Vec<String> {
        std::mem::take(&mut *self.requested.lock().unwrap())
    }
}

#[async_trait]
impl Embedder for Recording {
    async fn embed(&self, text: &str) -> Result<Vec<f32>, EmbedderError> {
        Ok(self.embed_recorded(text).await?.0)
    }
    async fn embed_recorded(
        &self,
        text: &str,
    ) -> Result<(Vec<f32>, Option<String>), EmbedderError> {
        self.requested.lock().unwrap().push(text.to_string());
        Ok((vec![text.len() as f32, 1.0], Some("embed-a".into())))
    }
    fn current_model(&self) -> Option<String> {
        Some("embed-a".into())
    }
}

struct Rig {
    c: Components,
    store: Arc<MemoryStore>,
    index: Arc<InMemorySqliteIndex>,
    embedder: Arc<Recording>,
    clock: Arc<MutableClock>,
}

fn rig(workspace: Option<&Path>) -> Rig {
    let store = Arc::new(MemoryStore::new());
    let index = Arc::new(InMemorySqliteIndex::default());
    let embedder = Arc::new(Recording::default());
    let clock = Arc::new(MutableClock::new(
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
    ));
    let mut c = Components::with_l6_defaults(
        Arc::new(StubBatchExtractor::with_extraction(Default::default())),
        Reconciler::from_concrete(Arc::new(InMemorySimilarityIndex::new()), DEFAULT_THRESHOLD),
        store.clone(),
        Arc::new(FailureCooldown::new(600)),
        clock.clone(),
    )
    .with_embedder(embedder.clone())
    .with_sqlite_index(index.clone());
    if let Some(workspace) = workspace {
        c = c.with_workspace_root(workspace);
    }
    Rig {
        c,
        store,
        index,
        embedder,
        clock,
    }
}

fn entry(id: &str, content: &str, created_at: &str) -> MemoryEntry {
    MemoryEntry {
        id: id.into(),
        agent_id: "a".into(),
        entry_type: MemoryType::Fact,
        content: content.into(),
        tags: vec![],
        created_at: created_at.into(),
        task_origin: Some("t1".into()),
        is_active: true,
        superseded_by: None,
        status: MemoryStatus::Active,
        supersession_reason: None,
        cluster_id: None,
        sources: vec![MemorySource::TaskTurn {
            task_id: "t1".into(),
            turn: 1,
        }],
    }
}

fn write(root: &Path, rel: &str, bytes: &[u8]) {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn sorted(mut rows: Vec<MemoryIndexRow>) -> Vec<MemoryIndexRow> {
    rows.sort_by(|a, b| a.memory_id.cmp(&b.memory_id));
    rows
}

/// Every entry has its row, with its status, text and creation time; the catch-up embeds
/// those recall can find — no superseded or forgotten one —, the newest first, and a vector
/// stays while the entry's text does: a turn end that changes nothing writes no row and asks
/// for no vector. A row whose text is not its entry's any more is written again without its
/// vector, and a row whose entry is gone goes.
#[tokio::test]
async fn entries_get_their_vectors_from_the_catch_up_and_keep_them_while_their_text_stays() {
    let rig = rig(None);
    for (id, content, at) in [
        ("e-old", "the old fact", "2026-11-01T00:00:00Z"),
        ("e-new", "the new fact", "2026-11-02T00:00:00Z"),
        ("e-doubted", "a doubted fact", "2026-11-03T00:00:00Z"),
        ("e-dropped", "a dropped fact", "2026-11-04T00:00:00Z"),
    ] {
        rig.store
            .insert("a", entry(id, content, at))
            .expect("insert");
    }
    rig.store
        .mark_contested("a", "e-doubted")
        .expect("contested");
    rig.store.forget("a", "e-dropped").expect("forget");

    rig.c.sync_memory_index("a");
    let rows = sorted(rig.index.list_memory_for_agent("a"));
    let seen: Vec<(&str, &str, &str, &str)> = rows
        .iter()
        .map(|row| {
            (
                row.memory_id.as_str(),
                row.epistemic_status.as_str(),
                row.content.as_str(),
                row.created_at.as_str(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (
                "e-doubted",
                "contested",
                "a doubted fact",
                "2026-11-03T00:00:00Z"
            ),
            (
                "e-dropped",
                "forgotten",
                "a dropped fact",
                "2026-11-04T00:00:00Z"
            ),
            ("e-new", "active", "the new fact", "2026-11-02T00:00:00Z"),
            ("e-old", "active", "the old fact", "2026-11-01T00:00:00Z"),
        ]
    );
    assert!(rows.iter().all(|row| row.embedding.is_none()));

    assert_eq!(rig.c.heal_vectors("a").await.expect("catch-up"), 3);
    assert_eq!(
        rig.embedder.requested(),
        ["a doubted fact", "the new fact", "the old fact"]
    );
    for id in ["e-doubted", "e-new", "e-old"] {
        let row = rig.index.get_memory("a", id).unwrap();
        assert_eq!(row.embedding_model.as_deref(), Some("embed-a"), "{id}");
    }
    assert_eq!(
        rig.index.get_memory("a", "e-dropped").unwrap().embedding,
        None
    );

    // Nothing changed: no row is written, no vector asked for.
    let before = sorted(rig.index.list_memory_for_agent("a"));
    rig.clock.advance(Duration::from_secs(60));
    rig.c.sync_memory_index("a");
    assert_eq!(sorted(rig.index.list_memory_for_agent("a")), before);
    assert_eq!(rig.c.heal_vectors("a").await.expect("catch-up"), 0);
    assert!(rig.embedder.requested().is_empty());

    // A row whose text is not its entry's is written again, without the vector it had.
    let mut stale = rig.index.get_memory("a", "e-old").unwrap();
    stale.content = "what it said before".into();
    stale.access_count = 4;
    rig.index.upsert_memory(stale);
    // And a row whose entry is gone goes.
    rig.index.upsert_memory(MemoryIndexRow {
        agent_id: "a".into(),
        memory_id: "e-ghost".into(),
        epistemic_status: "active".into(),
        content: "a fact nobody holds".into(),
        ..Default::default()
    });
    rig.c.sync_memory_index("a");
    let old = rig.index.get_memory("a", "e-old").unwrap();
    assert_eq!(old.content, "the old fact");
    assert_eq!(old.embedding, None);
    assert_eq!(old.access_count, 4, "the accesses stay with the entry");
    assert_eq!(rig.index.get_memory("a", "e-ghost"), None);
    assert_eq!(rig.c.heal_vectors("a").await.expect("catch-up"), 1);
    assert_eq!(rig.embedder.requested(), ["the old fact"]);
}

/// The files of the workspace have their rows — no dot entry, nothing of another agent's
/// workspace, a file that is no text with an empty preview and no vector —; the catch-up
/// embeds a file's path and preview; a file that did not change is not read again and keeps
/// its vector, one that changed is read again and loses it, and the row of one removed goes.
#[tokio::test]
async fn the_files_of_the_workspace_are_indexed_and_follow_their_changes() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    write(root, "notes/plan.md", b"Plant tomatoes in May.");
    write(root, "image.bin", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR");
    write(root, ".agent/memory/knowledge.jsonl", b"{}");
    write(root, ".git/HEAD", b"ref: refs/heads/main");
    write(root, "helper/.agent/config.yaml", b"name: helper");
    write(root, "helper/theirs.md", b"The helper's own notes.");
    let rig = rig(Some(root));

    rig.c.sync_content_index("a").expect("the scan");
    let mut stamps: Vec<String> = rig
        .index
        .list_content_stamps("a")
        .unwrap()
        .into_iter()
        .map(|stamp| stamp.path)
        .collect();
    stamps.sort();
    assert_eq!(stamps, ["image.bin", "notes/plan.md"]);
    let plan = rig
        .index
        .get_content("a", "notes/plan.md")
        .unwrap()
        .unwrap();
    assert_eq!(plan.preview, "Plant tomatoes in May.");
    assert_eq!(plan.size, 22);
    let image = rig.index.get_content("a", "image.bin").unwrap().unwrap();
    assert_eq!(image.preview, "");

    assert_eq!(rig.c.heal_vectors("a").await.expect("catch-up"), 1);
    assert_eq!(
        rig.embedder.requested(),
        ["notes/plan.md\n\nPlant tomatoes in May."]
    );
    let embedded = rig
        .index
        .get_content("a", "notes/plan.md")
        .unwrap()
        .unwrap();
    assert_eq!(embedded.embedding_model.as_deref(), Some("embed-a"));

    // Unchanged: not read again, its vector kept.
    rig.c.sync_content_index("a").expect("the scan");
    assert_eq!(
        rig.index
            .get_content("a", "notes/plan.md")
            .unwrap()
            .unwrap(),
        embedded
    );
    assert_eq!(rig.c.heal_vectors("a").await.expect("catch-up"), 0);

    // Changed: the new preview, and a vector only once the catch-up gives it one.
    write(
        root,
        "notes/plan.md",
        b"Plant peppers in June, after the tomatoes.",
    );
    rig.c.sync_content_index("a").expect("the scan");
    let changed = rig
        .index
        .get_content("a", "notes/plan.md")
        .unwrap()
        .unwrap();
    assert_eq!(
        changed.preview,
        "Plant peppers in June, after the tomatoes."
    );
    assert_eq!(changed.embedding, None);
    assert_eq!(rig.c.heal_vectors("a").await.expect("catch-up"), 1);
    assert_eq!(
        rig.embedder.requested(),
        ["notes/plan.md\n\nPlant peppers in June, after the tomatoes."]
    );

    // Removed: its row goes.
    std::fs::remove_file(root.join("notes/plan.md")).unwrap();
    rig.c.sync_content_index("a").expect("the scan");
    assert_eq!(rig.index.get_content("a", "notes/plan.md").unwrap(), None);
    assert_eq!(rig.index.list_content_stamps("a").unwrap().len(), 1);
}

/// In one pass the knowledge entries come before the files: an entry is what the agent
/// itself took from its turns.
#[tokio::test]
async fn a_pass_embeds_the_knowledge_entries_before_the_files() {
    let workspace = tempfile::tempdir().unwrap();
    write(workspace.path(), "a.md", b"A file.");
    let rig = rig(Some(workspace.path()));
    rig.store
        .insert("a", entry("e-1", "a fact", "2026-11-01T00:00:00Z"))
        .expect("insert");
    rig.c.sync_memory_index("a");
    rig.c.sync_content_index("a").expect("the scan");
    assert_eq!(rig.c.heal_vectors("a").await.expect("catch-up"), 2);
    assert_eq!(rig.embedder.requested(), ["a fact", "a.md\n\nA file."]);
}

/// Without a workspace root there is nothing to scan, and nothing is written.
#[tokio::test]
async fn without_a_workspace_no_file_is_indexed() {
    let rig = rig(None);
    rig.c.sync_content_index("a").expect("nothing to do");
    assert!(rig.index.list_content_stamps("a").unwrap().is_empty());
}

/// An index whose memory rows cannot be listed; it counts the memory rows written to it.
#[derive(Default)]
struct Unlistable {
    inner: InMemorySqliteIndex,
    written: Mutex<usize>,
}

impl SqliteIndex for Unlistable {
    fn upsert_turn(&self, row: TurnIndexRow) {
        self.inner.upsert_turn(row)
    }
    fn upsert_task(&self, row: TaskIndexRow) {
        self.inner.upsert_task(row)
    }
    fn upsert_memory(&self, row: MemoryIndexRow) {
        *self.written.lock().unwrap() += 1;
        self.inner.upsert_memory(row)
    }
    fn get_turn(&self, agent_id: &str, task_id: &str, turn: u32) -> Option<TurnIndexRow> {
        self.inner.get_turn(agent_id, task_id, turn)
    }
    fn get_task(&self, agent_id: &str, task_id: &str) -> Option<TaskIndexRow> {
        self.inner.get_task(agent_id, task_id)
    }
    fn get_memory(&self, agent_id: &str, memory_id: &str) -> Option<MemoryIndexRow> {
        self.inner.get_memory(agent_id, memory_id)
    }
    fn list_turns_for_agent(&self, agent_id: &str) -> Vec<TurnIndexRow> {
        self.inner.list_turns_for_agent(agent_id)
    }
    fn list_tasks_for_agent(&self, agent_id: &str) -> Vec<TaskIndexRow> {
        self.inner.list_tasks_for_agent(agent_id)
    }
    fn list_memory_for_agent(&self, _agent_id: &str) -> Vec<MemoryIndexRow> {
        Vec::new()
    }
    fn try_list_memory_rows(
        &self,
        _agent_id: &str,
    ) -> Result<Vec<MemoryIndexRow>, IndexUnavailable> {
        Err(IndexUnavailable("database is locked".into()))
    }
    fn forget_agent(&self, agent_id: &str) -> Result<(), IndexUnavailable> {
        self.inner.forget_agent(agent_id)
    }
    fn delete_memory(&self, agent_id: &str, memory_id: &str) -> Result<(), IndexUnavailable> {
        self.inner.delete_memory(agent_id, memory_id)
    }
}

/// When the memory rows cannot be listed, the sync writes none: it cannot tell a row it
/// would write from one the index holds with a vector, and the next turn end syncs them.
#[tokio::test]
async fn a_sync_that_cannot_list_the_rows_writes_none() {
    let store = Arc::new(MemoryStore::new());
    store
        .insert("a", entry("e-1", "a fact", "2026-11-01T00:00:00Z"))
        .expect("insert");
    let index = Arc::new(Unlistable::default());
    let c = Components::with_l6_defaults(
        Arc::new(StubBatchExtractor::with_extraction(Default::default())),
        Reconciler::from_concrete(Arc::new(InMemorySimilarityIndex::new()), DEFAULT_THRESHOLD),
        store,
        Arc::new(FailureCooldown::new(600)),
        Arc::new(MutableClock::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        )),
    )
    .with_sqlite_index(index.clone());
    c.sync_memory_index("a");
    assert_eq!(*index.written.lock().unwrap(), 0);
}

/// A file that cannot be read now gets no row from that scan, and the next scan reads it: a
/// row with an empty preview would keep it from recall for as long as it stays unchanged.
#[cfg(unix)]
#[tokio::test]
async fn a_file_that_cannot_be_read_now_is_read_at_the_next_scan() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    write(root, "notes/plan.md", b"Plant tomatoes in May.");
    let path = root.join("notes/plan.md");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&path).is_ok() {
        // A user every file is readable to (root): nothing here cannot be read.
        return;
    }
    let rig = rig(Some(root));
    rig.c.sync_content_index("a").expect("the scan");
    assert_eq!(rig.index.get_content("a", "notes/plan.md").unwrap(), None);

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    rig.c.sync_content_index("a").expect("the scan");
    let plan = rig
        .index
        .get_content("a", "notes/plan.md")
        .unwrap()
        .expect("read at the next scan");
    assert_eq!(plan.preview, "Plant tomatoes in May.");
}

/// Files that cannot be read do not take the reads of those that can: a scan reads them after
/// the others, so a workspace with more of them than a scan reads still has its readable files
/// read, from the next scan on.
#[cfg(unix)]
#[tokio::test]
async fn files_that_cannot_be_read_do_not_take_the_reads_of_those_that_can() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    write(root, "notes/plan.md", b"Plant tomatoes in May.");
    // Older than every file that cannot be read, so it comes after all of them by time.
    std::fs::File::options()
        .write(true)
        .open(root.join("notes/plan.md"))
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .unwrap();
    for i in 0..CONTENT_READS_PER_SCAN {
        let rel = format!("out/f{i:03}.bin");
        write(root, &rel, b"theirs");
        std::fs::set_permissions(root.join(&rel), std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    if std::fs::File::open(root.join("out/f000.bin")).is_ok() {
        // A user every file is readable to (root): nothing here cannot be read.
        return;
    }
    let rig = rig(Some(root));
    // The first scan's reads all go to the newer files, and fail.
    rig.c.sync_content_index("a").expect("the scan");
    assert_eq!(rig.index.get_content("a", "notes/plan.md").unwrap(), None);
    // The next reads the file whose read did not fail first.
    rig.c.sync_content_index("a").expect("the scan");
    let plan = rig
        .index
        .get_content("a", "notes/plan.md")
        .unwrap()
        .expect("read at the second scan");
    assert_eq!(plan.preview, "Plant tomatoes in May.");
}

/// Of the files whose read failed, a scan tries the one whose read failed longest ago first: a
/// file that became readable is read in its turn, however many newer files keep failing.
#[cfg(unix)]
#[tokio::test]
async fn a_file_that_became_readable_is_read_in_its_turn_however_many_newer_files_fail() {
    use std::os::unix::fs::PermissionsExt;

    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    write(root, "notes/plan.md", b"Plant tomatoes in May.");
    let plan = root.join("notes/plan.md");
    // Older than every file that fails after it, so it comes after all of them by time.
    std::fs::File::options()
        .write(true)
        .open(&plan)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .unwrap();
    std::fs::set_permissions(&plan, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::File::open(&plan).is_ok() {
        // A user every file is readable to (root): nothing here cannot be read.
        return;
    }
    let rig = rig(Some(root));
    // Its read fails first; then it becomes readable.
    rig.c.sync_content_index("a").expect("the scan");
    std::fs::set_permissions(&plan, std::fs::Permissions::from_mode(0o644)).unwrap();
    // More newer files than a scan reads fail after it.
    for i in 0..CONTENT_READS_PER_SCAN + 44 {
        let rel = format!("out/f{i:03}.bin");
        write(root, &rel, b"theirs");
        std::fs::set_permissions(root.join(&rel), std::fs::Permissions::from_mode(0o000)).unwrap();
    }
    // The next scan's reads go to files never tried, and fail.
    rig.c.sync_content_index("a").expect("the scan");
    assert_eq!(rig.index.get_content("a", "notes/plan.md").unwrap(), None);
    // The one after it reads the last files never tried, then the plan, whose read failed
    // before those of the newer files.
    rig.c.sync_content_index("a").expect("the scan");
    let read = rig
        .index
        .get_content("a", "notes/plan.md")
        .unwrap()
        .expect("read in its turn");
    assert_eq!(read.preview, "Plant tomatoes in May.");
}

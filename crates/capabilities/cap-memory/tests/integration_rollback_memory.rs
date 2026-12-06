//! rollback-memory (PRD §11.6) as cap-memory does it: the strict read of a `knowledge.jsonl`
//! from history, the store's rollback to it, the handler's order — the agent's L6 held from
//! first to last, nothing changed when history cannot be read or a view cannot go back, the
//! knowledge, the cursor reset, the views (the map removed when one fails), `memory.rollback`,
//! the commit last — and the memory rows written again at the next sync, their access counts
//! zeroed, a restart in between too. History is a fake [`MemoryGitRestore`].

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use advance_runtime::host_registry::{HostCallContext, HostFunctionHandler};
use advance_shared_types::event::Event;
use advance_shared_types::memory::L6Cursor;
use advance_shared_types::traits::EventBusEmit;
use async_trait::async_trait;
use cap_memory::l6::L6CursorStore;
use cap_memory::persistence::parse_knowledge_jsonl;
use cap_memory::post_processor::{L6Hold, L6RunControl};
use cap_memory::wit_impl::RollbackMemoryHandler;
use cap_memory::{
    Components, FailureCooldown, InMemorySimilarityIndex, InMemorySqliteIndex, IndexUnavailable,
    MemoryEntry, MemoryGitRestore, MemoryIndexRow, MemorySnapshot, MemoryStatus, MemoryStore,
    MemoryType, MutableClock, Reconciler, RollbackPorts, SqliteIndex, StubBatchExtractor,
    TaskIndexRow, TurnIndexRow, CAPABILITY, DEFAULT_THRESHOLD, NAMESPACE,
};
use wasmtime::component::Val;

const AGENT: &str = "agent:r";
const BEFORE: &str = "2026-11-01T10:00:00Z";
const AT: &str = "2026-11-01T12:00:00Z";
const AFTER: &str = "2026-11-01T14:00:00Z";

fn ctx() -> HostCallContext {
    HostCallContext {
        agent_id: AGENT.to_string(),
        trace_id: "trace-rollback".to_string(),
        turn_id: None,
        transcript_scope: None,
        capability: CAPABILITY.to_string(),
        function: format!("{NAMESPACE}::rollback-memory"),
        run_id: None,
        iteration: None,
    }
}

fn fact(id: &str, content: &str, created_at: &str) -> MemoryEntry {
    MemoryEntry {
        id: id.into(),
        agent_id: AGENT.into(),
        entry_type: MemoryType::Fact,
        content: content.into(),
        tags: vec![],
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

fn superseded(mut entry: MemoryEntry, by: &str) -> MemoryEntry {
    entry.is_active = false;
    entry.status = MemoryStatus::Superseded;
    entry.superseded_by = Some(by.into());
    entry
}

fn jsonl(entries: &[MemoryEntry]) -> Vec<u8> {
    let mut text = String::new();
    for entry in entries {
        text.push_str(&serde_json::to_string(entry).unwrap());
        text.push('\n');
    }
    text.into_bytes()
}

fn ids(entries: &[MemoryEntry]) -> Vec<&str> {
    entries.iter().map(|e| e.id.as_str()).collect()
}

#[derive(Default)]
struct RecordingBus {
    events: Mutex<Vec<Event>>,
}

impl EventBusEmit for RecordingBus {
    fn emit(&self, event: Event) {
        self.events.lock().unwrap().push(event);
    }
}

impl RecordingBus {
    fn of_type(&self, event_type: &str) -> Vec<Event> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.event_type == event_type)
            .cloned()
            .collect()
    }
}

/// History: one snapshot (or a failure), and a log of the calls, shared with the L6 fake.
struct FakeHistory {
    snapshot: Result<MemorySnapshot, String>,
    calls: Arc<Mutex<Vec<String>>>,
    committed: Mutex<Vec<PathBuf>>,
}

#[async_trait]
impl MemoryGitRestore for FakeHistory {
    async fn snapshot_at(&self, folder: &Path, ts: &str) -> Result<MemorySnapshot, String> {
        let name = folder.file_name().unwrap().to_string_lossy().to_string();
        self.calls
            .lock()
            .unwrap()
            .push(format!("snapshot {name} {ts}"));
        self.snapshot.clone()
    }

    async fn commit_restored(
        &self,
        agent_id: &str,
        ts: &str,
        paths: &[PathBuf],
    ) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("commit {agent_id} {ts}"));
        self.committed.lock().unwrap().extend(paths.iter().cloned());
        Ok(())
    }
}

struct FakeL6 {
    calls: Arc<Mutex<Vec<String>>>,
}

/// Logs `release <agent>` when the hold is let go.
struct Released {
    calls: Arc<Mutex<Vec<String>>>,
    agent_id: String,
}

impl Drop for Released {
    fn drop(&mut self) {
        self.calls
            .lock()
            .unwrap()
            .push(format!("release {}", self.agent_id));
    }
}

#[async_trait]
impl L6RunControl for FakeL6 {
    async fn hold(&self, agent_id: &str) -> L6Hold {
        self.calls.lock().unwrap().push(format!("hold {agent_id}"));
        L6Hold::new(Released {
            calls: Arc::clone(&self.calls),
            agent_id: agent_id.to_string(),
        })
    }
}

struct Setup {
    _td: tempfile::TempDir,
    store: Arc<MemoryStore>,
    folder: PathBuf,
    cursors: Arc<L6CursorStore>,
    bus: Arc<RecordingBus>,
    calls: Arc<Mutex<Vec<String>>>,
    history: Arc<FakeHistory>,
    handler: RollbackMemoryHandler,
}

/// A store kept on disk holding `current`, the views `views` in the agent's folder, a
/// cursor that is not the initial one, and a handler over history holding `snapshot`.
fn setup(
    current: &[MemoryEntry],
    views: &[(&str, &str)],
    snapshot: Result<MemorySnapshot, String>,
    with_history: bool,
) -> Setup {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, 1_000).unwrap());
    for entry in current {
        store.insert(AGENT, entry.clone()).unwrap();
    }
    let folder = store.agent_dir(AGENT).unwrap();
    for (rel, text) in views {
        let path = folder.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let cursors = Arc::new(L6CursorStore::with_root(root.clone()));
    cursors
        .flush(
            AGENT,
            L6Cursor {
                last_l6_at: SystemTime::now(),
                last_l6_knowledge_offset: 7,
                ..L6Cursor::initial()
            },
        )
        .unwrap();
    let bus = Arc::new(RecordingBus::default());
    let calls = Arc::new(Mutex::new(Vec::new()));
    let history = Arc::new(FakeHistory {
        snapshot,
        calls: Arc::clone(&calls),
        committed: Mutex::new(Vec::new()),
    });
    let ports = RollbackPorts {
        git: with_history.then(|| Arc::clone(&history) as Arc<dyn MemoryGitRestore>),
        l6: Some(Arc::new(FakeL6 {
            calls: Arc::clone(&calls),
        })),
    };
    let handler = RollbackMemoryHandler::with_ports(
        Arc::clone(&store),
        Arc::clone(&bus) as Arc<dyn EventBusEmit + Send + Sync>,
        Arc::clone(&cursors),
        ports,
    );
    Setup {
        _td: td,
        store,
        folder,
        cursors,
        bus,
        calls,
        history,
        handler,
    }
}

async fn rollback(setup: &Setup, ts: &str) -> Val {
    let mut out = setup
        .handler
        .call(ctx(), vec![Val::String(ts.into())], 1)
        .await
        .expect("the handler answers");
    out.remove(0)
}

fn is_ok(v: &Val) -> bool {
    matches!(v, Val::Result(Ok(None)))
}

fn read(folder: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(folder.join(rel)).ok()
}

#[test]
fn a_knowledge_file_from_history_is_read_strictly() {
    let a = fact("a", "alpha", BEFORE);
    let b = fact("b", "beta", BEFORE);
    let mut text = String::from("\n");
    text.push_str(&serde_json::to_string(&a).unwrap());
    text.push_str("\r\n\n");
    text.push_str(&serde_json::to_string(&b).unwrap());
    let read = parse_knowledge_jsonl(text.as_bytes()).unwrap();
    assert_eq!(ids(&read), vec!["a", "b"]);
    assert!(parse_knowledge_jsonl(b"").unwrap().is_empty());

    let line = String::from_utf8(jsonl(&[a.clone()])).unwrap();
    for bad in [
        format!("{line}{{not json\n"),
        format!("{line}{line}"),
        String::from_utf8(jsonl(&[MemoryEntry {
            is_active: false,
            ..b.clone()
        }]))
        .unwrap(),
    ] {
        assert!(parse_knowledge_jsonl(bad.as_bytes()).is_err(), "{bad:?}");
    }
    assert!(parse_knowledge_jsonl(&[0xff, 0xfe, b'\n']).is_err());
}

#[test]
fn the_store_takes_the_snapshot_and_what_was_written_before_the_time() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join(".agent/memory");
    let store = MemoryStore::open(&root, 1_000).unwrap();
    let mut a_now = fact("a", "alpha, edited later", BEFORE);
    a_now.cluster_id = Some("k1".into());
    let mut b = fact("b", "beta, not committed yet", BEFORE);
    b.cluster_id = Some("k2".into());
    let c = fact("c", "gamma, after the time", AFTER);
    let mut d = fact("d", "a preference L6 wrote", "1970-01-01T00:00:00Z");
    d.tags = vec!["l6_batch:b-9".into()];
    let e = superseded(fact("e", "epsilon, replaced after the time", BEFORE), "c");
    let f = fact("f", "a time that does not read", "yesterday");
    for entry in [&a_now, &b, &c, &d, &e, &f] {
        store.insert(AGENT, entry.clone()).unwrap();
    }
    store.reset_memory_rows("agent:other");
    assert!(store.take_memory_rows_reset("agent:other"));

    let a_then = fact("a", "alpha", BEFORE);
    let rolled = store
        .rollback_to_snapshot(AGENT, vec![a_then.clone()], AT)
        .unwrap();

    let after = store.list(AGENT);
    assert_eq!(
        ids(&after),
        vec!["a", "b", "e", "f"],
        "the snapshot first, then the rest"
    );
    assert_eq!(
        after[0], a_then,
        "an entry the snapshot holds comes back as it held it"
    );
    assert_eq!(
        after[1].cluster_id, None,
        "out of the clusters made after the commit"
    );
    assert!(
        after[2].is_active && after[2].superseded_by.is_none(),
        "{:?}",
        after[2]
    );
    assert_eq!(after[2].status, MemoryStatus::Active);
    assert_eq!(rolled.deactivated, 2, "c and d are no longer active");
    assert!(rolled.rewritten);
    assert!(
        store.take_memory_rows_reset(AGENT),
        "the rows are written again"
    );
    assert!(
        !store.take_memory_rows_reset(AGENT),
        "the mark is taken once"
    );

    // On disk as in the store.
    drop(store);
    let reopened = MemoryStore::open(&root, 1_000).unwrap();
    assert_eq!(reopened.list(AGENT), after);

    // Again: nothing more changes.
    let again = reopened
        .rollback_to_snapshot(AGENT, vec![a_then], AT)
        .unwrap();
    assert_eq!(again.deactivated, 0);
    assert!(!again.rewritten);
    assert_eq!(reopened.list(AGENT), after);
}

#[test]
fn a_snapshot_holding_another_agents_entry_changes_nothing() {
    let store = MemoryStore::new();
    store.insert(AGENT, fact("a", "alpha", BEFORE)).unwrap();
    let mut stray = fact("x", "not ours", BEFORE);
    stray.agent_id = "agent:other".into();
    assert!(store.rollback_to_snapshot(AGENT, vec![stray], AT).is_err());
    assert_eq!(ids(&store.list(AGENT)), vec!["a"]);
    assert!(!store.take_memory_rows_reset(AGENT));
}

#[tokio::test]
async fn the_knowledge_and_its_views_go_back_together() {
    let a_then = fact("a", "alpha", BEFORE);
    let snapshot = MemorySnapshot {
        commit: Some("c1".into()),
        files: vec![
            ("knowledge.jsonl".into(), jsonl(&[a_then.clone()])),
            ("_knowledge_map.yaml".into(), b"map v1\n".to_vec()),
            ("syntheses/old.md".into(), b"old\n".to_vec()),
        ],
    };
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[
            ("_knowledge_map.yaml", "map v2\n"),
            ("syntheses/new.md", "new\n"),
        ],
        Ok(snapshot),
        true,
    );

    assert!(is_ok(&rollback(&s, AT).await));

    assert_eq!(
        *s.calls.lock().unwrap(),
        vec![
            format!("hold {AGENT}"),
            format!(
                "snapshot {} {AT}",
                s.folder.file_name().unwrap().to_string_lossy()
            ),
            format!("commit {AGENT} {AT}"),
            format!("release {AGENT}"),
        ],
        "L6 is held before history is read and let go after the commit, which comes last"
    );
    assert_eq!(s.store.list(AGENT), vec![a_then]);
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml").as_deref(),
        Some("map v1\n")
    );
    assert_eq!(
        read(&s.folder, "syntheses/old.md").as_deref(),
        Some("old\n")
    );
    assert_eq!(read(&s.folder, "syntheses/new.md"), None);
    let mut committed: Vec<String> = s
        .history
        .committed
        .lock()
        .unwrap()
        .iter()
        .map(|p| {
            p.strip_prefix(&s.folder)
                .unwrap()
                .to_string_lossy()
                .to_string()
        })
        .collect();
    committed.sort();
    assert_eq!(
        committed,
        vec![
            "_knowledge_map.yaml",
            "knowledge.jsonl",
            "syntheses/new.md",
            "syntheses/old.md"
        ]
    );
    assert_eq!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
    let events = s.bus.of_type("memory.rollback");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].payload["entries_deactivated"], 1);
}

#[tokio::test]
async fn history_that_cannot_be_read_changes_nothing() {
    let bad_knowledge = MemorySnapshot {
        commit: Some("c1".into()),
        files: vec![
            ("knowledge.jsonl".into(), b"{not an entry\n".to_vec()),
            ("_knowledge_map.yaml".into(), b"map v1\n".to_vec()),
        ],
    };
    for snapshot in [Ok(bad_knowledge), Err("git-restore:libgit2".to_string())] {
        let s = setup(
            &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
            &[("_knowledge_map.yaml", "map v2\n")],
            snapshot,
            true,
        );
        let out = rollback(&s, AT).await;
        assert!(matches!(out, Val::Result(Err(Some(_)))), "{out:?}");
        assert_eq!(ids(&s.store.list(AGENT)), vec!["a", "c"]);
        assert_eq!(
            read(&s.folder, "_knowledge_map.yaml").as_deref(),
            Some("map v2\n")
        );
        assert_ne!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
        assert!(s.bus.of_type("memory.rollback").is_empty());
        assert!(s.history.committed.lock().unwrap().is_empty());
        assert!(!s.store.take_memory_rows_reset(AGENT));
    }
}

#[tokio::test]
async fn no_commit_at_the_time_means_the_folder_held_nothing() {
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[("_knowledge_map.yaml", "map\n"), ("syntheses/s.md", "s\n")],
        Ok(MemorySnapshot::default()),
        true,
    );
    assert!(is_ok(&rollback(&s, AT).await));
    // The entries written before the time stay (none was committed then).
    assert_eq!(ids(&s.store.list(AGENT)), vec!["a"]);
    assert_eq!(read(&s.folder, "_knowledge_map.yaml"), None);
    assert_eq!(read(&s.folder, "syntheses/s.md"), None);
    assert_eq!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
}

/// Without history the entries created after the time are dropped, and one they superseded
/// is active again; the views go first, the cursor is reset, and the rows are written again
/// at the next sync, the access times gone (PRD §11.6 step 4), as with history.
#[tokio::test]
async fn without_history_the_entries_after_the_time_are_dropped() {
    let s = setup(
        &[
            fact("a", "alpha", BEFORE),
            fact("c", "gamma", AFTER),
            superseded(fact("b", "beta, replaced after the time", BEFORE), "c"),
        ],
        &[("_knowledge_map.yaml", "map\n"), ("syntheses/s.md", "s\n")],
        Ok(MemorySnapshot::default()),
        false,
    );
    s.store.record_access(AGENT, "a", SystemTime::now());
    assert!(is_ok(&rollback(&s, AT).await));
    assert_eq!(ids(&s.store.list(AGENT)), vec!["a", "b"]);
    let b = s.store.get(AGENT, "b").expect("kept");
    assert!(b.is_active && b.superseded_by.is_none(), "{b:?}");
    assert_eq!(b.status, MemoryStatus::Active);
    assert_eq!(s.store.last_access(AGENT, "a"), None, "the access times go");
    assert!(
        s.store.take_memory_rows_reset(AGENT),
        "the rows are written again"
    );
    // The views were compiled from entries now gone: they go too.
    assert_eq!(read(&s.folder, "_knowledge_map.yaml"), None);
    assert_eq!(read(&s.folder, "syntheses/s.md"), None);
    assert_eq!(
        *s.calls.lock().unwrap(),
        vec![format!("hold {AGENT}"), format!("release {AGENT}")]
    );
    assert_eq!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
    assert_eq!(
        s.bus.of_type("memory.rollback")[0].payload["entries_deactivated"],
        1
    );

    // Nothing dropped: the views still match the knowledge, and stay; the rows are written
    // again all the same.
    let s = setup(
        &[fact("a", "alpha", BEFORE)],
        &[("_knowledge_map.yaml", "map\n")],
        Ok(MemorySnapshot::default()),
        false,
    );
    assert!(is_ok(&rollback(&s, AT).await));
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml").as_deref(),
        Some("map\n")
    );
    assert!(s.store.take_memory_rows_reset(AGENT));
}

/// Without history, a link or a file where the folder or `syntheses/` goes refuses the
/// rollback before anything changes, as with history: no entry is dropped, the map stays, and
/// the cursor is not reset.
#[tokio::test]
async fn without_history_views_that_cannot_go_change_nothing() {
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[
            ("_knowledge_map.yaml", "map\n"),
            ("syntheses", "not a folder\n"),
        ],
        Ok(MemorySnapshot::default()),
        false,
    );
    let out = rollback(&s, AT).await;
    assert!(matches!(out, Val::Result(Err(Some(_)))), "{out:?}");
    assert_eq!(
        ids(&s.store.list(AGENT)),
        vec!["a", "c"],
        "no entry is dropped"
    );
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml").as_deref(),
        Some("map\n")
    );
    assert_ne!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
    assert!(s.bus.of_type("memory.rollback").is_empty());
    assert!(!s.store.take_memory_rows_reset(AGENT));
}

/// Without history, syntheses that cannot be read stay, but the map goes all the same (no map
/// names them): the entries after the time are dropped and the cursor is reset.
#[cfg(unix)]
#[tokio::test]
async fn without_history_the_map_goes_when_the_syntheses_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[("_knowledge_map.yaml", "map\n"), ("syntheses/s.md", "s\n")],
        Ok(MemorySnapshot::default()),
        false,
    );
    let syntheses = s.folder.join("syntheses");
    std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&syntheses).is_ok() {
        // Permissions do not hold for this user (root): nothing to see here.
        std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let out = rollback(&s, AT).await;
    std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(is_ok(&out), "{out:?}");
    assert_eq!(ids(&s.store.list(AGENT)), vec!["a"]);
    assert_eq!(read(&s.folder, "_knowledge_map.yaml"), None, "the map goes");
    assert_eq!(
        read(&s.folder, "syntheses/s.md").as_deref(),
        Some("s\n"),
        "named by no map"
    );
    assert_eq!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
}

/// Without history, a map that cannot be removed drops no entry, though the knowledge could be
/// written: the agent is not shown a map over facts it no longer holds. Syntheses that cannot
/// be read stop the views' removal first; a folder where the map goes is no map that can be
/// removed. Only the cursor changes.
#[cfg(unix)]
#[tokio::test]
async fn without_history_a_map_that_cannot_go_drops_no_entry() {
    use std::os::unix::fs::PermissionsExt;
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[
            ("_knowledge_map.yaml/inner", "x\n"),
            ("syntheses/s.md", "s\n"),
        ],
        Ok(MemorySnapshot::default()),
        false,
    );
    let knowledge = read(&s.folder, "knowledge.jsonl");
    assert!(knowledge.is_some(), "the store keeps its knowledge on disk");
    let syntheses = s.folder.join("syntheses");
    std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&syntheses).is_ok() {
        // Permissions do not hold for this user (root): nothing to see here.
        std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let out = rollback(&s, AT).await;
    std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(out, Val::Result(Err(Some(_)))), "{out:?}");
    assert_eq!(
        ids(&s.store.list(AGENT)),
        vec!["a", "c"],
        "no entry is dropped"
    );
    assert_eq!(
        read(&s.folder, "knowledge.jsonl"),
        knowledge,
        "the knowledge on disk is as it was"
    );
    assert_eq!(read(&s.folder, "syntheses/s.md").as_deref(), Some("s\n"));
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml/inner").as_deref(),
        Some("x\n")
    );
    assert_eq!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
    assert!(s.bus.of_type("memory.rollback").is_empty());
    assert!(!s.store.take_memory_rows_reset(AGENT));
}

/// The cursor is reset before the map goes: a map that cannot be removed leaves the knowledge
/// as it was, but L6 is due at the next turn end all the same.
#[tokio::test]
async fn a_map_that_cannot_go_leaves_the_knowledge_and_resets_the_cursor() {
    let snapshot = MemorySnapshot {
        commit: Some("c1".into()),
        files: vec![(
            "knowledge.jsonl".into(),
            jsonl(&[fact("a", "alpha", BEFORE)]),
        )],
    };
    // A folder where the map goes: the commit held no map to put back, and a folder is no map
    // that can be removed.
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[("_knowledge_map.yaml/inner", "x\n")],
        Ok(snapshot),
        true,
    );
    let out = rollback(&s, AT).await;
    assert!(matches!(out, Val::Result(Err(Some(_)))), "{out:?}");
    assert_eq!(
        ids(&s.store.list(AGENT)),
        vec!["a", "c"],
        "the knowledge stays"
    );
    assert_eq!(
        s.cursors.read(AGENT),
        Some(L6Cursor::initial()),
        "L6 is due"
    );
    assert!(s.bus.of_type("memory.rollback").is_empty());
    assert!(s.history.committed.lock().unwrap().is_empty());
    assert!(!s.store.take_memory_rows_reset(AGENT));
}

/// A knowledge write the disk refuses leaves the knowledge as it was, without its map (the map
/// went first) and with its cursor reset: L6 compiles the map again at the next turn end.
/// Nothing is committed, no event is emitted, and the mark is undone.
#[tokio::test]
async fn a_knowledge_write_that_fails_leaves_no_map_over_the_knowledge() {
    let snapshot = MemorySnapshot {
        commit: Some("c1".into()),
        files: vec![
            (
                "knowledge.jsonl".into(),
                jsonl(&[fact("a", "alpha", BEFORE)]),
            ),
            ("_knowledge_map.yaml".into(), b"map v1\n".to_vec()),
        ],
    };
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[("_knowledge_map.yaml", "map v2\n")],
        Ok(snapshot),
        true,
    );
    // A folder where the knowledge file goes: its write fails.
    let file = s.folder.join("knowledge.jsonl");
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();

    let out = rollback(&s, AT).await;
    assert!(matches!(out, Val::Result(Err(Some(_)))), "{out:?}");
    assert_eq!(
        ids(&s.store.list(AGENT)),
        vec!["a", "c"],
        "the knowledge is as it was"
    );
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml"),
        None,
        "no map over it"
    );
    assert_eq!(
        s.cursors.read(AGENT),
        Some(L6Cursor::initial()),
        "L6 is due"
    );
    assert!(s.bus.of_type("memory.rollback").is_empty());
    assert!(s.history.committed.lock().unwrap().is_empty());
    assert!(!s.store.take_memory_rows_reset(AGENT), "the mark is undone");
}

/// A snapshot entry larger than an entry may be is refused before anything changes.
#[tokio::test]
async fn an_entry_too_large_changes_nothing() {
    let mut huge = fact("a", "alpha", BEFORE);
    huge.content = "x".repeat(cap_memory::MAX_ENTRY_BYTES + 1);
    let snapshot = MemorySnapshot {
        commit: Some("c1".into()),
        files: vec![
            ("knowledge.jsonl".into(), jsonl(&[huge])),
            ("_knowledge_map.yaml".into(), b"map v1\n".to_vec()),
        ],
    };
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[("_knowledge_map.yaml", "map v2\n")],
        Ok(snapshot),
        true,
    );
    let out = rollback(&s, AT).await;
    assert!(matches!(out, Val::Result(Err(Some(_)))), "{out:?}");
    assert_eq!(ids(&s.store.list(AGENT)), vec!["a", "c"]);
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml").as_deref(),
        Some("map v2\n")
    );
    assert_ne!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
}

/// A map already as the commit held it is left alone: neither removed nor committed.
#[tokio::test]
async fn a_map_already_as_it_was_is_left_alone() {
    let snapshot = MemorySnapshot {
        commit: Some("c1".into()),
        files: vec![
            (
                "knowledge.jsonl".into(),
                jsonl(&[fact("a", "alpha", BEFORE)]),
            ),
            ("_knowledge_map.yaml".into(), b"map v1\n".to_vec()),
        ],
    };
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[("_knowledge_map.yaml", "map v1\n")],
        Ok(snapshot),
        true,
    );
    assert!(is_ok(&rollback(&s, AT).await));
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml").as_deref(),
        Some("map v1\n")
    );
    let committed: Vec<String> = s
        .history
        .committed
        .lock()
        .unwrap()
        .iter()
        .map(|p| {
            p.strip_prefix(&s.folder)
                .unwrap()
                .to_string_lossy()
                .to_string()
        })
        .collect();
    assert_eq!(committed, vec!["knowledge.jsonl"]);
}

#[test]
fn the_rows_are_written_again_with_their_access_counts_zeroed() {
    let store = Arc::new(MemoryStore::new());
    store.insert(AGENT, fact("a", "alpha", BEFORE)).unwrap();
    store.insert(AGENT, fact("c", "gamma", AFTER)).unwrap();
    let index = Arc::new(InMemorySqliteIndex::default());
    let components = Components::with_l6_defaults(
        Arc::new(StubBatchExtractor::with_extraction(Default::default())),
        Reconciler::from_concrete(Arc::new(InMemorySimilarityIndex::new()), DEFAULT_THRESHOLD),
        Arc::clone(&store),
        Arc::new(FailureCooldown::new(600)),
        Arc::new(MutableClock::new(SystemTime::UNIX_EPOCH)),
    )
    .with_sqlite_index(Arc::clone(&index) as Arc<dyn SqliteIndex + Send + Sync>);
    components.sync_memory_index(AGENT);
    index
        .touch_memory(AGENT, &["a".to_string()], "2026-11-01T13:00:00Z")
        .unwrap();
    let mut row = index.get_memory(AGENT, "a").unwrap();
    row.embedding = Some(vec![1.0, 0.0]);
    row.embedding_model = Some("embed-a".into());
    index.upsert_memory(row);
    assert_eq!(index.get_memory(AGENT, "a").unwrap().access_count, 1);

    store
        .rollback_to_snapshot(AGENT, vec![fact("a", "alpha", BEFORE)], AT)
        .unwrap();
    components.sync_memory_index(AGENT);

    let a = index
        .get_memory(AGENT, "a")
        .expect("the row of a kept entry stays");
    assert_eq!(a.access_count, 0);
    assert_eq!(a.last_accessed, None);
    assert_eq!(
        a.embedding.as_deref(),
        Some(&[1.0, 0.0][..]),
        "the vector of a text that did not change is kept"
    );
    assert!(
        index.get_memory(AGENT, "c").is_none(),
        "the row of a dropped entry goes"
    );

    // The next sync keeps what it finds.
    index
        .touch_memory(AGENT, &["a".to_string()], "2026-11-01T15:00:00Z")
        .unwrap();
    components.sync_memory_index(AGENT);
    assert_eq!(index.get_memory(AGENT, "a").unwrap().access_count, 1);
}

#[tokio::test]
async fn views_that_cannot_go_back_change_nothing() {
    let snapshot = MemorySnapshot {
        commit: Some("c1".into()),
        files: vec![
            (
                "knowledge.jsonl".into(),
                jsonl(&[fact("a", "alpha", BEFORE)]),
            ),
            ("syntheses/old.md".into(), b"old\n".to_vec()),
        ],
    };
    // A file where the syntheses folder goes.
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[
            ("_knowledge_map.yaml", "map v2\n"),
            ("syntheses", "not a folder\n"),
        ],
        Ok(snapshot),
        true,
    );
    let out = rollback(&s, AT).await;
    assert!(matches!(out, Val::Result(Err(Some(_)))), "{out:?}");
    assert_eq!(
        ids(&s.store.list(AGENT)),
        vec!["a", "c"],
        "the knowledge stays"
    );
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml").as_deref(),
        Some("map v2\n")
    );
    assert_ne!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
    assert!(s.bus.of_type("memory.rollback").is_empty());
    assert!(s.history.committed.lock().unwrap().is_empty());
    assert!(!s.store.take_memory_rows_reset(AGENT));
}

/// A view the disk refuses once the knowledge is back takes the map with it: the agent is not
/// shown a newer map over older facts. What was written is committed.
#[cfg(unix)]
#[tokio::test]
async fn a_view_the_disk_refuses_takes_the_map_with_it() {
    use std::os::unix::fs::PermissionsExt;
    let a_then = fact("a", "alpha", BEFORE);
    let snapshot = MemorySnapshot {
        commit: Some("c1".into()),
        files: vec![
            ("knowledge.jsonl".into(), jsonl(&[a_then.clone()])),
            ("_knowledge_map.yaml".into(), b"map v1\n".to_vec()),
            ("syntheses/old.md".into(), b"old\n".to_vec()),
        ],
    };
    let s = setup(
        &[fact("a", "alpha", BEFORE), fact("c", "gamma", AFTER)],
        &[
            ("_knowledge_map.yaml", "map v2\n"),
            ("syntheses/new.md", "new\n"),
        ],
        Ok(snapshot),
        true,
    );
    let syntheses = s.folder.join("syntheses");
    std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::write(syntheses.join("probe"), "").is_ok() {
        // Permissions do not hold for this user (root): nothing to see here.
        std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let out = rollback(&s, AT).await;
    std::fs::set_permissions(&syntheses, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert!(matches!(out, Val::Result(Err(Some(_)))), "{out:?}");
    assert_eq!(s.store.list(AGENT), vec![a_then], "the knowledge is back");
    assert_eq!(
        read(&s.folder, "_knowledge_map.yaml"),
        None,
        "the map is gone"
    );
    assert_eq!(s.cursors.read(AGENT), Some(L6Cursor::initial()));
    assert_eq!(s.bus.of_type("memory.rollback").len(), 1);
    let mut committed: Vec<String> = s
        .history
        .committed
        .lock()
        .unwrap()
        .iter()
        .map(|p| {
            p.strip_prefix(&s.folder)
                .unwrap()
                .to_string_lossy()
                .to_string()
        })
        .collect();
    committed.sort();
    assert_eq!(committed, vec!["_knowledge_map.yaml", "knowledge.jsonl"]);
    assert_eq!(
        s.calls.lock().unwrap().last().cloned(),
        Some(format!("release {AGENT}"))
    );
}

#[test]
fn a_restart_keeps_the_mark_until_the_rows_are_written() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join(".agent/memory");
    let store = MemoryStore::open(&root, 1_000).unwrap();
    store.insert(AGENT, fact("a", "alpha", BEFORE)).unwrap();
    store.insert(AGENT, fact("c", "gamma", AFTER)).unwrap();
    store
        .rollback_to_snapshot(AGENT, vec![fact("a", "alpha", BEFORE)], AT)
        .unwrap();
    drop(store);
    let reopened = MemoryStore::open(&root, 1_000).unwrap();
    assert!(
        reopened.take_memory_rows_reset(AGENT),
        "the mark outlives the process"
    );
    drop(reopened);
    // Taken, the rows not written yet: a stop now writes them again after the restart.
    let again = MemoryStore::open(&root, 1_000).unwrap();
    assert!(
        again.take_memory_rows_reset(AGENT),
        "the mark stays on disk until the rows are written"
    );
    again.memory_rows_written(AGENT);
    drop(again);
    let written = MemoryStore::open(&root, 1_000).unwrap();
    assert!(
        !written.take_memory_rows_reset(AGENT),
        "written, it is gone from the disk too"
    );
}

/// The mark names its agent: one the rollback left with no entry keeps it over a restart, and
/// a mark in the folder of another agent does not count.
#[test]
fn the_mark_of_an_agent_left_with_no_entry_outlives_a_restart() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join(".agent/memory");
    let other_dir = td.path().join("other/.agent/memory");
    let make_layout = || {
        Arc::new(cap_memory::MemoryLayout::with_agent_folders(
            &root,
            [(AGENT, root.clone()), ("agent:other", other_dir.clone())],
        ))
    };
    let store = MemoryStore::open_with_layout(make_layout(), 1_000).unwrap();
    store.insert(AGENT, fact("c", "gamma", AFTER)).unwrap();
    let mut theirs = fact("o", "another agent's", BEFORE);
    theirs.agent_id = "agent:other".into();
    store.insert("agent:other", theirs).unwrap();
    store.rollback_to_snapshot(AGENT, Vec::new(), AT).unwrap();
    assert!(store.list(AGENT).is_empty());
    let _ = std::fs::read(store.agent_dir(AGENT).unwrap().join("_memory_rows_reset")).unwrap();
    std::fs::write(
        store
            .agent_dir("agent:other")
            .unwrap()
            .join("_memory_rows_reset"),
        b"agent:stray\n",
    )
    .unwrap();
    drop(store);
    let reopened = MemoryStore::open_with_layout(make_layout(), 1_000).unwrap();
    assert!(reopened.take_memory_rows_reset(AGENT));
    assert!(!reopened.take_memory_rows_reset("agent:other"));
    assert!(!reopened.take_memory_rows_reset("agent:stray"));
}

/// An index whose memory rows cannot be deleted; it lists and writes them as the in-memory
/// one does.
#[derive(Default)]
struct Undeletable {
    inner: InMemorySqliteIndex,
}

impl SqliteIndex for Undeletable {
    fn upsert_turn(&self, row: TurnIndexRow) {
        self.inner.upsert_turn(row)
    }
    fn upsert_task(&self, row: TaskIndexRow) {
        self.inner.upsert_task(row)
    }
    fn upsert_memory(&self, row: MemoryIndexRow) {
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
    fn list_memory_for_agent(&self, agent_id: &str) -> Vec<MemoryIndexRow> {
        self.inner.list_memory_for_agent(agent_id)
    }
    fn try_list_memory_rows(
        &self,
        agent_id: &str,
    ) -> Result<Vec<MemoryIndexRow>, IndexUnavailable> {
        self.inner.try_list_memory_rows(agent_id)
    }
    fn forget_agent(&self, agent_id: &str) -> Result<(), IndexUnavailable> {
        self.inner.forget_agent(agent_id)
    }
    fn delete_memory(&self, _agent_id: &str, _memory_id: &str) -> Result<(), IndexUnavailable> {
        Err(IndexUnavailable("database is locked".into()))
    }
}

/// The post-processor's sync over `store` and `index`.
fn syncing(store: &Arc<MemoryStore>, index: Arc<dyn SqliteIndex + Send + Sync>) -> Components {
    Components::with_l6_defaults(
        Arc::new(StubBatchExtractor::with_extraction(Default::default())),
        Reconciler::from_concrete(Arc::new(InMemorySimilarityIndex::new()), DEFAULT_THRESHOLD),
        Arc::clone(store),
        Arc::new(FailureCooldown::new(600)),
        Arc::new(MutableClock::new(SystemTime::UNIX_EPOCH)),
    )
    .with_sqlite_index(index)
}

/// A row the rebuild cannot clear first would keep its access count: the mark is put back,
/// on disk too, for the next sync; a sync that writes every row lets it go, on disk too.
#[test]
fn the_mark_goes_only_once_every_row_is_written_again() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join(".agent/memory");
    let store = Arc::new(MemoryStore::open(&root, 1_000).unwrap());
    store.insert(AGENT, fact("a", "alpha", BEFORE)).unwrap();
    let stuck = Arc::new(Undeletable::default());
    let components = syncing(
        &store,
        Arc::clone(&stuck) as Arc<dyn SqliteIndex + Send + Sync>,
    );
    components.sync_memory_index(AGENT);
    stuck
        .inner
        .touch_memory(AGENT, &["a".to_string()], "2026-11-01T13:00:00Z")
        .unwrap();
    store
        .rollback_to_snapshot(AGENT, vec![fact("a", "alpha", BEFORE)], AT)
        .unwrap();

    components.sync_memory_index(AGENT);
    assert!(
        MemoryStore::open(&root, 1_000)
            .unwrap()
            .take_memory_rows_reset(AGENT),
        "on disk"
    );
    assert!(
        store.take_memory_rows_reset(AGENT),
        "put back for the next sync"
    );
    store.reset_memory_rows(AGENT);

    let working = syncing(&store, Arc::new(InMemorySqliteIndex::default()));
    working.sync_memory_index(AGENT);
    assert!(!store.take_memory_rows_reset(AGENT));
    assert!(
        !MemoryStore::open(&root, 1_000)
            .unwrap()
            .take_memory_rows_reset(AGENT),
        "gone from the disk too"
    );
}

/// An entry superseded by one kept from after the commit stays superseded (one version of
/// it is active); one contested or orphaned since comes back as it was before L6 saw it.
#[test]
fn what_l6_and_a_supersession_did_after_the_commit() {
    let store = MemoryStore::new();
    store
        .insert(AGENT, superseded(fact("a", "alpha", BEFORE), "b"))
        .unwrap();
    store
        .insert(AGENT, fact("b", "alpha, corrected", BEFORE))
        .unwrap();
    let mut d = fact("d", "delta", BEFORE);
    d.cluster_id = Some("k".into());
    store.insert(AGENT, d).unwrap();
    store.insert(AGENT, fact("o", "omega", BEFORE)).unwrap();
    store.mark_contested(AGENT, "d").unwrap();
    store.mark_orphaned(AGENT, "o").unwrap();

    store
        .rollback_to_snapshot(AGENT, vec![fact("a", "alpha", BEFORE)], AT)
        .unwrap();

    let after = store.list(AGENT);
    assert_eq!(ids(&after), vec!["a", "b", "d", "o"]);
    assert_eq!(after[0].status, MemoryStatus::Superseded);
    assert!(!after[0].is_active);
    assert_eq!(after[0].superseded_by.as_deref(), Some("b"));
    for entry in &after[2..] {
        assert_eq!(entry.status, MemoryStatus::Active, "{entry:?}");
        assert!(entry.is_active);
        assert_eq!(entry.cluster_id, None);
    }
}

#[test]
fn a_time_before_1970_keeps_no_entry_written_since() {
    let store = MemoryStore::new();
    store.insert(AGENT, fact("a", "alpha", BEFORE)).unwrap();
    store
        .insert(AGENT, fact("f", "a time that does not read", "yesterday"))
        .unwrap();
    let rolled = store
        .rollback_to_snapshot(AGENT, vec![], "1969-07-20T20:17:00Z")
        .unwrap();
    assert_eq!(
        ids(&store.list(AGENT)),
        vec!["f"],
        "only the one whose time is not known"
    );
    assert_eq!(rolled.deactivated, 1);
}

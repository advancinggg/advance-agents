//! PRD §11.4 steps 4–5 and §11.5 at the post-processor's seams (MODULE-011 §1.4.7): with a
//! relation judge wired, the turn's facts are embedded, a fact a file holds is dropped, the
//! closest stored fact of each is asked about in one call, and each way the call or a vector
//! fails adds the fact as it is. The facts `remember()` wrote in the turn are compared too.
//! Step 4's requests are paced like the catch-up's. The answers' effects (skip, supersede,
//! merge) are witnessed through the production builder (runtime-compose
//! `context_engine_home`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use advance_shared_types::mailbox::{ActionResult, Message, MessageContext, MessageKind};
use advance_shared_types::memory::PostProcessorHook;
use async_trait::async_trait;
use cap_memory::{
    modified_stamp, Components, ContentIndexRow, Embedder, EmbedderError, Extraction, FactRelation,
    FailureCooldown, InMemorySimilarityIndex, MemoryEntry, MemoryIndexRow, MemoryStatus,
    MemoryStore, MemoryType, MutableClock, PostProcessor, Reconciler, RelationJudge,
    RelationJudgeError, RelationQuestion, SqliteIndex, StubBatchExtractor, CATCH_UP_TIME,
    DEFAULT_THRESHOLD, EMBEDDING_REST, FILE_DEDUPE_THRESHOLD, RECONCILE_FACTS_PER_TURN_END,
};

const AGENT: &str = "agent:research";
const STORED: &str = "The garden budget is 4200 euros.";
const CHANGED: &str = "The garden budget is now 5000 euros.";
const CHANGED_TOO: &str = "The garden budget was raised to 5000 euros.";
const BUDGET: [f32; 2] = [1.0, 0.0];

/// What one embedding request gets.
#[derive(Clone, Copy, Debug)]
enum Serve {
    /// The vector of the key the text holds (none for a text that holds no key).
    Vector,
    /// As [`Serve::Vector`], named of this model, the one the embedder names from now on.
    VectorOf(&'static str),
    /// An upstream failure.
    Fail,
    /// The service refuses the text.
    Refuse,
    /// No answer, ever.
    Hang,
}

/// Embeds a text that holds one of its keys with that key's vector, and any other with
/// nothing (as an agent whose provider serves no embeddings); counts its requests and keeps
/// their texts. Each
/// request takes the next of `script` (past it, [`Serve::Vector`]) and moves the clock on by
/// `tick`. It names `model` (none: as an embedder that names no model).
struct KeyedEmbedder {
    keys: Vec<(&'static str, Vec<f32>)>,
    requests: AtomicUsize,
    script: Mutex<VecDeque<Serve>>,
    clock: Arc<MutableClock>,
    tick: Mutex<Duration>,
    model: Mutex<Option<String>>,
    texts: Mutex<Vec<String>>,
}

impl KeyedEmbedder {
    /// The vector of the key `text` holds, or none.
    fn vector_of(&self, text: &str) -> Vec<f32> {
        self.keys
            .iter()
            .find(|(key, _)| text.contains(key))
            .map(|(_, vector)| vector.clone())
            .unwrap_or_default()
    }
}

#[async_trait]
impl Embedder for KeyedEmbedder {
    async fn embed(&self, text: &str) -> Result<Vec<f32>, EmbedderError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.texts.lock().unwrap().push(text.to_string());
        let tick = *self.tick.lock().unwrap();
        self.clock.advance(tick);
        let serve = self
            .script
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Serve::Vector);
        match serve {
            Serve::Vector => Ok(self.vector_of(text)),
            Serve::VectorOf(model) => {
                *self.model.lock().unwrap() = Some(model.to_string());
                Ok(self.vector_of(text))
            }
            Serve::Fail => Err(EmbedderError::Upstream("unavailable".into())),
            Serve::Refuse => Err(EmbedderError::Refused("too long".into())),
            Serve::Hang => std::future::pending::<Result<Vec<f32>, EmbedderError>>().await,
        }
    }

    async fn embed_recorded(
        &self,
        text: &str,
    ) -> Result<(Vec<f32>, Option<String>), EmbedderError> {
        let vector = self.embed(text).await?;
        Ok((vector, self.model.lock().unwrap().clone()))
    }

    fn current_model(&self) -> Option<String> {
        self.model.lock().unwrap().clone()
    }
}

/// Answers every call with `answer`; keeps the questions of each call.
struct ScriptedJudge {
    answer: Result<Vec<Option<FactRelation>>, RelationJudgeError>,
    asked: Mutex<Vec<Vec<RelationQuestion>>>,
}

#[async_trait]
impl RelationJudge for ScriptedJudge {
    async fn judge(
        &self,
        questions: &[RelationQuestion],
    ) -> Result<Vec<Option<FactRelation>>, RelationJudgeError> {
        self.asked.lock().unwrap().push(questions.to_vec());
        self.answer.clone()
    }
}

struct Rig {
    pp: PostProcessor,
    store: Arc<MemoryStore>,
    index: Arc<dyn SqliteIndex + Send + Sync>,
    embedder: Arc<KeyedEmbedder>,
    judge: Arc<ScriptedJudge>,
    extractor: Arc<StubBatchExtractor>,
    clock: Arc<MutableClock>,
    /// Holds the workspace, and room beside it.
    home: tempfile::TempDir,
    workspace: std::path::PathBuf,
    /// The task the turns run in, if any.
    task: Option<&'static str>,
}

impl Rig {
    /// A processor whose extraction yields `knowledge`, with the judge answering `answer`
    /// (or no judge at all), texts embedded by `keys`, and a workspace of its own. Its turns
    /// run in no task, and it has no tasks root: Step 7 and Step 8 write nothing.
    fn new(
        knowledge: Vec<MemoryEntry>,
        keys: &[(&'static str, Vec<f32>)],
        answer: Option<Result<Vec<Option<FactRelation>>, RelationJudgeError>>,
    ) -> Self {
        Self::build(None, knowledge, keys, answer)
    }

    /// [`Rig::new`] for turns that run in `task`, with a tasks root: Step 7 writes the task
    /// files, and Step 8 the rows.
    fn in_task(
        task: &'static str,
        knowledge: Vec<MemoryEntry>,
        keys: &[(&'static str, Vec<f32>)],
        answer: Option<Result<Vec<Option<FactRelation>>, RelationJudgeError>>,
    ) -> Self {
        Self::build(Some(task), knowledge, keys, answer)
    }

    fn build(
        task: Option<&'static str>,
        knowledge: Vec<MemoryEntry>,
        keys: &[(&'static str, Vec<f32>)],
        answer: Option<Result<Vec<Option<FactRelation>>, RelationJudgeError>>,
    ) -> Self {
        let store = Arc::new(MemoryStore::new());
        let clock = Arc::new(MutableClock::new(SystemTime::UNIX_EPOCH));
        let embedder = Arc::new(KeyedEmbedder {
            keys: keys.to_vec(),
            requests: AtomicUsize::new(0),
            script: Mutex::new(VecDeque::new()),
            clock: Arc::clone(&clock),
            tick: Mutex::new(Duration::ZERO),
            model: Mutex::new(None),
            texts: Mutex::new(Vec::new()),
        });
        let judge = Arc::new(ScriptedJudge {
            answer: answer.clone().unwrap_or(Ok(Vec::new())),
            asked: Mutex::new(Vec::new()),
        });
        let extractor = Arc::new(StubBatchExtractor::with_extraction(Extraction {
            knowledge,
            ..Default::default()
        }));
        let home = tempfile::tempdir().expect("a home");
        let workspace = home.path().join("workspace");
        std::fs::create_dir_all(&workspace).expect("a workspace");
        let mut components = Components::with_l6_defaults(
            extractor.clone(),
            Reconciler::from_concrete(Arc::new(InMemorySimilarityIndex::new()), DEFAULT_THRESHOLD),
            Arc::clone(&store),
            Arc::new(FailureCooldown::new(600)),
            clock.clone(),
        )
        .with_embedder(embedder.clone())
        .with_workspace_root(workspace.clone());
        if answer.is_some() {
            components = components.with_relation_judge(judge.clone());
        }
        if task.is_some() {
            components = components.with_tasks_root(home.path().join("tasks"));
        }
        let index = components.sqlite_index();
        Self {
            pp: PostProcessor::with_components(components),
            store,
            index,
            embedder,
            judge,
            extractor,
            clock,
            home,
            workspace,
            task,
        }
    }

    /// What the embedder's next requests get, in order.
    fn serve(&self, script: &[Serve]) {
        *self.embedder.script.lock().unwrap() = script.iter().copied().collect();
    }

    /// How far each embedding request moves the clock on.
    fn tick(&self, by: Duration) {
        *self.embedder.tick.lock().unwrap() = by;
    }

    /// The model the embedder names from now on.
    fn model(&self, model: Option<&str>) {
        *self.embedder.model.lock().unwrap() = model.map(str::to_string);
    }

    /// A fact `remember()` wrote in the turn: in the store and noted for the turn end, with no
    /// row yet.
    fn remembered(&self, id: &str, content: &str) {
        self.store
            .insert(AGENT, fact(id, content))
            .expect("a remembered fact");
        self.store.note_remembered(AGENT, id);
    }

    /// What the next turn's extraction yields.
    fn next_turn(&self, knowledge: Vec<MemoryEntry>) {
        self.extractor.set_response_ok(Extraction {
            knowledge,
            ..Default::default()
        });
    }

    /// A stored fact, with its memory row and `vector` (of no recorded model, as the
    /// embedder's).
    fn stored_fact(&self, id: &str, content: &str, vector: Option<Vec<f32>>) {
        self.stored_fact_of(id, content, vector, None);
    }

    /// A stored fact, with its memory row and `vector` of `model`.
    fn stored_fact_of(
        &self,
        id: &str,
        content: &str,
        vector: Option<Vec<f32>>,
        model: Option<&str>,
    ) {
        self.store
            .insert(AGENT, fact(id, content))
            .expect("a stored fact");
        self.index.upsert_memory(MemoryIndexRow {
            agent_id: AGENT.into(),
            memory_id: id.into(),
            epistemic_status: "active".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            content: content.into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            embedding: vector,
            embedding_model: model.map(str::to_string),
            access_count: 0,
            last_accessed: None,
        });
    }

    /// A file of the agent's workspace holding `preview`, and its row with `vector`, written
    /// from the file as it is now.
    fn file(&self, path: &str, preview: &str, vector: Vec<f32>) {
        let full = self.workspace.join(path);
        std::fs::create_dir_all(full.parent().expect("a directory")).expect("the directory");
        std::fs::write(&full, preview).expect("the file");
        let modified = std::fs::symlink_metadata(&full)
            .and_then(|meta| meta.modified())
            .expect("its modification time");
        self.file_row(path, preview, vector, &modified_stamp(modified));
    }

    /// The row of a file of the workspace, written from the file as it was at `modified`.
    fn file_row(&self, path: &str, preview: &str, vector: Vec<f32>, modified: &str) {
        self.index
            .upsert_content(ContentIndexRow {
                agent_id: AGENT.into(),
                path: path.into(),
                preview: preview.into(),
                modified: modified.into(),
                size: preview.len() as u64,
                embedding: Some(vector),
                embedding_model: None,
                access_count: 0,
                last_accessed: None,
                updated_at: "2026-01-01T00:00:00Z".into(),
            })
            .expect("a file row");
    }

    async fn turn_end(&self) {
        let msg = Message {
            id: "msg-1".into(),
            kind: MessageKind::User,
            from: "user:test".into(),
            to: AGENT.into(),
            payload: vec![],
            context: self.task.map(|task| MessageContext {
                task_id: Some(task.to_string()),
                run_id: None,
                execution_id: None,
                trace_id: None,
                in_reply_to: None,
                correlation_id: None,
            }),
            timestamp: SystemTime::UNIX_EPOCH,
            origin: None,
        };
        let result = ActionResult {
            new_state: vec![],
            actions: vec![],
        };
        self.pp
            .run(AGENT, &msg, &result)
            .await
            .expect("the turn end");
    }

    fn entry(&self, id: &str) -> Option<MemoryEntry> {
        self.store.list(AGENT).into_iter().find(|e| e.id == id)
    }

    fn requests(&self) -> usize {
        self.embedder.requests.load(Ordering::SeqCst)
    }

    /// How many embedding requests asked about a text holding `words`.
    fn asked_about(&self, words: &str) -> usize {
        self.embedder
            .texts
            .lock()
            .unwrap()
            .iter()
            .filter(|text| text.contains(words))
            .count()
    }

    fn asked(&self) -> Vec<Vec<RelationQuestion>> {
        self.judge.asked.lock().unwrap().clone()
    }
}

fn fact(id: &str, content: &str) -> MemoryEntry {
    MemoryEntry {
        id: id.into(),
        agent_id: AGENT.into(),
        entry_type: MemoryType::Fact,
        content: content.into(),
        tags: vec![],
        created_at: "2026-02-01T00:00:00Z".into(),
        task_origin: None,
        is_active: true,
        superseded_by: None,
        status: MemoryStatus::Active,
        supersession_reason: None,
        cluster_id: None,
        sources: vec![],
    }
}

fn preference(id: &str, content: &str) -> MemoryEntry {
    MemoryEntry {
        entry_type: MemoryType::UserPreference,
        ..fact(id, content)
    }
}

fn question(existing: &str, new: &str) -> RelationQuestion {
    RelationQuestion {
        existing: existing.into(),
        new: new.into(),
    }
}

/// Facts `f-0`, `f-1`, … each in words of its own.
fn facts(count: usize) -> Vec<MemoryEntry> {
    (0..count)
        .map(|i| fact(&format!("f-{i}"), &format!("Fact number {i}.")))
        .collect()
}

#[tokio::test]
async fn a_failed_judgement_adds_the_fact_as_it_is() {
    let rig = Rig::new(
        vec![fact("new-1", CHANGED)],
        &[("budget", BUDGET.to_vec())],
        Some(Err(RelationJudgeError("chat: Timeout".into()))),
    );
    rig.stored_fact("old-1", STORED, Some(BUDGET.to_vec()));
    rig.turn_end().await;
    assert_eq!(rig.asked(), vec![vec![question(STORED, CHANGED)]]);
    let old = rig.entry("old-1").expect("the stored fact");
    assert_eq!(old.status, MemoryStatus::Active, "{old:?}");
    let new = rig.entry("new-1").expect("the new fact is added");
    assert_eq!(new.status, MemoryStatus::Active, "{new:?}");
}

#[tokio::test]
async fn a_stored_fact_is_asked_about_once_a_turn() {
    let rig = Rig::new(
        vec![fact("new-1", CHANGED), fact("new-2", CHANGED_TOO)],
        &[("budget", BUDGET.to_vec())],
        Some(Ok(vec![Some(FactRelation::Contradiction)])),
    );
    rig.stored_fact("old-1", STORED, Some(BUDGET.to_vec()));
    rig.turn_end().await;
    assert_eq!(
        rig.asked(),
        vec![vec![question(STORED, CHANGED)]],
        "the second new fact finds no stored fact the first did not take"
    );
    let old = rig.entry("old-1").expect("the stored fact");
    assert_eq!(old.status, MemoryStatus::Superseded);
    assert_eq!(old.superseded_by.as_deref(), Some("new-1"));
    for id in ["new-1", "new-2"] {
        let new = rig.entry(id).expect("added");
        assert_eq!(new.status, MemoryStatus::Active, "{new:?}");
    }
}

/// Of two stored facts as close to the new one, the one with the smaller id is asked about,
/// whatever order they were stored in.
#[tokio::test]
async fn of_two_stored_facts_as_close_the_smaller_id_is_asked_about() {
    let rig = Rig::new(
        vec![fact("new-1", CHANGED)],
        &[("budget", BUDGET.to_vec())],
        Some(Ok(Vec::new())),
    );
    rig.stored_fact(
        "old-b",
        "The garden budget was 4100 euros.",
        Some(BUDGET.to_vec()),
    );
    rig.stored_fact("old-a", STORED, Some(BUDGET.to_vec()));
    rig.turn_end().await;
    assert_eq!(rig.asked(), vec![vec![question(STORED, CHANGED)]]);
}

/// The reconciler's threshold (0.85) is the least likeness a stored fact needs to be asked
/// about: one exactly that close is; one a little less is not.
#[tokio::test]
async fn a_stored_fact_exactly_at_the_threshold_is_asked_about() {
    assert_eq!(DEFAULT_THRESHOLD, 0.85);
    // Cosines of (1, 0, 0, 0, 0) with these: 17/20 = 0.85 and 21/25 = 0.84.
    for (stored, expected) in [
        (vec![17.0, 10.0, 3.0, 1.0, 1.0], true),
        (vec![21.0, 12.0, 6.0, 2.0, 0.0], false),
    ] {
        let rig = Rig::new(
            vec![fact("new-1", CHANGED)],
            &[("budget", vec![1.0, 0.0, 0.0, 0.0, 0.0])],
            Some(Ok(Vec::new())),
        );
        rig.stored_fact("old-1", STORED, Some(stored.clone()));
        rig.turn_end().await;
        let asked = if expected {
            vec![vec![question(STORED, CHANGED)]]
        } else {
            Vec::new()
        };
        assert_eq!(rig.asked(), asked, "{stored:?}");
        assert!(rig.entry("new-1").is_some(), "added: no answer for it");
    }
}

/// A stored fact's vector is compared only with a vector of the same model.
#[tokio::test]
async fn a_stored_fact_of_another_model_is_not_compared() {
    let rig = Rig::new(
        vec![fact("new-1", CHANGED)],
        &[("budget", BUDGET.to_vec())],
        Some(Ok(Vec::new())),
    );
    rig.stored_fact_of(
        "old-1",
        STORED,
        Some(BUDGET.to_vec()),
        Some("another-embed"),
    );
    rig.turn_end().await;
    assert!(rig.asked().is_empty(), "{:?}", rig.asked());
    assert!(rig.entry("new-1").is_some());
}

#[tokio::test]
async fn a_fact_a_file_holds_is_not_stored() {
    let rig = Rig::new(
        vec![
            fact("held", "The fence is painted green."),
            fact("near", "The fence gate is painted blue."),
        ],
        &[
            ("painted green", vec![0.0, 1.0]),
            ("painted blue", vec![0.6, 0.8]),
        ],
        Some(Ok(Vec::new())),
    );
    rig.file(
        "notes/fence.md",
        "The fence is painted green.",
        vec![0.0, 1.0],
    );
    rig.turn_end().await;
    assert!(rig.entry("held").is_none(), "a file holds it");
    let near = rig.entry("near").expect("0.8 from the file: stored");
    assert_eq!(near.status, MemoryStatus::Active);
    assert!(rig.asked().is_empty(), "no stored fact to ask about");
}

/// A file holds a fact only when it is more than 0.9 like it: exactly 0.9 is not enough.
#[tokio::test]
async fn a_file_exactly_at_its_threshold_holds_nothing() {
    assert_eq!(FILE_DEDUPE_THRESHOLD, 0.9);
    let rig = Rig::new(
        vec![
            fact("at", "Alpha stands at the threshold."),
            fact("past", "Beta stands past it."),
        ],
        &[
            ("Alpha", vec![1.0, 0.0, 0.0, 0.0]),
            ("Beta", vec![0.0, 1.0, 0.0, 0.0]),
        ],
        Some(Ok(Vec::new())),
    );
    // Cosines with Alpha: 9/10 = 0.9 and 8/25; with Beta: 3/10 and 23/25 = 0.92.
    rig.file("notes/alpha.md", "Alpha notes.", vec![9.0, 3.0, 3.0, 1.0]);
    rig.file("notes/beta.md", "Beta notes.", vec![8.0, 23.0, 4.0, 4.0]);
    rig.turn_end().await;
    assert!(rig.entry("at").is_some(), "0.9: stored");
    assert!(rig.entry("past").is_none(), "0.92: a file holds it");
}

/// A row that no longer describes its file — the file changed since the row was written, or
/// is gone — holds nothing: the fact is stored.
#[tokio::test]
async fn a_file_changed_or_gone_since_its_row_holds_nothing() {
    let rig = Rig::new(
        vec![
            fact("changed", "The fence is painted green."),
            fact("gone", "The shed is painted red."),
        ],
        &[
            ("painted green", vec![0.0, 1.0]),
            ("painted red", vec![1.0, 0.0]),
        ],
        Some(Ok(Vec::new())),
    );
    rig.file(
        "notes/fence.md",
        "The fence is painted green.",
        vec![0.0, 1.0],
    );
    // Written from the file as it was before.
    rig.file_row(
        "notes/fence.md",
        "The fence is painted green.",
        vec![0.0, 1.0],
        "2001-01-01T00:00:00.000000000Z",
    );
    rig.file_row(
        "notes/shed.md",
        "The shed is painted red.",
        vec![1.0, 0.0],
        "2001-01-01T00:00:00.000000000Z",
    );
    rig.turn_end().await;
    assert!(rig.entry("changed").is_some(), "the file changed: stored");
    assert!(rig.entry("gone").is_some(), "no such file: stored");
}

/// Only a row whose path is plain names below the workspace counts: one naming a file
/// outside it (through `..`, or by an absolute path) holds nothing, whatever that file is.
#[tokio::test]
async fn a_row_naming_a_file_outside_the_workspace_holds_nothing() {
    let rig = Rig::new(
        vec![
            fact("up", "The fence is painted green."),
            fact("absolute", "The shed is painted red."),
        ],
        &[
            ("painted green", vec![0.0, 1.0]),
            ("painted red", vec![1.0, 0.0]),
        ],
        Some(Ok(Vec::new())),
    );
    let outside = rig.home.path().join("outside.md");
    std::fs::write(&outside, "The fence is painted green.").expect("a file outside");
    let stamp = modified_stamp(
        std::fs::symlink_metadata(&outside)
            .and_then(|meta| meta.modified())
            .expect("its modification time"),
    );
    rig.file_row(
        "../outside.md",
        "The fence is painted green.",
        vec![0.0, 1.0],
        &stamp,
    );
    rig.file_row(
        outside.to_str().expect("a UTF-8 path"),
        "The shed is painted red.",
        vec![1.0, 0.0],
        &stamp,
    );
    rig.turn_end().await;
    assert!(rig.entry("up").is_some(), "a path through `..`: stored");
    assert!(rig.entry("absolute").is_some(), "an absolute path: stored");
}

/// A row whose path runs through a symlink — its directory moved away and linked back since
/// the row was written — holds nothing, as the scan reads no file through one.
#[cfg(unix)]
#[tokio::test]
async fn a_row_through_a_symlinked_directory_holds_nothing() {
    let rig = Rig::new(
        vec![fact("linked", "The fence is painted green.")],
        &[("painted green", vec![0.0, 1.0])],
        Some(Ok(Vec::new())),
    );
    rig.file(
        "notes/fence.md",
        "The fence is painted green.",
        vec![0.0, 1.0],
    );
    let moved = rig.home.path().join("moved-notes");
    std::fs::rename(rig.workspace.join("notes"), &moved).expect("moved away");
    std::os::unix::fs::symlink(&moved, rig.workspace.join("notes")).expect("linked back");
    rig.turn_end().await;
    assert!(
        rig.entry("linked").is_some(),
        "a symlink on the way: stored"
    );
}

/// A fact `remember()` wrote in the turn has no row yet: Step 4 embeds it after the turn's
/// facts, and Step 5 asks about it as about any stored fact (PRD §11.5).
#[tokio::test]
async fn a_fact_remembered_in_the_turn_is_asked_about() {
    let rig = Rig::new(
        vec![fact("new-1", CHANGED)],
        &[("budget", BUDGET.to_vec())],
        Some(Ok(vec![Some(FactRelation::Duplicate)])),
    );
    rig.remembered("mem-1", STORED);
    rig.turn_end().await;
    assert_eq!(rig.asked(), vec![vec![question(STORED, CHANGED)]]);
    assert!(rig.entry("new-1").is_none(), "a duplicate: not stored");
    assert!(rig.entry("mem-1").is_some_and(|e| e.is_active));
    assert_eq!(
        rig.requests(),
        2,
        "the turn's fact, then the remembered one"
    );
}

/// The remembered facts are embedded only for a fact of the turn to be compared with: when
/// every fact of the turn is held in the same words, no request is made.
#[tokio::test]
async fn a_remembered_fact_is_embedded_only_when_a_fact_is_compared() {
    let rig = Rig::new(
        vec![
            fact("again", STORED),
            preference("pref-1", "Reports in YAML."),
        ],
        &[("budget", BUDGET.to_vec())],
        Some(Ok(Vec::new())),
    );
    rig.remembered("mem-1", STORED);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 0);
    assert!(
        rig.entry("again").is_none(),
        "the remembered fact says it in the same words"
    );
    assert!(rig.asked().is_empty());
}

/// At a turn end that writes the task files, the row of a fact `remember()` wrote in the turn
/// is written with the vector Step 4 got for it — its own, not the turn's fact's it was
/// compared with —, and its model: it is not asked for again.
#[tokio::test]
async fn a_remembered_fact_s_row_keeps_the_vector_step_4_got() {
    let rig = Rig::in_task(
        "t-1",
        vec![fact("new-1", CHANGED)],
        &[("5000", vec![0.96, 0.28]), ("budget", BUDGET.to_vec())],
        Some(Ok(vec![Some(FactRelation::Duplicate)])),
    );
    rig.model(Some("embed-a"));
    rig.remembered("mem-1", STORED);
    rig.turn_end().await;
    assert_eq!(rig.asked(), vec![vec![question(STORED, CHANGED)]]);
    let rows = rig
        .index
        .try_list_memory_rows(AGENT)
        .expect("the memory rows");
    let row = rows
        .iter()
        .find(|row| row.memory_id == "mem-1")
        .expect("the remembered fact's row");
    assert_eq!(row.embedding.as_deref(), Some(BUDGET.as_slice()));
    assert_eq!(row.embedding_model.as_deref(), Some("embed-a"));
    assert_eq!(rig.asked_about(STORED), 1, "asked about once, by Step 4");
}

/// The facts `remember()` wrote in the turn are asked about after the turn's own, within the
/// requests one turn end makes.
#[tokio::test]
async fn the_remembered_facts_share_the_turn_s_requests() {
    let rig = Rig::new(
        facts(RECONCILE_FACTS_PER_TURN_END - 1),
        &[
            ("Fact number", vec![1.0, 0.0]),
            ("Remembered", vec![0.0, 1.0]),
        ],
        Some(Ok(Vec::new())),
    );
    rig.remembered("mem-1", "Remembered fact one.");
    rig.remembered("mem-2", "Remembered fact two.");
    rig.turn_end().await;
    assert_eq!(rig.requests(), RECONCILE_FACTS_PER_TURN_END);
    assert_eq!(
        rig.asked_about("Remembered"),
        1,
        "one remembered fact within the turn end's requests"
    );
}

/// A remembered fact whose vector is of another model than the turn's fact's — the model
/// changed between the two requests — is not compared with it.
#[tokio::test]
async fn a_remembered_fact_embedded_by_another_model_is_not_compared() {
    let rig = Rig::new(
        vec![fact("new-1", CHANGED)],
        &[("budget", BUDGET.to_vec())],
        Some(Ok(vec![Some(FactRelation::Duplicate)])),
    );
    rig.model(Some("embed-a"));
    rig.serve(&[Serve::Vector, Serve::VectorOf("embed-b")]);
    rig.remembered("mem-1", STORED);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 2, "both were asked about");
    assert!(
        rig.asked().is_empty(),
        "vectors of two models are not compared"
    );
    assert!(rig.entry("new-1").is_some(), "added as it is");
}

#[tokio::test]
async fn the_same_words_are_skipped_without_a_request() {
    let rig = Rig::new(
        vec![
            fact("again", "  The garden budget is\n4200 euros. "),
            fact("shed-1", "The shed is red."),
            fact("shed-2", "The shed  is red."),
            preference("pref-again", "Reports  in YAML."),
            preference("pref-new", "Reports in JSON."),
            preference("pref-twice", "Reports in JSON."),
        ],
        &[("budget", BUDGET.to_vec())],
        Some(Ok(Vec::new())),
    );
    rig.stored_fact("old-1", STORED, Some(BUDGET.to_vec()));
    rig.store
        .insert(AGENT, preference("pref-old", "Reports in YAML."))
        .expect("a stored preference");
    rig.turn_end().await;
    assert!(rig.entry("again").is_none(), "held in the same words");
    assert!(rig.entry("shed-1").is_some(), "new: added");
    assert!(
        rig.entry("shed-2").is_none(),
        "the turn's earlier fact says it"
    );
    assert!(rig.entry("pref-again").is_none(), "held in the same words");
    assert!(rig.entry("pref-new").is_some(), "new: added");
    assert!(
        rig.entry("pref-twice").is_none(),
        "the turn's earlier item says it"
    );
    assert_eq!(rig.requests(), 1, "only the new shed fact was embedded");
    assert!(rig.asked().is_empty());
}

#[tokio::test]
async fn a_turn_embeds_at_most_its_first_facts() {
    let rig = Rig::new(
        facts(RECONCILE_FACTS_PER_TURN_END + 2),
        &[("Fact number", vec![1.0, 0.0])],
        Some(Ok(Vec::new())),
    );
    rig.turn_end().await;
    assert_eq!(rig.requests(), RECONCILE_FACTS_PER_TURN_END);
    assert_eq!(
        rig.store.list(AGENT).len(),
        RECONCILE_FACTS_PER_TURN_END + 2,
        "every fact is added"
    );
}

/// A failure with no vector served before it starts a rest: Step 4 asks for no other vector
/// of the turn, nor at the turn ends of the rest; after it, it asks again.
#[tokio::test]
async fn a_failing_service_ends_the_requests_and_rests() {
    let rig = Rig::new(facts(3), &[], Some(Ok(Vec::new())));
    rig.serve(&[Serve::Fail, Serve::Fail, Serve::Fail]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 1, "one failed request, then none");
    assert_eq!(rig.store.list(AGENT).len(), 3, "every fact is added");

    rig.serve(&[]);
    rig.next_turn(vec![fact("g-0", "Another fact.")]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 1, "none while catch-up rests");
    assert!(rig.entry("g-0").is_some());

    rig.clock.advance(EMBEDDING_REST);
    rig.next_turn(vec![fact("h-0", "One more fact.")]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 2, "after the rest, asked again");
    assert!(rig.entry("h-0").is_some());
}

/// A failure right after a served request may be about its text: it is put off, and the
/// requests go on. A second failure in a row starts a rest and ends them.
#[tokio::test]
async fn a_failure_after_a_served_request_goes_on_and_the_second_ends_it() {
    // A served request is one that got a vector.
    let rig = Rig::new(
        facts(4),
        &[("Fact number", vec![1.0, 0.0])],
        Some(Ok(Vec::new())),
    );
    rig.serve(&[Serve::Vector, Serve::Fail, Serve::Fail]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 3, "the fourth fact is not asked about");
    assert_eq!(rig.store.list(AGENT).len(), 4, "every fact is added");
}

/// A change of the agent's embedding model is noticed at Step 4 as at the catch-up: it starts
/// a rest, and Step 4 asks for no vector until the rest is over.
#[tokio::test]
async fn a_changed_model_ends_the_requests_for_a_rest() {
    let rig = Rig::new(
        facts(2),
        &[("Fact number", vec![0.0, 1.0]), ("budget", BUDGET.to_vec())],
        Some(Ok(vec![Some(FactRelation::Duplicate)])),
    );
    rig.model(Some("embed-a"));
    rig.turn_end().await;
    assert_eq!(rig.requests(), 2, "the first model seen is no change");

    rig.model(Some("embed-b"));
    rig.next_turn(vec![fact("g-0", "Fact number ten.")]);
    rig.turn_end().await;
    assert_eq!(
        rig.requests(),
        2,
        "the model changed: none while catch-up rests"
    );
    assert!(rig.entry("g-0").is_some(), "added as it is");

    // After the rest Step 4 asks again: the turn's fact, embedded, is compared with a stored
    // fact of the new model. (The catch-up then embeds the older rows under it as well.)
    rig.clock.advance(EMBEDDING_REST);
    rig.stored_fact_of("s-1", STORED, Some(BUDGET.to_vec()), Some("embed-b"));
    rig.next_turn(vec![fact("h-0", CHANGED)]);
    rig.turn_end().await;
    assert_eq!(rig.asked(), vec![vec![question(STORED, CHANGED)]]);
    assert!(rig.entry("h-0").is_none(), "a duplicate: not stored");
}

/// A turn end whose requests got no vector — here the service refused each text, which is set
/// aside while the next is asked about — starts a rest, as a catch-up pass that got none does.
#[tokio::test]
async fn requests_that_got_no_vector_start_a_rest() {
    let rig = Rig::new(
        facts(2),
        &[("Fact number", vec![1.0, 0.0])],
        Some(Ok(Vec::new())),
    );
    rig.serve(&[Serve::Refuse, Serve::Refuse]);
    rig.turn_end().await;
    assert_eq!(
        rig.requests(),
        2,
        "a refused text does not end the requests"
    );
    assert_eq!(rig.store.list(AGENT).len(), 2, "every fact is added");

    rig.next_turn(vec![fact("g-0", "Fact number ten.")]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 2, "none while catch-up rests");

    rig.clock.advance(EMBEDDING_REST);
    rig.next_turn(vec![fact("h-0", "Fact number eleven.")]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 3, "after the rest, asked again");
}

/// An answer with no vector — nothing embeds for the agent now — ends Step 4's requests. As in
/// a catch-up pass, it is no request that failed: no rest starts, and the next turn end asks
/// again.
#[tokio::test]
async fn an_answer_with_no_vector_ends_the_requests() {
    let rig = Rig::new(facts(3), &[], Some(Ok(Vec::new())));
    rig.turn_end().await;
    assert_eq!(rig.requests(), 1);
    assert_eq!(rig.store.list(AGENT).len(), 3, "every fact is added");
    rig.next_turn(vec![fact("g-0", "Another fact.")]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 2, "no rest: asked again");
}

/// Step 4 starts no request once it has run for the catch-up time.
#[tokio::test]
async fn no_request_starts_past_the_catch_up_time() {
    let rig = Rig::new(
        facts(3),
        &[("Fact number", vec![1.0, 0.0])],
        Some(Ok(Vec::new())),
    );
    rig.tick(CATCH_UP_TIME);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 1);
    assert_eq!(rig.store.list(AGENT).len(), 3, "every fact is added");
}

/// A request still unanswered when Step 4's time is up is cut off, counts as failed (with
/// nothing served before it, catch-up rests), and no other is made.
#[tokio::test(start_paused = true)]
async fn a_request_unanswered_at_the_deadline_is_cut_off() {
    let rig = Rig::new(facts(3), &[], Some(Ok(Vec::new())));
    rig.serve(&[Serve::Hang]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 1);
    assert_eq!(rig.store.list(AGENT).len(), 3, "every fact is added");
    rig.next_turn(vec![fact("g-0", "Another fact.")]);
    rig.turn_end().await;
    assert_eq!(rig.requests(), 1, "none while catch-up rests");
}

#[tokio::test]
async fn without_a_judge_nothing_is_embedded() {
    let rig = Rig::new(
        vec![fact("new-1", CHANGED)],
        &[("budget", BUDGET.to_vec())],
        None,
    );
    rig.stored_fact("old-1", STORED, Some(BUDGET.to_vec()));
    rig.turn_end().await;
    assert_eq!(rig.requests(), 0);
    assert!(rig.asked().is_empty());
    assert!(
        rig.entry("new-1").is_some(),
        "the deterministic reconcile adds it"
    );
}

/// PRD §11.5.2 holds without a judge too: a preference in the same words as one the agent
/// holds, or as an earlier one of the turn, is skipped; any other is added.
#[tokio::test]
async fn without_a_judge_a_preference_in_the_same_words_is_skipped() {
    let rig = Rig::new(
        vec![
            preference("pref-again", "Reports  in YAML."),
            preference("pref-new", "Reports in JSON."),
            preference("pref-twice", "Reports in\tJSON."),
        ],
        &[],
        None,
    );
    rig.store
        .insert(AGENT, preference("pref-old", "Reports in YAML."))
        .expect("a stored preference");
    rig.turn_end().await;
    assert!(rig.entry("pref-again").is_none(), "held in the same words");
    assert!(rig.entry("pref-new").is_some(), "new: added");
    assert!(
        rig.entry("pref-twice").is_none(),
        "the turn's earlier one says it"
    );
    assert_eq!(rig.requests(), 0);
}

//! Memory reconciliation — MODULE-011 §1.4.7 + PRD §11.5.
//!
//! - [`Reconciler`]: a deterministic 4-branch decision aligned with the `MemoryAction`
//!   algebra, over the [`SimilarityIndex`] seam ([`InMemorySimilarityIndex`]: Jaccard on
//!   token sets). It is the reconcile of a post-processor wired with no model.
//! - [`RelationJudge`]: the model call of §11.5.1 (supplement / contradiction / duplicate,
//!   with the merged text of a supplement). With one wired, the post-processor's Steps 4–5
//!   embed the turn's new facts, drop the ones a file holds, and ask about each one's
//!   closest stored fact; the helpers they use are here ([`cosine`], [`same_text`],
//!   [`merged_entry`]).
//!
//! Neither seam is promoted to shared-types.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::knowledge::{MemoryEntry, MemoryType, SupersessionReason};

/// Default similarity threshold — MODULE-011 §2.10
/// `memory.reconcile.similarity_threshold`.
pub const DEFAULT_THRESHOLD: f64 = 0.85;

/// Internal dependency-injection seam for the similarity-search step of fact
/// reconciliation. NOT in shared-types.
pub trait SimilarityIndex: Send + Sync {
    /// Return all entries whose similarity to `content` ≥ `threshold` (in
    /// production: dense-vector cosine via MODULE-004 `memory_vec`; in slice B
    /// tests: Jaccard on token sets). Caller filters; `find_similar` MUST NOT
    /// drop entries by `is_active` status — slice B's reconciler may want to
    /// see superseded predecessors. The slice B InMemorySimilarityIndex
    /// returns its seed entries verbatim when their token-Jaccard with
    /// `content` ≥ `threshold`.
    fn find_similar(&self, agent_id: &str, content: &str, threshold: f64) -> Vec<MemoryEntry>;
}

/// Reconciliation outcome aligned with MODULE-011 §1.3.7 `MemoryAction` shape.
/// The four AC-10 verbs (Insert / Skip / Supersede{Refinement} / Supersede{Merge})
/// are all reachable via the deterministic decision table below. There is NO
/// standalone `Merge` verb — "merge" maps to `Supersede { reason:
/// SupersessionReason::Merge }`.
///
/// `Supersede` carries the full `MemoryEntry` (not just `String` content) so
/// the reconciler preserves `tags` / `task_origin` / `sources` / `cluster_id`
/// / etc. through the action.
#[derive(Clone, Debug)]
pub enum MemoryAction {
    Insert(MemoryEntry),
    Supersede {
        old_id: String,
        new_entry: MemoryEntry,
        reason: SupersessionReason,
    },
    Skip,
}

pub struct Reconciler<S: SimilarityIndex + ?Sized> {
    index: Arc<S>,
    threshold: f64,
}

impl<S: SimilarityIndex + ?Sized + Send + Sync> Reconciler<S> {
    pub fn new(index: Arc<S>, threshold: f64) -> Self {
        Self { index, threshold }
    }

    /// The similarity at which a stored fact is compared with a new one (MODULE-011 §2.10
    /// `memory.reconcile.similarity_threshold`).
    pub fn threshold(&self) -> f64 {
        self.threshold
    }

    /// Decide what mutation, if any, should apply for `entry`.
    /// Top-down first-match-wins decision table:
    /// 1. `entry_type == UserPreference` → `Insert` unconditionally (AC-11).
    /// 2. similar.is_empty() → `Insert(entry.clone())`.
    /// 3. similar[0].content == entry.content → `Skip` (duplicate).
    /// 4. similar.len() == 1 → `Supersede { reason: Refinement }`.
    /// 5. similar.len() >= 2 → `Supersede { reason: Merge }`.
    pub fn reconcile(&self, agent_id: &str, entry: &MemoryEntry) -> MemoryAction {
        if entry.entry_type == MemoryType::UserPreference {
            return MemoryAction::Insert(entry.clone());
        }
        let similar = self
            .index
            .find_similar(agent_id, &entry.content, self.threshold);
        if similar.is_empty() {
            return MemoryAction::Insert(entry.clone());
        }
        if similar[0].content == entry.content {
            return MemoryAction::Skip;
        }
        let reason = if similar.len() == 1 {
            SupersessionReason::Refinement
        } else {
            SupersessionReason::Merge
        };
        MemoryAction::Supersede {
            old_id: similar[0].id.clone(),
            new_entry: entry.clone(),
            reason,
        }
    }
}

/// Build the unsized-`S` form from a concrete impl. Helper exists because
/// `Arc<Reconciler<ConcreteIndex>>` does NOT auto-coerce to `Arc<Reconciler<dyn
/// SimilarityIndex + Send + Sync>>` (Rust's auto-Unsize rule for nominal
/// structs requires the type parameter in the LAST field only; Reconciler's
/// `index: Arc<S>` precedes `threshold: f64`). The helper erases at the inner
/// `Arc<S>` level (where Arc-to-dyn coercion IS permitted for `Sized` `S:
/// Trait`), then constructs a fresh outer `Reconciler`.
impl Reconciler<dyn SimilarityIndex + Send + Sync> {
    pub fn from_concrete<S: SimilarityIndex + Send + Sync + 'static>(
        index: Arc<S>,
        threshold: f64,
    ) -> Arc<Reconciler<dyn SimilarityIndex + Send + Sync>> {
        let erased: Arc<dyn SimilarityIndex + Send + Sync> = index;
        Arc::new(Reconciler {
            index: erased,
            threshold,
        })
    }
}

/// Test-side `SimilarityIndex` stub with Jaccard-on-tokens similarity.
/// Tokenization: lowercase + split on whitespace; sets compared by `|A ∩ B| /
/// |A ∪ B|`. Tracks a `call_count` for tests that want to assert the index was
/// or was not consulted (e.g. AC-11 user-preference branch skips the index).
pub struct InMemorySimilarityIndex {
    seed: Mutex<Vec<MemoryEntry>>,
    call_count: std::sync::atomic::AtomicU64,
}

impl InMemorySimilarityIndex {
    pub fn new() -> Self {
        Self {
            seed: Mutex::new(Vec::new()),
            call_count: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn add(&self, entry: MemoryEntry) {
        let mut guard = self
            .seed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.push(entry);
    }

    pub fn call_count(&self) -> u64 {
        self.call_count.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Default for InMemorySimilarityIndex {
    fn default() -> Self {
        Self::new()
    }
}

fn tokenize(s: &str) -> HashSet<String> {
    s.split_whitespace().map(|t| t.to_lowercase()).collect()
}

fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

impl SimilarityIndex for InMemorySimilarityIndex {
    fn find_similar(&self, agent_id: &str, content: &str, threshold: f64) -> Vec<MemoryEntry> {
        self.call_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let guard = self
            .seed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let q = tokenize(content);
        guard
            .iter()
            .filter(|e| e.agent_id == agent_id)
            .filter(|e| jaccard(&q, &tokenize(&e.content)) >= threshold)
            .cloned()
            .collect()
    }
}

// ── The relation-judged reconcile (PRD §11.4 steps 4–5, §11.5.1) ──

/// PRD §11.4 step 4: a new fact whose vector is closer than this (cosine, strictly above) to
/// a file row's vector of the same model is held by that file, and is not stored.
pub const FILE_DEDUPE_THRESHOLD: f64 = 0.9;

/// The most file rows step 4 compares a new fact with: the most recently modified ones, as
/// many as recall compares a query with (MODULE-010 ⑮).
pub const FILE_DEDUPE_ROWS: usize = 1024;

/// The most new facts of one turn end steps 4–5 embed; the others are stored as they are.
/// Each is one embedding request, and the agent's next turn waits for the turn end.
pub const RECONCILE_FACTS_PER_TURN_END: usize = 16;

/// The most sources a merged entry keeps ([`merged_entry`]); the oldest go first.
pub const MAX_MERGED_SOURCES: usize = 32;

/// The most tags a merged entry keeps ([`merged_entry`]); the oldest go first.
pub const MAX_MERGED_TAGS: usize = 32;

/// How a new fact relates to the stored fact most like it (PRD §11.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FactRelation {
    /// The new fact says nothing the stored one does not: it is skipped.
    Duplicate,
    /// Both cannot hold: the new fact supersedes the stored one.
    Contradiction,
    /// The new fact adds to the stored one: `merged`, which says what both say, supersedes it.
    Supplement { merged: String },
}

/// One pair a [`RelationJudge`] is asked about: a stored fact and a new one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationQuestion {
    pub existing: String,
    pub new: String,
}

/// A [`RelationJudge`] call that gave no answer: the new facts are added as they are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelationJudgeError(pub String);

impl std::fmt::Display for RelationJudgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RelationJudgeError {}

/// The model call of PRD §11.5.1 — `classify_memory_relation`, with `merge_memories` in the
/// same answer for a supplement — for every pair a turn end found, in one call. Production
/// wires a gateway adapter that asks as the agent, on its own route; cap-memory has no
/// model dependency.
#[async_trait::async_trait]
pub trait RelationJudge: Send + Sync {
    /// One answer per question, in order: `None` where the judge gave none for it.
    async fn judge(
        &self,
        questions: &[RelationQuestion],
    ) -> Result<Vec<Option<FactRelation>>, RelationJudgeError>;
}

/// The cosine similarity of two vectors: 0 when their lengths differ, or either is empty or
/// all zero.
pub fn cosine(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let (mut dot, mut norm_a, mut norm_b) = (0f64, 0f64, 0f64);
    for (x, y) in a.iter().zip(b) {
        let (x, y) = (f64::from(*x), f64::from(*y));
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    if norm_a == 0.0 || norm_b == 0.0 {
        return 0.0;
    }
    let similarity = dot / (norm_a.sqrt() * norm_b.sqrt());
    if similarity.is_finite() {
        similarity
    } else {
        0.0
    }
}

/// Whether two entries say the same words: the texts compared with each run of whitespace
/// read as one space, and none at either end. Case counts.
pub fn same_text(a: &str, b: &str) -> bool {
    a.split_whitespace().eq(b.split_whitespace())
}

/// The entry that supersedes `old` when `new` supplements it (PRD §11.5.1): `new` with the
/// `merged` text, the sources of both (`old`'s first, then `new`'s it does not have; past
/// [`MAX_MERGED_SOURCES`] the oldest go) and the tags of both the same way (past
/// [`MAX_MERGED_TAGS`]). A tag that reads as the provenance tag only a hand-over sets is not
/// carried over: the store refuses an entry that has one.
pub fn merged_entry(old: &MemoryEntry, new: &MemoryEntry, merged: String) -> MemoryEntry {
    let mut entry = new.clone();
    entry.content = merged;
    let mut sources = old.sources.clone();
    for source in &new.sources {
        if !sources.contains(source) {
            sources.push(source.clone());
        }
    }
    if sources.len() > MAX_MERGED_SOURCES {
        sources.drain(..sources.len() - MAX_MERGED_SOURCES);
    }
    entry.sources = sources;
    let mut tags: Vec<String> = Vec::new();
    for tag in old.tags.iter().chain(&new.tags) {
        if !crate::store::reads_as_handed_over(tag) && !tags.contains(tag) {
            tags.push(tag.clone());
        }
    }
    if tags.len() > MAX_MERGED_TAGS {
        tags.drain(..tags.len() - MAX_MERGED_TAGS);
    }
    entry.tags = tags;
    entry
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::{MemoryStatus, MemoryType};

    fn fact_entry(id: &str, content: &str) -> MemoryEntry {
        MemoryEntry {
            id: id.into(),
            agent_id: "agent".into(),
            entry_type: MemoryType::Fact,
            content: content.into(),
            tags: vec![],
            created_at: "1970-01-01T00:00:00Z".into(),
            task_origin: None,
            is_active: true,
            superseded_by: None,
            status: MemoryStatus::Active,
            supersession_reason: None,
            cluster_id: None,
            sources: vec![],
        }
    }

    fn pref_entry(id: &str, content: &str) -> MemoryEntry {
        MemoryEntry {
            entry_type: MemoryType::UserPreference,
            ..fact_entry(id, content)
        }
    }

    #[test]
    fn user_preference_always_inserts() {
        let idx = Arc::new(InMemorySimilarityIndex::new());
        idx.add(pref_entry("p1", "I prefer concise"));
        let reconciler = Reconciler::new(idx.clone(), DEFAULT_THRESHOLD);
        let new = pref_entry("p2", "I prefer verbose");
        match reconciler.reconcile("agent", &new) {
            MemoryAction::Insert(e) => assert_eq!(e.id, "p2"),
            other => panic!("expected Insert, got {:?}", other),
        }
        assert_eq!(
            idx.call_count(),
            0,
            "find_similar must NOT be called for user-preference branch"
        );
    }

    #[test]
    fn empty_index_returns_insert() {
        let idx = Arc::new(InMemorySimilarityIndex::new());
        let reconciler = Reconciler::new(idx, DEFAULT_THRESHOLD);
        let new = fact_entry("f1", "Rust is memory-safe");
        assert!(matches!(
            reconciler.reconcile("agent", &new),
            MemoryAction::Insert(_)
        ));
    }

    #[test]
    fn identical_content_returns_skip() {
        let idx = Arc::new(InMemorySimilarityIndex::new());
        idx.add(fact_entry("f0", "Rust is memory-safe"));
        let reconciler = Reconciler::new(idx, DEFAULT_THRESHOLD);
        let new = fact_entry("f1", "Rust is memory-safe");
        assert!(matches!(
            reconciler.reconcile("agent", &new),
            MemoryAction::Skip
        ));
    }

    #[test]
    fn single_high_similarity_returns_supersede_refinement() {
        let idx = Arc::new(InMemorySimilarityIndex::new());
        idx.add(fact_entry("f0", "Rust is memory-safe"));
        let reconciler = Reconciler::new(idx, 0.5);
        let new = fact_entry("f1", "Rust is memory-safe and fast");
        match reconciler.reconcile("agent", &new) {
            MemoryAction::Supersede { old_id, reason, .. } => {
                assert_eq!(old_id, "f0");
                assert_eq!(reason, SupersessionReason::Refinement);
            }
            other => panic!("expected Supersede{{Refinement}}, got {:?}", other),
        }
    }

    #[test]
    fn multi_cluster_returns_supersede_merge() {
        let idx = Arc::new(InMemorySimilarityIndex::new());
        idx.add(fact_entry("f0", "Rust is fast"));
        idx.add(fact_entry("f1", "Rust runs fast"));
        let reconciler = Reconciler::new(idx, 0.3);
        let new = fact_entry("f2", "Rust is fast and safe");
        match reconciler.reconcile("agent", &new) {
            MemoryAction::Supersede { reason, .. } => {
                assert_eq!(reason, SupersessionReason::Merge);
            }
            other => panic!("expected Supersede{{Merge}}, got {:?}", other),
        }
    }

    #[test]
    fn agent_isolation() {
        let idx = Arc::new(InMemorySimilarityIndex::new());
        idx.add(fact_entry("f0", "Rust is memory-safe"));
        // Different agent — should be invisible to find_similar
        let reconciler = Reconciler::new(idx, DEFAULT_THRESHOLD);
        let mut other = fact_entry("f1", "Rust is memory-safe");
        other.agent_id = "agent:other".into();
        // For agent "other", index has no entries → Insert.
        assert!(matches!(
            reconciler.reconcile("agent:other", &other),
            MemoryAction::Insert(_)
        ));
    }

    #[test]
    fn from_concrete_builds_erased_reconciler() {
        let idx = Arc::new(InMemorySimilarityIndex::new());
        let erased: Arc<Reconciler<dyn SimilarityIndex + Send + Sync>> =
            Reconciler::from_concrete(idx, DEFAULT_THRESHOLD);
        let new = fact_entry("f1", "anything");
        // Just exercise the dispatch path:
        let _ = erased.reconcile("agent", &new);
    }

    #[test]
    fn cosine_is_zero_where_it_cannot_compare() {
        assert!((cosine(&[1.0, 2.0], &[2.0, 4.0]) - 1.0).abs() < 1e-9);
        assert!(cosine(&[1.0, 0.0], &[0.0, 1.0]).abs() < 1e-9);
        assert!((cosine(&[1.0, 0.0], &[-1.0, 0.0]) + 1.0).abs() < 1e-9);
        assert_eq!(cosine(&[1.0], &[1.0, 0.0]), 0.0, "lengths differ");
        assert_eq!(cosine(&[], &[]), 0.0, "empty");
        assert_eq!(cosine(&[0.0, 0.0], &[1.0, 0.0]), 0.0, "all zero");
        assert_eq!(cosine(&[f32::NAN, 1.0], &[1.0, 1.0]), 0.0, "not a number");
    }

    #[test]
    fn same_text_reads_whitespace_runs_as_one_space() {
        assert!(same_text("Rust is  memory-safe", " Rust is\nmemory-safe\t"));
        assert!(!same_text("Rust is memory-safe", "rust is memory-safe"));
        assert!(!same_text("Rust is memory-safe", "Rust is memory safe"));
    }

    #[test]
    fn a_merged_entry_keeps_the_sources_and_tags_of_both() {
        use crate::knowledge::MemorySource;
        let source = |task: &str, turn: u32| MemorySource::TaskTurn {
            task_id: task.into(),
            turn,
        };
        let mut old = fact_entry("old", "The budget is 4200 euros");
        old.sources = vec![source("t1", 1), source("t2", 3)];
        old.tags = vec!["budget".into(), "from-agent:child".into(), "garden".into()];
        let mut new = fact_entry("new", "The budget covers the tools");
        new.task_origin = Some("t3".into());
        new.sources = vec![source("t2", 3), source("t3", 2)];
        new.tags = vec!["garden".into(), "tools".into()];
        let merged = merged_entry(&old, &new, "The 4200 euro budget covers the tools".into());
        assert_eq!(merged.id, "new");
        assert_eq!(merged.content, "The 4200 euro budget covers the tools");
        assert_eq!(merged.task_origin.as_deref(), Some("t3"));
        assert_eq!(
            merged.sources,
            vec![source("t1", 1), source("t2", 3), source("t3", 2)]
        );
        assert_eq!(merged.tags, vec!["budget", "garden", "tools"]);

        // Past the caps the oldest go.
        old.sources = (0..MAX_MERGED_SOURCES as u32)
            .map(|t| source("t1", t))
            .collect();
        old.tags = (0..MAX_MERGED_TAGS).map(|t| format!("tag-{t}")).collect();
        let merged = merged_entry(&old, &new, "merged".into());
        assert_eq!(merged.sources.len(), MAX_MERGED_SOURCES);
        assert_eq!(merged.sources.first(), Some(&source("t1", 2)));
        assert_eq!(merged.sources.last(), Some(&source("t3", 2)));
        assert_eq!(merged.tags.len(), MAX_MERGED_TAGS);
        assert_eq!(merged.tags.first().map(String::as_str), Some("tag-2"));
        assert_eq!(merged.tags.last().map(String::as_str), Some("tools"));
    }
}

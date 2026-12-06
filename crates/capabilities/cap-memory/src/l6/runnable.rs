//! `L6Runnable` — the concrete CONTRACT-102 `L6Handler` (Slice C). MODULE-011
//! §1.3.6. The runnable owns BOTH entry points: `handle()` performs Steps 1–5
//! (pure-compute Steps 1–4 → lease-loss gate → persistence Step 5
//! flush/commit/emit) and returns `L6Outcome`; `on_component_finished()`
//! performs Step 6 (event-driven late-`component.finished` match-then-clear
//! with `lease_id`-mismatch mis-clearing defense). "The background runnable
//! runs 6 steps in order" (AC-14) is this full lifecycle across the two
//! methods, traced verbatim against `L6_CANONICAL_STEPS` (anchored in
//! MODULE-011 §2.7, mirroring the §1.3.5 → `post_processor::CANONICAL_STEPS`
//! precedent).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use advance_shared_types::memory::{
    KnowledgeHealthSnapshot, L6Context, L6Cursor, L6Error, L6Handler, L6Outcome,
};
use async_trait::async_trait;

use crate::clock::Clock;
use crate::knowledge::{MemoryEntry, MemoryStatus, MemoryType};
use crate::skill_candidate::{SkillCandidate, SkillCandidateStore};
use crate::store::MemoryStore;

use super::batch_id::BatchIdSource;
use super::classifier::{
    ClusterClassification, L6ClassificationInput, L6Classifier, TaskRef, MAX_CLUSTERS,
    MAX_STALE_ENTRIES, MAX_TASK_EXTRACTS,
};
use super::cluster::L6ClusterBuilder;
use super::commit::{CommitFile, ContentKind, L6Committer};
use super::cursor::L6CursorStore;
use super::emit::{L6CompletedPayload, L6Delta, L6Emitter};
use super::knowledge_map::{
    build_map_with_tasks, parse_map, render_map, topic_slug_of, MapCluster, MapRead,
    MapTaskSynthesis, KNOWLEDGE_MAP_FILENAME,
};
use super::lease::LeaseStore;
use super::stale::{run_stale_detection, StaleStateSnapshot, StalenessProbe};
use super::synthesis::{
    should_synthesize, SynthesisGateResult, SynthesisGenerator, SynthesisInput, TaskSynthesisInput,
    TaskSynthesisOutput, MAX_SYNTHESES,
};

/// Canonical 6-step label list (AC-14 doc anchor — MODULE-011 §2.7
/// `L6_CANONICAL_STEPS`; mirrors `post_processor::CANONICAL_STEPS` ↔ §1.3.5).
/// `runnable.rs` traces these verbatim. Labels 1–5 are pushed by `handle()`;
/// label 6 by `on_component_finished()` on the matched path.
pub const L6_CANONICAL_STEPS: [&str; 6] = [
    "Step 1: Stale detection",
    "Step 2: Semantic clustering",
    "Step 3: Batch LLM call",
    "Step 4: Synthesis generation",
    "Step 5: Persistence phase (flush → commit → emit)",
    "Step 6: Clear lease",
];

/// Step 6 input (scheduler-delivered; slice C tests synthesize it directly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentFinished {
    pub component_id: String,
    pub lease_id: String,
}

/// §2.10 `memory.l6.lease_timeout_min` (10 min) — the TTL the runnable uses
/// when it needs to reason about lease validity.
pub const L6_LEASE_TTL: Duration = Duration::from_secs(600);

pub struct L6Runnable {
    pub component_id: String,
    pub clock: Arc<dyn Clock + Send + Sync>,
    pub batch_id_source: Arc<dyn BatchIdSource + Send + Sync>,
    pub store: Arc<MemoryStore>,
    pub lease: Arc<dyn LeaseStore + Send + Sync>,
    pub staleness: Arc<dyn StalenessProbe + Send + Sync>,
    pub cluster_builder: Arc<L6ClusterBuilder>,
    pub classifier: Arc<dyn L6Classifier + Send + Sync>,
    /// Writes a topic's synthesis. `None` (the `new` default): Step 4 writes none and every
    /// topic of the map has no `path` — no generator writes a real one yet.
    pub synthesis_gen: Option<Arc<dyn SynthesisGenerator + Send + Sync>>,
    pub committer: Arc<dyn L6Committer + Send + Sync>,
    pub emitter: Arc<dyn L6Emitter + Send + Sync>,
    pub cursor_store: Arc<L6CursorStore>,
    trace: Arc<Mutex<Vec<String>>>,
    sub_trace_5: Arc<Mutex<Vec<String>>>,
    stale_state: Arc<Mutex<StaleStateSnapshot>>,
    /// The memory root the per-agent folders are in (the store's: `<home>/.agent/memory`).
    /// `None` (the `new` default): Step 5b writes no file and commits the flat
    /// `.agent/memory/...` vpaths (the in-memory tests + AC-15). `Some(root)` (set via
    /// [`L6Runnable::with_fs_root`] by the composition root): Step 5b writes
    /// `_knowledge_map.yaml` and the syntheses under `<root>/<slug(agent)>/`, beside the
    /// agent's `knowledge.jsonl`, and commits their absolute paths.
    fs_root: Option<PathBuf>,
    /// slice wave6-laneB: optional skill-candidate producer store (rooted at
    /// `<mem_root>/_skill_candidates.jsonl` by the cli `attach_l6`). `None` (the
    /// `new` default) keeps Step-5a flushing ONLY the cursor (historical behaviour
    /// — all existing rootless/integration tests + AC-15 unchanged). `Some` (set via
    /// [`L6Runnable::with_skill_candidate_store`]) makes Step-5a append a candidate
    /// per `skill_health` stale/unhealthy entry (deterministic id ⇒ idempotent) and
    /// Step-5c emit `skill.candidate_generated`. See §3.8 note 21.
    skill_candidate_store: Option<Arc<SkillCandidateStore>>,
    /// Optional vector index used for semantic clustering and task-topic derivation.
    sqlite_index: Option<Arc<dyn crate::sqlite_index::SqliteIndex + Send + Sync>>,
    /// Optional active tasks directory used to read completed task summaries for synthesis.
    tasks_root: Option<PathBuf>,
}

impl L6Runnable {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        component_id: impl Into<String>,
        clock: Arc<dyn Clock + Send + Sync>,
        batch_id_source: Arc<dyn BatchIdSource + Send + Sync>,
        store: Arc<MemoryStore>,
        lease: Arc<dyn LeaseStore + Send + Sync>,
        staleness: Arc<dyn StalenessProbe + Send + Sync>,
        cluster_builder: Arc<L6ClusterBuilder>,
        classifier: Arc<dyn L6Classifier + Send + Sync>,
        committer: Arc<dyn L6Committer + Send + Sync>,
        emitter: Arc<dyn L6Emitter + Send + Sync>,
        cursor_store: Arc<L6CursorStore>,
    ) -> Self {
        Self {
            component_id: component_id.into(),
            clock,
            batch_id_source,
            store,
            lease,
            staleness,
            cluster_builder,
            classifier,
            synthesis_gen: None,
            committer,
            emitter,
            cursor_store,
            trace: Arc::new(Mutex::new(Vec::new())),
            sub_trace_5: Arc::new(Mutex::new(Vec::new())),
            stale_state: Arc::new(Mutex::new(StaleStateSnapshot::default())),
            // Rootless by default (no file written, flat vpaths); the composition root
            // sets the memory root with `with_fs_root`.
            fs_root: None,
            // No candidate production unless set with `with_skill_candidate_store`.
            skill_candidate_store: None,
            sqlite_index: None,
            tasks_root: None,
        }
    }

    /// Set the memory root (the store's), so Step 5b writes `_knowledge_map.yaml` and the
    /// syntheses under `<root>/<slug(agent)>/` and commits their absolute paths.
    pub fn with_fs_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.fs_root = Some(root.into());
        self
    }

    /// Set the generator of the topics' syntheses (Step 4).
    pub fn with_synthesis(mut self, generator: Arc<dyn SynthesisGenerator + Send + Sync>) -> Self {
        self.synthesis_gen = Some(generator);
        self
    }

    /// slice wave6-laneB: attach a skill-candidate producer store so Step-5a appends
    /// candidates promoted from the classifier's `skill_health` (stale/unhealthy →
    /// candidate) + Step-5c emits `skill.candidate_generated`. Absent ⇒ no candidate
    /// production (the historical cursor-only Step-5a flush). Consuming builder
    /// (mirrors `with_fs_root`).
    pub fn with_skill_candidate_store(mut self, store: Arc<SkillCandidateStore>) -> Self {
        self.skill_candidate_store = Some(store);
        self
    }

    /// Attach the durable SQLite index so Step 2 clusters by stored embedding vectors.
    pub fn with_sqlite_index(
        mut self,
        index: Arc<dyn crate::sqlite_index::SqliteIndex + Send + Sync>,
    ) -> Self {
        self.sqlite_index = Some(index);
        self
    }

    /// Attach the active tasks directory so Step 4 synthesizes eligible completed tasks.
    pub fn with_tasks_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.tasks_root = Some(root.into());
        self
    }

    pub fn trace_snapshot(&self) -> Vec<String> {
        self.trace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn sub_trace_5(&self) -> Vec<String> {
        self.sub_trace_5
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn push(&self, label: &str) {
        self.trace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(label.to_string());
    }

    fn push5(&self, label: &str) {
        self.sub_trace_5
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(label.to_string());
    }

    /// Step 6 — the runnable's event-driven late-`component.finished`
    /// match-then-clear (§1.3.6 step 6). The scheduler delivers a (possibly
    /// late / possibly stale) `component.finished` for a known agent — the
    /// agent the runnable's `handle()` ran for — so this method is
    /// agent-scoped. Matches `ev.component_id == self.component_id` AND
    /// `ev.lease_id` against the agent's CURRENT live lease token; on full
    /// match, token-checked `release` + push the "Step 6: Clear lease"
    /// canonical label. On mismatch (a previously-aborted L6 run delivering a
    /// stale `lease_id`) OR no live lease → NO-OP, the live lease is NOT
    /// cleared (mis-clearing defense). Returns true iff the lease was cleared.
    /// This is the only Step 6 entry point (slice-C tests + the scheduler
    /// drive it directly).
    pub fn on_component_finished(&self, agent_id: &str, ev: &ComponentFinished) -> bool {
        if ev.component_id != self.component_id {
            return false;
        }
        let now = self.clock.now();
        match self.lease.current_token(agent_id, now) {
            Some(tok) if tok == ev.lease_id => {
                let cleared = self.lease.release(agent_id, &ev.lease_id);
                if cleared {
                    self.push(L6_CANONICAL_STEPS[5]); // "Step 6: Clear lease"
                }
                cleared
            }
            // Stale lease_id (previously-aborted run) OR no live lease →
            // no-op (mis-clearing defense).
            _ => false,
        }
    }

    /// Note a failed run in the agent's cursor (the wait before the next try; `pending_batch`
    /// when the commit failed). A cursor that cannot be written keeps the note in memory, and
    /// is logged. The runtime notes so a run that panicked or ran out of its time.
    pub fn note_failure(&self, agent_id: &str, pending_batch: Option<&str>) {
        if let Err(e) = self
            .cursor_store
            .record_failure(agent_id, self.clock.now(), pending_batch)
        {
            eprintln!(
                "cap-memory: the L6 cursor of {agent_id} was not written after a failure: {e}"
            );
        }
    }

    /// A consolidated preference of batch `batch_id`. Its id names the batch and the whole
    /// content (its first characters, then a digest), so two preferences of a run that
    /// begin alike are two entries.
    fn build_pref_entry(
        &self,
        agent_id: &str,
        content: &str,
        batch_id: &str,
        handed_over_origin: Option<&str>,
    ) -> MemoryEntry {
        let mut tags = vec![
            format!("{}{batch_id}", crate::store::L6_BATCH_TAG_PREFIX),
            "consolidated".into(),
        ];
        if let Some(origin) = handed_over_origin {
            tags.push(format!("{}{origin}", crate::store::FROM_AGENT_TAG_PREFIX));
        }
        MemoryEntry {
            id: format!(
                "l6-pref-{}-{}-{}",
                batch_id,
                sanitize_id(content),
                content_digest(content)
            ),
            agent_id: agent_id.to_string(),
            entry_type: MemoryType::UserPreference,
            content: content.to_string(),
            tags,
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
}

/// `syntheses/<name>.md`, the name of ASCII letters, digits, `-` and `_`: the syntheses L6
/// writes, and the only ones rollback-memory restores or removes.
pub(crate) fn is_synthesis_path(path: &str) -> bool {
    path.strip_prefix("syntheses/")
        .and_then(|rest| rest.strip_suffix(".md"))
        .is_some_and(|name| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// The first 12 hex digits of the SHA-256 of `content`.
fn content_digest(content: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(content.as_bytes())
        .iter()
        .take(6)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sanitize_id(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    cleaned.chars().take(24).collect()
}

/// SAT-C adversarial r1 (#5): refuse to write L6 artifacts through a pre-planted
/// SYMLINKED directory. A non-existent dir is fine (`atomic_write`'s
/// `create_dir_all` creates it); an existing symlink dir is rejected so a rooted
/// write cannot escape `<mem_root>/<slug(agent)>/`. Uses `symlink_metadata` (does
/// NOT follow the link), mirroring the SAT-B audit-r15 `persistence::ensure_agent_dir`
/// hardening. (A residual create-then-write TOCTOU remains — full closure needs
/// `openat`/`O_NOFOLLOW` — accepted, consistent with the rest of the memory write
/// path; the tree is owner-only 0700 / not guest-reachable.)
fn reject_symlinked_dir(dir: &std::path::Path) -> Result<(), L6Error> {
    if let Ok(md) = std::fs::symlink_metadata(dir) {
        if md.file_type().is_symlink() {
            return Err(L6Error::StorageError(format!(
                "refusing L6 write through a symlinked dir: {}",
                dir.display()
            )));
        }
    }
    Ok(())
}

#[async_trait]
impl L6Handler for L6Runnable {
    async fn handle(&self, ctx: L6Context) -> Result<L6Outcome, L6Error> {
        let agent = ctx.agent_id.clone();
        // A run whose commit failed left its batch id in the cursor: the retry reuses it, so
        // what it writes again is found by it (PRD §11.3.3 retry idempotency).
        let batch_id = ctx
            .cursor
            .as_ref()
            .and_then(|c| c.pending_batch_id.clone())
            .filter(|b| super::cursor::is_batch_id(b))
            .unwrap_or_else(|| self.batch_id_source.next());
        let l6_commit_ts = self.clock.now();
        let now = l6_commit_ts;
        // The rows the agent's knowledge holds as the run reads it (the cursor's offset).
        let rows_at_start = self.store.row_count(&agent) as u64;

        // Per-run reset: stale_state is NEVER a cross-run freshness cache
        // (AC-23 non-regression).
        *self
            .stale_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = StaleStateSnapshot::default();

        // ───── Steps 1–4: no persisted MEMORY-STORE side effects ─────
        // (no flush/commit/emit, no store-content mutation). NB (slice
        // wave6-laneB): the Step-3 classify-failure path MAY token-checked-release
        // the lease (the 216 retry shape) — a control-state action, not a
        // store-content mutation, so this invariant is unaffected.
        // Step 1 — stale detection (pure: compute the report; the
        // status→Orphaned mutation is applied in 5b commit).
        self.push(L6_CANONICAL_STEPS[0]);
        let report = run_stale_detection(&self.store, &agent, self.staleness.as_ref());
        let partial_set: std::collections::HashSet<String> =
            report.partial_stale_ids.iter().cloned().collect();

        // Active snapshot for clustering/synthesis (taken once, pure). Handed-over entries
        // participate only when the agent's current model route is private.
        let allow_handed_over = self.store.allows_handed_over(&agent);
        let active: Vec<MemoryEntry> = self
            .store
            .list(&agent)
            .into_iter()
            .filter(|e| e.is_active && crate::store::usable_on_route(e, allow_handed_over))
            .collect();
        let stale_ids: std::collections::HashSet<String> =
            report.stale_ids.iter().cloned().collect();

        // Step 2 — semantic clustering (uses stored vectors when an index is wired, with
        // CJK-aware token-Jaccard fallback).
        self.push(L6_CANONICAL_STEPS[1]);
        let entry_vectors = self.load_agent_vectors(&agent, &active);
        let assignments = self.cluster_builder.build_clusters_with_vectors(
            &active,
            &batch_id,
            entry_vectors.as_ref(),
        );

        // Step 3 — batch LLM classification (clamped to §2.10 caps; pure).
        self.push(L6_CANONICAL_STEPS[2]);
        let by_id: HashMap<&str, &MemoryEntry> =
            active.iter().map(|e| (e.id.as_str(), e)).collect();
        let clusters_with_entries: Vec<_> = assignments
            .iter()
            .take(MAX_CLUSTERS)
            .map(|a| {
                let entries: Vec<MemoryEntry> = a
                    .entry_ids
                    .iter()
                    .filter_map(|id| by_id.get(id.as_str()).map(|e| (*e).clone()))
                    .collect();
                (a.clone(), entries)
            })
            .collect();
        let stale_candidates: Vec<MemoryEntry> = active
            .iter()
            .filter(|e| stale_ids.contains(&e.id))
            .take(MAX_STALE_ENTRIES)
            .cloned()
            .collect();
        let prev_completed = self
            .cursor_store
            .read(&agent)
            .or_else(|| ctx.cursor.clone())
            .map(|c| c.last_l6_completed_tasks)
            .unwrap_or(0);
        let completed_records =
            self.cursor_store
                .completed_tasks_since(&agent, prev_completed, MAX_TASK_EXTRACTS);
        let completed_tasks: Vec<TaskRef> = completed_records
            .iter()
            .map(|r| TaskRef {
                task_id: r.task_id.clone(),
                turns: r.total_turns,
            })
            .collect();
        let cls_input = L6ClassificationInput {
            agent_id: agent.clone(),
            batch_id: batch_id.clone(),
            stale_candidates,
            clusters: clusters_with_entries.clone(),
            completed_tasks,
        };
        // Step 3 — the classification. On a failure (the transport, or an answer outside the
        // schema) nothing was written yet: the lease is cleared — a token-checked release, a
        // no-op when the lease is already lost, so it never clears a lease this run does not
        // own — and the cursor waits before the next try (the wait doubles with each failure
        // in a row). The error goes back to the spawner, which emits `component.error`. A
        // lease release is control state, not a store mutation, so the Steps 1–4 "no store
        // side effects" invariant above still holds.
        let cls_out = match self.classifier.classify(&cls_input).await {
            Ok(out) => out,
            Err(e) => {
                self.lease.release(&agent, &ctx.lease_token);
                self.note_failure(&agent, None);
                return Err(e);
            }
        };

        // Step 4 — synthesis generation (5-gate per cluster + completed-task syntheses,
        // sharing max 3 per run; pure — collect planned syntheses, written in 5b).
        // A per-synthesis LLM failure skips that synthesis and preserves the 3a writes.
        self.push(L6_CANONICAL_STEPS[3]);
        let mut planned: Vec<(String /*cluster_id*/, super::synthesis::Synthesis)> = Vec::new();
        let mut planned_tasks: Vec<TaskSynthesisOutput> = Vec::new();
        for (assignment, entries) in &clusters_with_entries {
            let Some(generator) = self.synthesis_gen.as_ref() else {
                break;
            };
            if planned.len() >= MAX_SYNTHESES {
                break;
            }
            // Override status→Orphaned for this-run stale members so gate (e)
            // fires for entries detected stale in THIS run.
            let view: Vec<MemoryEntry> = entries
                .iter()
                .map(|e| {
                    if stale_ids.contains(&e.id) {
                        let mut c = e.clone();
                        c.status = MemoryStatus::Orphaned;
                        c
                    } else {
                        e.clone()
                    }
                })
                .collect();
            let classification = cls_out
                .cluster_decisions
                .get(&assignment.cluster_id)
                .copied()
                .unwrap_or(ClusterClassification::Consistent);
            if let SynthesisGateResult::Pass = should_synthesize(&view, classification) {
                match generator
                    .generate(&SynthesisInput {
                        cluster_id: assignment.cluster_id.clone(),
                        topic_slug: topic_slug_of(&assignment.cluster_id),
                        entries: view,
                    })
                    .await
                {
                    Ok(synth) => {
                        if is_synthesis_path(&synth.path) {
                            planned.push((assignment.cluster_id.clone(), synth));
                        }
                    }
                    Err(reason) => {
                        eprintln!(
                            "cap-memory: L6 topic synthesis for {} skipped: {reason}",
                            assignment.cluster_id
                        );
                    }
                }
            }
        }
        if let (Some(generator), Some(tasks_root)) = (&self.synthesis_gen, &self.tasks_root) {
            let generated_at_str = crate::clock::rfc3339_z(now);
            for rec in &completed_records {
                if planned.len() + planned_tasks.len() >= MAX_SYNTHESES {
                    break;
                }
                let summary_path = tasks_root
                    .join(&rec.task_id)
                    .join(crate::task_storage::TASK_SUMMARY_FILENAME);
                let Some(summary) =
                    crate::post_processor::read_existing_summary_for_check(&summary_path)
                else {
                    continue;
                };
                if summary.findings.len() < 3
                    || advance_shared_types::token_estimate::estimate_text_tokens(&summary.brief)
                        < 100
                {
                    continue;
                }
                let derived_topics = self.derive_task_topics(
                    &agent,
                    &rec.task_id,
                    &summary,
                    &clusters_with_entries,
                    entry_vectors.as_ref(),
                );
                let has_handed_over = active.iter().any(|e| {
                    e.task_origin.as_deref() == Some(rec.task_id.as_str())
                        && crate::store::handed_over_from(e).is_some()
                });
                let input = TaskSynthesisInput {
                    task_id: rec.task_id.clone(),
                    title: summary.meta.title.clone(),
                    brief: summary.brief.clone(),
                    key_decisions: summary
                        .key_decisions
                        .iter()
                        .map(|d| d.content.clone())
                        .collect(),
                    findings: summary.findings.iter().map(|f| f.content.clone()).collect(),
                    generated_at: generated_at_str.clone(),
                    derived_topics,
                    has_handed_over,
                };
                match generator.generate_task(&input).await {
                    Ok(Some(tsynth)) if is_synthesis_path(&tsynth.path) => {
                        planned_tasks.push(tsynth);
                    }
                    Ok(_) => {}
                    Err(reason) => {
                        eprintln!(
                            "cap-memory: L6 task synthesis for {} skipped: {reason}",
                            rec.task_id
                        );
                    }
                }
            }
        }

        // ───── LEASE-LOSS GATE — ONCE, BEFORE the persistence phase ─────
        // (Round-2 Warning-2): a lost lease aborts with ZERO MEMORY-STORE side
        // effects (no flush/commit/emit, no store-content mutation). Steps 1–4
        // above mutate no store content, so that holds. (The Step-3 classify path
        // may have token-checked-released the lease on an LLM failure and returned
        // already — that release is control state, not store content.)
        // A run that lost its lease (it outlived the lease's time) is a failed run: the next
        // waits ([`Self::note_failure`]), else each lease's end would pay for a classification.
        match self.lease.current_token(&agent, now) {
            Some(tok) if tok == ctx.lease_token => {}
            _ => {
                self.note_failure(&agent, None);
                return Err(L6Error::LeaseLost);
            }
        }

        // ───── Step 5 — persistence phase (flush → commit → emit) ─────
        self.push(L6_CANONICAL_STEPS[4]);

        // 5a flush — `_knowledge_cursor.yaml` + (slice wave6-laneB) the
        // `_skill_candidates.jsonl` producer flush when a candidate store is wired.
        // (`_skill_health.yaml` flush stays deferred.)
        self.push5("5a flush");
        // The cursor's watermarks move to this run, with its batch id pending until the
        // commit succeeds. A flush that fails stops the run before 4b, and the lease stays
        // until it times out (PRD §11.3.3 failure compensation: 4a); the failure is noted
        // in the cursor in memory, so the next run waits.
        let previous = self
            .cursor_store
            .read(&agent)
            .or_else(|| ctx.cursor.clone())
            .unwrap_or_else(L6Cursor::initial);
        let next_completed = previous
            .last_l6_completed_tasks
            .saturating_add(completed_records.len() as u64);
        self.cursor_store
            .flush(
                &agent,
                L6Cursor {
                    last_l6_at: l6_commit_ts,
                    last_l6_knowledge_offset: rows_at_start,
                    last_l6_completed_tasks: next_completed,
                    consecutive_failures: previous.consecutive_failures,
                    next_attempt_at: None,
                    pending_batch_id: Some(batch_id.clone()),
                },
            )
            .map_err(|e| {
                self.note_failure(&agent, None);
                L6Error::StorageError(e.to_string())
            })?;

        // slice wave6-laneB (186): promote skill candidates from the classifier's
        // real `skill_health` (status `stale`/`unhealthy` → candidate) into the
        // append-only `_skill_candidates.jsonl`. The description is STRICTLY
        // run-invariant (derived only from the (skill, status) pair — no batch_id /
        // timestamp / ordering), so `candidate_id` (sha256 of name+description) is
        // stable across runs ⇒ `append_generated` dedups (no double-write on an
        // `l6_batch_id` retry) and the JSONL cannot grow unbounded. Append is
        // BEST-EFFORT — a per-candidate writer error (oversize / io) is skipped and
        // never fails the consolidation (an auxiliary producer output). This is a
        // runtime-private 5a flush (NOT rolled back on a 5b commit failure); the
        // `skill.candidate_generated` emit happens at 5c only on full success.
        // `generated` carries the NEWLY-appended (candidate_id, skill_name) for 5c.
        //
        // Emit delivery is AT-MOST-ONCE, intentionally (adversarial r6 W-16-2, Info):
        // a 5b commit failure returns before 5c, and the run-invariant candidate_id
        // means a later retry's `append_generated` dedups (Ok(false)) → the candidate
        // is NOT re-collected here → its `skill.candidate_generated` event never re-emits.
        // The candidate itself is NEVER LOST — the 5a JSONL line persists on disk in the
        // runtime-private `_skill_candidates.jsonl` (which is NOT part of the L6 git
        // commit file set — it is a runtime store, not a committed memory artifact) and
        // stays discoverable via `list-skill-candidates`; only the push NOTIFICATION is
        // at-most-once, matching the sibling `memory.l6_completed` emit-on-success
        // posture. Re-emitting from the still-pending set instead would SPAM the event
        // every L6 cycle for any never-resolved candidate, so the "newly appended this
        // run" gate is deliberate.
        let mut generated_candidates: Vec<(String, String)> = Vec::new();
        if let Some(store) = &self.skill_candidate_store {
            for h in &cls_out.skill_health {
                if !matches!(h.status.as_str(), "stale" | "unhealthy") {
                    continue;
                }
                let cand = SkillCandidate::new(
                    h.skill.clone(),
                    format!(
                        "L6 consolidation flagged skill '{}' as {}; candidate for review.",
                        h.skill, h.status
                    ),
                );
                match store.append_generated(&cand) {
                    // newly appended → emit at 5c
                    Ok(true) => generated_candidates.push((cand.candidate_id, h.skill.clone())),
                    // idempotent (already known, e.g. an l6_batch retry) → no re-emit
                    Ok(false) => {}
                    // best-effort: skip a writer error; never fail the consolidation
                    Err(_) => {}
                }
            }
        }

        // 5b commit. A failure here (StorageError / GitCommitFailed) keeps the lease (PRD
        // §11.3.3 failure compensation: 4b — the lease is not cleared and the next L6
        // retries the commit): the cursor keeps the batch id pending and waits before the
        // retry, which reuses the batch id. The 5a flush and any 5b store mutations already
        // applied are NOT rolled back; retry idempotency rests on l6_batch_id (AC-32).
        // See §3.8 note 16(d).
        self.push5("5b commit");
        #[allow(clippy::type_complexity)]
        let written: Result<((u32, u32, u32, bool), Vec<CommitFile>), L6Error> = (|| {
            // (i) stale → Orphaned (the §1.3.6 "stale detection failed" persisted
            //     status mutation).
            for id in &report.stale_ids {
                self.store
                    .mark_orphaned(&agent, id)
                    .map_err(|e| L6Error::StorageError(format!("{e:?}")))?;
            }
            // (ii) cluster_id writeback (journaled). Iterate the SAME
            // MAX_CLUSTERS-capped set Step 3 classified (clusters_with_entries),
            // NOT the raw `assignments` — so cluster_deltas counts exactly the
            // clusters that received a classification decision (no asymmetric
            // take-cap; clusters 11+ are neither classified nor written).
            let contested_ids: HashSet<&str> = cls_out
                .cluster_decisions
                .iter()
                .filter(|(_, c)| **c == ClusterClassification::Contested)
                .map(|(id, _)| id.as_str())
                .collect();
            let mut cluster_deltas = 0u32;
            for (a, _) in &clusters_with_entries {
                cluster_deltas = cluster_deltas.saturating_add(1);
                let is_contested = contested_ids.contains(a.cluster_id.as_str());
                for eid in &a.entry_ids {
                    self.store
                        .write_cluster_id(&agent, eid, &a.cluster_id, l6_commit_ts)
                        .map_err(|e| L6Error::StorageError(format!("{e:?}")))?;
                    if is_contested && !stale_ids.contains(eid) {
                        let _ = self.store.mark_contested(&agent, eid);
                    }
                }
            }
            // (iii) consolidated_preferences append (tagged l6_batch:{id}). A retry of a
            //     batch the knowledge holds already writes none of them (PRD §11.3.3); in
            //     one run, a preference given twice is written once (one id per content).
            //     When the classified clusters held handed-over entries, consolidated
            //     preferences inherit that provenance so a later non-private route withholds
            //     them too.
            let handed_over_origin: Option<String> = clusters_with_entries
                .iter()
                .flat_map(|(_, es)| es.iter())
                .find_map(|e| crate::store::handed_over_from(e).map(str::to_string));
            let mut entries_written = 0u32;
            if !self.store.holds_batch(&agent, &batch_id) {
                for pref in &cls_out.consolidated_preferences {
                    let entry = self.build_pref_entry(
                        &agent,
                        pref,
                        &batch_id,
                        handed_over_origin.as_deref(),
                    );
                    let appended = self
                        .store
                        .append_consolidated_preference(&agent, entry, l6_commit_ts)
                        .map_err(|e| L6Error::StorageError(format!("{e:?}")))?;
                    if appended.is_some() {
                        entries_written = entries_written.saturating_add(1);
                    }
                }
            }
            // (iv) the syntheses and the map. The map lists the clusters this run
            //     classified as they stand after (i)–(iii) (PRD §11.3.3 4b); it is written,
            //     with the syntheses, beside the agent's knowledge.jsonl when rooted.
            let syntheses_written =
                u32::try_from(planned.len() + planned_tasks.len()).unwrap_or(u32::MAX);
            let current: HashMap<String, MemoryEntry> = self
                .store
                .list(&agent)
                .into_iter()
                .map(|e| (e.id.clone(), e))
                .collect();
            let contested: HashSet<&str> = cls_out
                .cluster_decisions
                .iter()
                .filter(|(_, c)| **c == ClusterClassification::Contested)
                .map(|(id, _)| id.as_str())
                .collect();
            let map_clusters: Vec<MapCluster> = clusters_with_entries
                .iter()
                .map(|(a, _)| MapCluster {
                    cluster_id: a.cluster_id.clone(),
                    entries: a
                        .entry_ids
                        .iter()
                        .filter_map(|id| current.get(id).cloned())
                        .collect(),
                    contested: contested.contains(a.cluster_id.as_str()),
                    synthesis_path: planned
                        .iter()
                        .find(|(cid, _)| *cid == a.cluster_id)
                        .map(|(_, synth)| synth.path.clone()),
                    summary_override: cls_out.topic_summaries.get(&a.cluster_id).cloned(),
                })
                .collect();
            let mut task_syntheses_for_map: Vec<(MapTaskSynthesis, Option<std::time::SystemTime>)> =
                Vec::new();
            let new_task_ids: HashSet<&str> =
                planned_tasks.iter().map(|t| t.task_id.as_str()).collect();
            if let Some(root) = &self.fs_root {
                let dir = root.join(crate::persistence::slug(&agent));
                if let Ok(existing_text) = std::fs::read_to_string(dir.join(KNOWLEDGE_MAP_FILENAME))
                {
                    if let MapRead::Map(prev_doc) = parse_map(&existing_text) {
                        for prev_ts in prev_doc.task_syntheses {
                            if new_task_ids.contains(prev_ts.task_id.as_str()) {
                                continue;
                            }
                            let still_on_disk = prev_ts.path.as_deref().is_some_and(|p| {
                                is_synthesis_path(p)
                                    && std::fs::symlink_metadata(dir.join(p))
                                        .is_ok_and(|m| m.file_type().is_file())
                            });
                            if still_on_disk {
                                task_syntheses_for_map.push((prev_ts, None));
                            }
                        }
                    }
                }
            }
            for tsynth in &planned_tasks {
                task_syntheses_for_map.push((
                    MapTaskSynthesis {
                        task_id: tsynth.task_id.clone(),
                        path: Some(tsynth.path.clone()),
                        summary: tsynth.summary.clone(),
                        freshness: None,
                        derived_topics: tsynth.derived_topics.clone(),
                        has_handed_over: tsynth.has_handed_over,
                    },
                    crate::clock::parse_rfc3339(&tsynth.generated_at).or(Some(now)),
                ));
            }
            let map = build_map_with_tasks(now, map_clusters, task_syntheses_for_map, |e| {
                self.store.last_access(&agent, &e.id)
            });
            let mut map_written = false;
            let mut invalidated_paths: Vec<(PathBuf, String)> = Vec::new();
            if let Some(root) = &self.fs_root {
                let dir = root.join(crate::persistence::slug(&agent));
                // A symlinked agent folder (or `syntheses/`) is refused: a write through it
                // would land outside the memory root.
                reject_symlinked_dir(&dir)?;
                reject_symlinked_dir(&dir.join("syntheses"))?;
                // PRD §11.3.3 invalidation: when a topic has contested or orphaned entries,
                // delete any existing topic synthesis file so stale prose cannot linger on disk.
                for topic in &map.topics {
                    if topic.issues.is_none() {
                        continue;
                    }
                    let rel = format!("syntheses/{}.md", topic.slug);
                    if !is_synthesis_path(&rel) {
                        continue;
                    }
                    let full = dir.join(&rel);
                    if std::fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_file())
                        && std::fs::remove_file(&full).is_ok()
                    {
                        invalidated_paths.push((full, rel));
                    }
                }
                let yaml = render_map(&map).map_err(|e| {
                    L6Error::StorageError(format!("{KNOWLEDGE_MAP_FILENAME} serialize: {e}"))
                })?;
                crate::persistence::atomic_write(
                    &dir.join(KNOWLEDGE_MAP_FILENAME),
                    yaml.as_bytes(),
                )
                .map_err(|e| {
                    L6Error::StorageError(format!("{KNOWLEDGE_MAP_FILENAME} write: {e:?}"))
                })?;
                map_written = true;
                for (_, synth) in &planned {
                    crate::persistence::atomic_write(
                        &dir.join(&synth.path),
                        synth.content.as_bytes(),
                    )
                    .map_err(|e| {
                        L6Error::StorageError(format!("synthesis write {}: {e:?}", synth.path))
                    })?;
                }
                for tsynth in &planned_tasks {
                    crate::persistence::atomic_write(
                        &dir.join(&tsynth.path),
                        tsynth.content.as_bytes(),
                    )
                    .map_err(|e| {
                        L6Error::StorageError(format!("synthesis write {}: {e:?}", tsynth.path))
                    })?;
                }
            }
            // (v) commit. ROOTED → absolute on-disk paths (matching the per-slug
            // store layout + the just-written files; ACCEPTED-only). ROOTLESS →
            // the historical flat `.agent/memory/...` vpaths over ALL `planned`
            // (preserves the in-memory-committer test contract). §3.8 note 19(a/f).
            let files: Vec<CommitFile> = if let Some(root) = &self.fs_root {
                let dir = root.join(crate::persistence::slug(&agent));
                let mut v: Vec<CommitFile> = Vec::new();
                let kj = dir.join("knowledge.jsonl");
                if kj.exists() {
                    v.push(CommitFile {
                        vpath: kj.to_string_lossy().into_owned(),
                        content_kind: ContentKind::KnowledgeJsonl,
                    });
                }
                let km_path = dir.join("_knowledge_map.yaml");
                if km_path.exists() {
                    v.push(CommitFile {
                        vpath: km_path.to_string_lossy().into_owned(),
                        content_kind: ContentKind::KnowledgeMapYaml,
                    });
                }
                for (_, synth) in &planned {
                    let p = dir.join(&synth.path);
                    if p.exists() {
                        v.push(CommitFile {
                            vpath: p.to_string_lossy().into_owned(),
                            content_kind: ContentKind::Synthesis {
                                path: synth.path.clone(),
                            },
                        });
                    }
                }
                for tsynth in &planned_tasks {
                    let p = dir.join(&tsynth.path);
                    if p.exists() {
                        v.push(CommitFile {
                            vpath: p.to_string_lossy().into_owned(),
                            content_kind: ContentKind::Synthesis {
                                path: tsynth.path.clone(),
                            },
                        });
                    }
                }
                for (full, rel) in invalidated_paths {
                    v.push(CommitFile {
                        vpath: full.to_string_lossy().into_owned(),
                        content_kind: ContentKind::Synthesis { path: rel },
                    });
                }
                v
            } else {
                let mut v = vec![
                    CommitFile {
                        vpath: ".agent/memory/knowledge.jsonl".into(),
                        content_kind: ContentKind::KnowledgeJsonl,
                    },
                    CommitFile {
                        vpath: ".agent/memory/_knowledge_map.yaml".into(),
                        content_kind: ContentKind::KnowledgeMapYaml,
                    },
                ];
                for (_, synth) in &planned {
                    v.push(CommitFile {
                        vpath: format!(".agent/memory/{}", synth.path),
                        content_kind: ContentKind::Synthesis {
                            path: synth.path.clone(),
                        },
                    });
                }
                for tsynth in &planned_tasks {
                    v.push(CommitFile {
                        vpath: format!(".agent/memory/{}", tsynth.path),
                        content_kind: ContentKind::Synthesis {
                            path: tsynth.path.clone(),
                        },
                    });
                }
                v
            };
            Ok((
                (
                    cluster_deltas,
                    entries_written,
                    syntheses_written,
                    map_written,
                ),
                files,
            ))
        })();
        let committed = match written {
            Ok((counts, files)) => self
                .committer
                .commit(&agent, &batch_id, &files)
                .await
                .map(|_| counts)
                .map_err(|e| L6Error::GitCommitFailed(e.to_string())),
            Err(e) => Err(e),
        };
        let (cluster_deltas, entries_written, syntheses_written, map_written) = match committed {
            Ok(v) => v,
            Err(e) => {
                self.note_failure(&agent, Some(&batch_id));
                return Err(e);
            }
        };
        if let Err(e) = self.cursor_store.record_success(&agent) {
            eprintln!("cap-memory: the L6 cursor of {agent} was not written after the commit: {e}");
        }

        // 5c emit — single snapshot computation (shared by the event payload
        // and the L6Outcome return; §3.8 note 3).
        self.push5("5c emit");
        *self
            .stale_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = StaleStateSnapshot {
            partial_stale_ids: partial_set.clone(),
        };
        let snapshot: KnowledgeHealthSnapshot =
            super::health_snapshot::compute_health_snapshot(&self.store, &agent, &partial_set, now);
        let contested_clusters = cls_out
            .cluster_decisions
            .values()
            .filter(|&&c| c == ClusterClassification::Contested)
            .count() as u32;
        let delta = L6Delta {
            clusters_merged: cluster_deltas,
            entries_pruned: 0, // §3.8 note 4: no prune op in the 6-step flow
            syntheses_generated: syntheses_written,
            contested_clusters,
            orphaned_entries: report.stale_ids.len() as u32,
        };
        // slice wave6-laneB (186): emit `skill.candidate_generated` for each NEWLY
        // appended candidate (5a-appended, 5b-commit-succeeded), BEFORE
        // `memory.l6_completed` per the §1.4.6 step-5c ordering. Default no-op on
        // emitters that don't override it (InMemoryEmitter captures, EventBusL6Emitter fires).
        for (candidate_id, skill_name) in &generated_candidates {
            self.emitter
                .emit_skill_candidate_generated(&agent, candidate_id, skill_name);
        }
        self.emitter.emit_l6_completed(L6CompletedPayload {
            agent_id: agent.clone(),
            batch_id: batch_id.clone(),
            // Slice D: PRD §15.3.22-mandated `lease_id` on the wire. The live
            // lease token is already in scope at this emit site (also used by
            // the §1.3.6-step-6 lease-loss gate above).
            lease_id: ctx.lease_token.clone(),
            delta,
            snapshot: snapshot.clone(),
        });

        // RETURN — CONTRACT-102 L6Outcome (≠ L6CompletedPayload; shares the
        // one `snapshot`). §3.8 note 3 / Round-4 Warning-2.
        Ok(L6Outcome {
            entries_written,
            syntheses_written,
            knowledge_map_updated: map_written,
            cluster_deltas,
            health_snapshot: snapshot,
        })
    }
}

impl L6Runnable {
    /// Load active entries' stored vectors sharing the agent's newest/dominant embedding model.
    fn load_agent_vectors(
        &self,
        agent: &str,
        active: &[MemoryEntry],
    ) -> Option<HashMap<String, Vec<f32>>> {
        let index = self.sqlite_index.as_ref()?;
        let active_ids: HashSet<&str> = active.iter().map(|e| e.id.as_str()).collect();
        let rows = index.list_memory_for_agent(agent);
        let mut model_counts: HashMap<&str, (usize, &str)> = HashMap::new();
        for row in &rows {
            if !active_ids.contains(row.memory_id.as_str()) {
                continue;
            }
            let Some(emb) = row.embedding.as_ref().filter(|v| !v.is_empty()) else {
                continue;
            };
            let _ = emb;
            let model = row.embedding_model.as_deref().unwrap_or("");
            let entry = model_counts
                .entry(model)
                .or_insert((0, row.updated_at.as_str()));
            entry.0 += 1;
            if row.updated_at.as_str() > entry.1 {
                entry.1 = row.updated_at.as_str();
            }
        }
        let chosen_model = model_counts
            .into_iter()
            .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| a.1 .1.cmp(b.1 .1)))
            .map(|(m, _)| m.to_string())?;
        let mut map = HashMap::new();
        for row in rows {
            if !active_ids.contains(row.memory_id.as_str()) {
                continue;
            }
            if row.embedding_model.as_deref().unwrap_or("") != chosen_model {
                continue;
            }
            if let Some(emb) = row.embedding.filter(|v| !v.is_empty()) {
                map.insert(row.memory_id, emb);
            }
        }
        (!map.is_empty()).then_some(map)
    }

    /// Derive topic slugs related to a completed task via centroid cosine (`>= 0.70`) or tag match.
    fn derive_task_topics(
        &self,
        agent: &str,
        task_id: &str,
        summary: &crate::summary::Summary,
        clusters: &[(super::cluster::ClusterAssignment, Vec<MemoryEntry>)],
        entry_vectors: Option<&HashMap<String, Vec<f32>>>,
    ) -> Vec<String> {
        let task_vec = self
            .sqlite_index
            .as_ref()
            .and_then(|ix| ix.get_task(agent, task_id))
            .and_then(|row| row.brief_embedding)
            .filter(|v| !v.is_empty());
        let text_lower = format!(
            "{} {}",
            summary.brief.to_lowercase(),
            summary
                .findings
                .iter()
                .map(|f| f.content.to_lowercase())
                .collect::<Vec<_>>()
                .join(" ")
        );
        let mut out = Vec::new();
        for (assignment, entries) in clusters {
            let slug = topic_slug_of(&assignment.cluster_id);
            let mut matched = false;
            if let (Some(tv), Some(vmap)) = (&task_vec, entry_vectors) {
                let member_vecs: Vec<&Vec<f32>> = entries
                    .iter()
                    .filter_map(|e| vmap.get(&e.id))
                    .filter(|v| v.len() == tv.len())
                    .collect();
                if !member_vecs.is_empty() {
                    let dim = tv.len();
                    let mut centroid = vec![0.0_f32; dim];
                    for mv in &member_vecs {
                        for (c, &x) in centroid.iter_mut().zip(mv.iter()) {
                            *c += x;
                        }
                    }
                    let denom = member_vecs.len() as f32;
                    for c in &mut centroid {
                        *c /= denom;
                    }
                    if crate::reconcile::cosine(tv, &centroid) >= 0.70 {
                        matched = true;
                    }
                }
            }
            if !matched {
                matched = entries.iter().flat_map(|e| e.tags.iter()).any(|tag| {
                    !tag.starts_with(crate::store::FROM_AGENT_TAG_PREFIX)
                        && !tag.is_empty()
                        && text_lower.contains(&tag.to_lowercase())
                });
            }
            if matched && !out.contains(&slug) {
                out.push(slug);
            }
        }
        out
    }
}

#[cfg(test)]
mod adv_r1_tests {
    use super::{is_synthesis_path, reject_symlinked_dir};

    #[test]
    fn only_a_synthesis_file_in_its_folder_is_written() {
        assert!(is_synthesis_path("syntheses/pricing-2.md"));
        assert!(is_synthesis_path("syntheses/a_b.md"));
        for bad in [
            "syntheses/.md",
            "syntheses/../x.md",
            "syntheses/a/b.md",
            "../syntheses/a.md",
            "/syntheses/a.md",
            "syntheses/a.txt",
            "syntheses/é.md",
            "knowledge.jsonl",
        ] {
            assert!(!is_synthesis_path(bad), "{bad}");
        }
    }

    /// SAT-C adversarial r1 (#5): the rooted-write guard refuses a symlinked dir
    /// (would let a write escape the memory root) but allows a real or
    /// not-yet-created dir (the normal first-run path).
    #[test]
    fn reject_symlinked_dir_refuses_symlink_allows_real_and_missing() {
        let tmp = tempfile::tempdir().unwrap();
        // Missing dir → Ok (atomic_write's create_dir_all makes it on first run).
        assert!(reject_symlinked_dir(&tmp.path().join("missing")).is_ok());
        // Real dir → Ok.
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        assert!(reject_symlinked_dir(&real).is_ok());
        // Symlinked dir → Err (refused before any write).
        #[cfg(unix)]
        {
            let target = tmp.path().join("target");
            std::fs::create_dir(&target).unwrap();
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(
                reject_symlinked_dir(&link).is_err(),
                "a pre-planted symlinked dir must be refused"
            );
        }
    }
}

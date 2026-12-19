//! cap-memory — MODULE-011 memory-system.
//!
//! Core surfaces:
//! - `agent-memory` WIT host bindings (5 host fns: `remember` / `recall` /
//!   `forget` / `recall-at` / `rollback-memory`) registered via
//!   [`host_fn::register_agent_memory`] under capability `"memory"` /
//!   namespace `"advance:runtime/agent-memory@0.1.0"`.
//! - Memory write/read main flow: [`store::MemoryStore`] (in-memory `new()` /
//!   persistent `open()` over per-agent `knowledge.jsonl`; both
//!   **retention-bounded** — see `store.rs` / MODULE-011 §2.7) +
//!   [`reconcile::Reconciler`] with the deterministic four-branch `MemoryAction`
//!   algebra (`Insert` / `Skip` / `Supersede{Refinement}` / `Supersede{Merge}`).
//! - LLM extraction pipeline: post-processor Step 2 via the internal
//!   [`extractor::BatchExtractor`] trait + [`cooldown::FailureCooldown`], with a
//!   mechanical-digest fallback on `LlmFailure` (AC-09 partial degrade).
//! - L6 cross-task consolidation ([`l6`]), the `SqliteIndex` seam
//!   ([`sqlite_index`] in-memory stub + [`sqlite_index_rusqlite`] durable), and
//!   skill-candidate production ([`skill_candidate`]).
//!
//! The internal traits [`extractor::BatchExtractor`] /
//! [`reconcile::SimilarityIndex`] / [`clock::Clock`] stay INSIDE this crate —
//! NOT promoted to `shared-types`. ARCHITECTURE.md §6.1 contract registry is
//! unchanged (CONTRACT-100 already declared).

pub mod clock;
pub mod content_index;
pub mod cooldown;
pub mod embedder;
pub mod embedding_upkeep;
pub mod epoch;
pub mod events;
pub mod extractor;
pub mod host_fn;
pub mod knowledge;
pub mod l6;
pub mod layout_move;
pub mod persistence;
pub mod post_processor;
pub mod reconcile;
pub mod rollback;
pub mod search_ingest;
pub mod skill_candidate;
pub mod sqlite_index;
mod sqlite_index_content;
pub mod sqlite_index_rusqlite;
pub mod store;
pub mod summary;
pub mod task_storage;
pub mod turn_index;
pub mod turn_log;
pub mod wit_error;
pub mod wit_impl;

pub use clock::{clock_now_rfc3339_z, Clock, MutableClock, SystemClock};
pub use content_index::{
    content_embedding_text, modified_stamp, preview_of, read_preview, scan_workspace,
    ContentIndexRow, ContentStamp, ContentVector, Preview, ReadFailures, ScannedFile,
    WorkspaceScan, CONTENT_PREVIEW_BYTES, CONTENT_READS_PER_SCAN, CONTENT_SCAN_MAX_DEPTH,
    CONTENT_SCAN_MAX_FILES,
};
pub use cooldown::{FailureCooldown, DEFAULT_COOLDOWN_SECS};
pub use embedder::{Embedder, EmbedderError, StubEmbedder, STUB_EMBEDDING_DIM};
pub use embedding_upkeep::{
    EmbeddingUpkeep, Standing, VectorRow, CATCH_UP_TIME, EMBEDDING_REST, VECTORS_PER_TURN_END,
};
pub use epoch::{
    EpochDraft, EpochGenerator, EpochGeneratorError, EpochRequest, EpochTurn, EPOCH_CALL_TIME,
};
pub use events::{
    l6_completed_event, l6_consolidation_due_event, memory_forget_event, memory_recall_at_event,
    memory_recall_event, memory_remember_event, memory_rollback_event, noop_bus, preview,
    task_completed_event, NoopEventBus, MEMORY_FORGET, MEMORY_L6_COMPLETED,
    MEMORY_L6_CONSOLIDATION_DUE, MEMORY_RECALL, MEMORY_RECALL_AT, MEMORY_REMEMBER, MEMORY_ROLLBACK,
    TASK_COMPLETED,
};
pub use extractor::{
    BatchExtractor, BatchExtractorError, DescriptionUpdate, Extraction, ExtractionContext,
    StubBatchExtractor,
};
pub use host_fn::{
    register_agent_memory, register_agent_memory_with_git,
    register_agent_memory_with_git_and_policy, register_agent_memory_with_rollback,
    DirectMemoryHandlers, CAPABILITY, NAMESPACE,
};
pub use knowledge::{
    Freshness, LineRange, MemoryEntry, MemoryError, MemorySource, MemoryStatus, MemoryType,
    SupersessionReason, MANUAL_SOURCE_TASK,
};
pub use l6::{
    compute_health_snapshot, list_contested, list_orphaned, list_partial_stale,
    render_task_synthesis_markdown, render_topic_synthesis_markdown, should_synthesize,
    task_synthesis_path, BatchIdSource, ClusterAssignment, ClusterClassification,
    CompletedTaskRecord, ComponentFinished, EventBusL6Emitter, FailingCommitter, FileBlobResolver,
    FixedBatchIdSource, InMemoryCommitter, InMemoryEmitter, InMemoryLeaseStore,
    InMemoryStalenessProbe, KnowledgeMapDoc, L6ClassificationInput, L6ClassificationOutput,
    L6Classifier, L6ClusterBuilder, L6CommitError, L6Committer, L6CompletedPayload, L6CursorError,
    L6CursorStore, L6Delta, L6EmitError, L6Emitter, L6Runnable, L6TriggerEvaluator,
    L6TriggerThresholds, LeaseDecision, LeaseState, LeaseStore, PendingTaskCompletion,
    ResolverStalenessProbe, SkillHealthFile, SkillHealthWriteError, SkillHealthWriter,
    SkillHealthYamlEntry, StaleDetectionReport, StaleStateSnapshot, StalenessJudgment,
    StalenessProbe, StubL6Classifier, StubSynthesisGenerator, Synthesis, SynthesisGate,
    SynthesisGateResult, SynthesisGenerator, SynthesisInput, TaskRef, TaskSynthesisInput,
    TaskSynthesisOutput, TriggerCond, TriggerOutcome, UuidBatchIdSource, COMPLETED_TASKS_FILENAME,
    KNOWLEDGE_CURSOR_FILENAME, L6_CANONICAL_STEPS, SKILL_HEALTH_FILENAME,
};
pub use layout_move::{
    adopt_legacy_memory_folders, looks_like_slug_dir_name, MemoryLayout, MigrationReport,
    LEGACY_ORPHANS_DIR_NAME,
};
pub use persistence::{
    slug as agent_dir_slug, KnowledgeJsonlStore, PersistError,
    DEFAULT_MAX_INACTIVE_BYTES_PER_AGENT, DEFAULT_MAX_INACTIVE_PER_AGENT, KNOWLEDGE_JSONL_FILENAME,
    MAX_LINE_BYTES,
};
pub use post_processor::{
    default_task_partition, is_default_task_partition, CatchUpError, Components,
    DescriptionIndexer, IndexedDescription, L6Dispatch, L6Hold, L6RunControl, L6Start,
    PostProcessor, TurnSettlement, TurnSettlementSource,
};
pub use reconcile::{
    cosine, merged_entry, same_text, FactRelation, InMemorySimilarityIndex, MemoryAction,
    Reconciler, RelationJudge, RelationJudgeError, RelationQuestion, SimilarityIndex,
    DEFAULT_THRESHOLD, FILE_DEDUPE_ROWS, FILE_DEDUPE_THRESHOLD, MAX_MERGED_SOURCES,
    MAX_MERGED_TAGS, RECONCILE_FACTS_PER_TURN_END,
};
pub use rollback::{
    is_rollback_path, remove_l6_views, MemoryGitRestore, MemorySnapshot, RollbackPorts,
    ROLLBACK_GIT_PATHS,
};
pub use search_ingest::{memory_search_docs, MemorySearchDoc};
pub use skill_candidate::{
    compute_candidate_id, Resolution, SkillCandidate, SkillCandidateError, SkillCandidateEvent,
    SkillCandidateStore, SKILL_CANDIDATES_FILENAME,
};
pub use sqlite_index::{
    is_recallable_status, InMemorySqliteIndex, IndexUnavailable, MemoryIndexRow, SqliteIndex,
    TaskIndexRow, TurnIndexRow, MAX_INDEX_ROWS_PER_TABLE, MEMORY_VECTORS_READ, RECENT_TURN_WINDOW,
};
pub use sqlite_index_rusqlite::{RusqliteSqliteIndex, SqliteIndexError};
pub use store::{
    handed_over_from, usable_on_route, ActiveCount, ForgetError, HandedOver, HandedOverGate,
    L6JournalEntry, L6JournalField, MemoryId, MemoryStore, RolledBack,
    DEFAULT_MAX_ACTIVE_PER_AGENT, FROM_AGENT_TAG_PREFIX, MAX_ENTRY_BYTES,
};
pub use summary::{
    fallback_topic_title, has_cjk_char, is_placeholder_task_title, sanitize_topic_title,
    Confidence, Correction, Finding, KeyDecision, Summary, SummaryMeta, TitleSource, MAX_FINDINGS,
    MAX_KEY_DECISIONS, MAX_SUMMARY_ITEM_CHARS, MAX_TOPIC_TITLE_ASCII_CHARS,
    MAX_TOPIC_TITLE_CJK_CHARS,
};
pub use task_storage::{
    TASK_DECOMPOSITION_FILENAME, TASK_LLM_TURNS_FILENAME, TASK_STORAGE_DIR_TEMPLATE,
    TASK_STORAGE_FILES, TASK_STORAGE_OPTIONAL_FILES, TASK_STORAGE_REQUIRED_FILES,
    TASK_SUMMARY_FILENAME, TASK_TURN_INDEX_FILENAME,
};
pub use turn_index::{
    apply_turn_digest, build_turn_digest, CorrectionDrift, Epoch, GitAssociation, Importance,
    LogOffset, PreferenceSignal, ReadFileVersion, RecurringPattern, TurnEntry, TurnIndex,
    TurnIndexMeta, MECHANICAL_TURN_DIGEST,
};
pub use wit_error::{wit_memory_error_to_json, wit_memory_error_to_val, WitMemoryError};
pub use wit_impl::memory_entry_to_json;

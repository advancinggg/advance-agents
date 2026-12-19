//! 9-step post-processor pipeline implementing CONTRACT-103
//! `PostProcessorHook` from `advance-shared-types`. MODULE-011 §1.3.5.
//!
//! Slice B wires the `Components` bundle (extractor / reconciler / store /
//! cooldown / clock) into Step 2 (cooldown-gated `BatchExtractor` call with
//! mechanical-digest fallback) and Step 5 (`Reconciler::reconcile` →
//! `MemoryStore::apply_action`). `PostProcessor::new()` keeps slice A's
//! trace-only default (`components: None`) so the canonical-9-step trace
//! contract holds for both slice A baseline tests and slice B new tests.
//!
//! Real `.meta.yaml` write-back (Step 3), file-dedup via SQLite (Step 4),
//! persistent jsonl append (Step 6), summary.yaml + turn-index.yaml on-disk
//! write (Step 7), SQLite index upserts (Step 8), and L6 hot-path evaluation
//! (Step 9) are `waived_scope` for slice B and remain trace-only stubs.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use advance_runtime::host_registry::HostRegistry;
use advance_shared_types::mailbox::{ActionResult, Message};
use advance_shared_types::memory::{L6Cursor, PostProcessorError, PostProcessorHook};
use advance_shared_types::token_estimate::tokens_from_bytes_u32;
use advance_shared_types::traits::EventBusEmit;
use advance_shared_types::turn_log::{TurnTranscriptSource, TURN_LOG_FILENAME};
use async_trait::async_trait;
use uuid::Uuid;

use std::time::Duration;

use crate::clock::Clock;
use crate::content_index::{
    content_embedding_text, read_preview, scan_workspace, ContentIndexRow, ContentStamp,
    ContentVector, Preview, ReadFailures, ScannedFile, CONTENT_READS_PER_SCAN,
};
use crate::cooldown::FailureCooldown;
use crate::embedder::{Embedder, EmbedderError, StubEmbedder};
use crate::embedding_upkeep::{
    EmbeddingUpkeep, Standing, VectorRow, CATCH_UP_TIME, VECTORS_PER_TURN_END,
};
use crate::extractor::{BatchExtractor, BatchExtractorError, Extraction, ExtractionContext};
use crate::knowledge::{MemoryEntry, MemorySource, MemoryStatus, MemoryType, SupersessionReason};
use crate::l6::cursor::L6CursorStore;
use crate::l6::emit::L6Emitter;
use crate::l6::lease::{LeaseDecision, LeaseStore, DEFAULT_LEASE_TTL_SECS};
use crate::l6::trigger::L6TriggerEvaluator;
use crate::reconcile::{
    cosine, merged_entry, same_text, FactRelation, MemoryAction, Reconciler, RelationJudge,
    RelationQuestion, SimilarityIndex, FILE_DEDUPE_ROWS, FILE_DEDUPE_THRESHOLD,
    RECONCILE_FACTS_PER_TURN_END,
};
use crate::sqlite_index::{
    is_recallable_status, InMemorySqliteIndex, IndexUnavailable, MemoryIndexRow, SqliteIndex,
    TaskIndexRow, TurnIndexRow, RECENT_TURN_WINDOW,
};
use crate::store::MemoryStore;
use crate::summary::{
    fallback_topic_title, is_placeholder_task_title, sanitize_topic_title, Confidence, Summary,
    SummaryMeta, TitleSource,
};
use crate::task_storage::{TASK_SUMMARY_FILENAME, TASK_TURN_INDEX_FILENAME};
use crate::turn_index::{
    apply_turn_digest, GitAssociation, Importance, LogOffset, TurnEntry, TurnIndex, TurnIndexMeta,
};
use crate::turn_log::{
    append_turn_log_known_with_meta, bump_references, fill_turn_features, prompt_from_payload,
    KnownLogs, LoggedTurn, TurnLogMeta, FAILED_TURN_NOTE, TURN_CANCELLED_NOTE,
};

/// 9 canonical step labels — verbatim from MODULE-011 §1.3.5.
const STEP_1: &str = "Step 1: Collect changes";
const STEP_2: &str = "Step 2: Batch LLM call (or fallback)";
const STEP_3: &str = "Step 3: Write-back descriptions (update .meta.yaml)";
const STEP_4: &str = "Step 4: File dedup check";
const STEP_5: &str = "Step 5: Memory reconciliation";
const STEP_6: &str = "Step 6: Write knowledge.jsonl";
const STEP_7: &str = "Step 7: Update summary.yaml + turn-index.yaml";
const STEP_8: &str = "Step 8: Update SQLite indexes";
const STEP_9: &str = "Step 9: Evaluate L6 conditions";

pub const CANONICAL_STEPS: [&str; 9] = [
    STEP_1, STEP_2, STEP_3, STEP_4, STEP_5, STEP_6, STEP_7, STEP_8, STEP_9,
];

/// SAT-D Step-3 DoS bound: max changed-file descriptions indexed per turn. The
/// `ex.descriptions` vector is LLM-produced; each entry drives a file read + an
/// LLM/VLM round-trip + a `.meta.yaml` write, so the per-turn fan-out is capped
/// defensively. Matches the cli `EXTRACTION_SCHEMA` `maxItems` (64) bound.
pub const MAX_INDEXED_DESCRIPTIONS_PER_TURN: usize = 64;

/// How Step 9 starts an L6 run (PRD §11.3.3 L6 stage 2: a background runnable — the
/// turn never waits for it). The runtime's runner implements it; it lives outside
/// cap-memory because the runner owns the tasks, the `component.*` events (from
/// `advance-scheduler`) and the cancelling. The MODULE-019 EventBus has no `subscribe`, so
/// the runnable is not started by the `memory.l6_consolidation_due` event: Step 9 starts it
/// straight after the event is out. `Components.l6_handler == None` ⇒ Step 9 emits the
/// event and starts nothing. See §3.8 note 19.
pub trait L6Dispatch: Send + Sync {
    /// Take the slot a run of `agent_id`'s L6 needs (the runtime runs one at a time), or
    /// `None` when it is taken: Step 9 then leaves L6 to a later turn end.
    fn try_reserve(&self, agent_id: &str) -> Option<Box<dyn L6Start>>;
}

/// A slot [`L6Dispatch::try_reserve`] took. Dropping it unused frees the slot.
pub trait L6Start: Send {
    /// Start the run, which holds the lease `lease_token`, in the background.
    fn start(self: Box<Self>, lease_token: String);
}

/// Holds an agent's L6: rollback-memory holds it while it restores the memory files, so no
/// run writes over what it restores. The runtime's runner implements it.
#[async_trait]
pub trait L6RunControl: Send + Sync {
    /// Hold `agent_id`'s L6: its run, if one is going, is cancelled and has ended when this
    /// returns, and no run of it starts until the hold returned is dropped.
    async fn hold(&self, agent_id: &str) -> L6Hold;
}

/// A hold on an agent's L6 ([`L6RunControl::hold`]): no run of it starts until it is
/// dropped.
pub struct L6Hold(#[allow(dead_code)] Box<dyn std::any::Any + Send + Sync>);

impl L6Hold {
    /// The hold `release` keeps: dropping `release` lets the agent's runs start again.
    pub fn new(release: impl std::any::Any + Send + Sync) -> Self {
        Self(Box::new(release))
    }
}

impl std::fmt::Debug for L6Hold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("L6Hold")
    }
}

/// One indexed file description produced by [`DescriptionIndexer`]: the
/// NORMALIZED workspace-relative path the impl actually resolved (so the
/// caller's `FileRef.vpath` + idempotency key are alias-stable — `./a.png`,
/// `a.png`, `dir//a.png` collapse to one key) plus the produced description.
#[derive(Clone, Debug)]
pub struct IndexedDescription {
    pub vpath: String,
    pub description: String,
}

/// SAT-D: Step-3 per-changed-file description-indexing seam. cap-memory has
/// ZERO cap-llm/cap-fs dep, so the impl lives at the cli composition root
/// (`VlmDescriptionIndexer`). Given a changed file's (raw, possibly aliased,
/// LLM-produced/UNTRUSTED) path, the impl confines+normalizes it, resolves
/// bytes+MIME, routes by MIME — text→LLM (CONTRACT-081 `chat`),
/// image/pdf→VLM (CONTRACT-082 `extract_description`), binary/unknown→no-index
/// — writes the description back to the file's `.meta.yaml` (CONTRACT-010/012
/// `MetaMaintainer::update_entry_meta`), and returns the normalized vpath +
/// description. `None` ⇒ rejected/private/hidden path, binary/unknown MIME,
/// empty output, or a soft failure (NEVER fatal to the turn). `Components.
/// description_indexer == None` keeps Step-3 a documented no-op (pre-SAT-D
/// behaviour, preserving the 9-step trace + the AC-44 trace-only guard).
#[async_trait]
pub trait DescriptionIndexer: Send + Sync {
    async fn index_description(&self, agent_id: &str, path: &str) -> Option<IndexedDescription>;
}

/// Host-recorded settlement metadata for a completed, cancelled, or failed turn (CONTRACT-263):
/// token/cost usage summed across the turn's model calls, any redacted failure class, and any
/// inbound quote-reply reference.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TurnSettlement {
    pub usage: Option<advance_shared_types::turn_log::TurnUsageRecord>,
    pub failure_class: Option<String>,
    pub reply_to: Option<advance_shared_types::turn_log::TurnReplyLog>,
}

/// Source from which the post-processor drains a turn's [`TurnSettlement`] by inbound
/// `message_id` (implemented by `runtime-compose`'s `ReplyRegistry`).
pub trait TurnSettlementSource: Send + Sync {
    fn take_turn_settlement(&self, agent_id: &str, message_id: &str) -> Option<TurnSettlement>;
}

/// Cross-collaborator wiring bundle. The `store` field is shared by reference
/// between this PostProcessor (writes via Step 5) and the `agent-memory` WIT
/// host handlers (reads via `recall`/`recall-at`; writes via `remember`/
/// `forget`/`rollback-memory`). Production wiring is responsible for
/// constructing one `Components` bundle and passing the SAME
/// `Arc<MemoryStore>` to BOTH `PostProcessor::with_components` and
/// `Components::register_agent_memory` — the convenience method below
/// enforces this by construction.
///
/// **Send + Sync auto-trait note**: Rust does NOT propagate `Send + Sync` from
/// a trait's super-bounds onto a `dyn Trait` use-site; every `dyn Trait` field
/// below MUST spell `+ Send + Sync` explicitly. `Arc<dyn PostProcessorHook>`
/// in the scheduler wiring requires the entire field chain to be `Send + Sync`.
///
/// **Clone but NOT Default**: `Arc<dyn Trait>` is Clone (via Arc's blanket
/// Clone impl), so `derive(Clone)` works. `Default` is NOT derivable because
/// `Arc<dyn BatchExtractor + Send + Sync>` has no `Default`. `Debug` is also
/// manually impl'd, redacting trait-object fields (mirrors L6RunnableSpec).
#[derive(Clone)]
pub struct Components {
    pub extractor: Arc<dyn BatchExtractor + Send + Sync>,
    pub reconciler: Arc<Reconciler<dyn SimilarityIndex + Send + Sync>>,
    pub store: Arc<MemoryStore>,
    pub cooldown: Arc<FailureCooldown>,
    pub clock: Arc<dyn Clock + Send + Sync>,
    // ── Slice C: L6 Step 9 wiring ──
    pub trigger: Arc<L6TriggerEvaluator>,
    pub lease: Arc<dyn LeaseStore + Send + Sync>,
    pub l6_emitter: Arc<dyn L6Emitter + Send + Sync>,
    // ── Slice D: MODULE-019 EventBus (CONTRACT-180, consumed) for the
    // agent-memory WIT handlers' `memory.*` emission (Seam A). Spelled
    // `+ Send + Sync` to match the in-file `dyn Trait` convention. ──
    pub event_bus: Arc<dyn EventBusEmit + Send + Sync>,
    // ── Slice F: SQLite-index + Embedder seams (cap-memory-internal; NOT in
    // shared-types / NOT in ARCHITECTURE §6.1). Drives 4 public `sync_*` /
    // `bump_turn_reference` methods. Slice satB-postproc calls the `sync_*`
    // methods from `PostProcessor::run` Step 8 (when a tasks root is configured);
    // tests also drive these seams directly. See MODULE-011 §3.6 / §3.8 note 12. ──
    pub sqlite_index: Arc<dyn SqliteIndex + Send + Sync>,
    pub embedder: Arc<dyn Embedder + Send + Sync>,
    // ── The pacing of vector catch-up (embedding again a text that did not
    // change): rests after a failed request or a model change. Process memory;
    // clones of this bundle share it. See `embedding_upkeep`. ──
    pub embedding_upkeep: Arc<EmbeddingUpkeep>,
    // ── The files of each agent's workspace whose last read failed: a scan reads them
    // after the others, the one whose read failed longest ago first
    // (`content_index::ReadFailures`). Process memory; clones of this bundle share it. ──
    pub read_failures: Arc<ReadFailures>,
    // ── Slice G (m011-slice-g): L6 cursor store shared between Step-5a flush
    // (via `L6Runnable.cursor_store`) and WIT `rollback-memory` reset (via
    // `RollbackMemoryHandler.cursor_store`). See AC-18 cap-memory-half closure
    // in §3.8 note 13 + the cursor-store-sharing HARD REQUIREMENT in §3.6. ──
    pub cursor_store: Arc<L6CursorStore>,
    // ── The directory that holds the task directories (PRD §11.2:
    // `<workspace>/.agent/tasks/active`). Step 0 logs the turn to
    // `<tasks_root>/{task_id}/llm-turns.jsonl`; Step 7 writes `summary.yaml` and
    // `turn-index.yaml` beside it. `None` (the default for `with_l6_defaults` /
    // `wired`) keeps Steps 0/7/8 on the trace-only path so the rootless in-memory
    // test suite is unaffected; the composition root sets it via `with_tasks_root`. ──
    pub tasks_root: Option<PathBuf>,
    // ── The agent's workspace root, the root a tool call's `path` is relative
    // to: Step 7 records the git blob id of each file the turn read under it
    // (`read_file_versions`). `None` ⇒ no version is recorded. ──
    pub workspace_root: Option<PathBuf>,
    // ── The host's record of the turn that just ran (the LLM gateway), which
    // Step 0 takes and logs. `None` ⇒ the log holds the inbound message only. ──
    pub transcript_source: Option<Arc<dyn TurnTranscriptSource>>,
    // ── Slice satB-postproc (SAT-B): the BARE cap id the post-processor writes
    // under (store/index/file ops). `run()` receives the COLON messaging id
    // (`agent:root`) but the shared `MemoryStore`/WIT handlers key the write
    // bucket by the bare cap id (`root`); the two id grammars are
    // incompatible, so the composition root supplies the bare id here. `None`
    // ⇒ writes use the `run()` agent_id verbatim (preserves every existing test). ──
    pub write_agent_id: Option<String>,
    // ── Slice satC-l6 (SAT-C): optional in-process L6 dispatch handler invoked
    // at Step-9 (after emit_consolidation_due). `None` ⇒ pre-SAT-C behaviour
    // (emit only). The cli composition root sets it via `with_l6_handler`. See
    // the `L6Dispatch` trait doc above + §3.8 note 19. ──
    pub l6_handler: Option<Arc<dyn L6Dispatch>>,
    // ── Slice satD-vlm (SAT-D): optional Step-3 VLM/LLM description-indexing
    // seam. `None` ⇒ Step-3 stays a documented no-op (pre-SAT-D behaviour). The
    // cli composition root sets it via `with_description_indexer`. BARE `dyn`
    // (no explicit `+ Send + Sync`): `DescriptionIndexer: Send + Sync` supertrait
    // makes the use-site `Send+Sync`, exactly like `l6_handler` above. See the
    // `DescriptionIndexer` trait doc + §3.8 note 20. ──
    pub description_indexer: Option<Arc<dyn DescriptionIndexer>>,
    // ── PRD §11.5.1: the model call that tells how a new fact relates to the stored fact
    // most like it (a gateway adapter, asked as the agent). `None` ⇒ Step 4 embeds nothing
    // and Step 5 goes by the deterministic `reconciler`. The composition root sets it via
    // `with_relation_judge`. ──
    pub relation_judge: Option<Arc<dyn RelationJudge>>,
    // ── PRD §11.3.3 L3: the model call that summarizes a stretch of a task's turns into an
    // epoch at a turn end that owes one (a gateway adapter, asked as the agent). `None` ⇒
    // Step 7 makes no epoch. The composition root sets it via `with_epoch_generator`. ──
    pub epoch_generator: Option<Arc<dyn crate::epoch::EpochGenerator>>,
    // ── CONTRACT-263: optional host turn-settlement source (token/cost usage, failure_class,
    // inbound quote-reply provenance). `None` keeps existing unit/integration tests unchanged. ──
    pub settlement_source: Option<Arc<dyn TurnSettlementSource>>,
}

impl std::fmt::Debug for Components {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // All fields are redacted via placeholder strings to avoid PII /
        // bearer-secret / internal-state leakage on `format!("{c:?}")` /
        // `tracing::debug!(c)` / panic-message paths. Mirrors the slice-D
        // round-16/17 defensive-Debug pattern (the `L6CompletedPayload`
        // manual Debug redaction at l6/emit.rs) — extended by slice-F
        // adversarial round 2 to cover the pre-existing struct fields
        // (`store`, `cooldown`, `trigger`) whose
        // derived/default Debug would have surfaced internal state.
        // Defense-in-depth scoping note (adversarial round 4 correction):
        // `MemoryStore`'s own manual `Debug` (store.rs:615) currently emits
        // only per-agent entry counts (NOT `MemoryEntry.content`), so the
        // immediate PII surface on `store` was already contained at the
        // owner-type layer — this redaction is the second gate against a
        // future regression of `MemoryStore::Debug` reintroducing the
        // per-entry detail.
        f.debug_struct("Components")
            .field("extractor", &"<BatchExtractor>")
            .field("reconciler", &"<Reconciler>")
            .field("store", &"<MemoryStore>")
            .field("cooldown", &"<FailureCooldown>")
            .field("clock", &"<Clock>")
            .field("trigger", &"<L6TriggerEvaluator>")
            .field("lease", &"<LeaseStore>")
            .field("l6_emitter", &"<L6Emitter>")
            .field("event_bus", &"<EventBusEmit>")
            .field("sqlite_index", &"<SqliteIndex>")
            .field("embedder", &"<Embedder>")
            .field("embedding_upkeep", &"<EmbeddingUpkeep>")
            .field("read_failures", &"<ReadFailures>")
            .field("cursor_store", &"<L6CursorStore>")
            .field("tasks_root", &self.tasks_root)
            .field("workspace_root", &self.workspace_root)
            .field(
                "transcript_source",
                &self
                    .transcript_source
                    .as_ref()
                    .map(|_| "<TurnTranscriptSource>"),
            )
            .field("write_agent_id", &"<redacted>")
            .field(
                "l6_handler",
                &self.l6_handler.as_ref().map(|_| "<L6Dispatch>"),
            )
            .field(
                "description_indexer",
                &self
                    .description_indexer
                    .as_ref()
                    .map(|_| "<DescriptionIndexer>"),
            )
            .field(
                "relation_judge",
                &self.relation_judge.as_ref().map(|_| "<RelationJudge>"),
            )
            .field(
                "epoch_generator",
                &self.epoch_generator.as_ref().map(|_| "<EpochGenerator>"),
            )
            .field(
                "settlement_source",
                &self
                    .settlement_source
                    .as_ref()
                    .map(|_| "<TurnSettlementSource>"),
            )
            .finish()
    }
}

impl Components {
    /// Convenience: register the 5 `agent-memory` WIT host handlers against
    /// `registry`, using `self.store` as the shared backing store. Eliminates
    /// the "documentary contract" risk that the WIT-side store and the
    /// post-processor store could be wired to different Arc instances.
    pub fn register_agent_memory(&self, registry: &dyn HostRegistry) {
        crate::host_fn::register_agent_memory(
            registry,
            Arc::clone(&self.store),
            Arc::clone(&self.event_bus),
            Arc::clone(&self.cursor_store),
        );
    }

    /// Slice C — construct a `Components` with the 4 L6 fields filled by
    /// throwaway in-memory defaults (`L6TriggerEvaluator::new()`,
    /// `InMemoryLeaseStore`, `InMemoryEmitter`, an in-memory cursor store). Lets
    /// Slice B call sites (which used `Components { extractor, reconciler,
    /// store, cooldown, clock }` struct-literal init) construct without the
    /// new fields and with NO observable behavioral change for the Slice B
    /// suite. Note: the cursor store starts empty, so an agent's first Step 9
    /// starts its cursor and does not fire; once a cursor is due (a test seeds
    /// one with `cursor_store.flush` / `reset_to_epoch`), `begin_acquire` /
    /// `emit_consolidation_due` / `confirm_acquire` execute — but the three default sinks are
    /// (1) `lease = `[`InMemoryLeaseStore`] (an in-process lease state
    /// machine — `confirm_acquire` succeeds against the just-`begin_acquire`-d
    /// token, no real persistence); (2) `l6_emitter = `[`InMemoryEmitter`]
    /// (Step-9 `emit_consolidation_due` lands in its internal
    /// `Mutex<Vec<...>>`, not on any real bus — the slice-B/C contract reads
    /// L6 emits from this capture); (3) `event_bus = `[`NoopEventBus`] (the
    /// WIT-handler Seam-A bus, which DISCARDS every `memory.*` handler emit —
    /// tests assert nothing on it). The canonical `Step 9` trace label is
    /// pushed BEFORE the trigger check, so the Slice B 9-step trace contract
    /// and every Slice B assertion are preserved. The `lease` + `l6_emitter`
    /// + `event_bus` fields are all `pub` and therefore publicly accessible
    /// (the prior "not exposed to the caller" framing was inaccurate — the
    /// "throwaway" property is the in-process / no-real-bus emit destinations
    /// just enumerated, NOT field privacy).
    ///
    /// # Lease-store sharing (round-17 adversarial-fix cross-reference)
    ///
    /// This constructor shares the same lease-store-sharing HARD REQUIREMENT
    /// as [`Components::wired`]: the deferred cap-memory runtime-assembly
    /// slice (§3.8 note 10) MUST pass `c.lease.clone()` to [`L6Runnable::new`]
    /// (NOT a separately-constructed `LeaseStore`) — Step-9 `confirm_acquire`
    /// (via `c.lease`) and Step-6 `release` (via the runnable's own `lease`)
    /// MUST observe the same lease state, else `L6Error::LeaseLost` on every
    /// run. In current usage `with_l6_defaults` is the Slice-B/C test stub
    /// (NoopEventBus destination), so the footgun is not exploited; it is
    /// disclosed here for parity with [`Components::wired`]'s doc-comment so
    /// a future integrator reaching for `with_l6_defaults` outside a test
    /// gets the same warning. See §3.6 "L6 lease-store sharing" Known-Gap.
    ///
    /// # Cursor-store sharing (slice G; HARD REQUIREMENT)
    ///
    /// Symmetric to the lease-store-sharing requirement above: this constructor
    /// mints a fresh [`L6CursorStore`] and stores it in the public
    /// [`Components::cursor_store`] field, while [`L6Runnable::new`] takes an
    /// independent `cursor_store: Arc<L6CursorStore>` argument. The deferred
    /// cap-memory runtime-assembly slice (§3.8 note 10) MUST pass
    /// `c.cursor_store.clone()` to `L6Runnable::new`'s `cursor_store` argument
    /// — L6 Step-5a's `cursor_store.flush(...)` (called via the runnable's
    /// `cursor_store`) and the WIT `RollbackMemoryHandler::call`'s
    /// `cursor_store.reset_to_epoch(...)` (called via `Components.cursor_store`)
    /// MUST observe **the same cursor state**. Wiring two distinct
    /// `L6CursorStore`s silently breaks the loop: Step-5a flushes store-A's
    /// watermark while `rollback-memory` resets store-B → L6 reads the stale
    /// watermark, never sees the rollback's reset → the next L6 run uses the
    /// old cursor instead of restarting from epoch/0/0 (violates AC-18).
    /// See §3.6 "L6 cursor-store sharing between Components and L6Runnable"
    /// Known-Gap row.
    ///
    /// [`L6CursorStore`]: crate::l6::cursor::L6CursorStore
    ///
    /// [`NoopEventBus`]: crate::events::NoopEventBus
    /// [`InMemoryLeaseStore`]: crate::l6::lease::InMemoryLeaseStore
    /// [`InMemoryEmitter`]: crate::l6::emit::InMemoryEmitter
    /// [`Components::wired`]: Components::wired
    /// [`L6Runnable::new`]: crate::l6::runnable::L6Runnable::new
    pub fn with_l6_defaults(
        extractor: Arc<dyn BatchExtractor + Send + Sync>,
        reconciler: Arc<Reconciler<dyn SimilarityIndex + Send + Sync>>,
        store: Arc<MemoryStore>,
        cooldown: Arc<FailureCooldown>,
        clock: Arc<dyn Clock + Send + Sync>,
    ) -> Self {
        Self {
            extractor,
            reconciler,
            store,
            cooldown,
            clock,
            trigger: Arc::new(L6TriggerEvaluator::new()),
            lease: Arc::new(crate::l6::lease::InMemoryLeaseStore::new()),
            l6_emitter: Arc::new(crate::l6::emit::InMemoryEmitter::new()),
            // Slice D: no-op default keeps Slice B/C pipeline contracts
            // intact (those tests assert nothing on handler emits, and L6
            // capture goes through the `InMemoryEmitter` above, NOT this bus).
            event_bus: Arc::new(crate::events::NoopEventBus),
            // Slice F: SQLite-index + Embedder seam defaults (in-memory).
            // Signature UNCHANGED — body-only default-injection preserves
            // every existing `with_l6_defaults(...)` call site.
            sqlite_index: Arc::new(InMemorySqliteIndex::default()),
            embedder: Arc::new(StubEmbedder),
            embedding_upkeep: Arc::new(EmbeddingUpkeep::new()),
            read_failures: Arc::default(),
            // Slice G (m011-slice-g): L6 cursor store seam default.
            // Signature UNCHANGED — body-only default-injection (slice-F
            // precedent). Future runtime-assembly slice MUST share this Arc
            // with L6Runnable::new's `cursor_store` arg — see the
            // "Cursor-store sharing" rustdoc block on this method.
            cursor_store: Arc::new(L6CursorStore::new()),
            // Slice satB-postproc: write-path seam defaults. Body-only injection
            // (slice-F/G precedent) — signature UNCHANGED. `None` ⇒ trace-only
            // Steps 7/8 + run()-agent_id writes (rootless tests unaffected).
            tasks_root: None,
            workspace_root: None,
            transcript_source: None,
            write_agent_id: None,
            // Slice satC-l6 (SAT-C): no in-process L6 dispatch by default
            // (Step-9 emits consolidation_due only) — body-only injection,
            // signature UNCHANGED. The cli composition root attaches a handler
            // via `with_l6_handler`.
            l6_handler: None,
            // SAT-D: Step-3 stays a no-op by default; cli attaches via
            // `with_description_indexer`. Body-only injection, signature UNCHANGED.
            description_indexer: None,
            relation_judge: None,
            epoch_generator: None,
            settlement_source: None,
        }
    }

    /// Slice D — production-shaped constructor. Like [`with_l6_defaults`] but
    /// wires the supplied MODULE-019 `event_bus` for the WIT handlers (Seam A)
    /// AND uses it to back a real [`EventBusL6Emitter`] for the L6 Step-9 /
    /// Step-5c path (Seam B — the §3.6 line-923 "L6Emitter→M019 EventBus"
    /// production-wiring closure under the already-`passed` AC-15). The other
    /// L6 seams keep their in-memory defaults (still deferred per §3.6).
    ///
    /// # Lease-store sharing (round-16 adversarial fix; HARD REQUIREMENT)
    ///
    /// This constructor mints a fresh [`InMemoryLeaseStore`] and stores it in
    /// the public [`Components::lease`] field. The deferred cap-memory
    /// runtime-assembly slice (§3.8 note 10) MUST pass `c.lease.clone()` to
    /// [`L6Runnable::new`]'s `lease` argument — Step-9's `confirm_acquire`
    /// (called via `c.lease`) and Step-6's `release` (called via the
    /// runnable's separate `lease` field) MUST observe **the same lease
    /// state**. Wiring two distinct `LeaseStore`s — fresh InMemory here AND a
    /// separately-constructed store passed to `L6Runnable::new` — silently
    /// breaks the loop: Step-9 confirms in store-A; Step-6 release + the
    /// runnable's lease-loss gate check store-B → `L6Error::LeaseLost` on
    /// every run + the lease in store-A never clears until TTL. See §3.6
    /// "L6 lease-store sharing" Known-Gap row.
    ///
    /// # Cursor-store sharing (slice G; HARD REQUIREMENT)
    ///
    /// Symmetric to the lease-store-sharing requirement above: this constructor
    /// mints a fresh [`L6CursorStore`] and stores it in the public
    /// [`Components::cursor_store`] field, while [`L6Runnable::new`] takes an
    /// independent `cursor_store: Arc<L6CursorStore>` argument. The deferred
    /// cap-memory runtime-assembly slice (§3.8 note 10) MUST pass
    /// `c.cursor_store.clone()` to `L6Runnable::new`'s `cursor_store` argument
    /// — L6 Step-5a's `cursor_store.flush(...)` (called via the runnable's
    /// `cursor_store`) and the WIT `RollbackMemoryHandler::call`'s
    /// `cursor_store.reset_to_epoch(...)` (called via `Components.cursor_store`)
    /// MUST observe **the same cursor state**. Wiring two distinct
    /// `L6CursorStore`s silently breaks the loop: Step-5a flushes store-A's
    /// watermark while `rollback-memory` resets store-B → L6 reads the stale
    /// watermark, never sees the rollback's reset → the next L6 run uses the
    /// old cursor instead of restarting from epoch/0/0 (violates AC-18).
    /// See §3.6 "L6 cursor-store sharing between Components and L6Runnable"
    /// Known-Gap row.
    ///
    /// [`L6CursorStore`]: crate::l6::cursor::L6CursorStore
    ///
    /// [`with_l6_defaults`]: Components::with_l6_defaults
    /// [`EventBusL6Emitter`]: crate::l6::emit::EventBusL6Emitter
    /// [`InMemoryLeaseStore`]: crate::l6::lease::InMemoryLeaseStore
    /// [`L6Runnable::new`]: crate::l6::runnable::L6Runnable::new
    pub fn wired(
        extractor: Arc<dyn BatchExtractor + Send + Sync>,
        reconciler: Arc<Reconciler<dyn SimilarityIndex + Send + Sync>>,
        store: Arc<MemoryStore>,
        cooldown: Arc<FailureCooldown>,
        clock: Arc<dyn Clock + Send + Sync>,
        event_bus: Arc<dyn EventBusEmit + Send + Sync>,
    ) -> Self {
        Self {
            extractor,
            reconciler,
            store,
            cooldown,
            clock,
            trigger: Arc::new(L6TriggerEvaluator::new()),
            lease: Arc::new(crate::l6::lease::InMemoryLeaseStore::new()),
            l6_emitter: Arc::new(crate::l6::emit::EventBusL6Emitter::new(Arc::clone(
                &event_bus,
            ))),
            event_bus,
            // Slice F: SQLite-index + Embedder seam defaults (in-memory).
            // Signature UNCHANGED — body-only default-injection preserves
            // every existing `wired(...)` call site. Production rusqlite +
            // real embedder adapters are deferred (see MODULE-011 §3.6).
            sqlite_index: Arc::new(InMemorySqliteIndex::default()),
            embedder: Arc::new(StubEmbedder),
            embedding_upkeep: Arc::new(EmbeddingUpkeep::new()),
            read_failures: Arc::default(),
            // Slice G (m011-slice-g): L6 cursor store seam default.
            // Signature UNCHANGED — body-only default-injection. Future
            // runtime-assembly slice MUST share this Arc with L6Runnable::new's
            // `cursor_store` arg per the # Cursor-store sharing rustdoc above.
            cursor_store: Arc::new(L6CursorStore::new()),
            // Slice satB-postproc: write-path seam defaults (see with_l6_defaults).
            // The composition root sets these via with_tasks_root / with_write_agent_id.
            tasks_root: None,
            workspace_root: None,
            transcript_source: None,
            write_agent_id: None,
            // Slice satC-l6 (SAT-C): no in-process L6 dispatch by default; the
            // cli composition root attaches a handler via `with_l6_handler`.
            l6_handler: None,
            // SAT-D: no Step-3 description indexer by default; cli attaches via
            // `with_description_indexer`.
            description_indexer: None,
            relation_judge: None,
            epoch_generator: None,
            settlement_source: None,
        }
    }

    // ────────────────────────────────────────────────────────────────────
    // Slice satB-postproc (SAT-B) — write-path seam builders (consuming).
    // Composition root: `Components::wired(..).with_tasks_root(..).with_sqlite_index(..).with_write_agent_id(..)`.
    // ────────────────────────────────────────────────────────────────────

    /// PRD §11.2: set the directory that holds the task directories
    /// (`<workspace>/.agent/tasks/active`). Step 0 logs each turn to
    /// `<root>/{task_id}/llm-turns.jsonl`; Step 7 writes `summary.yaml` /
    /// `turn-index.yaml` beside it. Absent ⇒ Steps 0/7/8 stay trace-only.
    pub fn with_tasks_root(mut self, root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        self.cursor_store
            .register_tasks_root(self.write_agent_id.as_deref(), root.clone());
        self.tasks_root = Some(root);
        self
    }

    /// Set the agent's workspace root, which a tool call's `path` is relative to: Step 7
    /// records the git blob id of each file a turn read under it (`read_file_versions`).
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    /// Set where Step 0 takes the transcript of the turn that just ran from (the LLM
    /// gateway). Absent ⇒ a turn's log holds its inbound message only.
    pub fn with_transcript_source(mut self, source: Arc<dyn TurnTranscriptSource>) -> Self {
        self.transcript_source = Some(source);
        self
    }

    /// SAT-B (AC-46): swap the (in-memory default) SQLite index for a durable
    /// `RusqliteSqliteIndex`. The composition root degrades to the in-memory
    /// default (this builder is simply not called) if `RusqliteSqliteIndex::open`
    /// fails — see `cli::commands::start::build_live_post_processor`.
    pub fn with_sqlite_index(mut self, idx: Arc<dyn SqliteIndex + Send + Sync>) -> Self {
        self.sqlite_index = idx;
        self
    }

    /// SAT-B (AC-44 / colon-vs-bare fix): set the BARE cap id the post-processor
    /// keys all store/index/file writes under. `run()` receives the COLON
    /// messaging id; this maps it to the bucket `recall` reads.
    pub fn with_write_agent_id(mut self, id: impl Into<String>) -> Self {
        let id = id.into();
        if let Some(root) = &self.tasks_root {
            self.cursor_store
                .register_tasks_root(Some(&id), root.clone());
        }
        self.write_agent_id = Some(id);
        self
    }

    /// Swap the (deterministic 8-dim stub) embedder for a real one — the
    /// composition root installs a CONTRACT-081 `embed()` adapter when an
    /// embedding-capable provider is configured, so `sync_turn_index` /
    /// `sync_task_index` write semantic vectors the context assembler's recall
    /// and task-routing read side can match against (same model, same dim).
    pub fn with_embedder(mut self, embedder: Arc<dyn Embedder + Send + Sync>) -> Self {
        self.embedder = embedder;
        self
    }

    /// The SQLite index this pipeline writes (shared with the context
    /// assembler's read-side adapters so recall sees every turn-end write).
    pub fn sqlite_index(&self) -> Arc<dyn SqliteIndex + Send + Sync> {
        Arc::clone(&self.sqlite_index)
    }

    /// The active tasks directory this pipeline writes (`None` when rootless).
    pub fn tasks_root(&self) -> Option<&Path> {
        self.tasks_root.as_deref()
    }

    /// SAT-C (slice satC-l6): attach the in-process L6 dispatch handler invoked
    /// by Step-9 after `emit_consolidation_due`. Consuming builder mirroring the
    /// SAT-B write-path builders. The cli composition root calls this (via
    /// `crate::l6_wiring::attach_l6`) with an adapter wrapping the production
    /// `L6Runnable` + the `component.error` emitter. Absent ⇒ Step-9 emits
    /// `memory.l6_consolidation_due` only (pre-SAT-C behaviour).
    pub fn with_l6_handler(mut self, handler: Arc<dyn L6Dispatch>) -> Self {
        self.l6_handler = Some(handler);
        self
    }

    /// SAT-D: attach the Step-3 VLM/LLM description-indexing seam. `None`
    /// (the default) keeps Step-3 a documented no-op.
    pub fn with_description_indexer(mut self, indexer: Arc<dyn DescriptionIndexer>) -> Self {
        self.description_indexer = Some(indexer);
        self
    }

    /// Wire the model call of PRD §11.5.1 ([`RelationJudge`]): Step 4 then embeds the turn's
    /// facts and drops the ones a file holds, and Step 5 skips, supersedes or merges a fact
    /// by its answer about the stored fact closest to it. Without one, Step 5 goes by the
    /// deterministic [`Reconciler`].
    pub fn with_relation_judge(mut self, judge: Arc<dyn RelationJudge>) -> Self {
        self.relation_judge = Some(judge);
        self
    }

    /// Wire the model call of an L3 epoch (PRD §11.3.3, §11.4 step 7b.v;
    /// [`crate::epoch::EpochGenerator`]): Step 7 then adds an epoch to a task's
    /// `turn-index.yaml` at a turn end that owes one. Without one, no epoch is made.
    pub fn with_epoch_generator(
        mut self,
        generator: Arc<dyn crate::epoch::EpochGenerator>,
    ) -> Self {
        self.epoch_generator = Some(generator);
        self
    }

    /// Attach the host [`TurnSettlementSource`] (`ReplyRegistry`) so Step 0 and Step 7 persist
    /// `reply_to`, `usage`, and `failure_class` alongside each turn (CONTRACT-263).
    pub fn with_settlement_source(mut self, source: Arc<dyn TurnSettlementSource>) -> Self {
        self.settlement_source = Some(source);
        self
    }

    // ────────────────────────────────────────────────────────────────────
    // Slice F — SQLite-index + Embedder seam-driving methods (AC-19/24/27/31)
    //
    // Publicly callable: tests construct `TurnEntry` / `Summary` instances
    // and call these methods directly. Slice satB-postproc now also calls them
    // from `PostProcessor::run` Step 8 (`step_8_sqlite_sync`) after Step 7
    // materializes the per-turn `TurnEntry` / `Summary` and resolves the
    // task_id (from `msg.context.task_id`, or an `_agent-<write_id>` fallback),
    // keyed by the bare `write_id`. When no tasks root is configured (the
    // rootless test path), Step 8 stays push-only, so the AC-08 9-step
    // canonical trace is preserved on every branch. See MODULE-011 §3.6 / §3.8 note 12.
    // ────────────────────────────────────────────────────────────────────

    /// Slice F (AC-19, REQ-226): compute the L1 embedding for `digest +
    /// "\n" + collapsed_view` via [`Embedder::embed`], then upsert a
    /// [`TurnIndexRow`] into the [`SqliteIndex`]. `task_id` is derived from
    /// `turn.task_id` (`TurnEntry` already carries it per turn_index.rs:70) —
    /// no separate `task_id` parameter, eliminating the silent-data-divergence
    /// footgun where caller passes a different task_id from the one embedded
    /// in the TurnEntry.
    ///
    /// **Cross-method composition warning** (adversarial round 6 finding):
    /// `reference_count` is copied verbatim from the caller-supplied
    /// `TurnEntry`. If a caller interleaves [`bump_turn_reference`] (which
    /// bumps the stored row's count to `N+k`) with a follow-on
    /// `sync_turn_index` call carrying a stale `turn.reference_count == N`,
    /// the bump is silently clobbered. The §2.11 1-per-agent serialization
    /// makes this not exploitable today — slice satB-postproc's Step 8 calls
    /// `sync_turn_index` / `sync_task_index` / `sync_memory_index` but NOT
    /// `bump_turn_reference`, so it never interleaves the two; any future
    /// caller that DOES interleave MUST establish a call
    /// ordering contract (e.g., always re-load `TurnEntry.reference_count`
    /// from `sqlite_index.get_turn()` before constructing the
    /// `TurnEntry` passed here). See §3.6 row "In-memory `SqliteIndex`
    /// stub get-modify-upsert race posture" surface (3) for the rusqlite
    /// adapter contract.
    pub async fn sync_turn_index(
        &self,
        agent_id: &str,
        turn: &TurnEntry,
    ) -> Result<(), EmbedderError> {
        let text = turn_embedding_text(&turn.digest, &turn.collapsed_view);
        // The vector is stored WITH the model that produced it. The digest row is
        // written in EVERY outcome, so the turn stays listed and countable:
        // - a turn with no text has nothing to embed, and no request is made;
        // - an embedder with nothing to embed with answers an empty vector;
        // - a failed embedding request is reported to the caller AFTER the row is
        //   written (it must not cost the turn its index row).
        // In each case the row carries no new vector; a vector this same digest
        // already has is kept rather than erased, and a later turn end fills the
        // gap in ([`Self::heal_vectors`]).
        let (embedded, failure) = if text.trim().is_empty() {
            ((Vec::new(), None), None)
        } else {
            match self.embedder.embed_recorded(&text).await {
                Ok(embedded) => (embedded, None),
                Err(e) => ((Vec::new(), None), Some(e)),
            }
        };
        // What catch-up is told is about the text that was asked about. Catch-up
        // asks about the same text — the digest, and the view it reads back from
        // the task's `turn-index.yaml` — unless that view cannot be read back.
        let row = VectorRow::Turn {
            task_id: turn.task_id.clone(),
            turn: turn.turn,
        };
        match &failure {
            Some(failure) => {
                self.note_failed_embedding(agent_id, failure, row.clone(), &text);
            }
            None if !embedded.0.is_empty() => self.embedding_upkeep.request_served(agent_id, &row),
            None => {}
        }
        let (embedding, embedding_model) = match embedded {
            (vector, _) if vector.is_empty() => self
                .sqlite_index
                .get_turn(agent_id, &turn.task_id, turn.turn)
                .filter(|prev| prev.digest == turn.digest && !prev.embedding.is_empty())
                .map(|prev| (prev.embedding, prev.embedding_model))
                .unwrap_or((Vec::new(), None)),
            embedded => embedded,
        };
        if !turn.digest.trim().is_empty() {
            // What catch-up asks about for the row is the text just asked about: Step 7
            // wrote the view beside the digest in the task's `turn-index.yaml`.
            self.embedding_upkeep
                .row_written(agent_id, &row, &text, embedding_model.as_deref());
        }
        self.sqlite_index.upsert_turn(TurnIndexRow {
            agent_id: agent_id.to_owned(),
            task_id: turn.task_id.clone(),
            turn: turn.turn,
            digest: turn.digest.clone(),
            embedding,
            embedding_model,
            reference_count: turn.reference_count,
            updated_at: utc_now_string(&*self.clock),
        });
        failure.map_or(Ok(()), Err)
    }

    /// Slice F (AC-27, REQ-230): upsert a [`TaskIndexRow`] from a [`Summary`].
    /// `brief_embedding` is recomputed via [`Embedder::embed`] when
    /// `summary.brief` differs from the previously-stored row's
    /// `brief_snapshot` (string equality — deterministic substitute for
    /// semantic similarity in the absence of a real embedder; see
    /// MODULE-011 §3.8 note 12 (d)): on first-write OR on textual change the
    /// brief is embedded right away. An UNCHANGED brief keeps its stored vector
    /// verbatim, whatever model it is of. When that vector is missing or comes
    /// from another model than the one in use, embedding the brief again is
    /// catch-up, and catch-up is [`Self::heal_vectors`]' — for this task as for
    /// every other task of the agent, whether or not it ever gets another turn.
    ///
    /// **Whose row**: the row is `summary.meta.agent_id`'s own
    /// (`(agent_id, task_id)` — see [`TaskIndexRow`]). Another agent working
    /// under the same task id has its own row, brief and vector; neither turn
    /// end reads or rewrites the other's. `summary.meta.agent_id` is set by the
    /// post-processor from its write id (Step 7), not by a guest.
    ///
    /// **In-memory-stub posture**: like [`bump_turn_reference`], the brief-
    /// change gate spans two lock acquisitions (`get_task` then `upsert_task`).
    /// The post-processor §2.11 serialization (1-per-agent) keeps two turn ends
    /// of one agent from interleaving here. See §3.6 row "In-memory
    /// `SqliteIndex` stub get-modify-upsert race posture".
    pub async fn sync_task_index(&self, summary: &Summary) -> Result<(), EmbedderError> {
        let agent_id = summary.meta.agent_id.as_str();
        let prev = self.sqlite_index.get_task(agent_id, &summary.meta.task_id);
        let brief_changed = prev
            .as_ref()
            .map(|r| r.brief_snapshot != summary.brief)
            .unwrap_or(true);
        let has_text = !summary.brief.trim().is_empty();
        let row = VectorRow::Task {
            task_id: summary.meta.task_id.clone(),
        };
        let mut failure = None;
        let (brief_embedding, brief_embedding_model) = if !brief_changed {
            // The same text: its vector stays, whatever model it is of.
            prev.map(|row| (row.brief_embedding, row.brief_embedding_model))
                .unwrap_or((None, None))
        } else if !has_text {
            // A brief with no text has no vector (and the one of its old text goes).
            (None, None)
        } else {
            match self.embedder.embed_recorded(&summary.brief).await {
                Ok((vector, model)) if !vector.is_empty() => {
                    self.embedding_upkeep.request_served(agent_id, &row);
                    (Some(vector), model)
                }
                // No vector for the new text — nothing to embed with (`Ok` empty), or
                // the request failed (reported after the row is written). The vector
                // of the previous text is dropped, never left standing for a brief it
                // does not describe; a later turn end catches the row up.
                outcome => {
                    failure = outcome.err();
                    if let Some(failure) = &failure {
                        self.note_failed_embedding(agent_id, failure, row.clone(), &summary.brief);
                    }
                    (None, None)
                }
            }
        };
        if has_text {
            self.embedding_upkeep.row_written(
                agent_id,
                &row,
                &summary.brief,
                brief_embedding_model.as_deref(),
            );
        }
        let status = if summary.meta.status.is_empty() {
            "active".to_string()
        } else {
            summary.meta.status.clone()
        };
        self.sqlite_index.upsert_task(TaskIndexRow {
            task_id: summary.meta.task_id.clone(),
            agent_id: summary.meta.agent_id.clone(),
            status,
            last_turn_at: summary.meta.last_turn_at.clone(),
            turns_total: summary.meta.turns_total,
            updated_at: utc_now_string(&*self.clock),
            brief_snapshot: summary.brief.clone(),
            brief_embedding,
            brief_embedding_model,
            title: summary.meta.title.clone(),
            title_source: summary.meta.title_source.as_str().to_string(),
        });
        failure.map_or(Ok(()), Err)
    }

    /// Give a few of `agent_id`'s rows — task briefs, turn digests, knowledge entries and
    /// the files of its workspace — a vector of the model its queries are made with now, and
    /// say how many got one.
    ///
    /// A reader compares stored vectors with a query of the SAME model only. So a
    /// row whose vector is missing (its request failed, or nothing could embed
    /// when it was written), comes from another model (the agent's provider
    /// changed) or from a model nobody recorded (an index written by an older
    /// version) is invisible to recall and to task routing. Nothing else would
    /// ever embed it again: a turn's digest never changes, and a task may never
    /// get another turn. This does, a little per turn end:
    ///
    /// - at most [`VECTORS_PER_TURN_END`] rows per call: the task briefs first,
    ///   then the turn rows, each the most recently written first. Task routing
    ///   compares every message with the briefs of all the agent's tasks, so a
    ///   brief of another model leaves routing short of its task (MODULE-010
    ///   §1.4.2); the briefs are few, one per task, and are caught up first;
    /// - turn rows only among the [`RECENT_TURN_WINDOW`] most recent (what a
    ///   reader scans): the cost of a model change is bounded by the window and
    ///   the number of tasks, never by the length of the history;
    /// - after the turn rows, the knowledge entries recall can find, the newest
    ///   first, then the files with a preview, the most recently modified first
    ///   (MODULE-010 ⑮). Their first vector comes from here as well: neither
    ///   [`Self::sync_memory_index`] nor [`Self::sync_content_index`] makes a
    ///   request, so a turn end that writes many of them costs no more requests
    ///   than any other;
    /// - only the vector and its model are written
    ///   ([`SqliteIndex::set_task_brief_embedding`],
    ///   [`SqliteIndex::set_turn_embedding`]), and only while the row still holds
    ///   the text the vector was computed from; the row keeps its place in time;
    /// - paced by [`crate::embedding_upkeep`]: nothing while catch-up rests; a
    ///   text the service refuses is set aside, a text whose request fails while
    ///   the service is answering is put off behind every other row, and either
    ///   way the pass goes on behind it; two failures in a row end the pass and
    ///   start a rest; a pass starts no request once it has run for
    ///   [`CATCH_UP_TIME`], and ends by then in any case — a request still
    ///   unanswered (the gateway's own retries included) is cut off and counts as
    ///   failed — since the agent's next turn waits for the pass; and once nothing
    ///   is left the index is not searched again until a row needs a vector.
    ///
    /// `Err` — why the pass stopped (the index could not be read or written, the
    /// embedder named no model for a vector), or else the first thing that kept a
    /// row from its vector (a request failed, a text was refused); the rows behind
    /// a refused or put-off text were still embedded. An index that cannot be
    /// read never counts as "nothing left": the agent is not settled by it.
    ///
    /// With nothing to embed with ([`Embedder::current_model`] is `None`) it
    /// does nothing. The text embedded is the one [`Self::sync_task_index`] and
    /// [`Self::sync_turn_index`] embed for a new row: a task's brief, a turn's
    /// digest and then its collapsed view. A turn row keeps no view, so the view is
    /// read back from the `turn-index.yaml` of the row's task, where Step 7 wrote it
    /// (MODULE-010 B1). A turn whose view cannot be read back is caught up from its
    /// digest alone (see `TurnViews`).
    pub async fn heal_vectors(&self, agent_id: &str) -> Result<usize, CatchUpError> {
        let Some(model) = self.embedder.current_model() else {
            return Ok(0);
        };
        let upkeep = &self.embedding_upkeep;
        let started = self.clock.now();
        // Asked at every turn end that has a model: this is also where a change of
        // the model is noticed (and starts a rest).
        if !upkeep.may_catch_up(agent_id, &model, started) || upkeep.is_settled(agent_id) {
            return Ok(0);
        }
        // From each table, enough to find a full pass of open rows behind every
        // text kept back. Handed-over memory rows are withheld on a non-private route, so
        // widen the memory scan by their count to avoid starving the agent's own rows.
        let limit = VECTORS_PER_TURN_END + upkeep.kept_back(agent_id);
        let allow_handed_over = self.store.allows_handed_over(agent_id);
        let handed_over_ids = if allow_handed_over {
            HashSet::new()
        } else {
            self.store.handed_over_ids(agent_id)
        };
        let mem_limit = limit.saturating_add(handed_over_ids.len());
        let index = self.sqlite_index.as_ref();
        let listed = index
            .list_tasks_not_of_model(agent_id, &model, limit)
            .and_then(|tasks| {
                index
                    .list_turns_not_of_model(agent_id, &model, RECENT_TURN_WINDOW, limit)
                    .map(|turns| (tasks, turns))
            })
            .and_then(|(tasks, turns)| {
                index
                    .list_memory_not_of_model(agent_id, &model, mem_limit)
                    .map(|memories| (tasks, turns, memories))
            })
            .and_then(|(tasks, turns, memories)| {
                index
                    .list_content_not_of_model(agent_id, &model, limit)
                    .map(|contents| (tasks, turns, memories, contents))
            });
        let (tasks, turns, mut memories, contents) = match listed {
            Ok(listed) => listed,
            Err(e) => {
                // What is left is not known, which is not "nothing is left": the
                // agent stays unsettled, and a failing index is not asked again at
                // every turn end.
                upkeep.rest(agent_id, self.clock.now());
                return Err(e.into());
            }
        };
        let mut withheld_handed_over = false;
        if !handed_over_ids.is_empty() {
            let before = memories.len();
            memories.retain(|row| !handed_over_ids.contains(&row.memory_id));
            withheld_handed_over = memories.len() < before;
            memories.truncate(limit);
        }
        let mut open = Vec::new();
        let mut put_off = Vec::new();
        // A turn's vector is computed from its digest and its collapsed view; the row
        // keeps no view, so it is read back from the task's `turn-index.yaml`.
        let mut views = TurnViews::new(self.tasks_root.as_deref(), agent_id);
        for row in tasks
            .into_iter()
            .map(StaleRow::Task)
            .chain(turns.into_iter().map(|row| {
                let view = views.view(&row.task_id, row.turn);
                StaleRow::Turn(row, view)
            }))
            .chain(memories.into_iter().map(StaleRow::Memory))
            .chain(contents.into_iter().map(StaleRow::Content))
        {
            match upkeep.standing(agent_id, &row.key(), &row.text()) {
                Standing::Open => open.push(row),
                Standing::PutOff { place } => put_off.push((place, row)),
                Standing::SetAside => {}
            }
        }
        if open.is_empty() && put_off.is_empty() {
            // Nothing is left on this route (settle only when no handed-over row was withheld,
            // so switching to a private route on the same embedding model still catches up).
            if !withheld_handed_over {
                upkeep.settle(agent_id);
            }
            return Ok(0);
        }
        // Open rows: the briefs, then the digests, then the knowledge entries, then the
        // files, each the most recent first. Then the rows put off, the one put off longest
        // ago first.
        open.sort_by(|a, b| {
            a.rank()
                .cmp(&b.rank())
                .then_with(|| b.recency().cmp(a.recency()))
        });
        put_off.sort_by_key(|(place, _)| *place);
        let rows = open
            .into_iter()
            .chain(put_off.into_iter().map(|(_, row)| row));
        let mut asked = 0;
        let mut served = 0;
        let mut embedded = 0;
        let mut kept_from_its_vector: Option<CatchUpError> = None;
        // The pass is over by this moment of real time, whatever a request is doing
        // then: the agent's next turn waits for it.
        let deadline = tokio::time::Instant::now() + CATCH_UP_TIME;
        for row in rows.take(VECTORS_PER_TURN_END) {
            let running = self.clock.now().duration_since(started).unwrap_or_default();
            if running >= CATCH_UP_TIME {
                break;
            }
            let text = row.text();
            let answer = match tokio::time::timeout_at(
                deadline,
                self.embedder.embed_recorded(&text),
            )
            .await
            {
                Ok(answer) => answer,
                Err(_out_of_time) => {
                    // Cut off: a failed request, and the end of the pass.
                    asked += 1;
                    upkeep.request_failed(agent_id, row.key(), &text, self.clock.now());
                    kept_from_its_vector.get_or_insert(
                        EmbedderError::Upstream(
                            "no answer within the time a catch-up pass has".into(),
                        )
                        .into(),
                    );
                    break;
                }
            };
            match answer {
                Ok((vector, Some(produced))) if !vector.is_empty() => {
                    asked += 1;
                    served += 1;
                    upkeep.request_served(agent_id, &row.key());
                    match row.store(index, agent_id, &vector, &produced) {
                        Ok(true) => embedded += 1,
                        // The row holds another text by now: its writer embedded that.
                        Ok(false) => {}
                        Err(e) => {
                            upkeep.rest(agent_id, self.clock.now());
                            return Err(e.into());
                        }
                    }
                    if produced != model {
                        // The agent's model moved under this pass. The vector is
                        // stored as what it is; the next turn end sees the change.
                        break;
                    }
                }
                // A vector of a model nobody names cannot be stored as one of the
                // model in use, now or at the next turn end
                // ([`Embedder::current_model`]): the embedder is at fault, and is
                // not asked for the next one.
                Ok((vector, None)) if !vector.is_empty() => {
                    upkeep.rest(agent_id, self.clock.now());
                    return Err(EmbedderError::Upstream(
                        "the embedder named no model for the vector it returned".into(),
                    )
                    .into());
                }
                // Nothing to embed with any more.
                Ok(_) => break,
                // The service answered and refused this text: it is not asked about
                // it again, and the rows behind it are not held up.
                Err(e) if e.is_about_the_text() => {
                    asked += 1;
                    upkeep.set_aside(agent_id, row.key(), &text);
                    kept_from_its_vector.get_or_insert(e.into());
                }
                Err(e) => {
                    asked += 1;
                    let resting =
                        upkeep.request_failed(agent_id, row.key(), &text, self.clock.now());
                    kept_from_its_vector.get_or_insert(e.into());
                    if resting {
                        break;
                    }
                }
            }
        }
        if asked > 0 && served == 0 {
            // Requests were made and no vector came of them. Whatever stands
            // between these texts and their vectors, the next ones are not asked
            // about right away.
            upkeep.rest(agent_id, self.clock.now());
        }
        kept_from_its_vector.map_or(Ok(embedded), Err)
    }

    /// Step 4's half of the relation-judged reconcile (see `PostProcessor::step_4_fs_dedup`):
    /// mark the facts the agent holds in the same words already, or an earlier item of the
    /// turn says; embed the others; drop the ones a file holds. When one of them got a vector,
    /// embed the facts `remember()` wrote in the turn as well (`remembered`, those still
    /// active): they have no row before Step 8, and Step 5 compares the turn's facts with them
    /// as with any stored fact (PRD §11.5: the agent's knowledge holds no duplicate and no
    /// contradiction). Returns their vectors.
    ///
    /// The requests — the turn's facts first, then the remembered ones, at most
    /// [`RECONCILE_FACTS_PER_TURN_END`] together — are paced like the catch-up's
    /// ([`crate::embedding_upkeep`]), since the agent's next turn waits for them: none while
    /// catch-up rests (the service or the index is failing, or the agent's embedding model just
    /// changed: a change is noticed here as well, [`EmbeddingUpkeep::may_catch_up`]); none
    /// after a failure that starts a rest, nor after an answer with no vector (nothing embeds
    /// now); none once Step 4 has run for [`CATCH_UP_TIME`], and all of them over by then — a
    /// request still unanswered is cut off and counts as failed; and when requests were made
    /// and none got a vector, catch-up rests (an answer with no vector is not counted, as in a
    /// catch-up pass). A fact left without a vector is added as it is (Step 5), and the
    /// catch-up embeds it later.
    ///
    /// A file holds a fact when the vector of its row, of the fact's model, is more than
    /// [`FILE_DEDUPE_THRESHOLD`] like the fact's and the file on disk is still the one the row
    /// was written from ([`file_row_is_current`]). A file the turn wrote or changed has no
    /// such row before Step 8 and the catch-up give it one: it holds nothing yet.
    async fn embed_new_facts(
        &self,
        agent_id: &str,
        candidates: &mut Vec<Candidate>,
        remembered: &[String],
    ) -> Vec<RememberedVector> {
        let allow_handed_over = self.store.allows_handed_over(agent_id);
        let held: Vec<MemoryEntry> = self
            .store
            .list(agent_id)
            .into_iter()
            .filter(|e| {
                e.is_active
                    && e.entry_type == MemoryType::Fact
                    && crate::store::usable_on_route(e, allow_handed_over)
            })
            .collect();
        let upkeep = &self.embedding_upkeep;
        let started = self.clock.now();
        let asking = match self.embedder.current_model() {
            // Asked as the catch-up asks: a change of the model is noticed (and starts a rest).
            Some(model) => upkeep.may_catch_up(agent_id, &model, started),
            None => !upkeep.is_resting(agent_id, started),
        };
        let mut pace = Step4Pace {
            started,
            deadline: tokio::time::Instant::now() + CATCH_UP_TIME,
            asking,
            asked: 0,
            served: 0,
        };
        let mut files: Option<(Option<String>, Vec<ContentVector>)> = None;
        // The workspace as the scan resolved it, once a file is found like a fact.
        let mut workspace: Option<Option<PathBuf>> = None;
        let mut kept: Vec<Candidate> = Vec::with_capacity(candidates.len());
        for mut candidate in std::mem::take(candidates) {
            if candidate.entry.entry_type != MemoryType::Fact {
                kept.push(candidate);
                continue;
            }
            let text = candidate.entry.content.clone();
            let known = held.iter().any(|e| same_text(&e.content, &text))
                || kept.iter().any(|k| {
                    k.entry.entry_type == MemoryType::Fact && same_text(&k.entry.content, &text)
                });
            if known {
                candidate.known = true;
                kept.push(candidate);
                continue;
            }
            let row = VectorRow::Memory {
                memory_id: candidate.entry.id.clone(),
            };
            let Some((vector, model)) = self.step_4_request(agent_id, row, &text, &mut pace).await
            else {
                kept.push(candidate);
                continue;
            };
            if files.as_ref().is_none_or(|(of, _)| *of != model) {
                let rows = self
                    .sqlite_index
                    .list_content_vectors(agent_id, model.as_deref(), FILE_DEDUPE_ROWS)
                    .unwrap_or_default();
                files = Some((model.clone(), rows));
            }
            let held_by_a_file = files.as_ref().is_some_and(|(_, rows)| {
                rows.iter().any(|file| {
                    cosine(&vector, &file.embedding) > FILE_DEDUPE_THRESHOLD
                        && file_row_is_current(
                            workspace
                                .get_or_insert_with(|| {
                                    self.workspace_root
                                        .as_deref()
                                        .and_then(|root| root.canonicalize().ok())
                                })
                                .as_deref(),
                            file,
                        )
                })
            });
            if held_by_a_file {
                eprintln!(
                    "cap-memory post-processor Step 4: fact {} not stored: a file of the \
                     workspace holds it",
                    candidate.entry.id
                );
                continue;
            }
            candidate.vector = Some((vector, model));
            kept.push(candidate);
        }
        *candidates = kept;
        let mut vectors = Vec::new();
        if candidates.iter().any(|c| c.vector.is_some()) {
            for id in remembered {
                let Some(entry) = held.iter().find(|e| e.id == *id) else {
                    // Forgotten in the turn, or no fact.
                    continue;
                };
                let row = VectorRow::Memory {
                    memory_id: entry.id.clone(),
                };
                if let Some((vector, model)) = self
                    .step_4_request(agent_id, row, &entry.content, &mut pace)
                    .await
                {
                    vectors.push(RememberedVector {
                        id: entry.id.clone(),
                        text: entry.content.clone(),
                        vector,
                        model,
                    });
                }
            }
        }
        if pace.asked > 0 && pace.served == 0 {
            // Requests were made and no vector came of them: the next ones wait, as after a
            // catch-up pass that got none.
            upkeep.rest(agent_id, self.clock.now());
        }
        vectors
    }

    /// One of Step 4's embedding requests, for the text `text` of `row`, as
    /// [`Self::embed_new_facts`] paces them: the vector and its model, or `None` when no
    /// request is made (`pace` says none may be, or the text is blank) or none came of it.
    async fn step_4_request(
        &self,
        agent_id: &str,
        row: VectorRow,
        text: &str,
        pace: &mut Step4Pace,
    ) -> Option<(Vec<f32>, Option<String>)> {
        let running = self
            .clock
            .now()
            .duration_since(pace.started)
            .unwrap_or_default();
        if !pace.asking
            || running >= CATCH_UP_TIME
            || pace.asked >= RECONCILE_FACTS_PER_TURN_END
            || text.trim().is_empty()
        {
            return None;
        }
        let upkeep = &self.embedding_upkeep;
        let answer = match tokio::time::timeout_at(
            pace.deadline,
            self.embedder.embed_recorded(text),
        )
        .await
        {
            Ok(answer) => answer,
            Err(_out_of_time) => {
                // Cut off: a failed request, and the last one Step 4 makes.
                pace.asked += 1;
                upkeep.request_failed(agent_id, row, text, self.clock.now());
                pace.asking = false;
                return None;
            }
        };
        let (vector, model) = match answer {
            Ok(embedded) => embedded,
            Err(failure) => {
                // The text is stored without a vector; catch-up asks for it later.
                pace.asked += 1;
                if self.note_failed_embedding(agent_id, &failure, row, text) {
                    pace.asking = false;
                }
                return None;
            }
        };
        if vector.is_empty() {
            // Nothing embeds now. As in a catch-up pass, that is no request that failed: it ends
            // the requests, and starts no rest.
            pace.asking = false;
            return None;
        }
        pace.asked += 1;
        upkeep.request_served(agent_id, &row);
        pace.served += 1;
        Some((vector, model))
    }

    /// Step 5's decision for the turn's items (PRD §11.5), in their order:
    ///
    /// - A user preference the agent holds in the same words already ([`same_text`]), or an
    ///   earlier item of the turn says, is skipped; any other is added, and supersedes none
    ///   (§11.5.2).
    /// - Without a relation judge, a fact goes by [`Reconciler::reconcile`]: the
    ///   deterministic stand-in of a processor wired with no model.
    /// - With one (§11.5.1), a fact Step 4 marked as held in the same words is skipped. One
    ///   it embedded is compared with the agent's stored facts that have a vector of the same
    ///   model ([`SqliteIndex::list_memory_vectors`], and the facts `remember()` wrote in the
    ///   turn that Step 4 embedded, which have no row yet): the closest one, at least the
    ///   reconciler's threshold away ([`Reconciler::threshold`], 0.85) and taken by no
    ///   earlier fact of the turn, is asked about — all of the turn's pairs in one call.
    ///   `duplicate` skips the fact; `contradiction` supersedes the stored fact with it;
    ///   `supplement` supersedes the stored fact with [`merged_entry`]. With no stored fact
    ///   that close, no vector, no answer for the pair, or a failed call, the fact is added.
    ///
    /// Also returns, for each fact stored in the words Step 4 embedded and each fact
    /// `remember()` wrote in the turn that Step 4 embedded, that text and its vector (with the
    /// model), for Step 8.
    async fn reconcile_candidates(
        &self,
        agent_id: &str,
        items: TurnItems,
    ) -> (Vec<MemoryAction>, FreshVectors) {
        let TurnItems {
            candidates,
            remembered,
        } = items;
        let allow_handed_over = self.store.allows_handed_over(agent_id);
        let stored: Vec<MemoryEntry> = self
            .store
            .list(agent_id)
            .into_iter()
            .filter(|e| crate::store::usable_on_route(e, allow_handed_over))
            .collect();
        let stored_facts: HashMap<&str, &MemoryEntry> = stored
            .iter()
            .filter(|e| e.is_active && e.entry_type == MemoryType::Fact)
            .map(|e| (e.id.as_str(), e))
            .collect();
        let mut fresh = FreshVectors::new();
        let mut actions: Vec<MemoryAction> = Vec::with_capacity(candidates.len());
        let mut added_preferences: Vec<String> = Vec::new();
        let mut memories: Option<(Option<String>, Vec<MemoryIndexRow>)> = None;
        let mut taken: HashSet<String> = HashSet::new();
        let mut questions: Vec<RelationQuestion> = Vec::new();
        // For each question: where its fact's action stands, and the stored fact.
        let mut asked: Vec<(usize, MemoryEntry)> = Vec::new();
        for candidate in candidates {
            let entry = candidate.entry;
            if entry.entry_type == MemoryType::UserPreference {
                let held = stored.iter().any(|e| {
                    e.is_active
                        && e.entry_type == MemoryType::UserPreference
                        && same_text(&e.content, &entry.content)
                }) || added_preferences
                    .iter()
                    .any(|added| same_text(added, &entry.content));
                if held {
                    actions.push(MemoryAction::Skip);
                } else {
                    added_preferences.push(entry.content.clone());
                    actions.push(MemoryAction::Insert(entry));
                }
                continue;
            }
            if self.relation_judge.is_none() {
                actions.push(self.reconciler.reconcile(agent_id, &entry));
                continue;
            }
            if candidate.known {
                actions.push(MemoryAction::Skip);
                continue;
            }
            let Some((vector, model)) = candidate.vector else {
                actions.push(MemoryAction::Insert(entry));
                continue;
            };
            if memories.as_ref().is_none_or(|(of, _)| *of != model) {
                let rows = self
                    .sqlite_index
                    .list_memory_vectors(agent_id, model.as_deref())
                    .unwrap_or_default();
                memories = Some((model.clone(), rows));
            }
            let threshold = self.reconciler.threshold();
            let closest = memories.as_ref().and_then(|(_, rows)| {
                rows.iter()
                    .filter_map(|row| Some((row.memory_id.as_str(), row.embedding.as_deref()?)))
                    // The facts `remember()` wrote in the turn: of this model, they have no row yet.
                    .chain(
                        remembered
                            .iter()
                            .filter(|r| r.model == model)
                            .map(|r| (r.id.as_str(), r.vector.as_slice())),
                    )
                    .filter(|(id, _)| !taken.contains(*id))
                    .filter_map(|(id, embedding)| {
                        let fact = stored_facts.get(id)?;
                        let similarity = cosine(&vector, embedding);
                        (similarity >= threshold).then_some((similarity, *fact))
                    })
                    // The closest; of two as close, the one with the smaller id.
                    .max_by(|a, b| a.0.total_cmp(&b.0).then_with(|| b.1.id.cmp(&a.1.id)))
            });
            fresh.insert(entry.id.clone(), (entry.content.clone(), vector, model));
            match closest {
                None => actions.push(MemoryAction::Insert(entry)),
                Some((_, existing)) => {
                    taken.insert(existing.id.clone());
                    questions.push(RelationQuestion {
                        existing: existing.content.clone(),
                        new: entry.content.clone(),
                    });
                    asked.push((actions.len(), existing.clone()));
                    // Decided by the answer below; added if there is none.
                    actions.push(MemoryAction::Insert(entry));
                }
            }
        }
        // The rows of the facts `remember()` wrote in the turn are written with the vectors
        // Step 4 asked for (Step 8).
        for r in remembered {
            fresh.entry(r.id).or_insert((r.text, r.vector, r.model));
        }
        let Some(judge) = self
            .relation_judge
            .as_ref()
            .filter(|_| !questions.is_empty())
        else {
            return (actions, fresh);
        };
        let answers = match judge.judge(&questions).await {
            Ok(answers) => answers,
            Err(e) => {
                eprintln!(
                    "cap-memory post-processor Step 5: the relation judge gave no answer ({e}); \
                     the turn's {} new facts with a stored fact like them are added as they are",
                    questions.len()
                );
                Vec::new()
            }
        };
        for (question, (at, existing)) in asked.into_iter().enumerate() {
            let MemoryAction::Insert(entry) =
                std::mem::replace(&mut actions[at], MemoryAction::Skip)
            else {
                continue;
            };
            actions[at] = match answers.get(question).cloned().flatten() {
                None => MemoryAction::Insert(entry),
                Some(FactRelation::Duplicate) => {
                    fresh.remove(&entry.id);
                    MemoryAction::Skip
                }
                Some(FactRelation::Contradiction) => MemoryAction::Supersede {
                    old_id: existing.id,
                    new_entry: entry,
                    reason: SupersessionReason::Contradiction,
                },
                Some(FactRelation::Supplement { merged }) => {
                    fresh.remove(&entry.id);
                    MemoryAction::Supersede {
                        old_id: existing.id.clone(),
                        new_entry: merged_entry(&existing, &entry, merged),
                        reason: SupersessionReason::Merge,
                    }
                }
            };
        }
        (actions, fresh)
    }

    /// An embedding request for the text `row` of `agent_id` holds failed. A text
    /// the service refused is set aside (catch-up does not ask about it again).
    /// Any other failure goes by what the request before it showed
    /// ([`EmbeddingUpkeep::request_failed`]): the text is put off, or — the
    /// service is failing — catch-up rests. Says whether catch-up rests now.
    fn note_failed_embedding(
        &self,
        agent_id: &str,
        failure: &EmbedderError,
        row: VectorRow,
        text: &str,
    ) -> bool {
        if failure.is_about_the_text() {
            self.embedding_upkeep.set_aside(agent_id, row, text);
            false
        } else {
            self.embedding_upkeep
                .request_failed(agent_id, row, text, self.clock.now())
        }
    }

    /// MODULE-011 AC-24 (REQ-159) and recall's ⑮ (MODULE-010): mirror the agent's knowledge
    /// entries into its memory rows — each entry's [`MemoryStatus`] (via
    /// [`MemoryStatus::as_str`]), its text and its creation time. A row is written when it is
    /// new or one of these changed, at its own `updated_at` (per-row timestamp, matching the
    /// convention of `sync_turn_index` / `sync_task_index` / `bump_turn_reference`); it keeps
    /// its vector while its text is the same — a new text drops it — and its access counts
    /// always. The vector comes with the catch-up ([`Self::heal_vectors`]), for an entry recall
    /// can find ([`is_recallable_status`]) that has a text. The row of an entry the store no
    /// longer holds (compacted away, or handed over to the agent's heir) goes. The rows are
    /// listed before the entries: a row moved in meanwhile from a terminated agent whose
    /// entries the agent took over (`SqliteIndex::move_memory_rows`) is never taken for the
    /// row of an entry gone, and the write of a row the listing did not show keeps what the
    /// row holds ([`crate::SqliteIndex::upsert_memory`]). When the rows cannot be listed, the sync
    /// writes nothing: the next turn end syncs them.
    pub fn sync_memory_index(&self, agent_id: &str) {
        self.sync_memory_index_with(agent_id, &FreshVectors::new());
    }

    /// [`Self::sync_memory_index`], writing the row of an entry new to the index with the
    /// vector Step 4 asked for while the entry still holds the text it was asked for
    /// (`fresh`: the entry's id → that text, the vector, its model).
    ///
    /// After rollback-memory ([`crate::store::MemoryStore::take_memory_rows_reset`]) every row is written
    /// again from the entries the store holds, its access counts zeroed (PRD §11.6 step 4),
    /// keeping the vector of a text that did not change; the mark goes once every row is
    /// written so ([`crate::store::MemoryStore::memory_rows_written`]), and is put back when
    /// one could not be cleared first, for the next sync.
    fn sync_memory_index_with(&self, agent_id: &str, fresh: &FreshVectors) {
        let rebuild = self.store.take_memory_rows_reset(agent_id);
        let Ok(listed) = self.sqlite_index.try_list_memory_rows(agent_id) else {
            if rebuild {
                self.store.reset_memory_rows(agent_id);
            }
            return;
        };
        let mut rows: HashMap<String, MemoryIndexRow> = listed
            .into_iter()
            .map(|row| (row.memory_id.clone(), row))
            .collect();
        let mut rebuilt = true;
        for entry in self.store.list(agent_id) {
            let status = entry.status.as_str();
            let prev = rows.remove(&entry.id);
            let listed_row = prev.is_some();
            let unchanged = !rebuild
                && prev.as_ref().is_some_and(|row| {
                    row.epistemic_status == status
                        && row.content == entry.content
                        && row.created_at == entry.created_at
                });
            let (embedding, embedding_model, access_count, last_accessed) = match prev {
                Some(row) if row.content == entry.content => (
                    row.embedding,
                    row.embedding_model,
                    row.access_count,
                    row.last_accessed,
                ),
                Some(row) => (None, None, row.access_count, row.last_accessed),
                None => match fresh.get(&entry.id) {
                    Some((text, vector, model)) if *text == entry.content => {
                        (Some(vector.clone()), model.clone(), 0, None)
                    }
                    _ => (None, None, 0, None),
                },
            };
            if is_recallable_status(status) && !entry.content.trim().is_empty() {
                self.embedding_upkeep.row_written(
                    agent_id,
                    &VectorRow::Memory {
                        memory_id: entry.id.clone(),
                    },
                    &entry.content,
                    embedding_model.as_deref(),
                );
            }
            if unchanged {
                continue;
            }
            let (access_count, last_accessed) = if rebuild {
                // A write keeps the larger access count: the row goes first. One that does
                // not go keeps its count, and the rows are written again at the next sync.
                if listed_row
                    && self
                        .sqlite_index
                        .delete_memory(agent_id, &entry.id)
                        .is_err()
                {
                    rebuilt = false;
                }
                (0, None)
            } else {
                (access_count, last_accessed)
            };
            self.sqlite_index.upsert_memory(MemoryIndexRow {
                agent_id: agent_id.to_owned(),
                memory_id: entry.id,
                epistemic_status: status.to_owned(),
                updated_at: utc_now_string(&*self.clock),
                content: entry.content,
                created_at: entry.created_at,
                embedding,
                embedding_model,
                access_count,
                last_accessed,
            });
        }
        for gone in rows.into_keys() {
            // Best effort, as every write of this sync: a row left behind goes at the next.
            let _ = self.sqlite_index.delete_memory(agent_id, &gone);
        }
        if rebuild {
            if rebuilt {
                self.store.memory_rows_written(agent_id);
            } else {
                self.store.reset_memory_rows(agent_id);
            }
        }
    }

    /// Keep `agent_id`'s content index (PRD §8.2 `content_index`; MODULE-010 ⑮) in step with
    /// its workspace ([`Self::workspace_root`]): see [`crate::content_index`] for what a scan
    /// looks at, reads and forgets. A file read again keeps its row's vector while its preview
    /// is the same — a new preview drops it — and its access counts always; the vector comes
    /// with the catch-up ([`Self::heal_vectors`]). Does nothing without a workspace root, or
    /// with an index that keeps no file rows. `Err`: the index could not be read or written;
    /// what the scan had not written then waits for the next turn end.
    pub fn sync_content_index(&self, agent_id: &str) -> Result<(), IndexUnavailable> {
        let Some(root) = self.workspace_root.as_deref() else {
            return Ok(());
        };
        let index = self.sqlite_index.as_ref();
        if !index.keeps_content() {
            return Ok(());
        }
        let scan = scan_workspace(root);
        let stamps: HashMap<String, ContentStamp> = index
            .list_content_stamps(agent_id)?
            .into_iter()
            .map(|stamp| (stamp.path.clone(), stamp))
            .collect();
        let mut changed: Vec<(Option<u64>, &ScannedFile)> = scan
            .files
            .iter()
            .filter(|file| {
                stamps
                    .get(&file.path)
                    .is_none_or(|stamp| stamp.modified != file.modified || stamp.size != file.size)
            })
            .map(|file| (self.read_failures.failed(agent_id, &file.path), file))
            .collect();
        // The most recently modified first: the files a scan has no time for are the oldest.
        // A file whose last read failed comes after the rest, so files that cannot be read do
        // not take the reads of those that can; of those, the one whose read failed longest ago
        // first, so each is tried again in turn and one that became readable is read.
        changed.sort_by(|(a_failed, a), (b_failed, b)| {
            a_failed
                .cmp(b_failed)
                .then_with(|| b.modified.cmp(&a.modified))
                .then_with(|| a.path.cmp(&b.path))
        });
        for (_, file) in changed.into_iter().take(CONTENT_READS_PER_SCAN) {
            let preview = match read_preview(&file.full) {
                Ok(Preview::Text(text)) => text,
                // No text: the row records the file as it is now, with no preview, so it is
                // not read again until it changes.
                Ok(Preview::NotText) => String::new(),
                // Nothing that may be read now (no permission yet, too many open files, a
                // symlink in its place): no row is written, so the next scan tries the file
                // again, after the files whose read did not fail. A row it had stays, and
                // recall passes it by while the file differs from it.
                Err(_) => {
                    self.read_failures.record(agent_id, &file.path, true);
                    continue;
                }
            };
            self.read_failures.record(agent_id, &file.path, false);
            let prev = index.get_content(agent_id, &file.path)?;
            let (embedding, embedding_model, access_count, last_accessed) = match prev {
                Some(row) if row.preview == preview => (
                    row.embedding,
                    row.embedding_model,
                    row.access_count,
                    row.last_accessed,
                ),
                Some(row) => (None, None, row.access_count, row.last_accessed),
                None => (None, None, 0, None),
            };
            if !preview.is_empty() {
                self.embedding_upkeep.row_written(
                    agent_id,
                    &VectorRow::Content {
                        path: file.path.clone(),
                    },
                    &content_embedding_text(&file.path, &preview),
                    embedding_model.as_deref(),
                );
            }
            index.upsert_content(ContentIndexRow {
                agent_id: agent_id.to_owned(),
                path: file.path.clone(),
                preview,
                modified: file.modified.clone(),
                size: file.size,
                embedding,
                embedding_model,
                access_count,
                last_accessed,
                updated_at: utc_now_string(&*self.clock),
            })?;
        }
        let seen: HashSet<&str> = scan.files.iter().map(|file| file.path.as_str()).collect();
        self.read_failures.retain_seen(agent_id, &seen);
        for path in stamps.keys().filter(|path| !seen.contains(path.as_str())) {
            // A scan that saw the whole workspace saw every file there is; one that did not
            // drops only the rows of files no longer there.
            let gone = scan.complete
                || !std::fs::symlink_metadata(root.join(path))
                    .is_ok_and(|meta| meta.file_type().is_file());
            if gone {
                index.delete_content(agent_id, path)?;
            }
        }
        Ok(())
    }

    /// Slice F (AC-31, REQ-230): bump `reference_count` of an existing
    /// [`TurnIndexRow`] WITHOUT recomputing the embedding. Get-modify-upsert
    /// sequence; returns `true` if the row existed and was updated, `false`
    /// if the row was not found (Step 7 — slice satB-postproc — writes it
    /// first via `sync_turn_index` before any reference bump).
    ///
    /// CRITICAL invariant (AC-31 explicit): the in-place row mutation keeps
    /// `embedding` bytes-for-bytes unchanged. T41 asserts this byte-equality
    /// across 3 successive bumps.
    ///
    /// **In-memory-stub posture**: the get-modify-upsert spans two
    /// `InMemorySqliteIndex` lock acquisitions (`get_turn` releases the lock,
    /// then `upsert_turn` re-acquires). Concurrent bumps on the same
    /// `(agent_id, task_id, turn)` row could in principle lose increments. In
    /// production this is structurally prevented: §2.11 Operational Parameters
    /// pins post-processor concurrency to "1 per agent (serialized)" — the
    /// seam callers (post-processor Step 8, wired by slice satB-postproc)
    /// run sequentially within an agent, and cross-agent calls touch
    /// different turn keys. The deferred rusqlite adapter (§3.6) will use
    /// atomic `UPDATE ... SET reference_count = reference_count + 1` so the
    /// race is structurally eliminated there too. See §3.6 row
    /// "In-memory `SqliteIndex` stub get-modify-upsert race posture".
    ///
    /// **Saturating-add silent-overflow posture** (adversarial round 4
    /// finding): `reference_count.saturating_add(1)` clamps at `u32::MAX`
    /// (4,294,967,295). Once a row reaches the cap, further bumps are silent
    /// no-ops on the count while still refreshing `updated_at` — downstream
    /// consumers using `reference_count` for hot-row eviction / LRU /
    /// staleness signals would mis-rank the row. Not reachable under any
    /// realistic workload (4.3B references on a single turn is implausible),
    /// but a misbehaving Step-7-extension that loops on the same turn key
    /// could trip the saturation. The deferred rusqlite adapter SHOULD use
    /// `BIGINT` (i64) for `reference_count` to push the cap out of practical
    /// reach AND surface a warning log on the i64-saturation transition.
    pub fn bump_turn_reference(&self, agent_id: &str, task_id: &str, turn: u32) -> bool {
        if let Some(mut row) = self.sqlite_index.get_turn(agent_id, task_id, turn) {
            row.reference_count = row.reference_count.saturating_add(1);
            row.updated_at = utc_now_string(&*self.clock);
            // The bump makes the row recent again: if its vector is not of the
            // model in use, it is one more row to catch up on.
            if !row.digest.trim().is_empty() {
                self.embedding_upkeep.row_written(
                    agent_id,
                    &VectorRow::Turn {
                        task_id: task_id.to_owned(),
                        turn,
                    },
                    &turn_embedding_text(
                        &row.digest,
                        &TurnViews::new(self.tasks_root.as_deref(), agent_id).view(task_id, turn),
                    ),
                    row.embedding_model.as_deref(),
                );
            }
            // CRITICAL: do NOT recompute embedding here.
            self.sqlite_index.upsert_turn(row);
            true
        } else {
            false
        }
    }
}

/// The text a turn's vector is computed from: its digest, then its collapsed
/// view (PRD §11.3, the L1 layer; Step 7 writes the view since MODULE-010 B1). An
/// index row keeps the digest alone; [`Components::heal_vectors`] reads the view
/// back from the task's `turn-index.yaml` to compute the vector again.
fn turn_embedding_text(digest: &str, collapsed_view: &str) -> String {
    format!("{digest}\n{collapsed_view}")
}

/// Why a pass of [`Components::heal_vectors`] stopped short or left a row out.
#[derive(Debug, thiserror::Error)]
pub enum CatchUpError {
    /// An embedding request failed, or the service refused a text.
    #[error(transparent)]
    Embedding(#[from] EmbedderError),
    /// The index could not be read or written.
    #[error(transparent)]
    Index(#[from] IndexUnavailable),
}

/// A row [`Components::heal_vectors`] found without a vector of the model in use.
enum StaleRow {
    Task(TaskIndexRow),
    /// A turn row, and the collapsed view read back for it ([`TurnViews`]).
    Turn(TurnIndexRow, String),
    /// A knowledge entry's row (MODULE-010 ⑮).
    Memory(MemoryIndexRow),
    /// A file's row (MODULE-010 ⑮).
    Content(ContentIndexRow),
}

impl StaleRow {
    fn key(&self) -> VectorRow {
        match self {
            StaleRow::Task(row) => VectorRow::Task {
                task_id: row.task_id.clone(),
            },
            StaleRow::Turn(row, _) => VectorRow::Turn {
                task_id: row.task_id.clone(),
                turn: row.turn,
            },
            StaleRow::Memory(row) => VectorRow::Memory {
                memory_id: row.memory_id.clone(),
            },
            StaleRow::Content(row) => VectorRow::Content {
                path: row.path.clone(),
            },
        }
    }

    /// Where the row's kind goes in a pass: a task's brief, a turn's digest, a knowledge
    /// entry, a file.
    fn rank(&self) -> u8 {
        match self {
            StaleRow::Task(_) => 0,
            StaleRow::Turn(..) => 1,
            StaleRow::Memory(_) => 2,
            StaleRow::Content(_) => 3,
        }
    }

    /// When the row's text came to be — the row of a task or a turn last written, the entry
    /// created, the file last modified —, what rows of one kind are ordered by.
    fn recency(&self) -> &str {
        match self {
            StaleRow::Task(row) => &row.updated_at,
            StaleRow::Turn(row, _) => &row.updated_at,
            StaleRow::Memory(row) => &row.created_at,
            StaleRow::Content(row) => &row.modified,
        }
    }

    /// The text the row's vector is computed from — what the turn end that wrote
    /// the row embedded, as far as the view could be read back; an entry's text; a
    /// file's path and preview.
    fn text(&self) -> String {
        match self {
            StaleRow::Task(row) => row.brief_snapshot.clone(),
            StaleRow::Turn(row, view) => turn_embedding_text(&row.digest, view),
            StaleRow::Memory(row) => row.content.clone(),
            StaleRow::Content(row) => content_embedding_text(&row.path, &row.preview),
        }
    }

    /// Store `vector` (of `model`) on the row, provided the row still holds the
    /// text the vector was computed from.
    fn store(
        &self,
        index: &(dyn SqliteIndex + Send + Sync),
        agent_id: &str,
        vector: &[f32],
        model: &str,
    ) -> Result<bool, IndexUnavailable> {
        match self {
            StaleRow::Task(row) => index.set_task_brief_embedding(
                agent_id,
                &row.task_id,
                &row.brief_snapshot,
                vector,
                model,
            ),
            StaleRow::Turn(row, _) => index.set_turn_embedding(
                agent_id,
                &row.task_id,
                row.turn,
                &row.digest,
                vector,
                model,
            ),
            StaleRow::Memory(row) => {
                index.set_memory_embedding(agent_id, &row.memory_id, &row.content, vector, model)
            }
            StaleRow::Content(row) => {
                index.set_content_embedding(agent_id, &row.path, &row.preview, vector, model)
            }
        }
    }
}

/// The collapsed views of an agent's turns, read back from their tasks'
/// `turn-index.yaml` for [`Components::heal_vectors`]: each task's file once a
/// pass, with the same bounds and checks as Step 7's own read. Nothing is created.
/// A turn whose view cannot be read back has none, and is caught up from its
/// digest alone: with no tasks root, a task id that is not one safe segment, a
/// tasks root or task directory that is missing or a link (the task files a
/// release before MODULE-010 B1 wrote stay where it wrote them), an index entry
/// that is gone or was written for another agent, a view longer than Step 7
/// writes, or a `turn-index.yaml` that cannot be read just now (as at a turn end
/// whose Step 7 could not read it). The vector such a turn then gets is of the model
/// in use, and is kept.
struct TurnViews<'a> {
    tasks_root: Option<&'a Path>,
    agent_id: &'a str,
    read: std::collections::HashMap<String, std::collections::HashMap<u32, String>>,
}

impl<'a> TurnViews<'a> {
    fn new(tasks_root: Option<&'a Path>, agent_id: &'a str) -> Self {
        Self {
            tasks_root,
            agent_id,
            read: std::collections::HashMap::new(),
        }
    }

    /// The collapsed view of `turn` of `task_id`, or an empty one.
    fn view(&mut self, task_id: &str, turn: u32) -> String {
        let (tasks_root, agent_id) = (self.tasks_root, self.agent_id);
        self.read
            .entry(task_id.to_string())
            .or_insert_with(|| read_turn_views(tasks_root, agent_id, task_id))
            .get(&turn)
            .cloned()
            .unwrap_or_default()
    }
}

/// The collapsed views `agent_id`'s turns of `task_id` have in the task's
/// `turn-index.yaml`, by turn ([`TurnViews`]).
fn read_turn_views(
    tasks_root: Option<&Path>,
    agent_id: &str,
    task_id: &str,
) -> std::collections::HashMap<u32, String> {
    let mut views = std::collections::HashMap::new();
    let Some(tasks_root) = tasks_root else {
        return views;
    };
    if sanitize_task_segment(task_id).as_deref() != Some(task_id) {
        return views;
    }
    let real_dir =
        |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir());
    let dir = tasks_root.join(task_id);
    if !real_dir(tasks_root) || !real_dir(&dir) {
        return views;
    }
    match (tasks_root.canonicalize(), dir.canonicalize()) {
        (Ok(root), Ok(canon)) if canon.starts_with(&root) => {}
        _ => return views,
    }
    // The archive's entries first: an entry in both is the index's.
    let archived = crate::task_storage::load_turn_index_archive(
        &dir.join(crate::task_storage::TASK_TURN_INDEX_ARCHIVE_FILENAME),
    );
    for entry in archived
        .into_iter()
        .chain(load_turn_index(&dir.join(TASK_TURN_INDEX_FILENAME)).turns)
    {
        if entry.agent_id == agent_id
            && entry.collapsed_view.len() <= crate::turn_log::MAX_COLLAPSED_VIEW_BYTES
        {
            views.insert(entry.turn, entry.collapsed_view);
        }
    }
    views
}

/// Slice F private helper: ISO-8601 UTC timestamp routed through the
/// caller-supplied [`Clock`].
///
/// Round-2 adversarial fix: routes through the existing `Clock` injection
/// seam (`clock.rs:11-13`) instead of bypassing it via a direct
/// `chrono::Utc::now()` call. This restores: (a) deterministic-timestamp
/// testing for all 4 slice-F seam methods (tests inject a `MutableClock` and
/// drive the timestamps deterministically); (b) per-row timestamp
/// auditability via the same injection point used by `FailureCooldown` and
/// the rest of cap-memory; (c) chaos-test resilience against wall-clock
/// jumps. The Clock trait stays unchanged (still only `fn now(&self) ->
/// SystemTime`); this helper formats the SystemTime into RFC 3339 via the
/// existing `advance_shared_types::chrono` re-export (same path used by
/// slice-D `events.rs`).
///
/// **Clock-impl contract for chrono-range safety** (adversarial round 5
/// finding): `chrono::DateTime::<Utc>::from(SystemTime)` panics on values
/// outside chrono's representable range (`SystemTime` near `u64::MAX`
/// seconds beyond UNIX_EPOCH, or before the earliest representable
/// timestamp). Implementations of [`Clock`] supplied to `Components.clock`
/// MUST return `SystemTime` values within `[chrono::DateTime::<Utc>::MIN,
/// chrono::DateTime::<Utc>::MAX]` — practically, any plausible production
/// timestamp (`SystemClock`) or test fixture (`MutableClock` started near
/// `UNIX_EPOCH`) satisfies this trivially. The contract is documented to
/// guard against future adversarial / chaos-test `Clock` impls that might
/// return wildly out-of-range values; the alternative defensive bounded-
/// check inside `utc_now_string` itself was considered and deferred
/// (overkill for the slice-F in-memory-stub posture; the production
/// rusqlite adapter will encode timestamps via SQL `TEXT`/`INTEGER` with
/// its own range validation).
fn utc_now_string(clock: &dyn Clock) -> String {
    let system_time = clock.now();
    let datetime: advance_shared_types::chrono::DateTime<advance_shared_types::chrono::Utc> =
        system_time.into();
    datetime.to_rfc3339()
}

// ────────────────────────────────────────────────────────────────────────
// Slice satB-postproc (SAT-B) — Step-7 on-disk writeback helpers.
// ────────────────────────────────────────────────────────────────────────

/// SAT-B (AC-45 / R12): max bytes for an existing `summary.yaml` /
/// `turn-index.yaml` read back at Step 7. A tampered/oversize workspace file is
/// REFUSED before deserialization (DoS guard) and the step starts from a fresh
/// in-memory default. 1 MiB matches the `crates/database/src/rebuild.rs`
/// `MAX_YAML_BYTES` convention for the same artifact class (cross-crate reuse
/// unavailable — cap-memory has no `advance-database` dep). Net-new:
/// `persistence::read_line_capped` is line-oriented (knowledge.jsonl), not a
/// whole-file YAML cap.
pub const MAX_TASK_YAML_BYTES: u64 = 1024 * 1024;

/// SAT-B: map an embedder failure (Step-8 `sync_*` seam) into the post-processor
/// error type. Orphan-safe (mirrors the `From<ForgetError>` precedent in
/// store.rs): `EmbedderError` is cap-memory-local. With the default
/// `StubEmbedder` this never fires; it exists so a future real-embedder adapter
/// composes via `?` in Step 8.
impl From<EmbedderError> for PostProcessorError {
    fn from(e: EmbedderError) -> Self {
        PostProcessorError::StorageError(e.to_string())
    }
}

/// A vector catch-up that stopped short (Step 8) is reported the same way.
impl From<CatchUpError> for PostProcessorError {
    fn from(e: CatchUpError) -> Self {
        PostProcessorError::StorageError(e.to_string())
    }
}

/// The per-agent DEFAULT task partition Step 7 writes under when the inbound
/// message carries no `task_id` (`_agent-{write_id}`). The context assembler's
/// history readers use the SAME derivation so a turn with no task id reads back
/// the history the previous no-task-id turns wrote. `None` when `write_id` is
/// not a safe path segment (Step 7 then skips the write as well).
pub fn default_task_partition(write_id: &str) -> Option<String> {
    sanitize_task_segment(write_id).map(|s| format!("_agent-{s}"))
}

/// Whether `task_id` is an agent's default partition ([`default_task_partition`]): the turns
/// no task was settled for. It is no task: routing never chooses it, and it is no related
/// task. Its turns are recalled as other tasks' turns are.
pub fn is_default_task_partition(task_id: &str) -> bool {
    task_id.starts_with("_agent-")
}

/// SAT-B (AC-45 / D4): validate a guest-controllable task-id path SEGMENT.
/// Returns `Some(clean)` only for a single safe path component; rejects empty,
/// `.`/`..`, a leading `.`, any `/`/`\`/NUL, or an absolute/multi-component
/// form. A rejected value is NEVER silently redirected — Step 7 skips the write.
pub(crate) fn sanitize_task_segment(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw == "."
        || raw == ".."
        || raw.starts_with('.')
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('\0')
    {
        return None;
    }
    // Belt-and-suspenders: a clean value must parse to exactly ONE Normal path
    // component (rejects absolute/root/parent/prefix forms the string checks miss).
    let mut comps = Path::new(raw).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Some(raw.to_string()),
        _ => None,
    }
}

/// SAT-B (AC-45 / D4 / W3): compose `<tasks_root>/{task_id}` and confine it
/// under `tasks_root` against symlink escape. `task_id` MUST already be sanitized
/// (single safe segment). Creates the dirs (so the atomic writes land), rejects a
/// symlinked tasks root or task dir, and asserts the canonicalized dir stays under
/// the canonicalized `tasks_root`. Returns `None` (write skipped) on any breach.
///
/// Residual TOCTOU: a check-then-write window remains; full elimination needs
/// `openat`/`O_NOFOLLOW` descriptor-relative I/O — out of scope for a single
/// sanitized segment under the agent's own `.agent/tasks/active` (documented at the gate).
fn confined_task_dir(tasks_root: &Path, task_id: &str) -> Option<PathBuf> {
    // Audit r7: reject a pre-planted symlinked root BEFORE create_dir_all (else
    // `create_dir_all` would mkdir through it). The canonical `starts_with` check
    // below is the backstop for any deeper symlink; a concurrent post-canonicalize
    // parent swap remains the documented TOCTOU residual.
    if std::fs::symlink_metadata(tasks_root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        eprintln!("cap-memory post-processor: refusing a symlinked tasks root; skipping write");
        return None;
    }
    if let Err(e) = std::fs::create_dir_all(tasks_root) {
        eprintln!("cap-memory post-processor: creating the tasks root failed: {e}");
        return None;
    }
    let dir = tasks_root.join(task_id);
    // Reject a pre-existing symlinked task dir outright.
    if let Ok(meta) = std::fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() {
            eprintln!(
                "cap-memory post-processor: refusing the symlinked directory of task {task_id:?}"
            );
            return None;
        }
    }
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!(
            "cap-memory post-processor: creating the directory of task {task_id:?} failed: {e}"
        );
        return None;
    }
    // Canonical confinement: the realpath of the task dir MUST stay under the
    // realpath of the tasks root (catches any symlink in the chain that escapes).
    let (Ok(canon_root), Ok(canon_dir)) = (tasks_root.canonicalize(), dir.canonicalize()) else {
        eprintln!(
            "cap-memory post-processor: resolving the directory of task {task_id:?} failed; \
             skipping write"
        );
        return None;
    };
    if !canon_dir.starts_with(&canon_root) {
        eprintln!(
            "cap-memory post-processor: the directory of task {task_id:?} escapes the tasks \
             root; skipping write"
        );
        return None;
    }
    Some(dir)
}

/// The task a turn is written under, resolved THREE-WAY from `msg.context.task_id`
/// (D3 / Codex W2): absent ⇒ the agent's default partition `_agent-{write_id}`;
/// present + valid ⇒ it; present + malicious ⇒ `None` (the write is SKIPPED, never
/// silently redirected under `_agent-*`).
fn resolve_task_id(write_id: &str, msg: &Message) -> Option<String> {
    match msg.context.as_ref().and_then(|c| c.task_id.clone()) {
        None => {
            let partition = default_task_partition(write_id);
            if partition.is_none() {
                eprintln!(
                    "cap-memory post-processor: write_id {write_id:?} unsanitizable for a default task partition; skipping on-disk write"
                );
            }
            partition
        }
        Some(raw) => {
            let safe = sanitize_task_segment(&raw);
            if safe.is_none() {
                eprintln!(
                    "cap-memory post-processor: rejecting malicious task_id {raw:?} (NOT redirected); skipping on-disk write"
                );
            }
            safe
        }
    }
}

/// The YAML of `index`, and the oldest turn entries it no longer holds: while it is larger
/// than three quarters of [`MAX_TASK_YAML_BYTES`] (the cap the next turn's read applies; the
/// rest is room for the turns to come), its oldest tenth moves out. Without this, an index past
/// the cap would read back as empty and the next turn would overwrite it. The caller appends
/// what moved out to the task's turn-index archive
/// ([`crate::task_storage::TASK_TURN_INDEX_ARCHIVE_FILENAME`]), so the index and its archive
/// hold every entry between them; turn numbers carry on from the newest entry.
fn turn_index_yaml(index: &mut TurnIndex) -> Result<(String, Vec<TurnEntry>), PostProcessorError> {
    let mut moved_out = Vec::new();
    loop {
        let yaml = serde_yml::to_string(&*index).map_err(|e| {
            PostProcessorError::StorageError(format!("serialize turn-index.yaml: {e}"))
        })?;
        if yaml.len() as u64 <= MAX_TASK_YAML_BYTES / 4 * 3 || index.turns.len() <= 1 {
            return Ok((yaml, moved_out));
        }
        let excess = (index.turns.len() / 10).max(1);
        moved_out.extend(index.turns.drain(..excess));
    }
}

/// A knowledge item of the turn on its way to the store (Steps 4–5).
struct Candidate {
    entry: MemoryEntry,
    /// The vector Step 4 asked for its text, with the model that made it.
    vector: Option<(Vec<f32>, Option<String>)>,
    /// The agent holds a fact in the same words already, or an earlier item of the turn
    /// says it (Step 4 did not embed it): Step 5 skips it.
    known: bool,
}

/// For each fact Step 5 stored in the words Step 4 embedded: its id → that text, the vector
/// and its model. Step 8 writes the fact's row with it.
type FreshVectors = HashMap<String, (String, Vec<f32>, Option<String>)>;

/// What Step 4 hands Step 5: the turn's knowledge items, and the facts `remember()` wrote in
/// the turn that Step 4 embedded.
#[derive(Default)]
struct TurnItems {
    candidates: Vec<Candidate>,
    remembered: Vec<RememberedVector>,
}

/// A fact `remember()` wrote in the turn, with the vector Step 4 asked for its text and the
/// model that made it. It has no row before Step 8, which writes the row with this vector.
struct RememberedVector {
    id: String,
    text: String,
    vector: Vec<f32>,
    model: Option<String>,
}

/// How Step 4's requests stand ([`Components::embed_new_facts`]).
struct Step4Pace {
    started: SystemTime,
    /// Real time: every request is over by then.
    deadline: tokio::time::Instant,
    asking: bool,
    /// The requests made, an answer with no vector not counted (as in a catch-up pass).
    asked: usize,
    served: usize,
}

/// What Step 7 leaves Step 8.
enum TaskFiles {
    /// Step 7 wrote the task files: Step 8 indexes the turn and its task as well.
    Written(Box<TurnArtifacts>),
    /// A task file could not be read just now, so Step 7 wrote neither: Step 8 indexes the
    /// rest of the turn end (the knowledge, the workspace's files, the catch-up).
    LeftAsIs,
    /// Nothing for Step 7 to write (no tasks root, a refused task id, a task directory that
    /// cannot be made or resolved): Step 8 only marks its step.
    NotWritten,
}

/// What Step 7 wrote, for Step 8: the task summary, the new turn entry, and the older
/// turns that gained a reference (7b.iv).
#[derive(Debug)]
struct TurnArtifacts {
    summary: Summary,
    entry: TurnEntry,
    referenced: Vec<u32>,
}

/// SAT-B (AC-45 / R12): read a YAML file with the [`MAX_TASK_YAML_BYTES`] size
/// cap. `None` on missing / oversize / unreadable — the caller starts fresh.
fn read_capped_yaml(path: &Path) -> Option<String> {
    // SAT-B audit r6 (symlink read-DoS fix): reject a symlinked yaml LEAF (so a
    // `turn-index.yaml -> /dev/zero` or outside-file symlink can't be followed),
    // and read through a `take(MAX+1)` bound so even a swapped / special file is
    // capped — `metadata().len()` of a special file like `/dev/zero` is 0 and
    // would pass a len-only check, then `read_to_string` would read unbounded.
    use std::io::Read as _;
    let lm = std::fs::symlink_metadata(path).ok()?;
    // Reject ANY non-regular leaf (audit r7): a symlink (escape), a FIFO / socket /
    // device (`File::open` + `read_to_string` on a writer-less FIFO would BLOCK and
    // hang the per-agent live turn), or a directory. Only a real regular file is read.
    if !lm.file_type().is_file() {
        eprintln!(
            "cap-memory post-processor: refusing {}, no regular file; starting fresh",
            task_file_label(path)
        );
        return None;
    }
    // The opened handle is checked again: a FIFO or a symlink swapped in since the look
    // above is not read either.
    let Some(f) = crate::task_storage::open_regular_file(path).ok()? else {
        eprintln!(
            "cap-memory post-processor: refusing {}, no regular file; starting fresh",
            task_file_label(path)
        );
        return None;
    };
    let mut s = String::new();
    if f.take(MAX_TASK_YAML_BYTES + 1)
        .read_to_string(&mut s)
        .is_err()
    {
        eprintln!(
            "cap-memory post-processor: reading {} failed (or it is not UTF-8); starting fresh",
            task_file_label(path)
        );
        return None;
    }
    if s.len() as u64 > MAX_TASK_YAML_BYTES {
        eprintln!(
            "cap-memory post-processor: {} exceeds the {MAX_TASK_YAML_BYTES}-byte cap; starting fresh",
            task_file_label(path)
        );
        return None;
    }
    Some(s)
}

fn empty_turn_index() -> TurnIndex {
    TurnIndex {
        meta: TurnIndexMeta {
            last_epoch_turn: 0,
            last_epoch_at: String::new(),
        },
        turns: Vec::new(),
        epochs: Vec::new(),
    }
}

/// Load an existing `turn-index.yaml` (bounded + `validate_invariants`-checked)
/// or a fresh empty index. Oversize / parse-error / failed invariants ⇒ fresh
/// (logged) — a tampered workspace file cannot DoS or corrupt the live turn.
fn load_turn_index(path: &Path) -> TurnIndex {
    let Some(s) = read_capped_yaml(path) else {
        return empty_turn_index();
    };
    match serde_yml::from_str::<TurnIndex>(&s) {
        Ok(ti) => match ti.validate_invariants() {
            Ok(()) => ti,
            Err(e) => {
                eprintln!(
                    "cap-memory post-processor: {} fails validate_invariants ({e}); starting fresh",
                    task_file_label(path)
                );
                empty_turn_index()
            }
        },
        Err(e) => {
            eprintln!(
                "cap-memory post-processor: {} {}; starting fresh",
                task_file_label(path),
                does_not_parse(&e)
            );
            empty_turn_index()
        }
    }
}

fn default_summary() -> Summary {
    Summary {
        meta: SummaryMeta::default(),
        brief: String::new(),
        key_decisions: Vec::new(),
        findings: Vec::new(),
        open_questions: Vec::new(),
        current_state: String::new(),
        errors_and_corrections: Vec::new(),
        workflow: String::new(),
    }
}

/// Whether the file a content row of the agent's workspace describes is still the one the row
/// was written from: under `workspace` (the workspace as the scan resolves it), the entry at
/// the row's path — with no symlink on the way or at its end, as the scan reads a preview —
/// is a regular file whose modification time is the one the row records
/// ([`crate::content_index::modified_stamp`]). Without a workspace, or for a path that is not
/// plain names below it (absolute, or with `.` or `..`), no row is.
fn file_row_is_current(workspace: Option<&Path>, row: &ContentVector) -> bool {
    let Some(workspace) = workspace else {
        return false;
    };
    let relative = Path::new(&row.path);
    let below = relative.components().next().is_some()
        && relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)));
    if !below {
        return false;
    }
    let full = workspace.join(relative);
    if full.canonicalize().ok().as_deref() != Some(full.as_path()) {
        return false;
    }
    std::fs::symlink_metadata(&full)
        .ok()
        .filter(|meta| meta.is_file())
        .and_then(|meta| meta.modified().ok())
        .is_some_and(|modified| crate::content_index::modified_stamp(modified) == row.modified)
}

/// What Step 7's read of a task file found.
enum TaskFileRead {
    /// The file's text.
    Text(String),
    /// A file Step 7 cannot use as one, and why.
    Unusable(String),
}

/// Step 7's bounded read of the task file at `path` ([`MAX_TASK_YAML_BYTES`]): `Ok(None)`
/// when there is none, an error when it could not be read just now (it could not be looked
/// at, opened or read). A leaf that is no regular file is not read (a FIFO would block the
/// turn end, a symlink would read what it points to): it is looked at before the open, and the
/// opened handle is checked again ([`crate::task_storage::open_regular_file`]), so that
/// neither kind swapped in between is read.
fn read_task_file(path: &Path) -> std::io::Result<Option<TaskFileRead>> {
    use std::io::Read as _;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_file() {
        return Ok(Some(TaskFileRead::Unusable("is no regular file".into())));
    }
    let file = match crate::task_storage::open_regular_file(path) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(Some(TaskFileRead::Unusable("is no regular file".into()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut bytes = Vec::new();
    file.take(MAX_TASK_YAML_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_TASK_YAML_BYTES {
        return Ok(Some(TaskFileRead::Unusable(format!(
            "is over the {MAX_TASK_YAML_BYTES}-byte cap"
        ))));
    }
    Ok(Some(match String::from_utf8(bytes) {
        Ok(text) => TaskFileRead::Text(text),
        Err(_) => TaskFileRead::Unusable("is not UTF-8".into()),
    }))
}

/// A task file as a log line names it: its task directory and its name, never the host path.
/// Both are printed escaped (`Debug`): a task id comes from the guest and may hold a line
/// break or a terminal escape, which would let it forge a log line.
fn task_file_label(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default();
    match path.parent().and_then(Path::file_name) {
        Some(task) => format!("task {task:?}: {name:?}"),
        None => format!("{name:?}"),
    }
}

/// Why a task file does not parse, as a log line says it: where, never what it holds.
fn does_not_parse(e: &serde_yml::Error) -> String {
    match e.location() {
        Some(at) => format!(
            "does not parse (line {}, column {})",
            at.line(),
            at.column()
        ),
        None => "does not parse".to_string(),
    }
}

/// A task file Step 7 is about to rewrite, as read ([`read_for_rewrite`]).
enum ForRewrite<T> {
    /// It parsed.
    Read(T),
    /// There is none.
    Absent,
    /// It cannot be used (why, for the log line).
    Unusable(String),
}

/// Step 7's read of a task file it is about to rewrite (MODULE-011 §1.3.3–§1.3.4): the
/// file parsed by `parse`, none, or one it cannot use (no regular file, over
/// [`MAX_TASK_YAML_BYTES`], not UTF-8, unparseable, or failing its invariants). A file that
/// could not be read just now (too many open files, no permission, an I/O error) is `Err`,
/// for a log line: it is left as it is. Nothing is moved here ([`settle_for_rewrite`]).
fn read_for_rewrite<T>(
    path: &Path,
    parse: impl FnOnce(&str) -> Result<T, String>,
) -> Result<ForRewrite<T>, String> {
    match read_task_file(path) {
        Ok(None) => Ok(ForRewrite::Absent),
        Ok(Some(TaskFileRead::Text(text))) => Ok(match parse(&text) {
            Ok(value) => ForRewrite::Read(value),
            Err(reason) => ForRewrite::Unusable(reason),
        }),
        Ok(Some(TaskFileRead::Unusable(reason))) => Ok(ForRewrite::Unusable(reason)),
        Err(e) => Err(format!(
            "{} cannot be read now ({e}); it is left as it is",
            task_file_label(path)
        )),
    }
}

/// The task file at `path` as Step 7 rewrites it, once both task files are read: what
/// [`read_for_rewrite`] read, or `fresh` when there was none or it could not be used — that
/// one first moved aside ([`set_aside`]), so the rewrite that starts afresh never destroys
/// what it could not read.
fn settle_for_rewrite<T>(
    read: ForRewrite<T>,
    path: &Path,
    clock: &dyn Clock,
    fresh: impl FnOnce() -> T,
) -> T {
    match read {
        ForRewrite::Read(value) => value,
        ForRewrite::Absent => fresh(),
        ForRewrite::Unusable(reason) => {
            set_aside(path, clock, &reason);
            fresh()
        }
    }
}

/// Move the task file at `path` aside, next to it, as `<name>.unreadable-<UTC time>` (with
/// `-1`, `-2`, … when that name is taken). A rename moves the entry itself, never what a
/// symlink points to. When it cannot be moved, stderr says so, and the rewrite replaces it.
fn set_aside(path: &Path, clock: &dyn Clock, reason: &str) {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let label = task_file_label(path);
    let at: advance_shared_types::chrono::DateTime<advance_shared_types::chrono::Utc> =
        clock.now().into();
    let stamp = at.format("%Y%m%dT%H%M%SZ").to_string();
    for n in 0..100u32 {
        let suffix = if n == 0 {
            String::new()
        } else {
            format!("-{n}")
        };
        let aside_name = format!("{name}.unreadable-{stamp}{suffix}");
        let aside = path.with_file_name(&aside_name);
        if std::fs::symlink_metadata(&aside).is_ok() {
            continue;
        }
        match std::fs::rename(path, &aside) {
            Ok(()) => eprintln!(
                "cap-memory post-processor: {label} {reason}; moved aside as {aside_name}, \
                 starting fresh"
            ),
            Err(e) => eprintln!(
                "cap-memory post-processor: {label} {reason}, and moving it aside failed ({e}); \
                 starting fresh over it"
            ),
        }
        return;
    }
    eprintln!(
        "cap-memory post-processor: {label} {reason}, and no free name to move it to; \
         starting fresh over it"
    );
}

/// [`read_for_rewrite`] of a `turn-index.yaml`.
fn read_turn_index_for_rewrite(path: &Path) -> Result<ForRewrite<TurnIndex>, String> {
    read_for_rewrite(path, |text| {
        let index = serde_yml::from_str::<TurnIndex>(text).map_err(|e| does_not_parse(&e))?;
        index
            .validate_invariants()
            .map_err(|e| format!("fails validate_invariants ({e})"))?;
        Ok(index)
    })
}

/// Bounded read of an existing `summary.yaml` used to verify ownership for `complete-task`.
pub(crate) fn read_existing_summary_for_check(path: &Path) -> Option<Summary> {
    let raw = read_capped_yaml(path)?;
    serde_yml::from_str::<Summary>(&raw).ok()
}

/// [`read_for_rewrite`] of a `summary.yaml`.
fn read_summary_for_rewrite(path: &Path) -> Result<ForRewrite<Summary>, String> {
    read_for_rewrite(path, |text| {
        serde_yml::from_str::<Summary>(text).map_err(|e| does_not_parse(&e))
    })
}

/// Skeleton concrete impl of [`PostProcessorHook`]. Records each step's
/// execution into an `Arc<Mutex<Vec<String>>>` trace; the `components` field
/// is `None` for slice A trace-only default and `Some(...)` when wired for
/// real LLM extraction + reconciliation.
#[derive(Clone, Debug, Default)]
pub struct PostProcessor {
    trace: Arc<Mutex<Vec<String>>>,
    summary_calls: Arc<Mutex<u64>>,
    turn_index_calls: Arc<Mutex<u64>>,
    components: Option<Components>,
    /// What Step 0's last append left of each turn log ([`KnownLogs`]).
    known_logs: Arc<KnownLogs>,
}

impl PostProcessor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_components(components: Components) -> Self {
        if let Some(root) = &components.tasks_root {
            components
                .cursor_store
                .register_tasks_root(components.write_agent_id.as_deref(), root.clone());
        }
        Self {
            trace: Arc::new(Mutex::new(Vec::new())),
            summary_calls: Arc::new(Mutex::new(0)),
            turn_index_calls: Arc::new(Mutex::new(0)),
            components: Some(components),
            known_logs: Arc::default(),
        }
    }

    pub fn trace_snapshot(&self) -> Vec<String> {
        self.trace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    pub fn summary_calls(&self) -> u64 {
        *self
            .summary_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn turn_index_calls(&self) -> u64 {
        *self
            .turn_index_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn push(&self, label: &'static str) {
        self.trace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(label.to_string());
    }

    async fn step_1_collect_changes(
        &self,
        _agent_id: &str,
        _msg: &Message,
        _result: &ActionResult,
    ) -> Result<(), PostProcessorError> {
        self.push(STEP_1);
        Ok(())
    }

    /// Step 2: cooldown-gated batch LLM extraction with mechanical-digest
    /// fallback on `BatchExtractorError::LlmFailure`. Returns the extraction
    /// as a per-run local (NOT stored on `&self` — `PostProcessor` is shared
    /// via `Arc<dyn PostProcessorHook>` and concurrent run() calls must not
    /// alias). Trace label is pushed BEFORE any early-return so the canonical
    /// 9-step contract holds across all branches.
    async fn step_2_batch_llm_call(
        &self,
        agent_id: &str,
        msg: &Message,
        result: &ActionResult,
    ) -> Result<Option<Extraction>, PostProcessorError> {
        self.push(STEP_2);
        let Some(components) = &self.components else {
            return Ok(None);
        };
        let now = components.clock.now();
        if components.cooldown.is_cooling_down(agent_id, now) {
            // Cooldown active — skip the LLM call but still run the fallback
            // so Step 5 has consistent input. AC-09 partial-degrade contract.
            return Ok(Some(mechanical_digest_fallback()));
        }
        let ctx = ExtractionContext {
            agent_id,
            msg,
            result,
        };
        match components.extractor.extract(&ctx).await {
            Ok(extraction) => Ok(Some(extraction)),
            Err(BatchExtractorError::LlmFailure(_)) => {
                components.cooldown.record_failure(agent_id, now);
                Ok(Some(mechanical_digest_fallback()))
            }
            Err(BatchExtractorError::Invalid(e)) => Err(PostProcessorError::Invalid(e)),
        }
    }

    /// Step 3 (SAT-D): VLM/LLM description writeback + store-routing.
    /// `write_id` is the BARE cap-id bucket `recall` reads (resolved by `run`,
    /// same as Steps 5/7/8). With no `description_indexer` seam (the default)
    /// this is a documented no-op — the canonical writeback is the CLI
    /// `VlmDescriptionIndexer` (cap-memory has no cap-fs/cap-llm dep), so the
    /// `.meta.yaml` writeback (072/066) + MIME routing (071/217) happen inside
    /// the seam; here we route the returned description into the STORE so
    /// `MemoryStore::recall` surfaces it (073). See §3.8 note 20.
    async fn step_3_writeback_descriptions(
        &self,
        write_id: &str,
        extraction: Option<&Extraction>,
    ) -> Result<(), PostProcessorError> {
        self.push(STEP_3);
        let (Some(ex), Some(c)) = (extraction, &self.components) else {
            return Ok(());
        };
        let Some(indexer) = &c.description_indexer else {
            return Ok(()); // no seam ⇒ no-op (back-compat / AC-44 trace-only)
        };
        // DoS bound: `ex.descriptions` is LLM-produced. Each iteration does a
        // file read + an LLM/VLM round-trip + a `.meta.yaml` write, so cap the
        // per-turn fan-out defensively (the production cli extractor's schema
        // already bounds it to ≤64, but Step-3 must not trust that). Excess is
        // skipped + logged, never failing the turn.
        let total = ex.descriptions.len();
        if total > MAX_INDEXED_DESCRIPTIONS_PER_TURN {
            eprintln!(
                "cap-memory post-processor Step 3: capping description indexing at \
                 {MAX_INDEXED_DESCRIPTIONS_PER_TURN} of {total} (excess skipped)"
            );
        }
        for d in ex
            .descriptions
            .iter()
            .take(MAX_INDEXED_DESCRIPTIONS_PER_TURN)
        {
            let Some(idx) = indexer.index_description(write_id, &d.path).await else {
                continue; // rejected/private path, binary MIME, empty, or soft failure
            };
            // (vpath,content)-keyed idempotency on the NORMALIZED vpath
            // (alias-stable): skip only if an active entry already has this exact
            // content AND a FileRef source for the SAME vpath — avoids duplicate
            // accumulation on re-index of an unchanged file WITHOUT suppressing a
            // distinct file that happens to share a description.
            let dup = c
                .store
                .recall(write_id, &idx.description, 0)
                .iter()
                .any(|e| {
                    e.content == idx.description
                    && e.sources.iter().any(|s| {
                        matches!(s, MemorySource::FileRef { vpath, .. } if *vpath == idx.vpath)
                    })
                });
            if dup {
                continue;
            }
            let entry = build_file_description_entry(
                write_id,
                &idx.vpath,
                &idx.description,
                c.workspace_root.as_deref(),
                &*c.clock,
            );
            // DIRECT insert (NOT reconcile): a file-description is per-file and
            // must not be content-similarity-superseded by a DIFFERENT file's
            // similar description. Best-effort — a per-file insert error (cap /
            // invariant) is logged and skipped, never failing the turn (and NOT
            // pushed to the trace: the canonical 9-step contract must hold).
            if let Err(e) = c.store.insert(write_id, entry) {
                eprintln!(
                    "cap-memory post-processor Step 3: description index insert skipped ({e:?})"
                );
            }
            // SYS-AC-073: the description is now recall-able via MemoryEntry.content.
        }
        Ok(())
    }

    /// Step 4 (PRD §11.4 step 4): the turn's knowledge items, ready for Step 5. Each is set
    /// to the bare `write_id` bucket (`MemoryStore::apply_action` rejects an entry whose
    /// `agent_id != caller`; when `write_agent_id` is unset, `write_id ==` the `run()`
    /// agent_id), traced to the turn when Step 0 logged it ([`turn_provenance`]: PRD §11.1.2
    /// `task_origin` and a `task-turn` source), and rid of a tag the model chose that reads
    /// as the store's provenance tag ([`crate::store::FROM_AGENT_TAG_PREFIX`], which only a
    /// hand-over sets): the store would refuse the entry with it, and Step 5 would end the
    /// turn's post-processing there.
    ///
    /// With a relation judge ([`Components::with_relation_judge`]), each fact is embedded —
    /// the first [`RECONCILE_FACTS_PER_TURN_END`]; not one the agent holds in the same words
    /// already ([`same_text`]), nor one an earlier item of the turn says — and a fact whose
    /// vector is closer than [`FILE_DEDUPE_THRESHOLD`] to a file row's of the same model is
    /// dropped: a file holds it. A failed request leaves the fact without a vector. When a
    /// fact got a vector, the facts `remember()` wrote in the turn (`remembered`) are embedded
    /// too: Step 5 compares the turn's facts with them as with the other stored facts.
    async fn step_4_fs_dedup(
        &self,
        write_id: &str,
        extraction: Option<&Extraction>,
        logged: Option<&LoggedTurn>,
        remembered: &[String],
    ) -> Result<TurnItems, PostProcessorError> {
        self.push(STEP_4);
        let (Some(ex), Some(components)) = (extraction, &self.components) else {
            return Ok(TurnItems::default());
        };
        let provenance = logged.map(turn_provenance);
        let touched_files = logged
            .map(|l| {
                crate::turn_log::turn_touched_file_versions(l, components.workspace_root.as_deref())
            })
            .unwrap_or_default();
        let mut candidates = Vec::with_capacity(ex.knowledge.len());
        for entry in &ex.knowledge {
            let mut e = entry.clone();
            e.agent_id = write_id.to_string();
            let had_no_sources = e.sources.is_empty();
            if let Some((task_origin, source)) = &provenance {
                if had_no_sources {
                    e.task_origin = task_origin.clone();
                    e.sources = vec![source.clone()];
                }
            }
            if had_no_sources && e.entry_type == MemoryType::Fact && !touched_files.is_empty() {
                for rf in touched_files.iter().take(8) {
                    e.sources.push(MemorySource::FileRef {
                        agent_id: write_id.to_string(),
                        vpath: rf.path.clone(),
                        commit_ish: "working-tree".to_string(),
                        blob_id: rf.blob_id.clone(),
                        line_range: None,
                    });
                }
            }
            e.tags.retain(|tag| {
                let reserved = crate::store::reads_as_handed_over(tag);
                if reserved {
                    eprintln!(
                        "cap-memory post-processor: dropping the tag {tag:?} of extracted entry \
                         {}: it reads as the provenance tag only a hand-over sets",
                        entry.id
                    );
                }
                !reserved
            });
            candidates.push(Candidate {
                entry: e,
                vector: None,
                known: false,
            });
        }
        let remembered = if components.relation_judge.is_some() {
            components
                .embed_new_facts(write_id, &mut candidates, remembered)
                .await
        } else {
            Vec::new()
        };
        Ok(TurnItems {
            candidates,
            remembered,
        })
    }

    /// Step 5 (PRD §11.5): each item Step 4 left becomes an Insert, a Supersede or a Skip in
    /// the agent's store ([`MemoryStore::apply_action`]; see
    /// [`Components::reconcile_candidates`] for the decision).
    ///
    /// The L6 ">=20 new entries" watermark counts a real materialized row
    /// (Insert or Supersede, NOT Skip), recorded only after `apply_action` succeeds (a
    /// cap-rejected Insert `?`-returns before the increment). See §3.8 note 19(e).
    ///
    /// Returns the vectors Step 8 writes with the rows of the facts stored in the words Step
    /// 4 embedded, and of the facts `remember()` wrote in the turn that Step 4 embedded.
    async fn step_5_memory_reconciliation(
        &self,
        write_id: &str,
        items: TurnItems,
    ) -> Result<FreshVectors, PostProcessorError> {
        self.push(STEP_5);
        let Some(components) = &self.components else {
            return Ok(FreshVectors::new());
        };
        let (actions, fresh) = components.reconcile_candidates(write_id, items).await;
        for action in actions {
            components.store.apply_action(write_id, action)?;
        }
        Ok(fresh)
    }

    async fn step_6_write_knowledge_jsonl(
        &self,
        _agent_id: &str,
        _extraction: Option<&Extraction>,
    ) -> Result<(), PostProcessorError> {
        self.push(STEP_6);
        // SAT-B: intentional no-op. The persistent `MemoryStore` (when opened
        // via `MemoryStore::open`) already owns `knowledge.jsonl` — Step 5's
        // `apply_action`/`insert` atomically append/rewrite it. A Step-6 append
        // here would DOUBLE-WRITE. SYS-AC-066's knowledge.jsonl half is delivered
        // by Step 5; Step 6 stays a no-op by design (see MODULE-011 §3.6).
        Ok(())
    }

    /// Step 7 (SAT-B / AC-45; PRD §11.4 7a/7b): when Step 0 logged the turn under a
    /// task directory, materialize a per-turn `Summary` + `TurnEntry` and atomically
    /// write `summary.yaml` + `turn-index.yaml` under `<tasks_root>/{task_id}/`. The
    /// entry locates the turn in the log and carries the features derived from it
    /// ([`fill_turn_features`]); the older turns it refers to gain a reference (7b.iv).
    /// The in-memory `summary_calls` / `turn_index_calls` counters are ALWAYS bumped
    /// (the slice-F pipeline-counter tests rely on this), independent of fs writes.
    /// Returns what Step 8 indexes: the materialized artifacts, or that the task files were
    /// left as they are, or that there was nothing to write (trace-only / no tasks root / a
    /// refused task id).
    async fn step_7_update_summary_and_turn_index(
        &self,
        write_id: &str,
        msg: &Message,
        extraction: Option<&Extraction>,
        logged: Option<&LoggedTurn>,
        settlement: Option<&TurnSettlement>,
    ) -> Result<TaskFiles, PostProcessorError> {
        self.push(STEP_7);
        self.update_summary_inner();
        self.update_turn_index_inner();

        let Some(components) = &self.components else {
            return Ok(TaskFiles::NotWritten);
        };
        let pending_completions = components.cursor_store.take_pending_completions(write_id);
        let current_task_opt = logged.as_ref().map(|l| l.task_id.as_str());
        if !pending_completions.is_empty() {
            self.apply_named_task_completions(
                components,
                write_id,
                current_task_opt,
                &pending_completions,
            );
        }
        // Step 0 resolved the task and its directory; without a tasks root, or for a
        // task id it refused, there is nothing to write.
        let Some(logged) = logged else {
            return Ok(TaskFiles::NotWritten);
        };
        let Some(ex) = extraction else {
            return Ok(TaskFiles::NotWritten);
        };
        let task_id = logged.task_id.clone();
        let turn_index_path = logged.task_dir.join(TASK_TURN_INDEX_FILENAME);
        let summary_path = logged.task_dir.join(TASK_SUMMARY_FILENAME);
        let ts = utc_now_string(&*components.clock);

        // Both task files are read before either is moved aside or written. When one cannot
        // be read just now, this turn end touches neither: they are left as they are (the turn
        // keeps its turn-log record), the rest of the turn end goes on, and the next one reads
        // them again.
        let read = read_turn_index_for_rewrite(&turn_index_path).and_then(|turn_index| {
            read_summary_for_rewrite(&summary_path).map(|summary| (turn_index, summary))
        });
        let (turn_index, summary) = match read {
            Ok(read) => read,
            Err(why) => {
                eprintln!(
                    "cap-memory post-processor Step 7: {why}; turn {} is not added to the \
                     task's files",
                    logged.turn
                );
                return Ok(TaskFiles::LeftAsIs);
            }
        };
        let clock = &*components.clock;
        let mut turn_index =
            settle_for_rewrite(turn_index, &turn_index_path, clock, empty_turn_index);
        let mut summary = settle_for_rewrite(summary, &summary_path, clock, default_summary);

        // ── turn-index.yaml (append one TurnEntry) ──
        let mut entry = TurnEntry {
            turn: logged.turn,
            timestamp: ts.clone(),
            agent_id: write_id.to_string(),
            task_id: task_id.clone(),
            log_offset: LogOffset {
                start_line: 0,
                end_line: 0,
            },
            has_user_instruction: false,
            // PRD §11.2.1: the extraction's judgement of the turn (Step 2); the fallback
            // gives `normal` and no flags.
            has_user_correction: ex.has_user_correction,
            has_tool_use: false,
            has_decision: ex.has_decision || !ex.key_decisions.is_empty(),
            importance: ex.importance.unwrap_or(Importance::Normal),
            // digest + git fields filled by `apply_turn_digest`, the rest by
            // `fill_turn_features` below.
            digest: String::new(),
            collapsed_view: String::new(),
            git_commit: String::new(),
            git_diff_summary: String::new(),
            git_checkpoints: Vec::new(),
            reference_count: 0,
            content_identifiers: Vec::new(),
            read_file_versions: Vec::new(),
            tokens_digest: 0,
            tokens_collapse_excerpt: 0,
            tokens_l0_processed: 0,
            ..Default::default()
        };
        // The gated path always has `Some(extraction)` (step_2 returns
        // `Ok(Some(..))` whenever components is Some — real or mechanical
        // fallback). `apply_turn_digest` sets the REAL digest (from the
        // extraction, or a deterministic mechanical fallback) + empty git fields.
        apply_turn_digest(&mut entry, ex, &GitAssociation::none());
        fill_turn_features(
            &mut entry,
            logged,
            msg,
            components.workspace_root.as_deref(),
        );
        entry.reply_to = settlement.and_then(|s| s.reply_to.clone());
        entry.usage = settlement.and_then(|s| s.usage);
        entry.tokens_digest = tokens_from_bytes_u32(entry.digest.len());
        // 7b.iv: the older turns this turn refers to gain a reference.
        let referenced = bump_references(&mut turn_index.turns, &entry, &logged.prompt);
        turn_index.turns.push(entry.clone());
        // 7b.v (PRD §11.3.3 L3): an epoch over the oldest turns no epoch covers, when one is due.
        self.add_due_epoch(components, &task_id, &mut turn_index)
            .await;
        // The epochs are held to the task's turns and to their caps at every turn end, so an
        // index written elsewhere is brought within them as well.
        let stray = crate::epoch::drop_epochs_past_turns(&mut turn_index);
        if stray > 0 {
            eprintln!(
                "cap-memory post-processor Step 7: task {task_id:?} held {stray} epochs past its \
                 newest turn; they are dropped"
            );
        }
        let dropped = crate::epoch::hold_epochs(&mut turn_index);
        if dropped > 0 {
            eprintln!(
                "cap-memory post-processor Step 7: task {task_id:?} keeps its newest epochs, at \
                 most {} in {} bytes; its {dropped} oldest are dropped",
                crate::epoch::MAX_EPOCHS_KEPT,
                crate::epoch::MAX_EPOCHS_YAML_BYTES
            );
        }
        let (mut ti_yaml, moved_out) = turn_index_yaml(&mut turn_index)?;
        if !moved_out.is_empty() {
            // The entries go to the archive before the index is written without them: a
            // failure in between leaves an entry in both, never in neither. When the archive
            // cannot take them, the index keeps them while it still reads back whole; past its
            // read cap they are dropped, and stderr says so.
            let archive = turn_index_path
                .with_file_name(crate::task_storage::TASK_TURN_INDEX_ARCHIVE_FILENAME);
            if let Err(e) = crate::task_storage::append_turn_index_archive(&archive, &moved_out) {
                eprintln!(
                    "cap-memory post-processor Step 7: archiving {} index entries of task {task_id:?} failed: {e}",
                    moved_out.len()
                );
                let dropped = moved_out.len();
                let mut whole = turn_index.clone();
                let mut turns = moved_out;
                turns.append(&mut whole.turns);
                whole.turns = turns;
                match serde_yml::to_string(&whole) {
                    Ok(yaml) if yaml.len() as u64 <= MAX_TASK_YAML_BYTES => ti_yaml = yaml,
                    _ => eprintln!(
                        "cap-memory post-processor Step 7: the index of task {task_id:?} cannot keep \
                         them under its {MAX_TASK_YAML_BYTES}-byte read cap; its {dropped} oldest \
                         entries are dropped"
                    ),
                }
            }
        }
        crate::persistence::atomic_write(&turn_index_path, ti_yaml.as_bytes())
            .map_err(|e| PostProcessorError::StorageError(e.to_string()))?;

        // ── summary.yaml (update _meta cursors) ──
        summary.meta.task_id = task_id.clone();
        summary.meta.agent_id = write_id.to_string();
        summary.meta.turns_total = summary.meta.turns_total.saturating_add(1);
        summary.meta.last_turn_at = ts.clone();
        summary.meta.last_updated = ts.clone();

        let completion_for_current = pending_completions.iter().find(|item| {
            item.task_id.is_none() || item.task_id.as_deref() == Some(task_id.as_str())
        });
        let can_complete_current =
            !is_default_task_partition(&task_id) && !task_id.starts_with("auto:");
        let mut emit_current_completed: Option<(&str, Option<String>)> = None;
        if let Some(req) = completion_for_current {
            if can_complete_current {
                let was_completed = summary.meta.status == "completed";
                summary.meta.status = "completed".to_string();
                if !was_completed {
                    summary.meta.completed_at = Some(ts.clone());
                    emit_current_completed = Some((req.trace_id.as_str(), req.run_id.clone()));
                }
            } else {
                eprintln!(
                    "cap-memory post-processor Step 7: ignoring complete-task in non-task partition {task_id:?}"
                );
            }
        } else if can_complete_current {
            if summary.meta.status == "completed" {
                summary.meta.status = "active".to_string();
                summary.meta.completed_at = None;
            } else if summary.meta.status.is_empty() {
                summary.meta.status = "active".to_string();
            }
        }

        // ── summary.yaml L4 brief (SYS-J-03 / SYS-AC-008) ──
        // Populate the rolling task brief from THIS turn's digest (`entry.digest` =
        // `build_turn_digest(ex)`, already computed by `apply_turn_digest` above). Gated on
        // the AC-28 brief-tier cadence helper `should_update_brief` (>= 3 turns since the
        // last refresh, or a Notable/Critical importance override) so the wired producer
        // MATCHES the speced + already-passed (AC-28/REQ-229) cadence. ALSO bootstrap the
        // brief on the first digest-producing turn (empty brief) so the L4 reader is not
        // starved before turn 3 — the cadence governs refresh frequency, not the initial
        // population. `last_brief_update` advances ONLY on an actual refresh (correct
        // `should_update_brief` cursor semantics). `entry.importance` is the extraction's
        // judgement (`normal` on the fallback). Surfacing a non-empty brief lets the L4 reader
        // return it and the assembler render the `# Task Summary` section (skip-on-empty).
        let current_turn = summary.meta.turns_total;
        if !entry.digest.trim().is_empty()
            && (summary.brief.trim().is_empty()
                || summary.should_update_brief(current_turn, entry.importance))
        {
            summary.brief = entry.digest.clone();
            summary.meta.last_brief_update = current_turn;
        }

        // ── summary.yaml condensed semantic topic title (CONTRACT-263 / MODULE-011-AC-47..48) ──
        // Under `TitleSource::Auto`, evolve `summary.meta.title` on Turn 1 (or any placeholder
        // title) and every 3 turns / Notable / Critical turn thereafter. Under
        // `TitleSource::User`, manual user renames remain permanently locked.
        if summary.meta.title_source == TitleSource::Auto {
            let needs_initial = is_placeholder_task_title(&summary.meta.title, &task_id);
            let cadence_due = summary.meta.last_title_update == 0
                || summary.should_update_auto_title(current_turn, entry.importance);
            let llm_candidate = ex
                .topic_title
                .as_deref()
                .and_then(sanitize_topic_title)
                .or_else(|| sanitize_topic_title(&entry.digest));
            if let Some(clean_title) = llm_candidate {
                if needs_initial || cadence_due {
                    summary.meta.title = clean_title;
                    summary.meta.last_title_update = current_turn;
                }
            } else if needs_initial {
                summary.meta.title =
                    fallback_topic_title(&task_id, &summary.brief, &logged.prompt);
            }
        } else if summary.meta.title.trim().is_empty() {
            summary.meta.title = fallback_topic_title(&task_id, &summary.brief, &logged.prompt);
        }

        // ── summary.yaml key_decisions + findings (PRD §11.4 step 6) ──
        // The decisions the turn settled, and what the extraction classed `task_specific`,
        // go to the task's summary at every turn end: they come with the turn's extraction,
        // which runs at every turn end anyway (the §11.3.3 cadence paces a summarizer's
        // rewrite, and no call is made here). A finding gets `medium` confidence: the
        // extraction does not judge it.
        let mut items_added = false;
        for decision in &ex.key_decisions {
            items_added |= summary.add_key_decision(logged.turn, decision);
        }
        for finding in &ex.findings {
            items_added |= summary.add_finding(logged.turn, finding, Confidence::Medium);
        }
        if items_added {
            summary.meta.last_decisions_update = current_turn;
        }

        let s_yaml = serde_yml::to_string(&summary).map_err(|e| {
            PostProcessorError::StorageError(format!("serialize summary.yaml: {e}"))
        })?;
        crate::persistence::atomic_write(&summary_path, s_yaml.as_bytes())
            .map_err(|e| PostProcessorError::StorageError(e.to_string()))?;

        if let Some((trace_id, run_id)) = emit_current_completed {
            let turns = summary.meta.turns_total;
            components.cursor_store.record_task_completed(
                write_id,
                crate::l6::cursor::CompletedTaskRecord {
                    task_id: task_id.clone(),
                    total_turns: turns,
                    completed_at: ts,
                },
            );
            components
                .event_bus
                .emit(crate::events::task_completed_event(
                    write_id, &task_id, turns, trace_id, run_id,
                ));
        }

        Ok(TaskFiles::Written(Box::new(TurnArtifacts {
            summary,
            entry,
            referenced,
        })))
    }

    fn apply_named_task_completions(
        &self,
        components: &Components,
        write_id: &str,
        current_task_id: Option<&str>,
        pending: &[crate::l6::cursor::PendingTaskCompletion],
    ) {
        let Some(tasks_root) = components.tasks_root.as_deref() else {
            return;
        };
        let ts = utc_now_string(&*components.clock);
        for item in pending {
            let Some(target_id) = item.task_id.as_deref() else {
                continue;
            };
            if current_task_id == Some(target_id) {
                continue;
            }
            if is_default_task_partition(target_id) || target_id.starts_with("auto:") {
                continue;
            }
            let Some(clean) = sanitize_task_segment(target_id) else {
                continue;
            };
            let dir = tasks_root.join(&clean);
            let summary_path = dir.join(TASK_SUMMARY_FILENAME);
            let Some(mut summary) = read_existing_summary_for_check(&summary_path) else {
                continue;
            };
            if !summary.meta.agent_id.is_empty() && summary.meta.agent_id != write_id {
                continue;
            }
            if summary.meta.status == "completed" {
                continue;
            }
            summary.meta.task_id = clean.clone();
            summary.meta.agent_id = write_id.to_string();
            summary.meta.status = "completed".to_string();
            summary.meta.completed_at = Some(ts.clone());
            summary.meta.last_updated = ts.clone();
            let Ok(s_yaml) = serde_yml::to_string(&summary) else {
                continue;
            };
            if crate::persistence::atomic_write(&summary_path, s_yaml.as_bytes()).is_err() {
                continue;
            }
            let prev = components.sqlite_index.get_task(write_id, &clean);
            components.sqlite_index.upsert_task(TaskIndexRow {
                task_id: clean.clone(),
                agent_id: write_id.to_string(),
                status: "completed".to_string(),
                last_turn_at: summary.meta.last_turn_at.clone(),
                turns_total: summary.meta.turns_total,
                updated_at: ts.clone(),
                brief_snapshot: summary.brief.clone(),
                brief_embedding: prev.as_ref().and_then(|r| r.brief_embedding.clone()),
                brief_embedding_model: prev.and_then(|r| r.brief_embedding_model),
                title: summary.meta.title.clone(),
                title_source: summary.meta.title_source.as_str().to_string(),
            });
            let turns = summary.meta.turns_total;
            components.cursor_store.record_task_completed(
                write_id,
                crate::l6::cursor::CompletedTaskRecord {
                    task_id: clean.clone(),
                    total_turns: turns,
                    completed_at: ts.clone(),
                },
            );
            components
                .event_bus
                .emit(crate::events::task_completed_event(
                    write_id,
                    &clean,
                    turns,
                    &item.trace_id,
                    item.run_id.clone(),
                ));
        }
    }

    /// Step 7b.v (PRD §11.3.3 L3, MODULE-011 §3.6): when `index` owes an epoch
    /// ([`crate::epoch::due_epoch_turns`]), ask the epoch generator about the turns it covers,
    /// within [`crate::epoch::EPOCH_CALL_TIME`], and add what it answers, checked, or else a
    /// mechanical epoch; the cursor moves past the turns either way, so they are not asked about
    /// again. Step 2's cooldown does not hold the call back: PRD §11.4 runs 7b.v as normal, on
    /// the degraded digests. Without a generator, nothing is done.
    async fn add_due_epoch(&self, components: &Components, task_id: &str, index: &mut TurnIndex) {
        let Some(generator) = &components.epoch_generator else {
            return;
        };
        if crate::epoch::mend_epoch_cursor(index) {
            eprintln!(
                "cap-memory post-processor Step 7: the epoch cursor of task {task_id:?} was past \
                 its newest turn; it is set back to turn {}",
                index.meta.last_epoch_turn
            );
        }
        let now = components.clock.now();
        let Some(turns) = crate::epoch::due_epoch_turns(index, now) else {
            return;
        };
        let request = crate::epoch::epoch_request(task_id, &turns);
        let (first, last) = (request.first_turn(), request.last_turn());
        let draft =
            match tokio::time::timeout(crate::epoch::EPOCH_CALL_TIME, generator.generate(&request))
                .await
            {
                Ok(Ok(draft)) => Some(draft),
                Ok(Err(e)) => {
                    eprintln!(
                    "cap-memory post-processor Step 7: the epoch call over turns {first}–{last} \
                     of task {task_id:?} gave no answer ({e}); a mechanical epoch takes its place"
                );
                    None
                }
                Err(_) => {
                    eprintln!(
                    "cap-memory post-processor Step 7: the epoch call over turns {first}–{last} \
                     of task {task_id:?} ran out of time; a mechanical epoch takes its place"
                );
                    None
                }
            };
        let body = match draft.map(|draft| crate::epoch::settle_epoch(draft, &request)) {
            Some(Some(body)) => body,
            Some(None) => {
                eprintln!(
                    "cap-memory post-processor Step 7: the epoch over turns {first}–{last} of \
                     task {task_id:?} came back without a summary; a mechanical epoch takes its place"
                );
                crate::epoch::mechanical_epoch(&request)
            }
            None => crate::epoch::mechanical_epoch(&request),
        };
        crate::epoch::add_epoch(index, &request, body, utc_now_string(&*components.clock));
    }

    /// Step 0 (PRD §11.4 precondition — the turn log is on disk as soon as
    /// `handle-message` returns): log the turn to `<tasks_root>/{task_id}/
    /// llm-turns.jsonl` — the inbound message, then what the host recorded of the turn
    /// ([`TurnTranscriptSource`]), one line per message with its L0 annotation — and
    /// note the lines it occupies. The transcript is taken first, whatever happens
    /// next, so it can never be logged as another turn's. `None` when trace-only, with
    /// no tasks root, or for a task id Step 7 would refuse; a failed append is logged
    /// and leaves the turn's range `0..=0`. (No trace label: the 9-step trace contract
    /// is the PRD's Steps 1–9.)
    ///
    /// `failed`: the turn failed (`PostProcessorHook::turn_failed`). Its messages are logged,
    /// then [`FAILED_TURN_NOTE`], and nothing else is done with it.
    fn take_settlement(&self, write_id: &str, msg: &Message) -> Option<TurnSettlement> {
        let components = self.components.as_ref()?;
        let source = components.settlement_source.as_ref()?;
        if msg.id.trim().is_empty() {
            return None;
        }
        source.take_turn_settlement(write_id, &msg.id)
    }

    fn step_0_log_turn(
        &self,
        write_id: &str,
        msg: &Message,
        outcome: Step0Outcome,
        settlement: Option<&TurnSettlement>,
    ) -> Option<LoggedTurn> {
        let components = self.components.as_ref()?;
        let transcript = components
            .transcript_source
            .as_ref()
            .map(|source| source.take_turn_transcript(write_id))
            .unwrap_or_default();
        let tasks_root = components.tasks_root.as_ref()?;
        let task_id = resolve_task_id(write_id, msg)?;
        let task_dir = confined_task_dir(tasks_root, &task_id)?;
        let next_indexed = load_turn_index(&task_dir.join(TASK_TURN_INDEX_FILENAME))
            .turns
            .last()
            .map(|t| t.turn.saturating_add(1))
            .unwrap_or(1);
        let mut logged = LoggedTurn::new(
            task_id,
            task_dir,
            next_indexed,
            prompt_from_payload(&msg.payload),
            transcript,
        );
        match outcome {
            Step0Outcome::Completed => {}
            Step0Outcome::Failed => {
                logged
                    .messages
                    .push(advance_shared_types::turn_log::TranscriptMessage::new(
                        "system",
                        FAILED_TURN_NOTE,
                    ));
                logged
                    .marks
                    .push(advance_shared_types::turn_log::L0Mark::Keep);
            }
            Step0Outcome::Cancelled => {
                logged
                    .messages
                    .push(advance_shared_types::turn_log::TranscriptMessage::new(
                        "system",
                        TURN_CANCELLED_NOTE,
                    ));
                logged
                    .marks
                    .push(advance_shared_types::turn_log::L0Mark::Keep);
            }
        }
        let ts = utc_now_string(&*components.clock);
        let log = logged.task_dir.join(TURN_LOG_FILENAME);
        let log_meta = TurnLogMeta {
            message_id: (!msg.id.trim().is_empty()).then(|| msg.id.clone()),
            reply_to: settlement.and_then(|s| s.reply_to.clone()),
            closing_failure_class: match outcome {
                Step0Outcome::Completed => None,
                Step0Outcome::Failed | Step0Outcome::Cancelled => {
                    settlement.and_then(|s| s.failure_class.clone())
                }
            },
        };
        match append_turn_log_known_with_meta(
            &self.known_logs,
            &log,
            next_indexed,
            &ts,
            &logged.messages,
            &logged.marks,
            &log_meta,
        ) {
            Ok((turn, range)) => {
                logged.turn = turn;
                logged.log_offset = range;
            }
            Err(e) => eprintln!(
                "cap-memory post-processor Step 0: logging turn {next_indexed} of task {:?} failed: {e}",
                logged.task_id
            ),
        }
        Some(logged)
    }

    /// The entries `remember()` wrote since the agent's last turn end take the provenance
    /// of the turn Step 0 logged when that turn ran in a task ([`turn_provenance`]; PRD
    /// §11.1.2, the `remember()` sources rule). `remember()` writes them as outside a task
    /// (`task_origin` `null`, the [`MemorySource::manual`] source), which is what they keep
    /// when the turn ran in the agent's default partition, or when no turn was logged. A
    /// failure is logged, and the turn goes on. Returns their ids, oldest first: Step 4
    /// compares the turn's facts with them too (PRD §11.5).
    fn claim_remembered(&self, write_id: &str, logged: Option<&LoggedTurn>) -> Vec<String> {
        let Some(components) = &self.components else {
            return Vec::new();
        };
        let ids = components.store.take_remembered(write_id);
        let Some(logged) = logged.filter(|l| !is_default_task_partition(&l.task_id)) else {
            return ids;
        };
        if ids.is_empty() {
            return ids;
        }
        let (task_origin, source) = turn_provenance(logged);
        if let Err(e) = components
            .store
            .set_turn_provenance(write_id, &ids, task_origin, source)
        {
            eprintln!(
                "cap-memory post-processor: tracing {} remembered entries to turn {} of task {:?} \
                 failed: {e:?}",
                ids.len(),
                logged.turn,
                logged.task_id
            );
        }
        ids
    }

    fn update_summary_inner(&self) {
        let mut guard = self
            .summary_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = guard.saturating_add(1);
    }

    fn update_turn_index_inner(&self) {
        let mut guard = self
            .turn_index_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = guard.saturating_add(1);
    }

    /// Step 8 (SAT-B / AC-45/46): drive the SQLite sync seams from within `run`
    /// using the Step-7 artifacts, keyed by the bare `write_id`. With the
    /// default `StubEmbedder` these are infallible. A real embedder's
    /// `EmbedderError` (a failed embedding request) maps to `StorageError` (the
    /// `From` impl) and is returned only AFTER all three syncs ran: the turn row,
    /// the task row and the memory rows are written either way, the failed vector
    /// is simply absent. Last, a few older rows whose vector a query cannot use
    /// are embedded again ([`Components::heal_vectors`]) — after this turn's own
    /// rows, so they never wait on it. The row of a fact Step 5 stored in the words Step 4
    /// embedded, or of a fact `remember()` wrote in the turn that Step 4 embedded, is written
    /// with that vector (`fresh`), which is not asked for again. Task files Step 7 left as
    /// they are ⇒ everything but the turn's and the task's rows and the references the turn
    /// adds to older turns; nothing for Step 7 to write (no tasks root, a refused task id, a
    /// task directory that cannot be made or resolved) ⇒ push-only: the next turn end that
    /// writes rows writes the entries' rows, their vectors from catch-up.
    async fn step_8_sqlite_sync(
        &self,
        write_id: &str,
        task_files: &TaskFiles,
        fresh: &FreshVectors,
    ) -> Result<(), PostProcessorError> {
        self.push(STEP_8);
        let Some(components) = &self.components else {
            return Ok(());
        };
        let (turn_synced, task_synced) = match task_files {
            TaskFiles::NotWritten => return Ok(()),
            // The task files hold no entry of this turn to index the turn and the task from.
            TaskFiles::LeftAsIs => (Ok(()), Ok(())),
            TaskFiles::Written(artifacts) => {
                let turn_synced = components.sync_turn_index(write_id, &artifacts.entry).await;
                // 7b.iv → Step 8: the rows of the older turns that gained a reference.
                for turn in &artifacts.referenced {
                    components.bump_turn_reference(write_id, &artifacts.entry.task_id, *turn);
                }
                let task_synced = components.sync_task_index(&artifacts.summary).await;
                (turn_synced, task_synced)
            }
        };
        components.sync_memory_index_with(write_id, fresh);
        // ⑮ (MODULE-010): the workspace's files, read before the catch-up embeds them.
        let content_synced = components.sync_content_index(write_id);
        let caught_up = components.heal_vectors(write_id).await;
        turn_synced?;
        task_synced?;
        content_synced.map_err(CatchUpError::from)?;
        caught_up?;
        Ok(())
    }

    /// Step 9 — L6 hot-path evaluation (AC-12; PRD §11.3.3 L6 stage 1). Reads the agent's
    /// cursor; when L6 is due, takes the runtime's L6 slot, sets the lease `Pending`, emits
    /// `memory.l6_consolidation_due`, makes the lease `Active` and starts the run in the
    /// background. Nothing here waits: a run, or a slot or lease another run holds, never
    /// holds the turn. An emit that fails clears the `Pending` lease (the next turn end
    /// tries again). An agent with no cursor (L6 never ran for it) gets one that starts now,
    /// so its first run comes after 24 h or 20 new rows. Pushes the canonical label BEFORE
    /// any early return.
    fn step_9_evaluate_l6(&self, agent_id: &str) {
        self.push(STEP_9);
        let Some(c) = &self.components else {
            return;
        };
        let now = c.clock.now();
        let completed_tasks = c.cursor_store.completed_task_count(agent_id);
        let Some(cursor) = c.cursor_store.read(agent_id) else {
            let start = L6Cursor {
                last_l6_at: now,
                last_l6_knowledge_offset: c.store.row_count(agent_id) as u64,
                last_l6_completed_tasks: completed_tasks,
                ..L6Cursor::initial()
            };
            if let Err(e) = c.cursor_store.start(agent_id, start) {
                eprintln!("cap-memory: the L6 cursor of {agent_id} was not written: {e}");
            }
            return;
        };
        let due = c.trigger.evaluate(now, &cursor, completed_tasks, || {
            c.store.rows_created_after(agent_id, cursor.last_l6_at)
        });
        if !due.fired {
            return;
        }
        let slot = match &c.l6_handler {
            Some(dispatch) => match dispatch.try_reserve(agent_id) {
                Some(slot) => Some(slot),
                // Another run holds the slot: a later turn end tries again.
                None => return,
            },
            None => None,
        };
        let ttl = Duration::from_secs(DEFAULT_LEASE_TTL_SECS);
        let LeaseDecision::Acquired { token } = c.lease.begin_acquire(agent_id, now, ttl) else {
            return;
        };
        if let Err(e) = c.l6_emitter.emit_consolidation_due(agent_id, &token) {
            c.lease.release(agent_id, &token);
            eprintln!("cap-memory: L6 of {agent_id} not started: {e}");
            return;
        }
        if !c.lease.confirm_acquire(agent_id, &token, now) {
            return;
        }
        if let Some(slot) = slot {
            slot.start(token);
        }
    }

    fn reset_observers(&self) {
        self.trace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        *self
            .summary_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = 0;
        *self
            .turn_index_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = 0;
    }
}

/// The extraction of a turn Step 2 could not extract (the LLM call failed, or the
/// cooldown holds it back): nothing but the turn itself, so that the later steps still
/// run (AC-09 partial degrade). Its digest is `None`, which Step 7 records as the
/// mechanical digest ([`crate::turn_index::build_turn_digest`], T50-c), and it judges
/// nothing, which Step 7 records as `normal` with no flags. It adds no knowledge entry:
/// the failure is reported by its log line and the turn's mechanical digest, not by a
/// row in the agent's knowledge (PRD §11.1: knowledge holds what was learned).
fn mechanical_digest_fallback() -> Extraction {
    Extraction::default()
}

/// SAT-D Step-3: build a file-description `MemoryEntry` for the store so the
/// description is recall-able (073). `content` is the (already 4 KiB-bounded)
/// description; the `FileRef` source carries the NORMALIZED `vpath`. Provenance
/// (`commit_ish`/`blob_id`) is best-effort working-tree (the changed file may be
/// uncommitted mid-turn; recall keys on `content` only) — precise git-blob
/// staleness for VLM entries is a documented §3.6/§3.8 follow-up. `FileRef`'s
/// `validate_invariants` checks only `line_range` ordering, so the sentinels
/// pass. `agent_id` is set to `write_id` so `store.insert`'s caller-id check
/// passes and the entry lands in the bucket `recall(write_id, …)` reads.
fn build_file_description_entry(
    write_id: &str,
    vpath: &str,
    description: &str,
    workspace_root: Option<&Path>,
    clock: &dyn crate::clock::Clock,
) -> MemoryEntry {
    let blob_id = workspace_root
        .and_then(|root| crate::turn_log::workspace_blob_id(root, vpath))
        .unwrap_or_default();
    MemoryEntry {
        id: Uuid::new_v4().to_string(),
        agent_id: write_id.to_string(),
        entry_type: MemoryType::Fact,
        content: description.to_string(),
        tags: vec!["file-description".into()],
        created_at: crate::clock::clock_now_rfc3339_z(clock),
        task_origin: None,
        is_active: true,
        superseded_by: None,
        status: MemoryStatus::Active,
        supersession_reason: None,
        cluster_id: None,
        sources: vec![MemorySource::FileRef {
            agent_id: write_id.to_string(),
            vpath: vpath.to_string(),
            commit_ish: "working-tree".to_string(),
            blob_id,
            line_range: None,
        }],
    }
}

/// What a turn adds to the agent's knowledge is traced to it (PRD §11.1.2): `task_origin`
/// is the task the turn ran in, `None` in the agent's default partition (no task), and the
/// `task-turn` source names the task directory and the turn in its log either way.
fn turn_provenance(logged: &LoggedTurn) -> (Option<String>, MemorySource) {
    let task_origin = (!is_default_task_partition(&logged.task_id)).then(|| logged.task_id.clone());
    let source = MemorySource::TaskTurn {
        task_id: logged.task_id.clone(),
        turn: logged.turn,
    };
    (task_origin, source)
}

/// Compatibility shim — production callers can synthesize a "now" SystemTime
/// without depending on `SystemTime::now()` directly (useful in tests).
#[allow(dead_code)]
fn now() -> SystemTime {
    SystemTime::now()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step0Outcome {
    Completed,
    Failed,
    Cancelled,
}

#[async_trait]
impl PostProcessorHook for PostProcessor {
    async fn run(
        &self,
        agent_id: &str,
        msg: &Message,
        result: &ActionResult,
    ) -> Result<(), PostProcessorError> {
        self.reset_observers();
        // SAT-B: resolve the BARE write id (colon-msg-id → bare-cap-id bucket fix).
        // A `None` override ⇒ write_id == the run() agent_id (preserves every
        // existing test where the id is already consistent).
        let write_id = self
            .components
            .as_ref()
            .and_then(|c| c.write_agent_id.as_deref())
            .unwrap_or(agent_id);
        let settlement = self.take_settlement(write_id, msg);
        let logged =
            self.step_0_log_turn(write_id, msg, Step0Outcome::Completed, settlement.as_ref());
        let remembered = self.claim_remembered(write_id, logged.as_ref());
        self.step_1_collect_changes(agent_id, msg, result).await?;
        let extraction = self.step_2_batch_llm_call(agent_id, msg, result).await?;
        self.step_3_writeback_descriptions(write_id, extraction.as_ref())
            .await?;
        let items = self
            .step_4_fs_dedup(write_id, extraction.as_ref(), logged.as_ref(), &remembered)
            .await?;
        let fresh = self.step_5_memory_reconciliation(write_id, items).await?;
        self.step_6_write_knowledge_jsonl(write_id, extraction.as_ref())
            .await?;
        let task_files = self
            .step_7_update_summary_and_turn_index(
                write_id,
                msg,
                extraction.as_ref(),
                logged.as_ref(),
                settlement.as_ref(),
            )
            .await?;
        // Step 8 fails only on an embedding request (its rows are written either
        // way). Step 9 does not read the vector index, so that failure is reported
        // after Step 9 ran — it must not also cost the turn its L6 evaluation.
        let index_synced = self.step_8_sqlite_sync(write_id, &task_files, &fresh).await;
        // Step 9 uses the BARE `write_id`, NOT the run() messaging agent_id
        // (SAT-C / audit r1 fix): now that Step-9 DISPATCHES into the L6
        // runnable, the runnable lists/commits the agent's MEMORY bucket — which
        // Steps 5/7/8 wrote under `write_id` (`root`), not the colon
        // messaging id (`agent:root`). Dispatching under the colon id would
        // consolidate an empty/wrong bucket while emitting l6_completed +
        // marking-ran. The lease/emit are also keyed by `write_id` so the
        // runnable's lease-loss gate (which sees `write_id`) stays consistent.
        // (When `write_agent_id` is unset, `write_id == agent_id`, so the
        // pre-SAT-C single-id behaviour + every existing test is preserved.)
        self.step_9_evaluate_l6(write_id);
        index_synced
    }

    /// MODULE-011 Step 0 for a turn that failed (D3: every turn is logged): what the host
    /// recorded of it, then [`FAILED_TURN_NOTE`]. Steps 1–9 do not run, so it gets no digest
    /// and no index entry; the next turn is numbered after it.
    async fn turn_failed(&self, agent_id: &str, msg: &Message) {
        let write_id = self
            .components
            .as_ref()
            .and_then(|c| c.write_agent_id.as_deref())
            .unwrap_or(agent_id);
        if let Some(c) = &self.components {
            c.cursor_store.clear_pending_completions(write_id);
        }
        let settlement = self.take_settlement(write_id, msg);
        let logged = self.step_0_log_turn(write_id, msg, Step0Outcome::Failed, settlement.as_ref());
        self.claim_remembered(write_id, logged.as_ref());
    }

    /// MODULE-011 Step 0 for a turn that was cooperatively cancelled (`:stop`): logs
    /// [`TURN_CANCELLED_NOTE`] so timeline queries distinguish `cancelled` from `failed`,
    /// without adding an entry to `turn-index.yaml`.
    async fn turn_cancelled(&self, agent_id: &str, msg: &Message) {
        let write_id = self
            .components
            .as_ref()
            .and_then(|c| c.write_agent_id.as_deref())
            .unwrap_or(agent_id);
        if let Some(c) = &self.components {
            c.cursor_store.clear_pending_completions(write_id);
        }
        let settlement = self.take_settlement(write_id, msg);
        let logged =
            self.step_0_log_turn(write_id, msg, Step0Outcome::Cancelled, settlement.as_ref());
        self.claim_remembered(write_id, logged.as_ref());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A task id may hold a line break or a terminal escape: a log line prints it escaped, so
    /// it cannot forge another line.
    #[test]
    fn a_task_file_is_named_escaped() {
        let label = task_file_label(Path::new(
            "/home/tasks/t-1\nforged\u{1b}[0m/turn-index.yaml",
        ));
        assert!(!label.contains(|c: char| c.is_control()), "{label}");
        assert!(label.starts_with("task \"t-1\\nforged"), "{label}");
        assert!(label.ends_with(": \"turn-index.yaml\""), "{label}");
    }
}

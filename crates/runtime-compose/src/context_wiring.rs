//! Backbone Step 2 (2026-06-07) — composition-root wiring for the real
//! [`ContextAssemblerImpl`] (MODULE-010, CONTRACT-090).
//!
//! `ContextAssemblerImpl::new` takes 19 dependency ports. Until the backbone
//! slice its only callers were crate-internal test fixtures ("no workspace consumer").
//! This module supplies the production adapters/stubs and a single
//! [`build_context_assembler`] entry that the cli composition root + the
//! system-acceptance harness both call.
//!
//! **Dep-light discipline**: the adapters live HERE (in the cli, the top of the
//! dep graph), NOT in `context-engine` — context-engine deliberately depends on
//! nothing but `shared-types` (its `tests/stateless.rs` guard forbids provider
//! crates), so any adapter that wraps a provider must live downstream.
//!
//! **Port reality for THIS slice** (see MODULE-001/009/010 §3.6/§3.7):
//! - CALLER-SUPPLIED (real-able): `event_bus`, `callable_inventory`,
//!   `host_fn_inventory`, `agent_tree`. PRODUCTION (start.rs) passes REAL
//!   `event_bus` + `host_fn_inventory` (`CatalogHostFnInventory` from the callable catalog) + the
//!   REAL `agent_tree` snapshot (SAT-A; the cap-lifecycle spawn host-fns record
//!   `Sub` nodes into it — 011), and STILL STUBS `callable_inventory` (empty,
//!   lands in a later slice). The HARNESS passes a real `event_bus` (CapturingBus)
//!   + a populated `callable_inventory` (wasm+mcp) + a populated `host_fn_inventory`
//!   so SYS-AC-010's `# Available Tools` merge is witnessable. NOTE: Wave-12 BRIDGED
//!   the colon/bare keying — `assemble()` matches `# Available Delegates` against the
//!   agent-id alias set `[cap_agent_id, msg_agent_id]` (passed by start.rs via
//!   `build_with_all_ports`'s `query_aliases`), so a real product-spawned Sub now
//!   surfaces BY NAME (SYS-AC-011 stays DEFERRED only for the empty-caps WIT spawn
//!   cap-lift gap — the "with capability summaries" clause).
//! - HERMETIC STUBS (always, both prod + harness): `embedding`, `task_index`,
//!   `light_llm`, `unified_search`. These feed the routing / recall tiers that
//!   SYS-AC-008/009 (explicitly §3-deferred) require; stubbing them keeps
//!   `assemble()` hermetic (no `/v1/embeddings` round-trip on the witness turn)
//!   and the assembler degrades gracefully (MODULE-010 §2.8).
//!   (`knowledge_map` + the L2/L3/L4 history readers became REAL in the B1 /
//!   SAT-A slices — see MODULE-010 §3.6 — so this list is the original
//!   backbone-Step-2 reality, kept for context. `agent_identity` is now
//!   caller-supplied: production reads `.agent/AGENTS.md`; back-compat paths
//!   still pass [`StubAgentIdentity`].)

//! - CALLER-SUPPLIED (skills-J26 satellite, 2026-06-20): `skill_summary` is the
//!   real [`DiskSkillSummaryReader`] in production when the agent declares the
//!   `skills` capability (root threaded via `WiringHandles.skills_root`);
//!   `StubSkillSummary` otherwise. So `# Available Skills` is no longer always
//!   omitted in production.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;

use advance_context_engine::ports::{
    AgentIdentityReader, AssemblyReportSink, DecompositionReader, EpochSummary, Freshness,
    GlobalMemoryRecord, KnowledgeFact, KnowledgeMap, KnowledgeMapReader, KnowledgeTopic,
    L2DigestReader, L3EpochReader, L4TaskSummaryReader, L5SynthesisReader, L6ConsolidationReader,
    LightLlmFallbackPort, PortError, RuntimeInfoReader, RuntimeInfoView, SkillSummaryEntry,
    SkillSummaryReader, SubtaskView, SynthesisView, TaskHit, TaskIndexPort, TaskSummaryView,
    TaskSynthesis, TopicIssue, TurnDigestForEmbed, TurnHit, UnifiedSearchPort, UnifiedSearchResult,
    UserPreference, VectorHit, VectorIndexReader,
};
// Re-exported (not just `use`) so downstream test crates that don't depend on
// `advance-context-engine` directly (e.g. system-acceptance) can call
// `GatewayEmbedding::embed` through the trait.
pub use advance_context_engine::ports::EmbeddingPort;
// Wave-20 Lane `search`: re-exported alongside EmbeddingPort so the system-acceptance
// harness (deps cli, not context-engine) can impl EmbeddingPort for its FixtureEmbedding.
pub use advance_context_engine::ports::PortError as CePortError;
// B1 backbone (2026-06-09): the dep-light REAL port impls pre-built in
// context-engine (context-ports satellite) that the cli adapters feed with
// cap-memory data. context-engine stays read-only (these are reused, not edited).
use advance_context_engine::{
    build_agent_search_corpus, AgentSearchCorpus, ContextAssemblerImpl, CorpusDoc, CorpusDocKind,
    HostFnEntry, HostFnInventoryReader, NativeToolsPort, RankingUnifiedSearch,
};
// Wave-20 Lane `search`: the MODULE-004 dense+sparse read path + its cross-crate
// adapter. Only the non-hit types are imported (TaskHit/ContentHit/etc. collide
// with the context-engine carriers already in scope; the adapter maps between them).
use crate::dual_recall::R2d2UnifiedSearchAdapter;
use advance_database::{
    upsert_memory_index_row, R2d2SqliteIndexHandle, R2d2UnifiedSearchImpl, SqliteIndexHandle,
};
// Wave-16 Lane 2: re-exported (like `EmbeddingPort`) so the system-acceptance harness
// (which deps on cli, not context-engine) can construct the recall embedder for the
// `with_recall_corpus` axis.
pub use advance_context_engine::HashingEmbedding;
// Wave-12 Lane C: the decomposition store + its read trait + the status-tag
// stringifier, for the `CapDecompositionReader` adapter (the cli is the top of the
// dep graph — it may depend on cap-lifecycle; context-engine stays dep-light by
// taking only the `DecompositionReader` trait object + the stringified `SubtaskView`).
use cap_lifecycle::events::status_tag;
use cap_lifecycle::{DecompositionStore, DefaultDecompositionStore};
use cap_llm::{LlmGateway, LlmGatewayInternal};
use cap_memory::summary::Summary;
use cap_memory::turn_index::TurnIndex;
use cap_memory::{memory_search_docs, MemoryStore, MemoryType};
// skills-J26 reader satellite (2026-06-20): the real production `SkillSummaryReader`
// reuses cap-skills' first-paragraph summary extractor unchanged. The READ itself is
// a local bounded directory walk (NOT cap-skills `list_active`, which is unbounded /
// FIFO-unsafe on the hot turn path — ADVERSARIAL-r9 W1/W2).

use advance_shared_types::agent_tree::{
    AgentKind, AgentTreeReader, AgentTreeSnapshot, AgentTreeSnapshotData, Capability,
};
use advance_shared_types::capability::{McpToolEntry, ToolEntry};
use advance_shared_types::context::ContextAssembler;
use advance_shared_types::traits::{CallableInventoryReader, EventBusEmit};
use cap_skills::extract_skill_summary;
// Wave-16 Lane 2: reuse the TOCTOU-hardened file-safety helpers (made `pub(crate)`
// in `vlm_indexer`) for the recall corpus's workspace-content walk — no duplication.
use crate::vlm_indexer::{confine, read_capped_bytes};

mod recalled;

// ─────────────────────────────────────────────────────────────────────────
// Hermetic stub ports (the 7 data ports — empty/None/safe-default).
// ─────────────────────────────────────────────────────────────────────────

/// AGENTS.md identity reader — back-compat / harness stub (no file read →
/// Tier-1a identity slot empty). Production uses [`DiskAgentIdentityReader`].
struct StubAgentIdentity;
#[async_trait]
impl AgentIdentityReader for StubAgentIdentity {
    async fn agents_md_summary(&self, _agent_id: &str) -> Option<String> {
        None
    }
}

/// Per-file read cap for `.agent/AGENTS.md`. Matches Client API
/// `MAX_AGENTS_MD_BYTES` / cap-lifecycle `atomic::MAX_BYTES` (64 KiB).
const MAX_AGENTS_MD_READ_BYTES: u64 = 64 * 1024;

/// Production [`AgentIdentityReader`]. Reads `<identity_agent_root>/AGENTS.md`
/// — the same path Client API / settings write — and returns the full document
/// (MODULE-010 Tier 1a slot; market convention: inject the instruction file,
/// do not summarize it).
///
/// **Root coincidence**: `identity_agent_root` is `<workspace>/.agent`. Not
/// capability-gated (unlike skills/memory): every agent workspace owns this
/// document. Missing / unreadable / symlink / oversize / blank → `None`
/// (fail-soft, ≡ [`StubAgentIdentity`]; `build_tier1a` then emits no
/// `# Agent Identity` message).
///
/// **Bounded read**: `read_regular_capped` STAT-BEFORE-OPEN rejects symlink /
/// FIFO / dir / oversize before any blocking open. `build_tier1a` sanitizes
/// the body (Trojan-Source / cache-sentinel) while keeping Markdown newlines.
pub struct DiskAgentIdentityReader {
    identity_agent_root: PathBuf,
}

impl DiskAgentIdentityReader {
    /// `identity_agent_root` is `<workspace>/.agent`, not the workspace root.
    pub fn new(identity_agent_root: PathBuf) -> Self {
        Self {
            identity_agent_root,
        }
    }
}

fn read_agents_md_file(path: &Path) -> Option<String> {
    let raw = read_regular_capped(path, MAX_AGENTS_MD_READ_BYTES)?;
    let document = raw.trim().to_string();
    if document.is_empty() {
        None
    } else {
        Some(document)
    }
}

#[async_trait]
impl AgentIdentityReader for DiskAgentIdentityReader {
    async fn agents_md_summary(&self, _agent_id: &str) -> Option<String> {
        read_agents_md_file(&self.identity_agent_root.join("AGENTS.md"))
    }

    async fn agents_md_for_workspace(&self, workspace: &Path) -> Option<String> {
        read_agents_md_file(&workspace.join(".agent").join("AGENTS.md"))
    }
}

/// Knowledge-map reader — stub returning `None` → Tier-1b knowledge section
/// empty (the persistent MemoryStore feed is a Step-3 concern).
struct StubKnowledgeMap;
#[async_trait]
impl KnowledgeMapReader for StubKnowledgeMap {
    async fn read_knowledge_map(&self, _agent_id: &str) -> Option<KnowledgeMap> {
        None
    }
}

/// Embedding port — hermetic stub: a fixed zero vector (never a real
/// `/v1/embeddings` round-trip on the witness turn). The downstream stubs leave
/// the value inert: the search finds nothing, and the task index answers an
/// error, so routing does not settle and, with no current task, the turn stays
/// in the agent's default partition.
struct StubEmbedding;
#[async_trait]
impl EmbeddingPort for StubEmbedding {
    async fn embed(&self, _text: &str) -> Result<Vec<f32>, PortError> {
        Ok(vec![0.0; 16])
    }
}

/// One agent's query embedder: the context-engine `EmbeddingPort` over
/// [`LlmGateway::embed_for_agent`].
///
/// **Embedding follows chat.** The text is embedded ONLY by the provider this
/// agent's chat requests are placed on — resolved on every call from the live
/// provider config and the agent's live `llm:` policy, so a provider or policy
/// change applies to the next turn without a restart. An agent whose chat
/// provider serves no embeddings gets an error here WITHOUT any request being
/// made; the assembler then runs the turn with no query vector (no recall, no
/// routing call). The assembler embeds the prompt ONCE per turn (its memoizing
/// wrapper) and shares the vector between the recall search, the L1 lookup and
/// the task router. [`GatewayMemoryEmbedder`] is the write-side twin over the
/// same route, so stored and query vectors come from one model.
pub struct GatewayEmbedding {
    gateway: Arc<LlmGateway>,
    /// The BARE cap agent id (the id the agent's `llm:` policy is keyed by).
    agent_id: String,
    /// The vectors this embedder returned most recently, each with the model
    /// that produced it. See [`Self::query_model`].
    produced: Arc<std::sync::Mutex<VecDeque<(Vec<f32>, String)>>>,
}

/// Query vectors a [`GatewayEmbedding`] remembers the model of. One assembly
/// embeds its prompt once and reads the index right after, so the vector in
/// hand is the newest; the rest is room for assemblies that overlap.
const REMEMBERED_QUERY_VECTORS: usize = 8;

/// Bit-for-bit equality of two vectors (`==` on floats would call two NaN
/// payloads different and `0.0` / `-0.0` the same).
fn same_vector(a: &[f32], b: &[f32]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.to_bits() == y.to_bits())
}

impl GatewayEmbedding {
    pub fn new(gateway: Arc<LlmGateway>, agent_id: &str) -> Self {
        Self {
            gateway,
            agent_id: agent_id.to_string(),
            produced: Arc::default(),
        }
    }

    /// Which model produced a given query vector of this embedder.
    ///
    /// The route is resolved per call, so the model can differ from one call to
    /// the next (a policy or provider change; an unpinned agent being served by
    /// another entry). A reader that compares the query vector with stored
    /// vectors must bind to the model of THAT vector — not to a later resolution
    /// of the route, and not to whatever another call of this embedder returned
    /// in between. So the answer is looked up by the vector itself: `None` for a
    /// vector this embedder did not return (or no longer remembers), which a
    /// reader must then compare with nothing.
    pub fn query_model(&self) -> QueryVectorModel {
        let produced = Arc::clone(&self.produced);
        Arc::new(move |vector: &[f32]| {
            produced
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .rev()
                .find(|(known, _)| same_vector(known, vector))
                .map(|(_, model)| model.clone())
        })
    }
}
#[async_trait]
impl EmbeddingPort for GatewayEmbedding {
    async fn embed(&self, text: &str) -> Result<Vec<f32>, PortError> {
        match self.gateway.embed_for_agent(&self.agent_id, text).await {
            Ok(Some(embedded)) => {
                let mut produced = self.produced.lock().unwrap_or_else(|p| p.into_inner());
                // The same vector from another model replaces the older pairing.
                produced.retain(|(known, _)| !same_vector(known, &embedded.vector));
                if produced.len() == REMEMBERED_QUERY_VECTORS {
                    produced.pop_front();
                }
                produced.push_back((embedded.vector.clone(), embedded.model));
                Ok(embedded.vector)
            }
            Ok(None) => Err(PortError("no embedding route for this agent".to_string())),
            Err(e) => Err(PortError(e.to_string())),
        }
    }
}

/// One agent's live embedding wiring for the production assembler: the query
/// embedder plus the two model readings its consumers need.
#[derive(Clone)]
pub struct AgentEmbedding {
    /// The query embedder ([`GatewayEmbedding`]).
    pub port: Arc<dyn EmbeddingPort>,
    /// The model that produced a query vector of `port` — what recall + task
    /// routing bind stored vectors to ([`GatewayEmbedding::query_model`]).
    pub query_model: QueryVectorModel,
    /// The model the agent's route serves right now (`None` inside → no route):
    /// the `# Runtime State` recall flag, re-read per assembly.
    pub live_model: EmbeddingModelSource,
}
impl AgentEmbedding {
    /// The wiring of `agent_id` (its BARE cap id) over the live gateway.
    pub fn over_gateway(gateway: Arc<LlmGateway>, agent_id: &str) -> Self {
        let port = GatewayEmbedding::new(Arc::clone(&gateway), agent_id);
        Self {
            query_model: port.query_model(),
            live_model: embedding_model_source(gateway, agent_id),
            port: Arc::new(port),
        }
    }
}

/// The write-side twin of [`GatewayEmbedding`]: cap-memory's internal
/// `Embedder` seam over the SAME per-agent route, installed into the live
/// post-processor `Components` so `sync_turn_index` / `sync_task_index` store
/// real semantic vectors, each bound to the model that produced it.
///
/// With no embedding route (the agent's chat provider serves no embeddings)
/// it answers an EMPTY vector and makes no request: the turn / task rows are
/// still written, just without a vector. Errors are mapped to a COARSE status
/// string (the seam's redaction contract: never the upstream body / headers).
///
/// Only an answer that is certainly about the text — the provider saying it is
/// too long for the model — is reported as [`cap_memory::EmbedderError::Refused`],
/// which cap-memory never asks about again under that model. Every other failure
/// is `Upstream`: cap-memory then goes by whether the provider was answering a
/// moment before (see `cap_memory::embedding_upkeep`), so a text a provider turns
/// down in some other way is put off behind the other rows, not given up.
///
/// A catch-up request still unanswered when its pass runs out of time
/// (`cap_memory::CATCH_UP_TIME`, retries included) is dropped where it stands: the
/// HTTP request is cancelled, and — as for a cancelled preflight — its
/// `llm.request` gets no closing `llm.response` or `llm.error`. Nothing is billed
/// for an embedding either way.
pub struct GatewayMemoryEmbedder {
    gateway: Arc<LlmGateway>,
    /// The BARE cap agent id whose turns this post-processor indexes.
    agent_id: String,
}
impl GatewayMemoryEmbedder {
    pub fn new(gateway: Arc<LlmGateway>, agent_id: &str) -> Self {
        Self {
            gateway,
            agent_id: agent_id.to_string(),
        }
    }
}
#[async_trait]
impl cap_memory::Embedder for GatewayMemoryEmbedder {
    async fn embed(&self, text: &str) -> Result<Vec<f32>, cap_memory::EmbedderError> {
        Ok(self.embed_recorded(text).await?.0)
    }

    async fn embed_recorded(
        &self,
        text: &str,
    ) -> Result<(Vec<f32>, Option<String>), cap_memory::EmbedderError> {
        match self.gateway.embed_for_agent(&self.agent_id, text).await {
            Ok(Some(embedded)) => Ok((embedded.vector, Some(embedded.model))),
            Ok(None) => Ok((Vec::new(), None)),
            Err(e) => Err(memory_embedder_error(&e)),
        }
    }

    fn current_model(&self) -> Option<String> {
        live_embedding_model(&self.gateway, &self.agent_id)
    }
}

/// What a failed embedding request of the gateway is to cap-memory: a refusal of
/// the text when the provider said the text is too long, a failure of the request
/// otherwise. The payload is the error's stable variant name, never its text.
fn memory_embedder_error(error: &cap_llm::LlmError) -> cap_memory::EmbedderError {
    let status = error.variant_name().to_string();
    match error {
        cap_llm::LlmError::ContextTooLong(_) => cap_memory::EmbedderError::Refused(status),
        _ => cap_memory::EmbedderError::Upstream(status),
    }
}

/// The embedding model `agent_id`'s vectors come from right now (`None` — the
/// agent has no embedding route). Read from the live config + policy per call.
pub fn live_embedding_model(gateway: &LlmGateway, agent_id: &str) -> Option<String> {
    gateway
        .embedding_route_for(agent_id)
        .ok()
        .map(|route| route.model)
}

/// A per-call answer to "which embedding model do this agent's query vectors
/// come from right now?" (`None` — none). See [`live_embedding_model`].
pub type EmbeddingModelSource = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// The [`EmbeddingModelSource`] of `agent_id` over the live gateway.
pub fn embedding_model_source(gateway: Arc<LlmGateway>, agent_id: &str) -> EmbeddingModelSource {
    let agent_id = agent_id.to_string();
    Arc::new(move || live_embedding_model(&gateway, &agent_id))
}

/// Which embedding model produced a given query vector (`None` — not known).
/// See [`GatewayEmbedding::query_model`].
pub type QueryVectorModel = Arc<dyn Fn(&[f32]) -> Option<String> + Send + Sync>;

/// Whether a stored vector may be compared with the query vector: only when both
/// come from the SAME model. A row whose model is not recorded (written before
/// vectors were bound to a model) is not comparable with a query of a known
/// model — two models can share a dimension, and a cosine across them is noise
/// that looks like a score. Only where NEITHER side names a model (an index read
/// with no model binding, over rows of a harness embedder) does the comparison
/// fall back to `cosine_similarity`'s dimension check alone.
fn same_embedding_model(row_model: Option<&str>, query_model: Option<&str>) -> bool {
    row_model == query_model
}

/// Rows a recall read looks at: the agent's most recent turn rows by
/// `updated_at`, whatever model their vectors are of. Bounds the per-turn cosine
/// pass over a long-lived agent's turn index. The post-processor keeps the
/// vectors of exactly these rows in the model in use
/// (`Components::heal_vectors` over `SqliteIndex::list_turns_not_of_model`), so
/// the two share one number and one order.
const MAX_INDEX_SCAN_ROWS: usize = cap_memory::RECENT_TURN_WINDOW;
/// Recall hits rendered per kind + the similarity floor below which a hit is
/// noise rather than context (cosine over real sentence embeddings).
const RECALL_MAX_TURNS: usize = 5;
const RECALL_MAX_TASKS: usize = 3;
const RECALL_MIN_SIMILARITY: f32 = 0.3;

/// The context assembler's read side over the cap-memory SQLite index the
/// live post-processor writes at every turn end (`cap_turn_index` /
/// `cap_task_index` / `cap_memory_index` / `cap_content_index`, BLOB embeddings).
/// ONE struct implements the three embedding-backed ports:
///
/// - [`UnifiedSearchPort`] → recall: cosine over the agent's turn digests
///   (snippet = the digest) and task briefs (snippet = the brief), top-K above
///   [`RECALL_MIN_SIMILARITY`] — the coordinator drops the current task's turns —,
///   and ⑮'s knowledge entries and files of the workspace (`recalled`).
/// - [`TaskIndexPort`] → task routing: cosine over the task briefs (the
///   per-agent `_agent-*` default partitions are not routable tasks and are
///   skipped).
/// - [`VectorIndexReader`] → L1 hits (id + score).
///
/// Rows are read under the BARE `write_agent_id` (the id the post-processor
/// writes under) whichever alias the assembler queries with; a query under an
/// unknown id yields nothing. A stored vector is compared with the query only
/// when both come from the SAME embedding model (see
/// [`Self::with_query_model`]): a row of another model, or of no recorded
/// model, is skipped — never ranked on a garbage score — and a row of another
/// dimension is skipped by `cosine_similarity`'s dim check.
pub struct SqliteIndexRecall {
    index: Arc<dyn cap_memory::SqliteIndex + Send + Sync>,
    write_agent_id: String,
    query_aliases: Vec<String>,
    /// Which model produced a query vector; `None` → no model binding (only
    /// rows that record no model are compared, on dimension alone).
    query_model: Option<QueryVectorModel>,
    /// The tasks' turn indexes, which hold what the retention formula weighs; `None` → the
    /// turns recall finds are unscored (they load as their digests).
    history: Option<Arc<CapMemoryHistoryReader>>,
    /// The agent's workspace, whose files ⑮ recalls only as the index read them
    /// ([`Self::with_workspace_root`]); `None` → no file is checked.
    workspace_root: Option<std::path::PathBuf>,
    /// Optional handle to the live memory store so ⑮ checks route privacy for handed-over
    /// entries before ranking.
    memory_store: Option<Arc<MemoryStore>>,
}

/// The model a search binds stored vectors to.
enum QueryModel {
    /// No binding installed: compare rows that record no model.
    Unbound,
    /// The model that produced the query vector.
    Known(String),
    /// A binding is installed and does not know this vector: compare nothing.
    Unknown,
}

impl QueryModel {
    /// What a comparable row's model must equal; `None` — compare nothing.
    fn required_of_rows(&self) -> Option<Option<&str>> {
        match self {
            QueryModel::Unbound => Some(None),
            QueryModel::Known(model) => Some(Some(model)),
            QueryModel::Unknown => None,
        }
    }
}

impl SqliteIndexRecall {
    pub fn new(
        index: Arc<dyn cap_memory::SqliteIndex + Send + Sync>,
        write_agent_id: &str,
        query_aliases: &[String],
    ) -> Self {
        Self {
            index,
            write_agent_id: write_agent_id.to_string(),
            query_aliases: query_aliases.to_vec(),
            query_model: None,
            history: None,
            workspace_root: None,
            memory_store: None,
        }
    }

    /// Gate handed-over memory rows on `store`'s live route-privacy check before ranking.
    pub fn with_memory_store(mut self, store: Arc<MemoryStore>) -> Self {
        self.memory_store = Some(store);
        self
    }

    /// Bind stored vectors to the model the query vector comes from: a row
    /// embedded by another model — or by one that was not recorded — is never
    /// compared with the query, even when the two happen to share a dimension,
    /// and a query vector the source does not know is compared with nothing.
    /// Production always sets this (the agent's embedding model can change with
    /// its chat provider).
    pub fn with_query_model(mut self, source: QueryVectorModel) -> Self {
        self.query_model = Some(source);
        self
    }

    /// Recall a file of the agent's workspace (`root`) only as the index read it: one whose
    /// size or modification time is not what its row records — changed, replaced or gone
    /// since the turn end that scanned it — is no hit until the next scan reads it again.
    /// Production always sets this.
    pub fn with_workspace_root(mut self, root: &std::path::Path) -> Self {
        self.workspace_root = Some(root.to_path_buf());
        self
    }

    /// Score the turns recall finds by the PRD §11.3.4 retention formula, from what each
    /// task's turn index records of them (`history`); ⑯ keeps a found turn by its score.
    pub fn with_task_history(mut self, history: Arc<CapMemoryHistoryReader>) -> Self {
        self.history = Some(history);
        self
    }

    /// Give each of `hits` that names its turn the turn's retention score at this read: one
    /// read of each task's turn index. Without the tasks' indexes, or for a turn its task's
    /// index does not hold, the hit stays unscored.
    fn score_turns(&self, hits: &mut [TurnHit]) {
        let Some(history) = &self.history else {
            return;
        };
        let now = std::time::SystemTime::now();
        let mut by_task: std::collections::BTreeMap<String, Vec<u32>> =
            std::collections::BTreeMap::new();
        for hit in hits.iter() {
            if let Some(turn) = hit.turn.and_then(|t| u32::try_from(t).ok()) {
                by_task.entry(hit.task_id.clone()).or_default().push(turn);
            }
        }
        for (task, turns) in by_task {
            let scores = history.retention_of(&task, &turns, now);
            for hit in hits.iter_mut().filter(|hit| hit.task_id == task) {
                hit.retention = hit
                    .turn
                    .and_then(|t| u32::try_from(t).ok())
                    .and_then(|t| scores.get(&t).copied());
            }
        }
    }

    fn known(&self, agent_id: &str) -> bool {
        agent_id == self.write_agent_id || self.query_aliases.iter().any(|a| a == agent_id)
    }

    /// Whether one of the agent's tasks routing may enter (not a default partition, not
    /// an `auto:` task) has a brief vector, of whatever model.
    fn has_task_brief_vector(&self) -> bool {
        self.index
            .list_tasks_for_agent(&self.write_agent_id)
            .iter()
            .any(|t| {
                !cap_memory::is_default_task_partition(&t.task_id)
                    && !t.task_id.starts_with("auto:")
                    && t.brief_embedding.as_ref().is_some_and(|v| !v.is_empty())
            })
    }

    /// The model `query_embedding` comes from, read once per search.
    fn query_model_of(&self, query_embedding: &[f32]) -> QueryModel {
        match &self.query_model {
            None => QueryModel::Unbound,
            Some(source) => match source(query_embedding) {
                Some(model) => QueryModel::Known(model),
                None => QueryModel::Unknown,
            },
        }
    }

    /// Among the agent's `MAX_INDEX_SCAN_ROWS` most recent turn rows, those whose
    /// vector may be compared with a query of `query_model`.
    ///
    /// The window is cut FIRST, by the index, over rows of every model and in the
    /// order the catch-up lists them (`SqliteIndex::list_recent_turns`, the window of
    /// `SqliteIndex::list_turns_not_of_model`), and only then narrowed to the
    /// comparable rows. So the rows read are exactly the rows the catch-up keeps in
    /// the model in use — cutting after the filter would reach back past the window
    /// for rows that happen to be of the query's model — and no more of them are
    /// read than the window.
    fn recent_turns(&self, query_model: &QueryModel) -> Vec<cap_memory::TurnIndexRow> {
        let Some(required) = query_model.required_of_rows() else {
            return Vec::new();
        };
        let mut rows = self
            .index
            .list_recent_turns(&self.write_agent_id, MAX_INDEX_SCAN_ROWS);
        rows.retain(|t| same_embedding_model(t.embedding_model.as_deref(), required));
        rows
    }

    fn task_hits(
        &self,
        q: &[f32],
        include_default_partitions: bool,
        query_model: &QueryModel,
    ) -> Vec<TaskHit> {
        let Some(query_model) = query_model.required_of_rows() else {
            return Vec::new();
        };
        let mut hits: Vec<TaskHit> = self
            .index
            .list_tasks_for_agent(&self.write_agent_id)
            .into_iter()
            .filter(|t| {
                include_default_partitions || !cap_memory::is_default_task_partition(&t.task_id)
            })
            .filter(|t| same_embedding_model(t.brief_embedding_model.as_deref(), query_model))
            .filter_map(|t| {
                let emb = t.brief_embedding.as_deref()?;
                let sim = advance_context_engine::cosine_similarity(q, emb)?;
                Some(TaskHit {
                    task_id: t.task_id,
                    similarity: sim,
                    last_turn_at: parse_rfc3339(&t.last_turn_at),
                    snippet: (!t.brief_snapshot.trim().is_empty()).then_some(t.brief_snapshot),
                })
            })
            .collect();
        hits.sort_by(|a, b| {
            b.similarity
                .total_cmp(&a.similarity)
                .then_with(|| a.task_id.cmp(&b.task_id))
        });
        hits
    }
}

fn parse_rfc3339(s: &str) -> Option<std::time::SystemTime> {
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| std::time::SystemTime::from(dt.with_timezone(&chrono::Utc)))
}

impl SqliteIndexRecall {
    /// Recall over the index (PRD §11.3.1 `unified_search`): other tasks' turns — the
    /// [`RECALL_MAX_TURNS`] most similar to the query from [`RECALL_MIN_SIMILARITY`] up,
    /// each scored by retention —, the briefs of the [`RECALL_MAX_TASKS`] most similar
    /// tasks from the same similarity up, and ⑮'s knowledge entries and files of the
    /// workspace (`recalled`), which count the read as an access. `exclude` (the task the
    /// turn runs in) is left out of the turns and the tasks before the lists are cut. A
    /// default partition's turns (the turns no task was settled for: every turn from before
    /// turns ran in tasks, a control, system or auto message's, and one routing could not
    /// settle while the agent had no task) are recalled as any other task's; a default
    /// partition is no related task.
    fn search_excluding(
        &self,
        agent_id: &str,
        query: &str,
        query_embedding: &[f32],
        exclude: Option<&str>,
    ) -> UnifiedSearchResult {
        if !self.known(agent_id) || query_embedding.is_empty() {
            return UnifiedSearchResult::default();
        }
        let other_task = |task_id: &str| Some(task_id) != exclude;
        let query_model = self.query_model_of(query_embedding);
        let mut turns: Vec<TurnHit> = self
            .recent_turns(&query_model)
            .into_iter()
            .filter(|t| other_task(&t.task_id))
            .filter_map(|t| {
                let sim = advance_context_engine::cosine_similarity(query_embedding, &t.embedding)?;
                if sim < RECALL_MIN_SIMILARITY || t.digest.trim().is_empty() {
                    return None;
                }
                Some(TurnHit {
                    id: format!("{}#turn-{}", t.task_id, t.turn),
                    task_id: t.task_id,
                    similarity: sim,
                    timestamp: parse_rfc3339(&t.updated_at)
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH),
                    snippet: Some(t.digest),
                    turn: Some(u64::from(t.turn)),
                    retention: None,
                })
            })
            .collect();
        turns.sort_by(|a, b| {
            b.similarity
                .total_cmp(&a.similarity)
                .then_with(|| b.timestamp.cmp(&a.timestamp))
                .then_with(|| a.id.cmp(&b.id))
        });
        turns.truncate(RECALL_MAX_TURNS);
        // "语义 top-N → retention_score rerank": the top-N are scored; ⑯ reranks them.
        self.score_turns(&mut turns);

        let mut tasks = self.task_hits(query_embedding, false, &query_model);
        tasks.retain(|t| other_task(&t.task_id));
        tasks.retain(|t| t.similarity >= RECALL_MIN_SIMILARITY);
        tasks.truncate(RECALL_MAX_TASKS);

        // ⑮ (PRD §11.3.2): the knowledge entries and the files, which no task holds.
        let now = chrono::Utc::now();
        let memories = self.memory_hits(query_embedding, &query_model, now);
        let contents = self.content_hits(query, query_embedding, &query_model, now);
        self.touch(&memories, &contents, now);

        UnifiedSearchResult {
            tasks,
            turns,
            contents,
            memories,
        }
    }
}

#[async_trait]
impl UnifiedSearchPort for SqliteIndexRecall {
    async fn search(
        &self,
        agent_id: &str,
        query: &str,
        query_embedding: &[f32],
    ) -> Result<UnifiedSearchResult, PortError> {
        Ok(self.search_excluding(agent_id, query, query_embedding, None))
    }

    /// Other tasks' turns and briefs: the task the turn runs in is left out before the
    /// lists are cut, so its own turns and its brief take no place in them. A turn that runs
    /// in no task runs in the agent's default partition, which is left out the same way.
    async fn search_other_tasks(
        &self,
        agent_id: &str,
        query: &str,
        query_embedding: &[f32],
        current_task_id: Option<&str>,
    ) -> Result<UnifiedSearchResult, PortError> {
        let current = match current_task_id {
            Some(task) => Some(task.to_string()),
            None => cap_memory::default_task_partition(&self.write_agent_id),
        };
        Ok(self.search_excluding(agent_id, query, query_embedding, current.as_deref()))
    }

    /// PRD §11.3.5 "同 Task 较早历史": the task's latest [`MAX_INDEX_SCAN_ROWS`] turn rows
    /// (`WHERE task_id = 当前 task`; an empty id is the agent's default partition), searched
    /// two ways — the `limit` most similar to the query vector (rows of the query's model
    /// only, as every read here), and the `limit` whose digests carry the query's keywords
    /// with the most weight, a keyword weighing less the more of the task's digests carry it
    /// (`ln(rows / rows with it)`: one in every digest weighs nothing) — then scored by the
    /// retention formula. The keywords are the query's words as MODULE-004's sparse path
    /// takes them (`advance_database::fts_adapter::extract_keywords`); a digest's words are
    /// split the same way.
    async fn search_task_turns(
        &self,
        agent_id: &str,
        task_id: &str,
        query: &str,
        query_embedding: &[f32],
        limit: usize,
    ) -> Result<Option<Vec<TurnHit>>, PortError> {
        if !self.known(agent_id) || limit == 0 {
            return Ok(Some(Vec::new()));
        }
        let task = if task_id.is_empty() {
            match cap_memory::default_task_partition(&self.write_agent_id) {
                Some(partition) => partition,
                None => return Ok(Some(Vec::new())),
            }
        } else {
            task_id.to_string()
        };
        let rows: Vec<cap_memory::TurnIndexRow> = self
            .index
            .list_turns_for_task(&self.write_agent_id, &task, MAX_INDEX_SCAN_ROWS)
            .into_iter()
            .filter(|row| row.task_id == task && !row.digest.trim().is_empty())
            .collect();

        // The semantic half.
        let mut similarity: std::collections::HashMap<u32, f32> = std::collections::HashMap::new();
        if !query_embedding.is_empty() {
            let query_model = self.query_model_of(query_embedding);
            if let Some(required) = query_model.required_of_rows() {
                for row in &rows {
                    if !same_embedding_model(row.embedding_model.as_deref(), required) {
                        continue;
                    }
                    if let Some(sim) =
                        advance_context_engine::cosine_similarity(query_embedding, &row.embedding)
                    {
                        similarity.insert(row.turn, sim);
                    }
                }
            }
        }
        let mut semantic: Vec<(&cap_memory::TurnIndexRow, f32)> = rows
            .iter()
            .filter_map(|row| similarity.get(&row.turn).map(|sim| (row, *sim)))
            .collect();
        semantic.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| b.0.turn.cmp(&a.0.turn)));
        semantic.truncate(limit);

        // The keyword half.
        let keywords = advance_database::fts_adapter::extract_keywords(query);
        let words: Vec<std::collections::HashSet<String>> =
            rows.iter().map(|row| digest_words(&row.digest)).collect();
        let weight = |keyword: &String| -> f64 {
            let with = words.iter().filter(|w| w.contains(keyword)).count();
            if with == 0 {
                0.0
            } else {
                (rows.len() as f64 / with as f64).ln()
            }
        };
        let weights: Vec<f64> = keywords.iter().map(weight).collect();
        let mut keyword: Vec<(&cap_memory::TurnIndexRow, f64)> = rows
            .iter()
            .zip(&words)
            .filter_map(|(row, w)| {
                let score: f64 = keywords
                    .iter()
                    .zip(&weights)
                    .filter(|(k, _)| w.contains(*k))
                    .map(|(_, weight)| weight)
                    .sum();
                (score > 0.0).then_some((row, score))
            })
            .collect();
        keyword.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| b.0.turn.cmp(&a.0.turn)));
        keyword.truncate(limit);

        let mut seen = std::collections::HashSet::new();
        let mut hits: Vec<TurnHit> = semantic
            .into_iter()
            .map(|(row, _)| row)
            .chain(keyword.into_iter().map(|(row, _)| row))
            .filter(|row| seen.insert(row.turn))
            .map(|row| TurnHit {
                id: format!("{}#turn-{}", row.task_id, row.turn),
                task_id: row.task_id.clone(),
                similarity: similarity.get(&row.turn).copied().unwrap_or(0.0),
                timestamp: parse_rfc3339(&row.updated_at)
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH),
                snippet: Some(row.digest.clone()),
                turn: Some(u64::from(row.turn)),
                retention: None,
            })
            .collect();
        self.score_turns(&mut hits);
        Ok(Some(hits))
    }
}

/// A digest's words as the keyword search compares them: split as
/// `advance_database::fts_adapter::extract_keywords` splits a query (whitespace and ASCII punctuation),
/// ASCII-lowercased.
fn digest_words(digest: &str) -> std::collections::HashSet<String> {
    digest
        .split(|c: char| c.is_whitespace() || c.is_ascii_punctuation())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

#[async_trait]
impl TaskIndexPort for SqliteIndexRecall {
    async fn top_n_by_similarity(
        &self,
        agent_id: &str,
        query_embedding: &[f32],
        n: usize,
    ) -> Result<Vec<TaskHit>, PortError> {
        if !self.known(agent_id) || query_embedding.is_empty() {
            return Ok(Vec::new());
        }
        let query_model = self.query_model_of(query_embedding);
        let mut hits = self.task_hits(query_embedding, false, &query_model);
        // Routing never enters an `auto:` task, so hits of those alone are none.
        if hits.iter().all(|hit| hit.task_id.starts_with("auto:")) && self.has_task_brief_vector() {
            // The agent has task briefs, but none of the query's embedding model (its
            // model changed, and the upkeep has not re-embedded them yet): routing cannot
            // tell whether the message belongs to one of them, so it does not settle.
            return Err(PortError(
                "no task brief of the query's embedding model".into(),
            ));
        }
        hits.truncate(n);
        Ok(hits)
    }

    /// The task of the agent's latest turn that ran in a task: of its tasks, the one with the
    /// latest `last_turn_at`, which every turn end writes (MODULE-011 Step 8). A default
    /// partition and an `auto:` task are no task: a turn there (a system or control message,
    /// an automatic run) leaves the current task as it was. A row whose time does not parse
    /// is passed by; a tie in time goes to the greater task id.
    async fn current_task(&self, agent_id: &str) -> Result<Option<String>, PortError> {
        if !self.known(agent_id) {
            return Ok(None);
        }
        Ok(self
            .index
            .list_tasks_for_agent(&self.write_agent_id)
            .into_iter()
            .filter(|t| {
                !cap_memory::is_default_task_partition(&t.task_id)
                    && !t.task_id.starts_with("auto:")
                    && t.status != "completed"
            })
            .filter_map(|t| Some((parse_rfc3339(&t.last_turn_at)?, t.task_id)))
            .max()
            .map(|(_, task_id)| task_id))
    }

    async fn active_tasks_count(&self, agent_id: &str) -> Option<u32> {
        let target = if self.known(agent_id) {
            self.write_agent_id.as_str()
        } else {
            agent_id
        };
        let count = self
            .index
            .list_tasks_for_agent(target)
            .into_iter()
            .filter(|t| {
                !cap_memory::is_default_task_partition(&t.task_id)
                    && !t.task_id.starts_with("auto:")
                    && t.status != "completed"
            })
            .count();
        Some(u32::try_from(count).unwrap_or(u32::MAX))
    }
}

#[async_trait]
impl VectorIndexReader for SqliteIndexRecall {
    async fn lookup(
        &self,
        agent_id: &str,
        query_embedding: &[f32],
    ) -> Result<Vec<VectorHit>, PortError> {
        if !self.known(agent_id) || query_embedding.is_empty() {
            return Ok(Vec::new());
        }
        let query_model = self.query_model_of(query_embedding);
        let mut hits: Vec<VectorHit> = self
            .recent_turns(&query_model)
            .into_iter()
            .filter_map(|t| {
                let score =
                    advance_context_engine::cosine_similarity(query_embedding, &t.embedding)?;
                Some(VectorHit {
                    id: format!("{}#turn-{}", t.task_id, t.turn),
                    score,
                })
            })
            .collect();
        hits.sort_by(|a, b| b.score.total_cmp(&a.score).then_with(|| a.id.cmp(&b.id)));
        hits.truncate(RECALL_MAX_TURNS);
        Ok(hits)
    }
}

/// The CONTRACT-031 retention scorer: forwards to MODULE-004's
/// `advance_database::retention_score` (the formula owner) — MODULE-010 only
/// reranks (AC-10: no local formula).
pub struct DatabaseRetentionScorer;
impl advance_context_engine::RetentionScorer for DatabaseRetentionScorer {
    fn retention_score(
        &self,
        turn: &advance_context_engine::TurnDigestView,
        now: std::time::SystemTime,
    ) -> f32 {
        let digest = advance_database::TurnDigest {
            timestamp: chrono::DateTime::<chrono::Utc>::from(turn.timestamp),
            importance: turn.importance.clone(),
            reference_count: turn.reference_count,
            has_user_instruction: turn.has_user_instruction,
            has_user_correction: turn.has_user_correction,
            has_tool_use: turn.has_tool_use,
            has_decision: turn.has_decision,
        };
        advance_database::retention_score(&digest, chrono::DateTime::<chrono::Utc>::from(now))
    }
}

/// Runtime facts for one agent whose `embedding_enabled` is read on EVERY
/// assembly from the agent's live embedding route (it follows the agent's chat
/// provider and can change without a restart); the rest is fixed at spawn.
pub struct LiveRuntimeInfo {
    pub view: RuntimeInfoView,
    pub embedding_model: EmbeddingModelSource,
}
#[async_trait]
impl RuntimeInfoReader for LiveRuntimeInfo {
    async fn runtime_info(&self, _agent_id: &str) -> Option<RuntimeInfoView> {
        let mut view = self.view.clone();
        view.embedding_enabled = (self.embedding_model)().is_some();
        Some(view)
    }
}

/// Fixed runtime facts for one agent (the daemon fills the view at spawn).
pub struct StaticRuntimeInfo(pub RuntimeInfoView);
#[async_trait]
impl RuntimeInfoReader for StaticRuntimeInfo {
    async fn runtime_info(&self, _agent_id: &str) -> Option<RuntimeInfoView> {
        Some(self.0.clone())
    }
}

/// Stable runtime timezone identifier for Tier 1b `# Runtime State` (resolves `TZ` when set
/// and valid, else host OS IANA timezone, defaulting to `UTC`; never emits a per-second clock).
pub fn runtime_timezone() -> Option<String> {
    Some(
        crate::timezone::resolve_home_timezone(None)
            .name()
            .to_string(),
    )
}

/// Format configured run-budget safety limits for Tier 1b `# Runtime State` when at least
/// one cap is present.
pub fn format_run_safety_limits(
    budget: &advance_runtime::config::RunBudgetConfig,
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(rounds) = budget.default_rounds_limit {
        parts.push(format!("max_rounds={rounds}"));
    }
    if let Some(cost) = budget.default_cost_limit_usd {
        parts.push(format!("max_cost_usd={cost:.2}"));
    }
    if let Some(tokens) = budget.default_token_limit {
        parts.push(format!("max_tokens={tokens}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn live_message_targets(tree: &dyn AgentTreeSnapshot, agent_id: &str) -> Vec<String> {
    let mut targets = Vec::new();
    if let Some(parent) = tree.parent_of(agent_id) {
        let handle = tree.handle_of(&parent).unwrap_or(parent);
        targets.push(format!("agent:{handle}"));
    }
    for child in tree.children_of(agent_id) {
        if tree.agent_kind(&child) == Some(AgentKind::Child) {
            let handle = tree.handle_of(&child).unwrap_or(child);
            targets.push(format!("agent:{handle}"));
        }
    }
    targets.sort();
    targets.dedup();
    targets
}

pub type LiveCapabilitiesSource = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;
pub type LiveContractorsStatusSource = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
pub type LiveTimezoneSource = Arc<dyn Fn() -> Option<String> + Send + Sync>;
pub type LiveGrantsSource = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

/// Project an agent's currently active, non-expired grants from [`cap_grant::GrantStore`]
/// into deterministic, cache-stable summary tokens for Tier 1b `# Runtime State`
/// (`- active grants: ...`).
///
/// - Queries both `agent_id` and its `agent:`-stripped bare form (de-duped by `GrantId`),
///   matching `cap-grant`'s colon/bare reader bridge.
/// - Omits grants whose `status != Active` or whose `expires_at <= now`.
/// - Relativizes any `workspace_root` host-path prefix (raw or canonicalized) to `.` so
///   host filesystem paths never leak into the prompt, and redacts any credential-like
///   parameter value (`[REDACTED]`) before formatting.
/// - Uses `;` between `key=value` pairs and `+` between CSV items so individual entries
///   never collide with `# Runtime State`'s `, ` list separator.
pub fn format_active_grants(
    store: &cap_grant::GrantStore,
    agent_id: &str,
    workspace_root: Option<&Path>,
) -> Vec<String> {
    use advance_shared_types::security_validator::{LeakDetector, ScanContext, ScanResult};

    let now = chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    let mut grants = store.list_by_grantee(agent_id);
    if let Some(bare) = agent_id.strip_prefix("agent:") {
        if bare != agent_id {
            for g in store.list_by_grantee(bare) {
                if !grants.iter().any(|h| h.id == g.id) {
                    grants.push(g);
                }
            }
        }
    }

    let mut host_prefixes: Vec<String> = Vec::new();
    if let Some(root) = workspace_root {
        let raw = root.display().to_string();
        let raw_trimmed = raw.trim_end_matches('/').to_string();
        if !raw_trimmed.is_empty() {
            host_prefixes.push(raw_trimmed);
        }
        if let Ok(canon) = root.canonicalize() {
            let canon_str = canon.display().to_string();
            let canon_trimmed = canon_str.trim_end_matches('/').to_string();
            if !canon_trimmed.is_empty() && !host_prefixes.contains(&canon_trimmed) {
                host_prefixes.push(canon_trimmed);
            }
        }
        // Longest prefix first so canonical/nested prefixes replace cleanly.
        host_prefixes.sort_by_key(|b| std::cmp::Reverse(b.len()));
    }

    let mut detector: Option<cap_http::DefaultLeakDetector> = None;
    let mut out: Vec<String> = Vec::new();
    for g in grants {
        if g.status != cap_grant::GrantStatus::Active || g.expires_at.is_some_and(|exp| exp <= now)
        {
            continue;
        }
        if g.params.is_empty() {
            out.push(g.capability);
            continue;
        }
        let det = detector.get_or_insert_with(cap_http::DefaultLeakDetector::new);
        let mut kvs: Vec<(String, String)> = g
            .params
            .iter()
            .map(|p| {
                let key_lower = p.key.to_ascii_lowercase();
                let is_secret_key = key_lower == "api_key"
                    || key_lower.contains("secret")
                    || key_lower.contains("token")
                    || key_lower.contains("password");
                let val_trimmed = p.value.trim_start();
                let is_secret_prefix =
                    val_trimmed.starts_with("Bearer ") || val_trimmed.starts_with("sk-");
                let is_sensitive = is_secret_key
                    || is_secret_prefix
                    || matches!(
                        det.scan(&p.value, ScanContext::LogOutput),
                        ScanResult::Blocked { .. } | ScanResult::Redacted { .. }
                    );
                let val = if is_sensitive {
                    "[REDACTED]".to_string()
                } else {
                    let mut v = p.value.clone();
                    for prefix in &host_prefixes {
                        if v.contains(prefix.as_str()) {
                            v = v.replace(prefix.as_str(), ".");
                        }
                    }
                    v.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("+")
                };
                (p.key.clone(), val)
            })
            .collect();
        kvs.sort();
        kvs.dedup();
        let formatted_params = kvs
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(";");
        out.push(format!("{}({formatted_params})", g.capability));
    }
    out.sort();
    out.dedup();
    out
}

struct DynamicRuntimeInfo {
    view: RuntimeInfoView,
    embedding_model: Option<EmbeddingModelSource>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    write_agent_id: String,
    live_capabilities: Option<LiveCapabilitiesSource>,
    contractors_status: Option<LiveContractorsStatusSource>,
    live_timezone: Option<LiveTimezoneSource>,
    live_grants: Option<LiveGrantsSource>,
}

#[async_trait]
impl RuntimeInfoReader for DynamicRuntimeInfo {
    async fn runtime_info(&self, _agent_id: &str) -> Option<RuntimeInfoView> {
        let mut view = self.view.clone();
        if let Some(source) = &self.embedding_model {
            view.embedding_enabled = source().is_some();
        }
        if let Some(tz_source) = &self.live_timezone {
            if let Some(tz) = tz_source() {
                view.timezone = Some(tz);
            }
        }
        if let Some(caps_source) = &self.live_capabilities {
            for cap in caps_source(&self.write_agent_id) {
                if !view.capabilities.contains(&cap) {
                    view.capabilities.push(cap);
                }
            }
        }
        if let Some(grants_source) = &self.live_grants {
            view.active_grants = grants_source(&self.write_agent_id);
        }
        if let Some(cs_source) = &self.contractors_status {
            view.contractors_status = cs_source(&self.write_agent_id);
        }
        if view.message_targets.is_empty()
            && view
                .capabilities
                .iter()
                .any(|c| c == "messaging" || c == "lifecycle")
        {
            view.message_targets =
                live_message_targets(self.agent_tree.as_ref(), &self.write_agent_id);
        }
        Some(view)
    }
}

/// Task-index port of an agent without the shared SQLite index (no memory capability, or
/// an index that is not shared): it holds no task, and a task routing minted could never be
/// found again. So routing does not settle (an error) and has no current task: the turn
/// stays in the agent's default partition, as before turns ran in tasks, rather than
/// starting a task of its own for every message.
struct StubTaskIndex;
#[async_trait]
impl TaskIndexPort for StubTaskIndex {
    async fn top_n_by_similarity(
        &self,
        _agent_id: &str,
        _query_embedding: &[f32],
        _n: usize,
    ) -> Result<Vec<TaskHit>, PortError> {
        Err(PortError("no task index".into()))
    }
}

/// Light-LLM tie-break fallback — stub answering the first candidate, as the
/// production port does when its call fails. A build given no light model
/// keeps it.
struct StubLightLlm;
#[async_trait]
impl LightLlmFallbackPort for StubLightLlm {
    async fn pick_one(&self, _query: &str, candidates: &[String]) -> Result<String, PortError> {
        Ok(candidates.first().cloned().unwrap_or_default())
    }
}

/// Production light model for task routing (PRD §11.3.1), a short `chat()` each:
/// - the residual tie-break, which must return one of the candidate task ids. Chat errors /
///   unparseable replies fall back to the first candidate so routing never aborts the turn;
/// - the follow-up judgement of a message no task matched, which answers `follow-up` or `new`.
///   A chat error, an answer that names neither, or no answer within
///   [`FOLLOW_UP_JUDGEMENT_SECS`] is an `Err`: routing starts a new task.
///
/// Each answer asks the model not to reason where its entry's model takes a known switch
/// (`ChatParams::reasoning_off`; DeepSeek V4: `chat_template_kwargs.thinking = false`), while
/// keeping [`ROUTING_MAX_TOKENS`] and [`FOLLOW_UP_JUDGEMENT_SECS`] for models without one. The
/// request carries the agent's query, so it is made as that agent ([`cap_llm::AgentGateway`]):
/// on the entry its own turns chat with.
pub struct GatewayLightLlm {
    gateway: cap_llm::AgentGateway,
}

impl GatewayLightLlm {
    /// For `agent_id` (the BARE cap agent id).
    pub fn new(gateway: &Arc<LlmGateway>, agent_id: &str) -> Self {
        Self {
            gateway: gateway.for_agent(agent_id),
        }
    }
}

/// The tokens a routing call may spend: a reasoning model reasons before it answers, and the
/// reasoning counts. Measured on the managed DeepSeek model, the follow-up judgement spends 32
/// to 56 tokens, reasoning included; a budget of 32 cut off most of its answers.
pub(crate) const ROUTING_MAX_TOKENS: u32 = 256;

/// How long the follow-up judgement may take before routing starts a new task without it: the
/// turn waits for it.
pub(crate) const FOLLOW_UP_JUDGEMENT_SECS: u64 = 10;

/// The follow-up judgement's request: the previous exchange, the new message, and the question.
pub(crate) fn follow_up_prompt(query: &str, previous: &str) -> String {
    format!(
        "Below are the previous exchange of a conversation and a new message.\n\n\
         {previous}\n\n\
         New message: {query}\n\n\
         Does the new message follow up the previous exchange (it asks about it, goes on with it, \
         or refers back to it), or does it start a new topic? Reply with one word: follow-up or \
         new."
    )
}

/// The follow-up judgement's answer: `follow-up` (`true`) or `new` (`false`), the one of the two
/// it holds as a word (`follow-up`, `followup` or `follow up`; `new`), case and punctuation
/// aside. `None`: it holds both (an answer that repeats the choice: "Follow-up or new: new"),
/// neither, or a word of negation wherever it stands — an answer that may say the opposite of
/// the word it holds ("Not a follow-up.", "New? No — it follows up.") is no answer. The words of
/// negation are English, as the prompt is: a word that ends in "n't" (either apostrophe), and
/// those of `NEGATIONS`; a negation in other words is not seen. A `None` starts a new task, as a
/// `new` does.
pub(crate) fn read_follow_up_verdict(text: &str) -> Option<bool> {
    const NEGATIONS: &[&str] = &[
        "not", "no", "nope", "never", "neither", "nor", "none", "nothing", "nobody", "nowhere",
        "cannot", "without", "hardly", "scarcely",
        // The contractions of "not" written without their apostrophe ("n't" ends the others).
        "isnt", "arent", "wasnt", "werent", "dont", "doesnt", "didnt", "cant", "wont", "wouldnt",
        "shouldnt", "couldnt", "hasnt", "havent", "hadnt", "mustnt", "neednt", "mightnt", "shant",
        "aint",
    ];
    let lower = text.to_lowercase().replace('\u{2019}', "'");
    let words: Vec<&str> = lower
        .split(|c: char| !(c.is_alphanumeric() || c == '-' || c == '\''))
        .map(|word| word.trim_matches(|c: char| c == '-' || c == '\''))
        .filter(|word| !word.is_empty())
        .collect();
    let follow_up_at = |i: usize| {
        matches!(words[i], "follow-up" | "followup")
            || (words[i] == "follow" && words.get(i + 1) == Some(&"up"))
    };
    if words
        .iter()
        .any(|word| word.ends_with("n't") || NEGATIONS.contains(word))
    {
        return None;
    }
    let follows_up = (0..words.len()).any(follow_up_at);
    let new = words.contains(&"new");
    match (follows_up, new) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

/// Prefer an exact / contained candidate id from `text`; else the first.
pub(crate) fn pick_routing_candidate(text: &str, candidates: &[String]) -> String {
    let trimmed = text.trim();
    for candidate in candidates {
        if trimmed == candidate || trimmed.split_whitespace().any(|w| w == candidate) {
            return candidate.clone();
        }
    }
    for candidate in candidates {
        if trimmed.contains(candidate) {
            return candidate.clone();
        }
    }
    candidates.first().cloned().unwrap_or_default()
}

#[async_trait]
impl LightLlmFallbackPort for GatewayLightLlm {
    async fn pick_one(&self, query: &str, candidates: &[String]) -> Result<String, PortError> {
        if candidates.len() <= 1 {
            return Ok(candidates.first().cloned().unwrap_or_default());
        }
        let listed = candidates.join(", ");
        let prompt = format!(
            "Pick exactly one task id from this list that best continues the user query.\n\
             Query: {query}\n\
             Task ids: {listed}\n\
             Reply with only the chosen task id."
        );
        let params = cap_llm::ChatParams {
            max_tokens: Some(ROUTING_MAX_TOKENS),
            temperature: Some(0.0),
            reasoning_off: true,
            ..Default::default()
        };
        match self
            .gateway
            .chat(
                vec![cap_llm::ChatMessage {
                    role: cap_llm::ChatRole::User,
                    content: prompt,
                    tool_call_id: None,
                    tool_calls: Vec::new(),
                }],
                params,
            )
            .await
        {
            Ok(resp) => Ok(pick_routing_candidate(&resp.text, candidates)),
            Err(_) => Ok(candidates[0].clone()),
        }
    }

    async fn is_follow_up(&self, query: &str, previous: &str) -> Result<bool, PortError> {
        let params = cap_llm::ChatParams {
            max_tokens: Some(ROUTING_MAX_TOKENS),
            temperature: Some(0.0),
            reasoning_off: true,
            ..Default::default()
        };
        let call = self.gateway.chat(
            vec![cap_llm::ChatMessage {
                role: cap_llm::ChatRole::User,
                content: follow_up_prompt(query, previous),
                tool_call_id: None,
                tool_calls: Vec::new(),
            }],
            params,
        );
        match tokio::time::timeout(
            std::time::Duration::from_secs(FOLLOW_UP_JUDGEMENT_SECS),
            call,
        )
        .await
        {
            Ok(Ok(resp)) => read_follow_up_verdict(&resp.text).ok_or_else(|| {
                PortError("the follow-up judgement named neither follow-up nor new".into())
            }),
            Ok(Err(e)) => Err(PortError(format!("follow-up judgement failed: {e}"))),
            Err(_) => Err(PortError("follow-up judgement timed out".into())),
        }
    }
}

/// Unified-search port — hermetic stub: empty source-separated result.
struct StubUnifiedSearch;
#[async_trait]
impl UnifiedSearchPort for StubUnifiedSearch {
    async fn search(
        &self,
        _agent_id: &str,
        _query: &str,
        _query_embedding: &[f32],
    ) -> Result<UnifiedSearchResult, PortError> {
        Ok(UnifiedSearchResult::default())
    }
}

/// Skill-summary reader — stub returning no visible skills (Tier-2 ⑩ omitted).
struct StubSkillSummary;
#[async_trait]
impl SkillSummaryReader for StubSkillSummary {
    async fn list_skill_summaries(&self, _agent_id: &str) -> Vec<SkillSummaryEntry> {
        Vec::new()
    }
}

/// skills-J26 reader satellite (2026-06-20) — the REAL production
/// `SkillSummaryReader` (the live counterpart to [`StubSkillSummary`]). Reads the
/// agent's on-disk activated skills (`<skills_agent_root>/.agent/skills/{name}/`)
/// via a BOUNDED directory walk → [`extract_skill_summary`] (first paragraph,
/// ≤100 tok) → [`SkillSummaryEntry`].
///
/// **Root coincidence (load-bearing)**: `skills_agent_root` is the SAME value the
/// cap-skills WIT provider is rooted at — `<workspace>/.agent` — single-sourced in
/// `wiring.rs` and threaded here via `WiringHandles.skills_root`. The cap-skills
/// provider's `DiskSkillStorage` (the `activate-skill` WRITE path) appends
/// `.agent/skills`, so the physical dir is `<workspace>/.agent/.agent/skills`; this
/// reader walks that SAME dir, seeing exactly the skills the agent activated. Each
/// skill dir holds `SKILL.md` (content) + `.meta.yaml` (the `skill_id` / `version`
/// the writer recorded).
///
/// **Bounded read (ADVERSARIAL-r9 hardening — W1/W2)**: this runs on EVERY
/// `assemble()` (the hot turn path), so it deliberately does NOT use cap-skills
/// `DiskSkillStorage::list_active()`, which `read_to_string`s every active skill's
/// files with NO size cap and NO regular-file / symlink guard — a turn-path
/// FIFO-hang / unbounded-alloc hazard. Instead it (a) caps the active-skill COUNT at
/// [`MAX_VISIBLE_SKILLS`]; (b) reads each file via [`read_regular_capped`] — a
/// `symlink_metadata` STAT-BEFORE-OPEN that rejects a symlink / FIFO / dir / socket /
/// oversize BEFORE any blocking `open` (so a planted non-regular file is skipped,
/// never followed or hung on) + a `take(MAX_SKILL_READ_BYTES)` bounded read; (c)
/// rejects a skill entry that is not a real subdirectory (`DirEntry::file_type` does
/// not follow symlinks, so a symlink-to-dir is skipped); (d) cross-checks
/// `meta.skill_id == dir name` (the corruption / tampering guard cap-skills'
/// `read_active` applies). The downstream formatter additionally score-truncates the
/// RENDERED section to `min(skill_budget_tokens, ⌊budget·0.05⌋, 10K)` — that bounds
/// the PROMPT, not the I/O, which is why the count cap above bounds the read itself.
/// **Residual (disclosed)**: a host-side TOCTOU race that swaps a path to a
/// FIFO/symlink between the stat and the open (tiny window; `<ws>/.agent` is the
/// agent's OWN 0700 dir — outside the guest threat model: the guest writes skills
/// only via the validated `activate-skill` host-fn, ≤50 KiB regular files, and has
/// no mkfifo/symlink primitive). Same disclosed residual class as the sibling
/// `CapMemoryHistoryReader` ([`read_capped_under`]).
///
/// **Score**: `score = version as f32` (the active skill's `.meta.yaml` version) — a
/// deterministic revision-maturity proxy, NOT true recency/last-used (no recency
/// field exists on `SkillBlob` / `shared-types SkillInfo`). A freshly-activated v1
/// skill therefore scores LOWEST and is truncated FIRST under the aggregate budget —
/// the inverse of AC-27's recency intent, disclosed (MODULE-010 §3.6 Slice-V1-c).
/// The real recency-derived source + the e2e SYS-AC-078/079/081 flip are a
/// documented harvest hand-off.
///
/// **Single-agent**: rooted at one agent's `.agent`, so `agent_id` is ignored (the
/// on-disk skills dir IS this agent's — same single-agent model as
/// `SingleAgentSkillStoreProvider`). Any error → the skill is skipped / empty `Vec`
/// (fail-soft, byte-identical to [`StubSkillSummary`]; the formatter omits
/// `# Available Skills` when empty). The formatter independently sanitizes
/// (Trojan-Source) + re-bounds each summary token count, so untrusted SKILL.md
/// content is defended downstream.
pub struct DiskSkillSummaryReader {
    skills_agent_root: PathBuf,
}

impl DiskSkillSummaryReader {
    /// `skills_agent_root` is the cap-skills provider root (`<workspace>/.agent`),
    /// NOT the literal skills dir — the cap-skills layout appends `.agent/skills`.
    pub fn new(skills_agent_root: PathBuf) -> Self {
        Self { skills_agent_root }
    }
}

/// Upper bound on active skills read per turn (ADVERSARIAL-r9 W2). Far above the
/// formatter's budget capacity (it truncates the rendered section to
/// `min(skill_budget_tokens, ⌊budget·0.05⌋, 10K)` tokens — at most a few hundred
/// short lines), so it never affects normal operation; it bounds the per-turn O(N)
/// file I/O for a pathological active set.
const MAX_VISIBLE_SKILLS: usize = 256;

/// Per-file read cap for a skill's `SKILL.md` / `.meta.yaml` (ADVERSARIAL-r9 W1).
/// ≥ the cap-skills `MAX_CONTENT_LEN` (50_000-byte) write cap, with headroom, so a
/// legitimately-activated skill is never truncated while a non-guest-planted
/// oversized file cannot bloat the turn.
const MAX_SKILL_READ_BYTES: u64 = 96 * 1024;

/// Read a REGULAR file ≤ `max_bytes`, rejecting symlink / FIFO / dir / socket /
/// device / oversize via a `symlink_metadata` STAT-BEFORE-OPEN (lstat: does NOT
/// follow a symlink and does NOT open — so a planted symlink or named pipe is
/// rejected without a symlink-follow or a blocking `open`). `None` on any hazard.
/// (ADVERSARIAL-r9 W1; the SAT-D "stat-before-open" pattern. Residual: a host-side
/// TOCTOU race-swap to a FIFO between the stat and the open — disclosed on
/// [`DiskSkillSummaryReader`], the same residual class as [`read_capped_under`].)
fn read_regular_capped(path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut buf = String::new();
    file.take(max_bytes).read_to_string(&mut buf).ok()?;
    Some(buf)
}

#[async_trait]
impl SkillSummaryReader for DiskSkillSummaryReader {
    async fn list_skill_summaries(&self, _agent_id: &str) -> Vec<SkillSummaryEntry> {
        let skills_root = self.skills_agent_root.join(".agent/skills");
        let entries = match std::fs::read_dir(&skills_root) {
            Ok(e) => e,
            // Absent / unreadable skills dir → no visible skills (≡ StubSkillSummary).
            Err(_) => return Vec::new(),
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            if out.len() >= MAX_VISIBLE_SKILLS {
                break; // count bound (W2)
            }
            // Only a real subdirectory is a skill dir. `DirEntry::file_type` does NOT
            // follow symlinks, so a symlink-to-dir planted as a skill entry is skipped.
            if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            let Some(skill_id) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let dir = entry.path();
            // Stat-before-open bounded reads of SKILL.md + .meta.yaml (W1).
            let Some(content) = read_regular_capped(&dir.join("SKILL.md"), MAX_SKILL_READ_BYTES)
            else {
                continue;
            };
            let Some(meta_raw) = read_regular_capped(&dir.join(".meta.yaml"), MAX_SKILL_READ_BYTES)
            else {
                continue;
            };
            let Ok(meta) = serde_yml::from_str::<serde_yml::Value>(&meta_raw) else {
                continue; // unparseable meta → skip (corruption-skip, ≡ list_active)
            };
            // Cross-check meta.skill_id == dir name (cap-skills `read_active` guard:
            // reject a corrupt/tampered meta whose embedded id ≠ the path key).
            if meta.get("skill_id").and_then(|v| v.as_str()) != Some(skill_id.as_str()) {
                continue;
            }
            // Score = the active skill's recorded version (deterministic proxy).
            let version = meta.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
            out.push(SkillSummaryEntry {
                name: skill_id,
                summary: extract_skill_summary(&content),
                score: version as f32,
            });
        }
        out
    }
}

/// The skills installed packs ship, read from each pack's `skills/<name>/SKILL.md` (bounded,
/// stat-before-open, like [`DiskSkillSummaryReader`]). The pack set is read on every call, so
/// a hot install or uninstall shows on the next turn.
pub struct PackSkillSummaryReader {
    runtime: Arc<crate::pack_runtime::PackRuntime>,
}

impl PackSkillSummaryReader {
    pub fn new(runtime: Arc<crate::pack_runtime::PackRuntime>) -> Self {
        Self { runtime }
    }
}

#[async_trait]
impl SkillSummaryReader for PackSkillSummaryReader {
    async fn list_skill_summaries(&self, _agent_id: &str) -> Vec<SkillSummaryEntry> {
        self.runtime
            .skill_docs()
            .into_iter()
            .take(MAX_VISIBLE_SKILLS)
            .filter_map(|(name, doc)| {
                let content = read_regular_capped(&doc, MAX_SKILL_READ_BYTES)?;
                Some(SkillSummaryEntry {
                    name,
                    summary: extract_skill_summary(&content),
                    score: 0.0,
                })
            })
            .collect()
    }
}

/// The agent's own skills followed by pack skills; a pack skill whose name the agent
/// already has is dropped (the workspace skill wins, as for skill tools).
struct ChainedSkillSummary {
    own: Arc<dyn SkillSummaryReader>,
    packs: Arc<dyn SkillSummaryReader>,
}

#[async_trait]
impl SkillSummaryReader for ChainedSkillSummary {
    async fn list_skill_summaries(&self, agent_id: &str) -> Vec<SkillSummaryEntry> {
        let mut out = self.own.list_skill_summaries(agent_id).await;
        for entry in self.packs.list_skill_summaries(agent_id).await {
            if !out.iter().any(|e| e.name == entry.name) {
                out.push(entry);
            }
        }
        out
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Real-able ports the caller supplies (with reusable production constructors).
// ─────────────────────────────────────────────────────────────────────────

/// Empty `AgentTreeSnapshot` — the no-`fs`-capability fallback (without `fs` no
/// `agent_tree_snapshot` is built). An fs agent instead gets the REAL shared
/// `AgentTreeStore` snapshot via the pub `WiringHandles.agent_tree_snapshot` field
/// (wired into the assembler in `start.rs`), into which the spawn host-fns now
/// record `Sub` nodes (011). Wave-12 BRIDGED the colon/bare keying — `assemble()`
/// matches `# Available Delegates` against the agent-id alias set, so a real
/// product-spawned Sub now surfaces by NAME (SYS-AC-011 stays DEFERRED only for the
/// empty-caps WIT spawn cap-lift gap). Returns no nodes / no relations.
pub struct EmptyAgentTree;
impl AgentTreeReader for EmptyAgentTree {
    fn parent_of(&self, _agent_id: &str) -> Option<String> {
        None
    }
    fn children_of(&self, _agent_id: &str) -> Vec<String> {
        Vec::new()
    }
    fn siblings_of(&self, _agent_id: &str) -> Vec<String> {
        Vec::new()
    }
    fn agent_exists(&self, _agent_id: &str) -> bool {
        false
    }
    fn agent_kind(&self, _agent_id: &str) -> Option<AgentKind> {
        None
    }
    fn capabilities(&self, _agent_id: &str) -> Vec<Capability> {
        Vec::new()
    }
}
impl AgentTreeSnapshot for EmptyAgentTree {
    fn snapshot(&self) -> AgentTreeSnapshotData {
        AgentTreeSnapshotData {
            handles: Default::default(),
            nodes: Vec::new(),
            parent_of: std::collections::HashMap::new(),
            children_of: std::collections::HashMap::new(),
            peer_slug_map: std::collections::HashMap::new(),
            revision: 0,
        }
    }
}

/// A `CallableInventoryReader` with no WASM and no MCP tools: what the daemon gives
/// the root agent's context assembler when the root declares neither `tools` nor `mcp`
/// (a root that declares `tools` gets a `cap_tools::CallableInventory` of its granted
/// WASM tools, one that declares `mcp` a
/// [`LiveCallableInventory`](crate::mcp_wiring::LiveCallableInventory)). Tests pass it
/// where a prompt needs no tools.
pub struct EmptyCallableInventory;
impl CallableInventoryReader for EmptyCallableInventory {
    fn list_wasm_tools(&self, _agent_id: &str) -> Vec<ToolEntry> {
        Vec::new()
    }
    fn list_mcp_tools(&self, _agent_id: &str) -> Vec<McpToolEntry> {
        Vec::new()
    }
}

/// A `HostFnInventoryReader` backed by a fixed list of [`HostFnEntry`] — usable
/// by the harness (a hand-built list). Production uses
/// [`crate::callables::CatalogHostFnInventory`]. Returns the same list for
/// every agent.
pub struct FixedHostFnInventory {
    entries: Vec<HostFnEntry>,
}
impl FixedHostFnInventory {
    pub fn new(entries: Vec<HostFnEntry>) -> Self {
        Self { entries }
    }

    /// Build from bare host-fn names (description/schema empty). Lets downstream
    /// callers (e.g. the system-acceptance harness) construct a host-fn inventory
    /// without importing `HostFnEntry` directly.
    pub fn from_names(names: &[&str]) -> Self {
        Self {
            entries: names
                .iter()
                .map(|n| HostFnEntry {
                    name: (*n).to_string(),
                    description: String::new(),
                    params_schema: serde_json::Value::Null,
                })
                .collect(),
        }
    }
}
impl HostFnInventoryReader for FixedHostFnInventory {
    fn list_host_fns(&self, _agent_id: &str) -> Vec<HostFnEntry> {
        self.entries.clone()
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Stage-C SAT-A — the 6 L1-L6 reader ports (12th–17th `ContextAssemblerImpl::new`
// deps). L2/L3 read the agent's `turn-index.yaml`, L4 the `summary.yaml` (the
// cap-memory task artifacts SAT-B's PostProcessor writes); L1/L5/L6 are inert
// this slice (no embedding index / distinct synthesis surface / Tier-1b overlap
// — MODULE-010 §3.8 Stage-C SAT-A). All file reads are task_id-path-validated,
// size-capped, and reject records whose embedded agent/task ids mismatch.
// ─────────────────────────────────────────────────────────────────────────

/// Empty L1 vector reader — inert this slice (`MemoryEntry` carries no embedding;
/// no persistent embedding index exists). Used in BOTH the all-stub path and the
/// real history path's L1 slot.
struct StubVectorIndex;
#[async_trait]
impl VectorIndexReader for StubVectorIndex {
    async fn lookup(&self, _agent_id: &str, _q: &[f32]) -> Result<Vec<VectorHit>, PortError> {
        Ok(Vec::new())
    }
}

/// Empty L2 reader — all-stub path (no history files).
struct StubL2Digest;
#[async_trait]
impl L2DigestReader for StubL2Digest {
    async fn read_digests(
        &self,
        _agent_id: &str,
        _task_id: &str,
    ) -> Result<Vec<TurnDigestForEmbed>, PortError> {
        Ok(Vec::new())
    }
}

/// Empty L3 reader — all-stub path.
struct StubL3Epoch;
#[async_trait]
impl L3EpochReader for StubL3Epoch {
    async fn read_epochs(
        &self,
        _agent_id: &str,
        _task_id: &str,
    ) -> Result<Vec<EpochSummary>, PortError> {
        Ok(Vec::new())
    }
}

/// Empty L4 reader — all-stub path.
struct StubL4TaskSummary;
#[async_trait]
impl L4TaskSummaryReader for StubL4TaskSummary {
    async fn read_task_summary(
        &self,
        _agent_id: &str,
        _task_id: &str,
    ) -> Result<Option<TaskSummaryView>, PortError> {
        Ok(None)
    }
}

/// Empty L5 reader — back-compat / no-memory path.
struct StubL5Synthesis;
#[async_trait]
impl L5SynthesisReader for StubL5Synthesis {
    async fn read_syntheses(
        &self,
        _agent_id: &str,
        _task_id: &str,
    ) -> Result<Vec<SynthesisView>, PortError> {
        Ok(Vec::new())
    }
}

/// Production L5 reader: L6's `_knowledge_map.yaml` + `syntheses/*.md`
/// under `<memory_root>/<agent-slug>/`. Related briefs are other tasks'
/// syntheses (and topic syntheses as fill) — the current task's L4 summary
/// already covers itself.
pub struct DiskL5SynthesisReader {
    memory_root: PathBuf,
    write_agent_id: String,
    store: Option<Arc<MemoryStore>>,
}

impl DiskL5SynthesisReader {
    pub fn new(memory_root: PathBuf, write_agent_id: &str) -> Self {
        Self {
            memory_root,
            write_agent_id: write_agent_id.to_string(),
            store: None,
        }
    }

    pub fn with_memory_store_opt(mut self, store: Option<Arc<MemoryStore>>) -> Self {
        self.store = store;
        self
    }

    fn agent_dir(&self) -> PathBuf {
        self.store
            .as_ref()
            .and_then(|store| store.agent_dir(&self.write_agent_id))
            .unwrap_or_else(|| self.memory_root.clone())
    }

    /// The agent's map, in the PRD's layout; `None` without one (no file, a map of earlier
    /// builds, or a file that is not a map).
    fn load_map(&self) -> Option<cap_memory::KnowledgeMapDoc> {
        match current_map_file(&self.agent_dir(), |_| None).1 {
            MapFile::Map(doc) => Some(Arc::unwrap_or_clone(doc)),
            MapFile::Absent | MapFile::OtherShape | MapFile::Unusable(_) => None,
        }
    }

    /// A synthesis file the map names (`syntheses/<name>.md`, in the agent's folder).
    fn read_body(&self, relative: Option<&str>) -> Option<String> {
        let relative = relative.filter(|path| is_synthesis_path(path))?;
        let dir = self.agent_dir();
        read_capped_under(&dir, &dir.join(relative), MAX_HISTORY_FILE_BYTES)
    }
}

const MAX_L5_READ: usize = 5;

#[async_trait]
impl L5SynthesisReader for DiskL5SynthesisReader {
    async fn read_syntheses(
        &self,
        _agent_id: &str,
        task_id: &str,
    ) -> Result<Vec<SynthesisView>, PortError> {
        let Some(map) = self.load_map() else {
            return Ok(Vec::new());
        };
        let allow_handed_over = self
            .store
            .as_ref()
            .is_none_or(|s| s.allows_handed_over(&self.write_agent_id));
        let mut out = Vec::new();
        for synth in &map.task_syntheses {
            if !allow_handed_over && synth.has_handed_over {
                continue;
            }
            if !task_id.is_empty() && synth.task_id == task_id {
                continue;
            }
            let Some(body) = self.read_body(synth.path.as_deref()) else {
                continue;
            };
            if body.trim().is_empty() {
                continue;
            }
            out.push(SynthesisView {
                task_id: synth.task_id.clone(),
                body,
            });
            if out.len() >= MAX_L5_READ {
                return Ok(out);
            }
        }
        for topic in &map.topics {
            if out.len() >= MAX_L5_READ {
                break;
            }
            if !allow_handed_over && topic.has_handed_over {
                continue;
            }
            // A topic with an issue has no synthesis to read (PRD rule H4.3).
            if topic
                .issues
                .as_deref()
                .and_then(TopicIssue::parse)
                .is_some()
            {
                continue;
            }
            let Some(body) = self.read_body(topic.path.as_deref()) else {
                continue;
            };
            if body.trim().is_empty() {
                continue;
            }
            out.push(SynthesisView {
                task_id: topic.slug.clone(),
                body,
            });
        }
        Ok(out)
    }
}

/// Empty L6 reader — inert this slice (`MemoryStore.recall` overlaps the Tier-1b
/// knowledge map; surfacing it here would duplicate `Fact` content in the prompt).
struct StubL6Consolidation;
#[async_trait]
impl L6ConsolidationReader for StubL6Consolidation {
    async fn read_global_memory(
        &self,
        _agent_id: &str,
    ) -> Result<Vec<GlobalMemoryRecord>, PortError> {
        Ok(Vec::new())
    }
}

/// Max bytes for a single cap-memory history artifact (`turn-index.yaml` /
/// `summary.yaml`) read before serde parse — both carriers' docstrings require
/// the caller to cap input size (YAML-bomb / allocation-DoS defense). 2 MiB is
/// generous for a per-task index (a `TurnEntry` is ~a few hundred bytes; 2 MiB
/// ≈ thousands of turns) while tightly bounding the per-turn parse cost
/// (adversarial-r9 W1 — the read runs on every turn with a task_id).
///
/// **Known per-turn cost (deferred optimization, adversarial-r9 W1)**: L2
/// (`read_digests`) and L3 (`read_epoch`) each independently parse
/// `turn-index.yaml`, so the coordinator parses it TWICE per turn (+ once for
/// `summary.yaml`), synchronously via `std::fs` in the async turn path. Bounded
/// by this cap; a future optimization can share a single parse across L2/L3
/// (per-pass memo keyed by task_id, with freshness handling) and/or move the
/// blocking read to `spawn_blocking`.
const MAX_HISTORY_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Reject a `task_id` that is unsafe to substitute into the
/// `{tasks_root}/{task_id}/…` path: empty, over-long, containing a path
/// separator / `..` traversal sequence / control char, or any non-slug char.
fn is_safe_task_id(task_id: &str) -> bool {
    !task_id.is_empty()
        && task_id.len() <= 256
        && !task_id.contains("..")
        && task_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Read a history artifact as a `String`, fail-closed on every hazard:
/// - **symlink escape**: `canonicalize` resolves all symlinks (in the file AND
///   its parent dirs); the resolved path MUST stay under the canonical
///   `root` (the agent's own memory dir), else `None` — so a symlink planted
///   under `tasks/{task_id}/` cannot redirect the read outside the root.
///   (Within-root redirection is additionally caught by the embedded
///   agent/task-id checks.)
/// - **oversize**: reject if the open file's length `> max_bytes`.
/// - **TOCTOU grow/swap**: the read itself is bounded by `take(max_bytes)`, so a
///   file that grew past the cap after the length check is read-truncated (and
///   a mid-char cut fails the UTF-8 decode → `None`), never an unbounded alloc.
/// Any error → `None` (the reader then yields empty, degrading gracefully).
///
/// **Residual TOCTOU (disclosed, defense-in-depth-only)**: this canonicalizes
/// then reopens by pathname, so a concurrent swap of a path component to a
/// symlink between `canonicalize` and `File::open` could still be followed (the
/// classic check-then-open race). It is NOT a practical escalation here: the
/// caller already validated `task_id` (no traversal), `root` is the agent's own
/// 0700 `.agent/memory` (same trust domain), and any followed file must STILL
/// deserialize as a `deny_unknown_fields` `TurnIndex`/`Summary` AND pass the
/// embedded agent/task-id check — so a redirected read yields content only if
/// the target is itself valid history YAML bearing this agent's own ids. The
/// race-free fix is `openat2(RESOLVE_NO_SYMLINKS)` (Linux) with a fallback
/// (cap-fs / MODULE-001 §3.7 precedent), tracked as a future hardening.
fn read_capped_under(root: &Path, path: &Path, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon = std::fs::canonicalize(path).ok()?; // resolves symlinks; None if missing
    if !canon.starts_with(&canon_root) {
        return None;
    }
    let file = std::fs::File::open(&canon).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = String::new();
    file.take(max_bytes).read_to_string(&mut buf).ok()?;
    Some(buf)
}

/// Real cap-memory-backed L2/L3/L4 reader over the agent's persisted task
/// artifacts (`{tasks_root}/{task_id}/{turn-index,summary}.yaml`, PRD §11.2). Bound
/// at construction to the agent's tasks root + its query-alias set ({bare cap
/// write-id, colon routing-id}); the `task_id` is supplied per read (the reader
/// trait arg). Production content is SAT-B-gated (SAT-B's PostProcessor writes
/// these files); absent / oversize / invalid / id-mismatched → empty.
///
/// **Cross-AGENT isolation (enforced here)**: the per-agent `tasks_root` + the
/// `agent_matches` embedded-id check confine every read to the REQUESTING
/// agent's OWN tasks — a sender cannot make this reader surface another agent's
/// history.
///
/// **Turn→task authorization (cross-module HAND-OFF — adversarial-r9 C1,
/// user-accepted 2026-06-16)**: this reader reads whatever `task_id` the turn's
/// `AssemblyContext` carries (sourced from `MessageContext.task_id`). It does
/// NOT — and cannot — verify that the inbound turn was AUTHORIZED to reference
/// that task; the reader has no authz model, and reading the requested task's
/// context IS the assembler's contract. A guest can set an arbitrary `task_id`
/// via the `notify-agent` WIT host-fn (MODULE-006 messaging), which would steer
/// the RECEIVING agent to fold one of its OWN (still same-agent) tasks' history
/// into the turn — an intra-agent cross-task confused-deputy. Authorizing which
/// `task_id` a sender may set is the MESSAGING/SCHEDULER layer's responsibility
/// (MODULE-006 `notify-agent` admission / MODULE-014 turn routing), NOT this
/// reader's. Tracked as a cross-module hand-off for that owner. (In the current
/// daemon all INBOUND paths set `context: None` → `task_id` empty → this reader
/// is inert; only `notify-agent` activates it.)
pub struct CapMemoryHistoryReader {
    tasks_root: PathBuf,
    query_aliases: Vec<String>,
    /// The `_agent-{write_id}` partition the post-processor writes under when a
    /// turn carries no task id. A read with an EMPTY `task_id` resolves to it, so
    /// no-task-id turns read back the history the previous no-task-id turns
    /// wrote (`None` ⇒ an empty task id reads nothing — the pre-fix behaviour).
    default_task_partition: Option<String>,
}

/// L2 digests kept per read after the retention rerank (the render side caps
/// again at `MAX_L2_RENDERED`). 12 one-sentence digests ≈ a few hundred tokens.
const MAX_L2_DIGESTS: usize = 12;

impl CapMemoryHistoryReader {
    /// `tasks_root` holds the task directories (`<workspace>/.agent/tasks/active`).
    pub fn new(tasks_root: PathBuf, query_aliases: Vec<String>) -> Self {
        Self {
            tasks_root,
            query_aliases,
            default_task_partition: None,
        }
    }

    /// Resolve an empty `task_id` to the agent's default partition
    /// (`cap_memory::default_task_partition(write_agent_id)`) — the SAME
    /// derivation Step 7 writes under.
    pub fn with_default_task_partition(mut self, write_agent_id: &str) -> Self {
        self.default_task_partition = cap_memory::default_task_partition(write_agent_id);
        self
    }

    /// The task id a read targets: the requested one, else the default
    /// partition for an empty request.
    fn resolve_task_id<'a>(&'a self, task_id: &'a str) -> Option<&'a str> {
        if !task_id.is_empty() {
            return Some(task_id);
        }
        self.default_task_partition.as_deref()
    }

    /// Cross-agent check: the record's embedded `agent_id` must be one of the
    /// query aliases. **Fail-CLOSED** — an empty alias set matches NOTHING (a
    /// misconfigured reader yields no content rather than leaking any agent's
    /// history). Production always supplies a non-empty alias set ({bare cap
    /// write-id, colon routing-id}).
    fn agent_matches(&self, embedded: &str) -> bool {
        !self.query_aliases.is_empty() && self.query_aliases.iter().any(|a| a == embedded)
    }

    /// Build the per-task dir, rejecting an unsafe `task_id` (path-traversal).
    fn task_dir(&self, task_id: &str) -> Option<PathBuf> {
        if !is_safe_task_id(task_id) {
            return None;
        }
        Some(self.tasks_root.join(task_id))
    }

    fn load_turn_index(&self, task_id: &str) -> Option<TurnIndex> {
        let path = self.task_dir(task_id)?.join("turn-index.yaml");
        let raw = read_capped_under(&self.tasks_root, &path, MAX_HISTORY_FILE_BYTES)?;
        serde_yml::from_str::<TurnIndex>(&raw).ok()
    }

    fn load_summary(&self, task_id: &str) -> Option<Summary> {
        let path = self.task_dir(task_id)?.join("summary.yaml");
        let raw = read_capped_under(&self.tasks_root, &path, MAX_HISTORY_FILE_BYTES)?;
        serde_yml::from_str::<Summary>(&raw).ok()
    }
}

impl CapMemoryHistoryReader {
    /// The PRD §11.3.4 retention score at `now` of each turn of `task_id` numbered in
    /// `turns` that the task's turn index holds for this agent.
    pub fn retention_of(
        &self,
        task_id: &str,
        turns: &[u32],
        now: std::time::SystemTime,
    ) -> std::collections::HashMap<u32, f32> {
        use advance_context_engine::RetentionScorer as _;
        let Some(index) = self.load_turn_index(task_id) else {
            return std::collections::HashMap::new();
        };
        index
            .turns
            .into_iter()
            .filter(|t| {
                t.task_id == task_id && self.agent_matches(&t.agent_id) && turns.contains(&t.turn)
            })
            .map(|t| {
                (
                    t.turn,
                    DatabaseRetentionScorer.retention_score(&retention_view(&t), now),
                )
            })
            .collect()
    }
}

/// What the retention formula weighs of a turn, as its task's turn index records it.
fn retention_view(t: &cap_memory::turn_index::TurnEntry) -> advance_context_engine::TurnDigestView {
    advance_context_engine::TurnDigestView {
        timestamp: parse_rfc3339(&t.timestamp).unwrap_or(std::time::SystemTime::UNIX_EPOCH),
        importance: importance_tag(&t.importance).to_string(),
        reference_count: t.reference_count,
        has_user_instruction: t.has_user_instruction,
        has_user_correction: t.has_user_correction,
        has_tool_use: t.has_tool_use,
        has_decision: t.has_decision,
    }
}

fn importance_tag(i: &cap_memory::turn_index::Importance) -> &'static str {
    match i {
        cap_memory::turn_index::Importance::Critical => "critical",
        cap_memory::turn_index::Importance::Notable => "notable",
        cap_memory::turn_index::Importance::Normal => "normal",
    }
}

#[async_trait]
impl L2DigestReader for CapMemoryHistoryReader {
    async fn read_digests(
        &self,
        _agent_id: &str,
        task_id: &str,
    ) -> Result<Vec<TurnDigestForEmbed>, PortError> {
        let Some(task_id) = self.resolve_task_id(task_id) else {
            return Ok(Vec::new());
        };
        let Some(index) = self.load_turn_index(task_id) else {
            return Ok(Vec::new());
        };
        // `TurnEntry` carries both ids — reject any turn whose embedded
        // task_id ≠ requested OR whose agent_id is not an alias (cross-task /
        // cross-agent history-injection defense).
        let turns: Vec<_> = index
            .turns
            .into_iter()
            .filter(|t| t.task_id == task_id && self.agent_matches(&t.agent_id))
            .collect();
        // AC-10/11 live rerank: score every candidate turn with MODULE-004's
        // retention formula (recency / type / reference / importance / user
        // intent) at THIS read, keep the top `MAX_L2_DIGESTS`, then put the kept
        // digests back in chronological order for rendering. The whole file is
        // read anyway (bounded by `MAX_HISTORY_FILE_BYTES`); this bounds what
        // reaches the prompt by retention value rather than by file position.
        // Candidates are fed NEWEST-FIRST: the rerank is a stable sort, so turns
        // whose scores tie (recency has fully decayed for all of them) keep the
        // most recent ones rather than the oldest.
        let now = std::time::SystemTime::now();
        let items: Vec<advance_context_engine::RerankItem<cap_memory::turn_index::TurnEntry>> =
            turns
                .into_iter()
                .rev()
                .map(|t| {
                    let digest = retention_view(&t);
                    advance_context_engine::RerankItem::new(t, digest)
                })
                .collect();
        let mut kept: Vec<cap_memory::turn_index::TurnEntry> =
            advance_context_engine::rerank_by_retention(items, &DatabaseRetentionScorer, now)
                .into_iter()
                .take(MAX_L2_DIGESTS)
                .map(|item| item.payload)
                .collect();
        kept.sort_by_key(|t| t.turn);
        Ok(kept
            .into_iter()
            .map(|t| TurnDigestForEmbed {
                turn_id: t.turn as u64,
                digest: t.digest,
                collapsed_view: t.collapsed_view,
            })
            .collect())
    }
}

/// The most bytes of a task's turn log a read of its recent turns reads.
const MAX_RECENT_LOG_BYTES: u64 = 8 * 1024 * 1024;

#[async_trait]
impl advance_context_engine::RecentTurnsReader for CapMemoryHistoryReader {
    /// The last `count` turns the task's index holds for this agent, each with its lines of the
    /// turn log (read from the log's end) and the file versions it read. A turn comes with its
    /// lines only when the read got every line its entry's `log_offset` names; otherwise it
    /// comes without, and ⑯ loads it as its digest.
    async fn read_recent_turns(
        &self,
        _agent_id: &str,
        task_id: &str,
        count: usize,
    ) -> Result<Vec<advance_context_engine::RecentTurn>, PortError> {
        Ok(self.read_entries(task_id, |mut turns| {
            turns.split_off(turns.len().saturating_sub(count))
        }))
    }

    /// The turns of `task_id` numbered in `turns`, read as [`Self::read_recent_turns`] reads
    /// the last ones.
    async fn read_turns(
        &self,
        _agent_id: &str,
        task_id: &str,
        turns: &[u64],
    ) -> Result<Vec<advance_context_engine::RecentTurn>, PortError> {
        Ok(self.read_entries(task_id, |entries| {
            entries
                .into_iter()
                .filter(|t| turns.contains(&u64::from(t.turn)))
                .collect()
        }))
    }
}

impl CapMemoryHistoryReader {
    /// The entries of `task_id`'s index this agent wrote, oldest first, narrowed by `pick`,
    /// each with its lines of the turn log (read from the log's end) and the file versions it
    /// read. A turn comes with its lines only when the read got every line its entry's
    /// `log_offset` names; otherwise it comes without, and ⑯ loads it as its digest.
    fn read_entries(
        &self,
        task_id: &str,
        pick: impl FnOnce(
            Vec<cap_memory::turn_index::TurnEntry>,
        ) -> Vec<cap_memory::turn_index::TurnEntry>,
    ) -> Vec<advance_context_engine::RecentTurn> {
        let Some(task_id) = self.resolve_task_id(task_id) else {
            return Vec::new();
        };
        let Some(index) = self.load_turn_index(task_id) else {
            return Vec::new();
        };
        let Some(dir) = self.task_dir(task_id) else {
            return Vec::new();
        };
        let turns: Vec<cap_memory::turn_index::TurnEntry> = index
            .turns
            .into_iter()
            .filter(|t| t.task_id == task_id && self.agent_matches(&t.agent_id))
            .collect();
        let recent = pick(turns);
        let wanted: std::collections::BTreeSet<u32> = recent.iter().map(|t| t.turn).collect();
        let mut lines = cap_memory::turn_log::read_turns_from_tail(
            &dir.join(advance_shared_types::turn_log::TURN_LOG_FILENAME),
            &wanted,
            MAX_RECENT_LOG_BYTES,
        );
        recent
            .into_iter()
            .map(|t| {
                let expected = match t.log_offset {
                    cap_memory::turn_index::LogOffset { start_line: 0, .. } => None,
                    cap_memory::turn_index::LogOffset {
                        start_line,
                        end_line,
                    } => end_line
                        .checked_sub(start_line)
                        .and_then(|span| usize::try_from(span).ok())
                        .map(|span| span + 1),
                };
                let (messages, marks) = lines
                    .remove(&t.turn)
                    .filter(|got| Some(got.len()) == expected)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|line| (line.message, line.l0))
                    .unzip();
                advance_context_engine::RecentTurn {
                    turn_id: u64::from(t.turn),
                    timestamp: t.timestamp,
                    digest: t.digest,
                    read_file_versions: advance_context_engine::TurnReadFileVersions {
                        entries: t
                            .read_file_versions
                            .into_iter()
                            .map(|v| {
                                (
                                    std::path::PathBuf::from(v.path),
                                    advance_context_engine::BlobId(v.blob_id),
                                )
                            })
                            .collect(),
                    },
                    messages,
                    marks,
                }
            })
            .collect()
    }
}

/// The current version of a file of the agent's workspace, as git names it — what a recent
/// turn's recorded `read_file_versions` are checked against. A file that is gone, is no
/// regular file, leaves the workspace or is too large has none (the turn counts as stale).
pub struct WorkspaceBlobReader {
    pub root: PathBuf,
}

#[async_trait]
impl advance_context_engine::GitBlobReader for WorkspaceBlobReader {
    async fn current_blob(
        &self,
        path: &Path,
    ) -> Result<Option<advance_context_engine::BlobId>, PortError> {
        Ok(path
            .to_str()
            .and_then(|raw| advance_shared_types::turn_log::workspace_blob_id(&self.root, raw))
            .map(advance_context_engine::BlobId))
    }
}

#[async_trait]
impl L3EpochReader for CapMemoryHistoryReader {
    async fn read_epochs(
        &self,
        _agent_id: &str,
        task_id: &str,
    ) -> Result<Vec<EpochSummary>, PortError> {
        let Some(task_id) = self.resolve_task_id(task_id) else {
            return Ok(Vec::new());
        };
        let Some(index) = self.load_turn_index(task_id) else {
            return Ok(Vec::new());
        };
        // `Epoch` / `TurnIndexMeta` carry no ids — only surface an epoch if the
        // file genuinely belongs to this task (≥1 turn matches the requested
        // task + an alias), tying L3's validity to the same per-turn check L2
        // applies (the validated task-scoped path is the primary defense).
        let belongs = index
            .turns
            .iter()
            .any(|t| t.task_id == task_id && self.agent_matches(&t.agent_id));
        if !belongs {
            return Ok(Vec::new());
        }
        // The epochs, oldest first: the assembler loads them by mode and budget (PRD §11.3.5).
        let mut epochs: Vec<EpochSummary> = index
            .epochs
            .into_iter()
            .map(|e| EpochSummary {
                epoch_id: e.id,
                summary: e.summary,
                first_turn: u64::from(e.turns.0),
                last_turn: u64::from(e.turns.1),
            })
            .collect();
        epochs.sort_by_key(|e| (e.first_turn, e.last_turn));
        // Step 7 keeps a task's newest hundred; of an index written elsewhere with more, only
        // the newest are read.
        let over = epochs
            .len()
            .saturating_sub(cap_memory::epoch::MAX_EPOCHS_KEPT);
        epochs.drain(..over);
        Ok(epochs)
    }
}

fn confidence_label(c: cap_memory::summary::Confidence) -> &'static str {
    match c {
        cap_memory::summary::Confidence::High => "high",
        cap_memory::summary::Confidence::Medium => "medium",
        cap_memory::summary::Confidence::Low => "low",
    }
}

/// Render the full L4 task summary from `summary.yaml` for Wide/Medium assembly modes
/// (`brief`, `current_state`, `key_decisions`, `findings`, `open_questions`, and
/// `errors_and_corrections`, intentionally omitting `workflow` per PRD §11.3.2).
/// Returns `None` when none of the structured fields beyond `brief` are populated so
/// callers fall back cleanly to `brief`.
fn format_full_task_summary(summary: &Summary) -> Option<String> {
    let has_extra = !summary.current_state.trim().is_empty()
        || !summary.key_decisions.is_empty()
        || !summary.findings.is_empty()
        || !summary.open_questions.is_empty()
        || !summary.errors_and_corrections.is_empty();
    if !has_extra {
        return None;
    }
    let mut blocks: Vec<String> = Vec::new();
    let brief = summary.brief.trim();
    if !brief.is_empty() {
        blocks.push(brief.to_string());
    }
    let state = summary.current_state.trim();
    if !state.is_empty() {
        blocks.push(format!("Current state: {state}"));
    }
    if !summary.key_decisions.is_empty() {
        let items: Vec<String> = summary
            .key_decisions
            .iter()
            .filter(|d| !d.content.trim().is_empty())
            .map(|d| format!("- [turn {}] {}", d.turn, d.content.trim()))
            .collect();
        if !items.is_empty() {
            blocks.push(format!("Key decisions:\n{}", items.join("\n")));
        }
    }
    if !summary.findings.is_empty() {
        let items: Vec<String> = summary
            .findings
            .iter()
            .filter(|f| !f.content.trim().is_empty())
            .map(|f| {
                format!(
                    "- [turn {}, {}] {}",
                    f.turn,
                    confidence_label(f.confidence),
                    f.content.trim()
                )
            })
            .collect();
        if !items.is_empty() {
            blocks.push(format!("Findings:\n{}", items.join("\n")));
        }
    }
    if !summary.open_questions.is_empty() {
        let items: Vec<String> = summary
            .open_questions
            .iter()
            .filter(|q| !q.trim().is_empty())
            .map(|q| format!("- {}", q.trim()))
            .collect();
        if !items.is_empty() {
            blocks.push(format!("Open questions:\n{}", items.join("\n")));
        }
    }
    if !summary.errors_and_corrections.is_empty() {
        let items: Vec<String> = summary
            .errors_and_corrections
            .iter()
            .filter(|c| !c.content.trim().is_empty())
            .map(|c| format!("- [turn {}] {}", c.turn, c.content.trim()))
            .collect();
        if !items.is_empty() {
            blocks.push(format!("Errors and corrections:\n{}", items.join("\n")));
        }
    }
    if blocks.is_empty() {
        None
    } else {
        Some(blocks.join("\n\n"))
    }
}

#[async_trait]
impl L4TaskSummaryReader for CapMemoryHistoryReader {
    async fn read_task_summary(
        &self,
        _agent_id: &str,
        task_id: &str,
    ) -> Result<Option<TaskSummaryView>, PortError> {
        let Some(task_id) = self.resolve_task_id(task_id) else {
            return Ok(None);
        };
        let Some(summary) = self.load_summary(task_id) else {
            return Ok(None);
        };
        // `Summary.meta` carries both ids — reject a mismatched/stale file.
        if summary.meta.task_id != task_id || !self.agent_matches(&summary.meta.agent_id) {
            return Ok(None);
        }
        let full_summary = format_full_task_summary(&summary);
        Ok(Some(TaskSummaryView {
            task_id: summary.meta.task_id,
            summary: summary.brief,
            full_summary,
        }))
    }
}

const MAX_REPLY_EXCERPT_BYTES: usize = 1024;
const MAX_REPLY_SCAN_TASKS: usize = 64;

fn truncate_reply_excerpt(text: &str, max_bytes: usize) -> String {
    let trimmed = text.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_string()
}

impl CapMemoryHistoryReader {
    fn task_belongs_to_agent(&self, task_id: &str) -> bool {
        if !is_safe_task_id(task_id) || task_id.starts_with("auto:") {
            return false;
        }
        if self.default_task_partition.as_deref() == Some(task_id) {
            return true;
        }
        if let Some(summary) = self.load_summary(task_id) {
            return summary.meta.task_id == task_id && self.agent_matches(&summary.meta.agent_id);
        }
        if let Some(index) = self.load_turn_index(task_id) {
            return index
                .turns
                .iter()
                .any(|t| t.task_id == task_id && self.agent_matches(&t.agent_id));
        }
        false
    }

    fn load_turn_lines_for_referent(
        &self,
        task_id: &str,
        turn: u32,
    ) -> Vec<advance_shared_types::turn_log::TurnLogLine> {
        let Some(dir) = self.task_dir(task_id) else {
            return Vec::new();
        };
        let log_path = dir.join(advance_shared_types::turn_log::TURN_LOG_FILENAME);
        if let Some(index) = self.load_turn_index(task_id) {
            if let Some(entry) = index
                .turns
                .into_iter()
                .find(|t| t.turn == turn && t.task_id == task_id && self.agent_matches(&t.agent_id))
            {
                if entry.log_offset.start_line > 0 {
                    let lines = cap_memory::turn_log::read_turn_log(
                        &log_path,
                        entry.log_offset,
                        MAX_RECENT_LOG_BYTES,
                    );
                    if !lines.is_empty() {
                        return lines;
                    }
                }
            }
        }
        let wanted = std::collections::BTreeSet::from([turn]);
        cap_memory::turn_log::read_turns_from_tail(&log_path, &wanted, MAX_RECENT_LOG_BYTES)
            .remove(&turn)
            .unwrap_or_default()
    }

    fn referent_from_turn_lines(
        &self,
        task_id: &str,
        turn: u32,
        role_hint: Option<&str>,
    ) -> Option<advance_context_engine::ReplyReferent> {
        if turn == 0 || !self.task_belongs_to_agent(task_id) {
            return None;
        }
        let lines = self.load_turn_lines_for_referent(task_id, turn);
        if lines.is_empty() {
            return None;
        }
        let user_text = lines
            .iter()
            .find(|l| l.message.role == "user" && !l.message.content.trim().is_empty())
            .map(|l| l.message.content.trim().to_string())
            .unwrap_or_default();
        let assistant_parts: Vec<&str> = lines
            .iter()
            .filter(|l| l.message.role == "assistant" && !l.message.content.trim().is_empty())
            .map(|l| l.message.content.trim())
            .collect();
        let assistant_text = assistant_parts.join("\n\n");
        let (role, raw_excerpt) = match role_hint {
            Some("user") if !user_text.is_empty() => ("user", user_text),
            Some("assistant") if !assistant_text.is_empty() => ("assistant", assistant_text),
            Some("user") if !assistant_text.is_empty() => ("assistant", assistant_text),
            Some("assistant") if !user_text.is_empty() => ("user", user_text),
            _ if !assistant_text.is_empty() => ("assistant", assistant_text),
            _ if !user_text.is_empty() => ("user", user_text),
            _ => return None,
        };
        let excerpt = truncate_reply_excerpt(&raw_excerpt, MAX_REPLY_EXCERPT_BYTES);
        if excerpt.is_empty() {
            return None;
        }
        Some(advance_context_engine::ReplyReferent {
            task_id: task_id.to_string(),
            turn,
            role: role.to_string(),
            excerpt,
        })
    }

    fn find_turn_by_message_id(&self, task_id: &str, message_id: &str) -> Option<u32> {
        if !self.task_belongs_to_agent(task_id) {
            return None;
        }
        if let Some(index) = self.load_turn_index(task_id) {
            if let Some(entry) = index.turns.into_iter().find(|t| {
                t.task_id == task_id
                    && self.agent_matches(&t.agent_id)
                    && t.message_id.as_deref() == Some(message_id)
            }) {
                return Some(entry.turn);
            }
        }
        let log_path = self
            .task_dir(task_id)?
            .join(advance_shared_types::turn_log::TURN_LOG_FILENAME);
        let raw = read_capped_under(&self.tasks_root, &log_path, MAX_HISTORY_FILE_BYTES)?;
        for line in raw.lines().rev() {
            let Ok(parsed) =
                serde_json::from_str::<advance_shared_types::turn_log::TurnLogLine>(line)
            else {
                continue;
            };
            if parsed.message_id.as_deref() == Some(message_id) {
                return Some(parsed.turn);
            }
        }
        None
    }
}

#[async_trait]
impl advance_context_engine::ReplyReferentReader for CapMemoryHistoryReader {
    async fn resolve_reply_referent(
        &self,
        _agent_id: &str,
        task_hint: Option<&str>,
        in_reply_to: &str,
    ) -> Option<advance_context_engine::ReplyReferent> {
        let selector = in_reply_to.trim();
        if selector.is_empty() {
            return None;
        }
        let (base_selector, role_hint) = match selector.rsplit_once('#') {
            Some((lhs, role)) if matches!(role, "user" | "assistant") => (lhs.trim(), Some(role)),
            _ => (selector, None),
        };
        if let Some((cand_task, turn_raw)) = base_selector.rsplit_once(':') {
            if let Ok(turn) = turn_raw.parse::<u32>() {
                if turn > 0 && is_safe_task_id(cand_task) {
                    return self.referent_from_turn_lines(cand_task, turn, role_hint);
                }
            }
        }
        let mut candidate_tasks: Vec<String> = Vec::new();
        if let Some(hint) = task_hint.and_then(|h| self.resolve_task_id(h)) {
            if is_safe_task_id(hint) {
                candidate_tasks.push(hint.to_string());
            }
        }
        if let Some(def) = self.default_task_partition.as_deref() {
            if !candidate_tasks.iter().any(|t| t == def) {
                candidate_tasks.push(def.to_string());
            }
        }
        if let Ok(entries) = std::fs::read_dir(&self.tasks_root) {
            for entry in entries.flatten() {
                if candidate_tasks.len() >= MAX_REPLY_SCAN_TASKS {
                    break;
                }
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if is_safe_task_id(&name)
                    && !name.starts_with("auto:")
                    && !candidate_tasks.iter().any(|t| t == &name)
                {
                    candidate_tasks.push(name);
                }
            }
        }
        for task_id in candidate_tasks {
            if let Some(turn) = self.find_turn_by_message_id(&task_id, base_selector) {
                if let Some(referent) = self.referent_from_turn_lines(&task_id, turn, role_hint) {
                    return Some(referent);
                }
            }
        }
        None
    }
}

/// Construct the [`ContextAssemblerImpl`] from all 19 ports (the 8 real-able +
/// the 3 always-stub + the 6 L-reader ports + the Stage-C SAT-E
/// `PromptInjectionHelpers` + the Wave-12 Lane C `DecompositionReader`). The
/// single place the 19-arg constructor is called;
/// every public builder funnels through here. The concrete CONTRACT-114
/// `DefaultPromptInjectionHelpers` is constructed HERE (cli already deps
/// cap-http) — context-engine stays dep-light (it takes only the trait-object
/// port).
#[allow(clippy::too_many_arguments)]
/// Wave-12 Lane C — the production [`DecompositionReader`] adapter. Bridges the
/// context-engine port to MODULE-005's [`DefaultDecompositionStore`] (the SAME store
/// instance the decomposition host-fns record into, shared via `wire_capabilities`).
///
/// **Bare-first owner resolution (the colon/bare keying fix)**: `DefaultDecompositionStore::get`
/// validates the caller as a registered `AgentTreeStore` node and REJECTS colon-shaped
/// ids (owner ids are `[A-Za-z0-9_-]`). The assembler passes `ctx.agent_id` (the colon
/// msg-id `agent:root` in production), so this adapter tries its construction-time
/// alias set `{bare cap write-id, colon routing-id}` BARE-FIRST until one resolves —
/// fixing the residual the 011 delegates section left open (where the colon key never
/// matched the bare-recorded nodes). Filters to NON-orphaned subtasks and stringifies
/// the status at this boundary (`status_tag`) so context-engine never imports
/// `cap_lifecycle::SubtaskStatus`. Fail-soft: no `task_id` / store error / no task →
/// empty `Vec` (assembly never aborts).
pub struct CapDecompositionReader {
    store: Arc<DefaultDecompositionStore>,
    /// `{bare cap write-id, colon routing-id}` — MUST be bare-first (the bare cap-id
    /// is the registered owner; colon ids are rejected by the store).
    query_aliases: Vec<String>,
}

impl CapDecompositionReader {
    pub fn new(store: Arc<DefaultDecompositionStore>, query_aliases: Vec<String>) -> Self {
        Self {
            store,
            query_aliases,
        }
    }
}

#[async_trait]
impl DecompositionReader for CapDecompositionReader {
    async fn read_active_subtasks(
        &self,
        _agent_id: &str,
        task_id: Option<&str>,
    ) -> Vec<SubtaskView> {
        let Some(task_id) = task_id else {
            return Vec::new(); // no active task ⇒ no decomposition section
        };
        // Bare-first owner resolution (see struct doc): the store's `get` rejects
        // colon ids as owners, so try each alias until one resolves to a real owner.
        for alias in &self.query_aliases {
            match self.store.get(alias, task_id) {
                Ok(Some(state)) => {
                    return state
                        .subtasks
                        .into_iter()
                        .filter(|s| !s.orphaned)
                        .map(|s| {
                            let assignee = {
                                let trimmed = s.assignee.trim();
                                (!trimmed.is_empty() && trimmed != "_self")
                                    .then(|| trimmed.to_string())
                            };
                            SubtaskView {
                                subtask_id: s.subtask_id,
                                title: s.title,
                                status: status_tag(s.status).to_string(),
                                assignee,
                            }
                        })
                        .collect();
                }
                // Valid owner, but no such task — the task is owner-scoped, so no
                // other alias can hold it. Stop with empty.
                Ok(None) => return Vec::new(),
                // Non-owner alias (PermissionDenied) or io error — try the next
                // alias; fail-soft to empty if none resolve.
                Err(_) => continue,
            }
        }
        Vec::new()
    }
}

/// Wave-12 Lane C — the no-op [`DecompositionReader`] fallback (mirrors
/// [`EmptyAgentTree`]). Used on every path with no decomposition store (no
/// fs/messaging capability, or the back-compat builders) ⇒ no Tier-2 ⑭ section.
pub struct EmptyDecomposition;

#[async_trait]
impl DecompositionReader for EmptyDecomposition {
    async fn read_active_subtasks(
        &self,
        _agent_id: &str,
        _task_id: Option<&str>,
    ) -> Vec<SubtaskView> {
        Vec::new()
    }
}

fn build_with_all_ports(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    embedding: Arc<dyn EmbeddingPort>,
    knowledge_map: Arc<dyn KnowledgeMapReader>,
    unified_search: Arc<dyn UnifiedSearchPort>,
    task_index: Arc<dyn TaskIndexPort>,
    l1_vector: Arc<dyn VectorIndexReader>,
    l2_digest: Arc<dyn L2DigestReader>,
    l3_epoch: Arc<dyn L3EpochReader>,
    l4_summary: Arc<dyn L4TaskSummaryReader>,
    l5_synthesis: Arc<dyn L5SynthesisReader>,
    l6_consolidation: Arc<dyn L6ConsolidationReader>,
    // skills-J26 reader satellite: the 11th port. Was a hardcoded
    // `Arc::new(StubSkillSummary)`; now caller-supplied so production can inject
    // the real `DiskSkillSummaryReader` (every back-compat path passes the stub).
    skill_summary: Arc<dyn SkillSummaryReader>,
    // Identity satellite: the 3rd ContextAssembler port. Production injects
    // `DiskAgentIdentityReader` over `<ws>/.agent/AGENTS.md`; every back-compat
    // path passes `StubAgentIdentity` (⇒ empty Tier 1a ⇒ byte-identical).
    agent_identity: Arc<dyn AgentIdentityReader>,
    // Wave-12 Lane A: the agent-id alias set ({bare cap-id, colon msg-id}) `assemble()`
    // uses to match ⑬ delegates `node.parent` AND drain the Tier-3 WarningQueue
    // (SYS-AC-011 + SYS-AC-122). `&[]` on the hermetic / back-compat paths
    // (single-`ctx.agent_id` behaviour); the per-agent builders pass the
    // production `[cap_agent_id (bare), msg_agent_id (colon)]`.
    query_aliases: &[String],
    // Wave-12 Lane C: the 19th ContextAssembler port. Caller-supplied so production
    // injects the real `CapDecompositionReader` and every back-compat path passes
    // `EmptyDecomposition` (⇒ no Tier-2 ⑭ section ⇒ byte-identical).
    decomposition: Arc<dyn DecompositionReader>,
) -> Arc<dyn ContextAssembler> {
    Arc::new(build_impl_with_all_ports(
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        embedding,
        knowledge_map,
        unified_search,
        task_index,
        l1_vector,
        l2_digest,
        l3_epoch,
        l4_summary,
        l5_synthesis,
        l6_consolidation,
        skill_summary,
        agent_identity,
        query_aliases,
        decomposition,
    ))
}

/// The concrete (un-`Arc`ed) form of [`build_with_all_ports`] so the production
/// builder can chain the opt-in `with_runtime_info` / `with_report_sink`
/// builders before erasing to the trait object.
#[allow(clippy::too_many_arguments)]
fn build_impl_with_all_ports(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    embedding: Arc<dyn EmbeddingPort>,
    knowledge_map: Arc<dyn KnowledgeMapReader>,
    unified_search: Arc<dyn UnifiedSearchPort>,
    task_index: Arc<dyn TaskIndexPort>,
    l1_vector: Arc<dyn VectorIndexReader>,
    l2_digest: Arc<dyn L2DigestReader>,
    l3_epoch: Arc<dyn L3EpochReader>,
    l4_summary: Arc<dyn L4TaskSummaryReader>,
    l5_synthesis: Arc<dyn L5SynthesisReader>,
    l6_consolidation: Arc<dyn L6ConsolidationReader>,
    skill_summary: Arc<dyn SkillSummaryReader>,
    agent_identity: Arc<dyn AgentIdentityReader>,
    query_aliases: &[String],
    decomposition: Arc<dyn DecompositionReader>,
) -> ContextAssemblerImpl {
    ContextAssemblerImpl::new(
        callable_inventory,
        host_fn_inventory,
        agent_identity,
        knowledge_map,
        agent_tree,
        embedding,
        task_index,
        Arc::new(StubLightLlm),
        unified_search,
        event_bus,
        skill_summary,
        l1_vector,
        l2_digest,
        l3_epoch,
        l4_summary,
        l5_synthesis,
        l6_consolidation,
        // Stage-C SAT-E: 18th port — the concrete CONTRACT-114 helper. cap-http
        // is a cli dep (the only crate where it's allowed); context-engine takes
        // the trait object only (dep-light, AC-01).
        Arc::new(cap_http::DefaultPromptInjectionHelpers::default()),
        // Wave-12 Lane C: 19th port — the decomposition reader (real
        // `CapDecompositionReader` in production, `EmptyDecomposition` on every
        // back-compat path).
        decomposition,
    )
    .with_agent_id_aliases(query_aliases.to_vec())
}

// ─────────────────────────────────────────────────────────────────────────
// The single composition entry.
// ─────────────────────────────────────────────────────────────────────────

/// Assemble the real [`ContextAssemblerImpl`] from the 4 caller-supplied
/// "real-able" ports + the 7 hermetic stubs. The caller decides how real the
/// tool/tree ports are: tests pass [`EmptyCallableInventory`] / [`EmptyAgentTree`] /
/// an empty [`FixedHostFnInventory`], or populated ones to witness SYS-AC-010. The
/// daemon does not build its assembler here: it uses
/// [`build_context_assembler_for_agent_with_pack_skills`] with the root agent's
/// inventory, host functions, agent tree and data ports.
pub fn build_context_assembler(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
) -> Arc<dyn ContextAssembler> {
    // Back-compat: all 7 data ports hermetic-stub (the pre-B1 behaviour).
    build_context_assembler_with_providers(
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        Arc::new(StubEmbedding),
        Arc::new(StubKnowledgeMap),
        Arc::new(StubUnifiedSearch),
        Arc::new(StubTaskIndex),
    )
}

/// B1 backbone (2026-06-09): assemble the real [`ContextAssemblerImpl`] with the
/// 4 caller-supplied "real-able" ports PLUS the 4 data ports this slice can make
/// real (`embedding` / `knowledge_map` / `unified_search` / `task_index`). The
/// remaining data ports (`agent_identity` / `light_llm` / `skill_summary`)
/// stay hermetic stubs on this path. `build_context_assembler` delegates here
/// with all-stub data ports; `build_context_assembler_for_agent` supplies the
/// real ones it can.
#[allow(clippy::too_many_arguments)]
pub fn build_context_assembler_with_providers(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    embedding: Arc<dyn EmbeddingPort>,
    knowledge_map: Arc<dyn KnowledgeMapReader>,
    unified_search: Arc<dyn UnifiedSearchPort>,
    task_index: Arc<dyn TaskIndexPort>,
) -> Arc<dyn ContextAssembler> {
    // The 6 L-reader ports are all-stub here (back-compat: the all-stub path +
    // the harness's `build_context_assembler` route through this). The real
    // L2/L3/L4 history readers are wired by
    // `build_context_assembler_for_agent_with_history`.
    build_with_all_ports(
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        embedding,
        knowledge_map,
        unified_search,
        task_index,
        Arc::new(StubVectorIndex),
        Arc::new(StubL2Digest),
        Arc::new(StubL3Epoch),
        Arc::new(StubL4TaskSummary),
        Arc::new(StubL5Synthesis),
        Arc::new(StubL6Consolidation),
        // Back-compat: no skills root on this path → no `# Available Skills`.
        Arc::new(StubSkillSummary),
        Arc::new(StubAgentIdentity),
        &[], // Wave-12 Lane A: no alias bridge on the bare/back-compat path (single-id)
        // Wave-12 Lane C: no decomposition on this back-compat path → no Tier-2 ⑭
        // section (byte-identical to pre-Wave-12).
        Arc::new(EmptyDecomposition),
    )
}

// ─────────────────────────────────────────────────────────────────────────
// B1 backbone — real cap-memory-backed data ports + the agent-level entry.
// ─────────────────────────────────────────────────────────────────────────

/// The most bytes of an agent's `_knowledge_map.yaml` that ⑨ and L5 read. L6 writes at most
/// 10 topics and 5 task syntheses (PRD §11.3.3), a few KiB; a larger file is not read.
const KNOWLEDGE_MAP_MAX_BYTES: u64 = 64 * 1024;

/// What the `component.error` of a map file ⑨ cannot use names.
const KNOWLEDGE_MAP_COMPONENT_ID: &str = "memory.knowledge_map";
const KNOWLEDGE_MAP_COMPONENT_TYPE: &str = "knowledge-map";

/// Whether `path`, as a knowledge map names it, is a synthesis file of the map's folder:
/// `syntheses/<name>.md`, the name of ASCII letters, digits, `-` and `_` (what L6 writes).
fn is_synthesis_path(path: &str) -> bool {
    path.strip_prefix("syntheses/")
        .and_then(|name| name.strip_suffix(".md"))
        .is_some_and(|stem| {
            !stem.is_empty()
                && stem.len() <= 128
                && stem
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// One version of a map file. L6 renames a new file in and rollback-memory writes one, so a
/// new version has another inode, length or modification time (the inode tells a rewrite
/// of the same length within one tick of a coarse clock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MapFileVersion {
    len: u64,
    modified: Option<std::time::SystemTime>,
    ino: u64,
    dev: u64,
}

impl MapFileVersion {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (ino, dev) = {
            use std::os::unix::fs::MetadataExt;
            (meta.ino(), meta.dev())
        };
        #[cfg(not(unix))]
        let (ino, dev) = (0, 0);
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            ino,
            dev,
        }
    }
}

/// What an agent's map file holds at an assembly.
#[derive(Clone, Debug)]
enum MapFile {
    /// No file: L6 has not compiled the agent's notes yet.
    Absent,
    /// A map of earlier builds (no `generated_at`); L6 writes the new shape at its next run.
    OtherShape,
    /// A map in the PRD's layout.
    Map(Arc<cap_memory::KnowledgeMapDoc>),
    /// A file ⑨ does not use; the reason names why, never the path or the file's text.
    Unusable(&'static str),
}

/// Open `path` for reading without following a link at its last component and without
/// waiting on a FIFO.
fn open_map_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(std::io::Error::other("a link"));
        }
    }
    options.open(path)
}

/// Why a file could not be opened, for a file that exists.
fn open_error_reason(error: &std::io::Error, path: &Path) -> &'static str {
    let is_link = std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
    if is_link {
        "a link"
    } else {
        let _ = error;
        "unreadable"
    }
}

/// Read the opened map file (`meta` is the opened file's).
fn read_map_file(file: std::fs::File, meta: &std::fs::Metadata) -> MapFile {
    use std::io::Read;
    if !meta.is_file() {
        return MapFile::Unusable("not a file");
    }
    if meta.len() > KNOWLEDGE_MAP_MAX_BYTES {
        return MapFile::Unusable("too large");
    }
    let mut bytes = Vec::new();
    if file
        .take(KNOWLEDGE_MAP_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return MapFile::Unusable("unreadable");
    }
    if bytes.len() as u64 > KNOWLEDGE_MAP_MAX_BYTES {
        return MapFile::Unusable("too large");
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return MapFile::Unusable("not a knowledge map");
    };
    match cap_memory::l6::parse_map(&text) {
        cap_memory::l6::MapRead::Map(doc) => MapFile::Map(Arc::new(doc)),
        cap_memory::l6::MapRead::OtherShape => MapFile::OtherShape,
        cap_memory::l6::MapRead::Malformed => MapFile::Unusable("not a knowledge map"),
    }
}

/// The map file of the memory folder `dir` as it is now, with the version read (`None`
/// when there is no file to read). `cached` answers for a version read before.
fn current_map_file(
    dir: &Path,
    cached: impl FnOnce(MapFileVersion) -> Option<MapFile>,
) -> (Option<MapFileVersion>, MapFile) {
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return (Some(MapFileVersion::of(&meta)), MapFile::Unusable("a link"))
        }
        Ok(meta) if !meta.is_dir() => {
            return (
                Some(MapFileVersion::of(&meta)),
                MapFile::Unusable("not a folder"),
            )
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (None, MapFile::Absent),
        Err(_) => return (None, MapFile::Unusable("unreadable")),
    }
    let path = dir.join(cap_memory::l6::KNOWLEDGE_MAP_FILENAME);
    let file = match open_map_file(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (None, MapFile::Absent),
        Err(e) => {
            let version = std::fs::symlink_metadata(&path)
                .ok()
                .map(|meta| MapFileVersion::of(&meta));
            return (version, MapFile::Unusable(open_error_reason(&e, &path)));
        }
    };
    let Ok(meta) = file.metadata() else {
        return (None, MapFile::Unusable("unreadable"));
    };
    // The version of the file opened, not of an earlier look at the path: L6 may rename a
    // new map in at any moment.
    let version = MapFileVersion::of(&meta);
    if let Some(known) = cached(version) {
        return (Some(version), known);
    }
    (Some(version), read_map_file(file, &meta))
}

/// What ⑨'s reader remembers between assemblies.
#[derive(Default)]
struct MapCache {
    /// The version of the map file read last, and what it held.
    last: Option<(MapFileVersion, MapFile)>,
    /// The unusable version reported last (`Some(None)`: one whose version is unknown).
    reported: Option<Option<MapFileVersion>>,
}

/// The newest active user preferences ⑧ reads at an assembly: room for the most it lists
/// ([`advance_context_engine::USER_PREFERENCES_MAX_LINES`]) after preferences in the same
/// words and blank ones are left out, without cloning every entry of the agent at each
/// assembly.
const USER_PREFERENCES_READ: usize = 4 * advance_context_engine::USER_PREFERENCES_MAX_LINES;

/// ⑨'s and ⑧'s reader (PRD §11.3.2), read at each assembly, under any of `aliases` (the
/// bare write id and the colon routing id: a child's assembler asks with its own) and no
/// other id. The store is read under the write id only, never a union across aliases.
///
/// ⑨ is the agent's `_knowledge_map.yaml`, beside its `knowledge.jsonl` (the folder
/// [`MemoryStore::agent_dir`] names), read again only when the file's version changed. While
/// the map shows nothing (no file yet, a map of earlier builds, one that names no topic and
/// no task synthesis to show, or a file ⑨ cannot use), ⑨ lists the agent's newest learnt
/// facts instead. A file ⑨ cannot use (a link, not a regular file, over
/// [`KNOWLEDGE_MAP_MAX_BYTES`], not a map) is reported once per version, as a
/// `component.error` that names the agent and the reason, never the file's text.
///
/// ⑧ is the agent's active `user-preference` entries.
struct AgentKnowledgeReader {
    store: Arc<MemoryStore>,
    write_agent_id: String,
    aliases: Vec<String>,
    /// The agent's memory folder; `None` for a store kept in memory (no map).
    map_dir: Option<PathBuf>,
    /// The memory folder as the agent's `fs_read` opens it (relative to its workspace): the
    /// prefix of the synthesis paths ⑨ shows (`.agent/memory`). `None` only when the folder is
    /// outside the agent's workspace: then no path is shown, and the agent recalls a topic by
    /// its slug.
    dir_for_agent: Option<String>,
    event_bus: Option<Arc<dyn EventBusEmit>>,
    cache: std::sync::Mutex<MapCache>,
}

impl AgentKnowledgeReader {
    fn new(
        store: &Arc<MemoryStore>,
        write_agent_id: &str,
        aliases: &[String],
        workspace_root: Option<&Path>,
        event_bus: Option<Arc<dyn EventBusEmit>>,
    ) -> Self {
        let map_dir = store.agent_dir(write_agent_id);
        let dir_for_agent = map_dir
            .as_deref()
            .zip(workspace_root)
            .and_then(|(dir, root)| dir.strip_prefix(root).ok())
            .and_then(|rel| {
                rel.components()
                    .map(|part| match part {
                        std::path::Component::Normal(name) => name.to_str(),
                        _ => None,
                    })
                    .collect::<Option<Vec<&str>>>()
            })
            .filter(|parts| !parts.is_empty())
            .map(|parts| parts.join("/"));
        Self {
            store: Arc::clone(store),
            write_agent_id: write_agent_id.to_string(),
            aliases: aliases.to_vec(),
            map_dir,
            dir_for_agent,
            event_bus,
            cache: std::sync::Mutex::new(MapCache::default()),
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, MapCache> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The agent's map file as it is now.
    fn map_file(&self) -> MapFile {
        let Some(dir) = self.map_dir.as_deref() else {
            return MapFile::Absent;
        };
        let (version, file) = current_map_file(dir, |version| {
            self.cache()
                .last
                .as_ref()
                .filter(|(known, _)| *known == version)
                .map(|(_, file)| file.clone())
        });
        let report = {
            let mut cache = self.cache();
            if let Some(version) = version {
                cache.last = Some((version, file.clone()));
            }
            match &file {
                MapFile::Unusable(reason) if cache.reported != Some(version) => {
                    cache.reported = Some(version);
                    Some(*reason)
                }
                MapFile::Unusable(_) => None,
                _ => {
                    cache.reported = None;
                    None
                }
            }
        };
        if let (Some(reason), Some(bus)) = (report, self.event_bus.as_ref()) {
            advance_scheduler::emit_component_error_typed(
                Some(bus),
                KNOWLEDGE_MAP_COMPONENT_ID,
                KNOWLEDGE_MAP_COMPONENT_TYPE,
                "invalid-file",
                &format!(
                    "the knowledge map of {} was not used: {reason}",
                    self.write_agent_id
                ),
            );
        }
        file
    }

    /// The path the agent opens for a synthesis file the map names, `None` when the map names
    /// none, names a path of another shape, or the folder is outside the agent's workspace.
    fn path_for_agent(&self, path: Option<&str>) -> Option<String> {
        let path = path.filter(|path| is_synthesis_path(path))?;
        let dir = self.dir_for_agent.as_deref()?;
        Some(format!("{dir}/{path}"))
    }

    fn knowledge_map_of(
        &self,
        doc: &cap_memory::KnowledgeMapDoc,
        allow_handed_over: bool,
    ) -> KnowledgeMap {
        KnowledgeMap {
            topics: doc
                .topics
                .iter()
                .filter(|topic| allow_handed_over || !topic.has_handed_over)
                .map(|topic| KnowledgeTopic {
                    slug: topic.slug.clone(),
                    summary: topic.summary.clone(),
                    path: self.path_for_agent(topic.path.as_deref()),
                    entries: topic.entries,
                    freshness: topic.freshness.as_deref().and_then(Freshness::parse),
                    issues: topic.issues.as_deref().and_then(TopicIssue::parse),
                })
                .collect(),
            task_syntheses: doc
                .task_syntheses
                .iter()
                .filter(|synthesis| allow_handed_over || !synthesis.has_handed_over)
                .map(|synthesis| TaskSynthesis {
                    task_id: synthesis.task_id.clone(),
                    summary: synthesis.summary.clone(),
                    path: self.path_for_agent(synthesis.path.as_deref()),
                    freshness: synthesis.freshness.as_deref().and_then(Freshness::parse),
                    derived_topics: synthesis.derived_topics.clone(),
                })
                .collect(),
            recent_facts: Vec::new(),
        }
    }

    /// The agent's newest learnt facts, the newest first: active `fact` entries, not a file
    /// description nor a row the post-processor wrote when no LLM answered.
    fn recent_facts(&self, allow_handed_over: bool) -> Vec<KnowledgeFact> {
        self.store
            .newest_active_entries(
                &self.write_agent_id,
                advance_context_engine::MAX_RECENT_FACTS,
                |entry| {
                    entry.entry_type == MemoryType::Fact
                        && cap_memory::usable_on_route(entry, allow_handed_over)
                        && !cap_memory::store::is_not_learned_knowledge(entry)
                        && !entry.content.trim().is_empty()
                },
            )
            .into_iter()
            .map(|entry| KnowledgeFact {
                contested: entry.status == cap_memory::MemoryStatus::Contested,
                orphaned: entry.status == cap_memory::MemoryStatus::Orphaned,
                content: entry.content,
            })
            .collect()
    }
}

#[async_trait]
impl KnowledgeMapReader for AgentKnowledgeReader {
    async fn read_knowledge_map(&self, agent_id: &str) -> Option<KnowledgeMap> {
        if !self.aliases.iter().any(|alias| alias == agent_id) {
            return None;
        }
        let allow_handed_over = self.store.allows_handed_over(&self.write_agent_id);
        let mut km = match self.map_file() {
            MapFile::Map(doc) => self.knowledge_map_of(&doc, allow_handed_over),
            MapFile::Absent | MapFile::OtherShape | MapFile::Unusable(_) => KnowledgeMap::default(),
        };
        if !km.has_visible_entries() {
            km.recent_facts = self.recent_facts(allow_handed_over);
        }
        if km.topics.is_empty() && km.task_syntheses.is_empty() && km.recent_facts.is_empty() {
            return None;
        }
        Some(km)
    }

    async fn user_preferences(&self, agent_id: &str) -> Vec<UserPreference> {
        if !self.aliases.iter().any(|alias| alias == agent_id) {
            return Vec::new();
        }
        let allow_handed_over = self.store.allows_handed_over(&self.write_agent_id);
        self.store
            .newest_active_entries(&self.write_agent_id, USER_PREFERENCES_READ, |entry| {
                entry.entry_type == MemoryType::UserPreference
                    && cap_memory::usable_on_route(entry, allow_handed_over)
            })
            .into_iter()
            .map(|entry| UserPreference {
                contested: entry.status == cap_memory::MemoryStatus::Contested,
                content: entry.content,
                created_at: entry.created_at,
            })
            .collect()
    }
}

/// Build ⑨'s and ⑧'s reader over the agent's OWN write bucket and memory folder, answering
/// under the explicit `query_aliases` set ({bare cap write-id, colon assembler routing-id})
/// so the assembler finds the agent's knowledge whichever id it asks with (folds the prod
/// colon/bare key-split). `workspace_root` is the agent's workspace (the synthesis paths ⑨
/// shows are relative to it); `event_bus` hears of a map file ⑨ cannot use.
fn real_knowledge_map_reader(
    store: &Arc<MemoryStore>,
    write_agent_id: &str,
    query_aliases: &[String],
    workspace_root: Option<&Path>,
    event_bus: Option<Arc<dyn EventBusEmit>>,
) -> Arc<dyn KnowledgeMapReader> {
    Arc::new(AgentKnowledgeReader::new(
        store,
        write_agent_id,
        query_aliases,
        workspace_root,
        event_bus,
    ))
}

/// Real `UnifiedSearchPort` over the agent corpus, alias-keyed. **Fed an EMPTY
/// corpus this slice** (no persistent embedding index exists — `MemoryEntry`
/// carries no embedding), so it returns empty results = byte-identical-behavior
/// to [`StubUnifiedSearch`]; ready for a future slice that populates embeddings.
fn real_unified_search(aliases: &[String]) -> Arc<dyn UnifiedSearchPort> {
    let mut corpora: HashMap<String, AgentSearchCorpus> = HashMap::new();
    for alias in aliases {
        corpora.insert(alias.clone(), AgentSearchCorpus::default());
    }
    Arc::new(RankingUnifiedSearch::new(corpora))
}

/// The agent-level composition entry both production (`start.rs`) and the
/// system-acceptance harness call. When `memory` is `Some` (the agent declared
/// the memory capability — the gate is the store's presence, owned by the single
/// composition root that opened it), the knowledge/search/task ports are made
/// REAL over **the SHARED registered `MemoryStore`** (the SAME `Arc` the WIT
/// handlers use — NOT a second `open()`; folds ADVERSARIAL-r7 W1/W2 + Claude-W:
/// no second hydration of the active set, no dual-handle corruption hazard, no
/// new `.agent/memory` open surface). `None` → the all-stub path, byte-identical
/// to pre-B1 (so `.agent/memory` content can never reach a no-memory-cap agent's
/// prompt). The `embedding` slot stays [`StubEmbedding`] regardless (hermeticity
/// — see [`GatewayEmbedding`]). `write_agent_id` = the bare cap id cap-memory
/// writes under (the ONLY bucket read); `query_aliases` = the id(s) the assembler
/// may query with ({bare write-id, colon routing-id} in prod; a single id in the
/// harness) — the projection is keyed under all of them so the colon-id query hits.
pub fn build_context_assembler_for_agent(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    memory: Option<Arc<MemoryStore>>,
    write_agent_id: &str,
    query_aliases: &[String],
) -> Arc<dyn ContextAssembler> {
    // Delegates to the history-aware builder with NO memory_root → the L2/L3/L4
    // file readers stay inert. The system-acceptance harness (which calls this
    // FROZEN signature) + any non-history caller keep their exact prior
    // behaviour; the real history readers are wired only by
    // `build_context_assembler_for_agent_with_history` (start.rs).
    build_context_assembler_for_agent_with_history(
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        memory,
        write_agent_id,
        query_aliases,
        None,
    )
}

/// Stage-C SAT-A — the history-aware agent-level entry. Identical to
/// [`build_context_assembler_for_agent`] PLUS the `memory_root` that activates the
/// real cap-memory-backed L2/L3/L4 history readers (`turn-index.yaml` /
/// `summary.yaml` under `{memory_root}/tasks/{task_id}/`).
///
/// **FROZEN 8-arg signature** (the system-acceptance harness + `cli/tests/` call
/// this form). skills-J26 satellite: this now delegates to
/// [`build_context_assembler_for_agent_with_skills`] with `skills_agent_root: None`
/// → [`StubSkillSummary`] → byte-identical to its pre-satellite behaviour.
#[allow(clippy::too_many_arguments)]
pub fn build_context_assembler_for_agent_with_history(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    memory: Option<Arc<MemoryStore>>,
    write_agent_id: &str,
    query_aliases: &[String],
    memory_root: Option<&Path>,
) -> Arc<dyn ContextAssembler> {
    build_context_assembler_for_agent_with_skills(
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        memory,
        write_agent_id,
        query_aliases,
        memory_root,
        None, // no skills root → StubSkillSummary (byte-identical to pre-satellite)
    )
}

/// skills-J26 reader satellite (2026-06-20) — the production agent-level entry that
/// `start.rs` calls. Identical to [`build_context_assembler_for_agent_with_history`]
/// PLUS `skills_agent_root`, which activates the real on-disk
/// [`DiskSkillSummaryReader`] for the Tier-2 ⑩ `# Available Skills` section.
///
/// **`skills_agent_root` gating (independent of memory):** skills ⊥ memory. `Some`
/// (production: `WiringHandles.skills_root` = `<workspace>/.agent`, set iff the
/// agent declared the `skills` capability) → the real reader over the agent's
/// activated skills; `None` → [`StubSkillSummary`] (no section). The reader is
/// active in BOTH the `memory: Some` and `memory: None` arms, so a skills-but-no-
/// memory agent still surfaces its skills. `memory_root` keeps its own
/// memory-capability gate (the L2/L3/L4 history readers), unchanged. The
/// `embedding` slot stays [`StubEmbedding`] regardless (hermeticity).
/// Wave-12 Lane C — the production agent-level entry that `start.rs` calls. It is
/// [`build_context_assembler_for_agent_with_skills`] PLUS the Tier-2 ⑭
/// `DecompositionReader` (real `CapDecompositionReader` in production).
/// `_with_skills` is now a THIN WRAPPER that delegates here with
/// `EmptyDecomposition`, so the real memory/skills/history wiring lives in ONE body
/// (no divergent copies) and every frozen `_with_skills` caller (system-acceptance
/// harness, `spawn_wiring_011`) compiles + behaves byte-identically.
#[allow(clippy::too_many_arguments)]
pub fn build_context_assembler_for_agent_with_decomposition(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    memory: Option<Arc<MemoryStore>>,
    write_agent_id: &str,
    query_aliases: &[String],
    memory_root: Option<&Path>,
    skills_agent_root: Option<&Path>,
    decomposition: Arc<dyn DecompositionReader>,
) -> Arc<dyn ContextAssembler> {
    build_context_assembler_for_agent_with_pack_skills(
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        memory,
        write_agent_id,
        query_aliases,
        memory_root,
        skills_agent_root,
        decomposition,
        None,
        None, // identity_agent_root — frozen `_with_decomposition` stays stub
    )
}

/// [`build_context_assembler_for_agent_with_decomposition`] plus `pack_skills`
/// and the production AGENTS.md identity reader. Thin wrapper over
/// [`build_context_assembler_for_agent_production`] with no live embedding, no
/// SQLite index, no runtime info and no report sink (byte-identical to its
/// pre-production-builder behaviour).
#[allow(clippy::too_many_arguments)]
pub fn build_context_assembler_for_agent_with_pack_skills(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    memory: Option<Arc<MemoryStore>>,
    write_agent_id: &str,
    query_aliases: &[String],
    memory_root: Option<&Path>,
    skills_agent_root: Option<&Path>,
    decomposition: Arc<dyn DecompositionReader>,
    pack_skills: Option<Arc<dyn SkillSummaryReader>>,
    identity_agent_root: Option<&Path>,
) -> Arc<dyn ContextAssembler> {
    // These builders read the task directories under `<memory_root>/tasks` (their
    // documented layout); the daemon passes the live tasks root through the parts.
    let tasks_root = memory_root.map(|root| root.join("tasks"));
    build_context_assembler_for_agent_production(ProductionAssemblerParts {
        workspace_root: None,
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        memory,
        write_agent_id,
        query_aliases,
        memory_root,
        tasks_root: tasks_root.as_deref(),
        skills_agent_root,
        decomposition,
        pack_skills,
        identity_agent_root,
        embedding: None,
        sqlite_index: None,
        runtime_info: None,
        report_sink: None,
        light_llm: None,
        native_tools: None,
        chat_model: None,
        context_loading: None,
        live_capabilities: None,
        contractors_status: None,
        live_timezone: None,
        live_grants: None,
        turn_time: None,
    })
}

/// Everything the production agent-level assembler build needs. A struct (not
/// another positional argument list) so the daemon can grow the wiring without
/// a 17-arg function.
pub struct ProductionAssemblerParts<'a> {
    pub event_bus: Arc<dyn EventBusEmit>,
    pub callable_inventory: Arc<dyn CallableInventoryReader>,
    pub host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    pub agent_tree: Arc<dyn AgentTreeSnapshot>,
    /// The SHARED registered `MemoryStore` (`Some` iff the agent declared `memory`).
    pub memory: Option<Arc<MemoryStore>>,
    /// The bare cap id cap-memory writes under.
    pub write_agent_id: &'a str,
    /// `{bare write-id, colon routing-id}` — the ids the assembler may query with.
    pub query_aliases: &'a [String],
    /// `<workspace>/.agent/memory` (the L5 synthesis reader).
    pub memory_root: Option<&'a Path>,
    /// The directory holding the task directories (`<workspace>/.agent/tasks/active`,
    /// PRD §11.2) the live post-processor writes; activates the L2/L3/L4 history
    /// readers and the ⑯ recent turns.
    pub tasks_root: Option<&'a Path>,
    /// The agent's workspace: a recent turn that read a file since changed there is loaded
    /// as its digest.
    pub workspace_root: Option<&'a Path>,
    /// `<workspace>/.agent` when `skills` is declared.
    pub skills_agent_root: Option<&'a Path>,
    pub decomposition: Arc<dyn DecompositionReader>,
    pub pack_skills: Option<Arc<dyn SkillSummaryReader>>,
    /// `<workspace>/.agent` (AGENTS.md).
    pub identity_agent_root: Option<&'a Path>,
    /// The agent's LIVE embedding wiring ([`AgentEmbedding::over_gateway`], set
    /// whenever the daemon has an LLM gateway). Its embedder resolves the agent's
    /// embedding route on every call — embedding follows the agent's chat
    /// provider — so it is installed even when the agent has no route yet; recall
    /// + task routing are bound to the model of each query vector, and the
    /// `# Runtime State` recall flag is re-read per assembly. `None` →
    /// [`StubEmbedding`] (no recall, no routing call, no `/v1/embeddings`
    /// round-trip).
    pub embedding: Option<AgentEmbedding>,
    /// The cap-memory SQLite index the live post-processor writes (turn + task
    /// embeddings). With `memory` + `embedding` it backs recall + task routing
    /// through [`SqliteIndexRecall`]; `None` → the empty-corpus ports.
    pub sqlite_index: Option<Arc<dyn cap_memory::SqliteIndex + Send + Sync>>,
    /// Runtime facts for the Tier 1a/1b runtime sections; `None` → omitted.
    pub runtime_info: Option<RuntimeInfoView>,
    /// The per-turn assembly report sink (Client API context inspector).
    pub report_sink: Option<Arc<dyn AssemblyReportSink>>,
    /// Residual task-routing tie-break. `None` → first-candidate stub.
    pub light_llm: Option<Arc<dyn LightLlmFallbackPort>>,
    /// Compact `# Available Tools` when the agent's placement is native
    /// (ADR 2026-10-24 D6). `None` → full form (`NeverNativeTools`).
    pub native_tools: Option<Arc<dyn NativeToolsPort>>,
    /// D5: the model the agent chats on, read at every assembly, whose window
    /// is the budget ([`gateway_chat_model_source`]). `None` → the assembly
    /// context's model and the family table.
    pub chat_model: Option<advance_context_engine::ChatModelSource>,
    /// Progressive context-loading thresholds and remaining-budget partition ratios
    /// (`runtime-config.yaml` `context_loading`). `None` → `ContextLoadingConfig::default()`.
    pub context_loading: Option<advance_context_engine::ContextLoadingConfig>,
    /// Optional per-turn capability list refresh (e.g. live Layer-3 `contractors` toggle).
    pub live_capabilities: Option<LiveCapabilitiesSource>,
    /// Optional per-turn sandboxed contractors readiness summary for `# Runtime State`.
    pub contractors_status: Option<LiveContractorsStatusSource>,
    /// Optional per-turn Home Vault primary timezone refresh (`<home>/.advance/timezone.json`
    /// hot-reload without restarting the daemon).
    pub live_timezone: Option<LiveTimezoneSource>,
    /// Optional per-turn active grants refresh from `cap_grant::GrantStore` for Tier 1b
    /// `# Runtime State` (`- active grants: ...`).
    pub live_grants: Option<LiveGrantsSource>,
    /// Optional per-turn Tier 3 `# Current Time` reader (active device vs Home Vault timezone).
    pub turn_time: Option<Arc<dyn advance_context_engine::TurnTimeContextReader>>,
}

/// The production agent-level builder the daemon calls (every frozen
/// `build_context_assembler_for_agent*` entry funnels here).
pub fn build_context_assembler_for_agent_production(
    parts: ProductionAssemblerParts<'_>,
) -> Arc<dyn ContextAssembler> {
    let ProductionAssemblerParts {
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        memory,
        write_agent_id,
        query_aliases,
        memory_root,
        tasks_root,
        workspace_root,
        skills_agent_root,
        decomposition,
        pack_skills,
        identity_agent_root,
        embedding,
        sqlite_index,
        runtime_info,
        report_sink,
        light_llm,
        native_tools,
        chat_model,
        context_loading,
        live_capabilities,
        contractors_status,
        live_timezone,
        live_grants,
        turn_time,
    } = parts;
    let tree_for_info = Arc::clone(&agent_tree);
    let info_agent_id = write_agent_id.to_string();
    // The skill-summary reader is INDEPENDENT of the memory capability. `Some` →
    // the real DiskSkillSummaryReader over the agent's on-disk activated skills;
    // `None` → StubSkillSummary (byte-identical to pre-satellite, in BOTH arms).
    let skill_summary: Arc<dyn SkillSummaryReader> = match skills_agent_root {
        Some(root) => Arc::new(DiskSkillSummaryReader::new(root.to_path_buf())),
        None => Arc::new(StubSkillSummary),
    };
    // Identity is independent of skills AND memory. `Some` (`<ws>/.agent`) →
    // DiskAgentIdentityReader over AGENTS.md; `None` → StubAgentIdentity
    // (byte-identical to pre-identity, in BOTH arms).
    let agent_identity: Arc<dyn AgentIdentityReader> = match identity_agent_root {
        Some(root) => Arc::new(DiskAgentIdentityReader::new(root.to_path_buf())),
        None => Arc::new(StubAgentIdentity),
    };
    let skill_summary: Arc<dyn SkillSummaryReader> = match pack_skills {
        Some(packs) => Arc::new(ChainedSkillSummary {
            own: skill_summary,
            packs,
        }),
        None => skill_summary,
    };
    // The query embedder: the agent's live `GatewayEmbedding` when the daemon
    // wired one (it resolves the agent's embedding route per call, and answers an
    // error without any request when the agent's chat provider cannot embed);
    // otherwise the hermetic zero-vector stub.
    let embedding_live = embedding.is_some();
    let (embedding, query_model, live_model): (Arc<dyn EmbeddingPort>, _, _) = match embedding {
        Some(wiring) => (
            wiring.port,
            Some(wiring.query_model),
            Some(wiring.live_model),
        ),
        None => (Arc::new(StubEmbedding), None, None),
    };
    // The folder the store keeps the agents' notes in: L6 writes an agent's map and syntheses
    // beside its knowledge there (a child's included, which the home's store keeps).
    let store_memory_root = memory.as_ref().and_then(|store| store.memory_root());
    let store_for_l5 = memory.clone();
    let assembler = match memory {
        Some(store) => {
            // Real L2/L3/L4 history readers ONLY when a tasks_root is supplied
            // (capability already gated by this `Some` arm). The SAME reader Arc
            // backs all three trait slots. An empty `task_id` (every production
            // inbound turn) resolves to the agent's default partition — the SAME
            // `_agent-{write_id}` Step 7 writes under — so the history a turn
            // produced is read back by the next.
            // Recall reads the post-processor's index only with a live embedder
            // (below); with it, the task's earlier turns are the ones the message
            // recalls.
            let mut history_reader: Option<Arc<CapMemoryHistoryReader>> = None;
            let (l2, l3, l4, recent): (
                Arc<dyn L2DigestReader>,
                Arc<dyn L3EpochReader>,
                Arc<dyn L4TaskSummaryReader>,
                Option<Arc<dyn advance_context_engine::RecentTurnsReader>>,
            ) = match tasks_root {
                Some(root) => {
                    let reader = Arc::new(
                        CapMemoryHistoryReader::new(root.to_path_buf(), query_aliases.to_vec())
                            .with_default_task_partition(write_agent_id),
                    );
                    history_reader = Some(reader.clone());
                    // PRD §11.3.5: with recall live, the task's earlier turns are its
                    // semantic and keyword candidates reranked by retention (the
                    // recall port's `search_task_turns`). The L2 reader's pick by
                    // retention alone is the fallback: an agent without recall has
                    // only it, and the assembler keeps it for a turn whose search
                    // has no usable query vector or finds no turn beyond the recent
                    // window.
                    (reader.clone(), reader.clone(), reader.clone(), Some(reader))
                }
                None => (
                    Arc::new(StubL2Digest),
                    Arc::new(StubL3Epoch),
                    Arc::new(StubL4TaskSummary),
                    None,
                ),
            };
            // Recall + task routing read the post-processor's SQLite index when
            // the daemon shares it AND a live embedder exists (otherwise the
            // query vector could never match the stored ones); else the
            // empty-corpus search, and a task index that holds no task: routing
            // does not settle there, and the agent has no current task, so its
            // turns stay in its default partition.
            let (unified_search, task_index): (Arc<dyn UnifiedSearchPort>, Arc<dyn TaskIndexPort>) =
                match (&sqlite_index, embedding_live) {
                    (Some(idx), true) => {
                        let recall =
                            SqliteIndexRecall::new(idx.clone(), write_agent_id, query_aliases)
                                .with_memory_store(Arc::clone(&store));
                        // The turns it finds are scored from their tasks' indexes.
                        let recall = match &history_reader {
                            Some(history) => recall.with_task_history(history.clone()),
                            None => recall,
                        };
                        // The files it finds are checked against the workspace.
                        let recall = match workspace_root {
                            Some(root) => recall.with_workspace_root(root),
                            None => recall,
                        };
                        // Stored vectors are compared only with a query of the
                        // SAME model (the agent's model follows its chat provider
                        // and can change under a long-lived index): the model of
                        // the query vector the embedder just returned.
                        let recall = Arc::new(match query_model {
                            Some(source) => recall.with_query_model(source),
                            None => recall,
                        });
                        (recall.clone(), recall)
                    }
                    _ => (
                        real_unified_search(query_aliases),
                        Arc::new(StubTaskIndex) as Arc<dyn TaskIndexPort>,
                    ),
                };
            let knowledge = real_knowledge_map_reader(
                &store,
                write_agent_id,
                query_aliases,
                workspace_root,
                Some(Arc::clone(&event_bus)),
            );
            let built = build_impl_with_all_ports(
                event_bus,
                callable_inventory,
                host_fn_inventory,
                agent_tree,
                embedding,
                knowledge,
                unified_search,
                task_index,
                // L1 stays inert: the recall port already carries the embedding-
                // backed turn hits WITH their digests (a second SQLite scan per
                // turn would only duplicate ids + scores).
                Arc::new(StubVectorIndex),
                l2,
                l3,
                l4,
                Arc::new(StubL5Synthesis), // L5 inert (distinct synthesis surface)
                Arc::new(StubL6Consolidation), // L6 inert (Tier-1b overlap)
                skill_summary,
                agent_identity.clone(),
                query_aliases, // Wave-12 Lane A: colon/bare alias bridge (⑬ + Tier-3)
                decomposition,
            );
            let built = match recent {
                Some(reader) => built.with_recent_turns(reader),
                None => built,
            };
            match history_reader {
                Some(reader) => built.with_reply_referent(reader),
                None => built,
            }
        }
        // No-memory path: the all-stub data ports (byte-identical to
        // `build_context_assembler`'s port set), PLUS the (real-or-stub)
        // skill_summary so a skills-but-no-memory agent still surfaces skills.
        // The live embedder is kept, but these ports leave its vector unused: the
        // task index answers an error, so routing does not settle and, with no
        // current task, the agent's turns stay in its default partition.
        None => build_impl_with_all_ports(
            event_bus,
            callable_inventory,
            host_fn_inventory,
            agent_tree,
            embedding,
            Arc::new(StubKnowledgeMap),
            Arc::new(StubUnifiedSearch),
            Arc::new(StubTaskIndex),
            Arc::new(StubVectorIndex),
            Arc::new(StubL2Digest),
            Arc::new(StubL3Epoch),
            Arc::new(StubL4TaskSummary),
            Arc::new(StubL5Synthesis),
            Arc::new(StubL6Consolidation),
            skill_summary,
            agent_identity,
            query_aliases, // Wave-12 Lane A: colon/bare alias bridge (⑬ + Tier-3)
            decomposition,
        ),
    };
    let assembler = match runtime_info {
        Some(view) => assembler.with_runtime_info(Arc::new(DynamicRuntimeInfo {
            view,
            embedding_model: live_model,
            agent_tree: tree_for_info,
            write_agent_id: info_agent_id,
            live_capabilities,
            contractors_status,
            live_timezone,
            live_grants,
        })),
        None => assembler,
    };
    let assembler = match turn_time {
        Some(reader) => assembler.with_turn_time_context(reader),
        None => assembler,
    };
    let assembler = match report_sink {
        Some(sink) => assembler.with_report_sink(sink),
        None => assembler,
    };
    let assembler = match workspace_root {
        Some(root) => assembler.with_git_blob_reader(Arc::new(WorkspaceBlobReader {
            root: root.to_path_buf(),
        })),
        None => assembler,
    };
    let assembler = match memory_root {
        Some(root) => {
            let l5_dir = store_for_l5
                .as_ref()
                .and_then(|store| store.agent_dir(write_agent_id))
                .or(store_memory_root)
                .unwrap_or_else(|| root.to_path_buf());
            assembler.with_l5_synthesis(Arc::new(
                DiskL5SynthesisReader::new(l5_dir, write_agent_id)
                    .with_memory_store_opt(store_for_l5),
            ))
        }
        None => assembler,
    };
    let assembler = match light_llm {
        Some(port) => assembler.with_light_llm(port),
        None => assembler,
    };
    let assembler = match native_tools {
        Some(port) => assembler.with_native_tools_port(port),
        None => assembler,
    };
    let assembler = match chat_model {
        Some(source) => assembler.with_chat_model_source(source),
        None => assembler,
    };
    let assembler = match context_loading {
        Some(cfg) => assembler.with_context_loading(cfg),
        None => assembler,
    };
    Arc::new(assembler)
}

/// The production [`advance_context_engine::ChatModelSource`] of `agent_id` (the BARE cap
/// agent id): [`LlmGateway::chat_model_for`] on the live config and policy, so a provider
/// edit, a pin or a policy change sets the next assembly's budget without a restart.
pub fn gateway_chat_model_source(
    gateway: Arc<LlmGateway>,
    agent_id: &str,
) -> advance_context_engine::ChatModelSource {
    let agent_id = agent_id.to_string();
    Arc::new(move || {
        gateway
            .chat_model_for(&agent_id)
            .map(|chat| advance_context_engine::ChatModelWindow {
                provider_id: chat.provider_id,
                model: chat.model,
                declared: chat.window.map(|(tokens, by)| {
                    (
                        tokens,
                        match by {
                            cap_llm::ChatWindowSource::Provider => {
                                advance_context_engine::WindowSource::Provider
                            }
                            cap_llm::ChatWindowSource::Profile => {
                                advance_context_engine::WindowSource::Profile
                            }
                        },
                    )
                }),
            })
    })
}

/// Production `NativeToolsPort`: the gateway's would-be native placement for
/// the agent (ADR 2026-10-24 D6 / A5). A per-request model override does not
/// re-render.
pub struct GatewayNativeTools {
    gateway: Arc<LlmGateway>,
}

impl GatewayNativeTools {
    pub fn new(gateway: Arc<LlmGateway>) -> Self {
        Self { gateway }
    }
}

impl NativeToolsPort for GatewayNativeTools {
    fn supports_native_tools(&self, agent_id: &str) -> bool {
        self.gateway.would_be_native_placement(agent_id)
    }
}

/// skills-J26 reader satellite (2026-06-20) — the agent-level entry whose 9-arg
/// signature is FROZEN (called by the system-acceptance harness + `spawn_wiring_011`
/// + the `_with_history` chain). Wave-12 Lane C: now a thin wrapper that delegates to
/// [`build_context_assembler_for_agent_with_decomposition`] with
/// [`EmptyDecomposition`] — so the single shared body owns the real
/// memory/skills/history wiring AND this signature stays byte-identical (⇒ no
/// Tier-2 ⑭ section ⇒ assembled output byte-identical to pre-Wave-12). Production
/// (`start.rs`) calls `_with_decomposition` directly with the real reader.
#[allow(clippy::too_many_arguments)]
pub fn build_context_assembler_for_agent_with_skills(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    memory: Option<Arc<MemoryStore>>,
    write_agent_id: &str,
    query_aliases: &[String],
    memory_root: Option<&Path>,
    skills_agent_root: Option<&Path>,
) -> Arc<dyn ContextAssembler> {
    build_context_assembler_for_agent_with_decomposition(
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        memory,
        write_agent_id,
        query_aliases,
        memory_root,
        skills_agent_root,
        Arc::new(EmptyDecomposition),
    )
}

// ─────────────────────────────────────────────────────────────────────────
// Wave-16 Lane 2 — deep-content recall: populate the unified-search corpus from
// local memory + workspace files (the FIRST production caller of the Wave-13
// `build_agent_search_corpus` / `memory_search_docs` / `HashingEmbedding`
// primitives). DORMANT in production boot (`start.rs` keeps the empty-corpus
// `_with_decomposition` path → byte-identical); opted into by the
// system-acceptance `with_recall_corpus` axis to witness SYS-AC-005.
// ─────────────────────────────────────────────────────────────────────────

/// Max NON-EMPTY active memory docs ingested into the recall corpus (the active
/// set is already retention-bounded; this is defense-in-depth).
const MAX_RECALL_MEMORY_DOCS: u32 = 256;
/// Max workspace-content files ingested into the recall corpus.
const MAX_RECALL_FILES: usize = 256;
/// A file larger than this is SKIPPED entirely (fail-closed; never partially indexed).
const MAX_RECALL_FILE_BYTES: u64 = 64 * 1024;
/// Hard bound on the TOTAL directory-entries examined by the workspace walk (DoS
/// guard): caps both the wall-clock cost AND the candidate-path accumulation BEFORE
/// the `MAX_RECALL_FILES` output cap, so a pathological workspace cannot consume
/// unbounded time/memory on the (currently dormant) recall ingest path. 16× the
/// file cap — ample headroom to discover `MAX_RECALL_FILES` text files amid binaries.
const MAX_RECALL_SCAN_ENTRIES: usize = MAX_RECALL_FILES * 16;

/// Walk `workspace_root` and collect bounded, TOCTOU-safe text-file content docs.
/// Prunes hidden + `.git`/`.agent`/`.advance`/`target`/`node_modules` dirs during
/// descent; each candidate is re-validated through the `pub(crate)` `vlm_indexer`
/// [`confine`] (canonicalize + confine-under-root + symlink/hidden reject) and read
/// via [`read_capped_bytes`] (lstat-reject-non-regular + `O_NOFOLLOW`/`O_NONBLOCK`
/// + fd re-check). Non-UTF-8 / NUL-bearing (binary) / empty-after-trim files are
/// skipped. Deterministic (sorted) order; the `CorpusDoc::content` id is the
/// canonical workspace-relative `vpath` (provenance-stable, agent-independent).
fn walk_workspace_content_docs(workspace_root: &Path) -> Vec<CorpusDoc> {
    fn is_pruned_dir(name: &str) -> bool {
        name.starts_with('.') || name == "target" || name == "node_modules"
    }

    // 1. Enumerate candidate workspace-relative paths (dir-pruning, symlink-skipping),
    //    HARD-BOUNDED by `MAX_RECALL_SCAN_ENTRIES` total entries examined so neither the
    //    `rels` accumulation nor the `dirs` queue can grow unbounded on a pathological tree.
    let mut rels: Vec<String> = Vec::new();
    let mut dirs: Vec<PathBuf> = vec![workspace_root.to_path_buf()];
    let mut scanned: usize = 0;
    'walk: while let Some(dir) = dirs.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            scanned += 1;
            if scanned > MAX_RECALL_SCAN_ENTRIES {
                break 'walk; // DoS guard: bound total entries examined (+ rels/dirs growth)
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if is_pruned_dir(&name) {
                continue;
            }
            // `file_type()` is an lstat (does NOT follow symlinks): a symlink is
            // neither `is_dir` nor `is_file` here, so it is skipped (and `confine`
            // + `read_capped_bytes` reject it again downstream).
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if ft.is_dir() {
                dirs.push(path);
            } else if ft.is_file() {
                if let Ok(rel) = path.strip_prefix(workspace_root) {
                    if let Some(s) = rel.to_str() {
                        rels.push(s.to_string());
                    }
                }
            }
        }
    }
    rels.sort();
    rels.dedup();

    // 2. Confine + read + decode each, bounded by MAX_RECALL_FILES.
    let mut out: Vec<CorpusDoc> = Vec::new();
    for rel in rels {
        if out.len() >= MAX_RECALL_FILES {
            break;
        }
        let Some((abs, vpath)) = confine(workspace_root, &rel) else {
            continue; // hidden / symlink-escape / traversal / missing
        };
        let Some(bytes) = read_capped_bytes(&abs, MAX_RECALL_FILE_BYTES) else {
            continue; // non-regular / oversize / swapped-leaf
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue; // non-UTF-8 (binary)
        };
        if text.contains('\0') || text.trim().is_empty() {
            continue; // NUL-bearing (binary) or blank → un-rankable
        }
        out.push(CorpusDoc::content(vpath, text));
    }
    out
}

/// Build a POPULATED `UnifiedSearchPort` for the agent: ingest the agent's active
/// memory entries (`memory_search_docs`, exact-id `recall(write_agent_id,…)`) +
/// the workspace file content into [`CorpusDoc`]s, embed via `embedder`
/// ([`build_agent_search_corpus`]), and key the resulting [`AgentSearchCorpus`]
/// under EVERY alias (so the assembler's `unified_search(&ctx.agent_id, …)` —
/// which `RankingUnifiedSearch` looks up by EXACT key — hits regardless of which
/// alias form `assemble()` passes). The caller threads the SAME `embedder` Arc
/// into the assembler's `embedding` port so the query embedding is symmetric with
/// the corpus embeddings.
pub async fn build_recall_unified_search(
    memory: &MemoryStore,
    workspace_root: &Path,
    write_agent_id: &str,
    query_aliases: &[String],
    embedder: &dyn EmbeddingPort,
) -> Arc<dyn UnifiedSearchPort> {
    let mut docs: Vec<CorpusDoc> =
        memory_search_docs(memory, write_agent_id, MAX_RECALL_MEMORY_DOCS)
            .into_iter()
            .map(|d| CorpusDoc::memory(d.id, d.text))
            .collect();
    docs.extend(walk_workspace_content_docs(workspace_root));

    let corpus = build_agent_search_corpus(&docs, embedder).await;
    let mut corpora: HashMap<String, AgentSearchCorpus> = HashMap::new();
    for alias in query_aliases {
        corpora.insert(alias.clone(), corpus.clone());
    }
    Arc::new(RankingUnifiedSearch::new(corpora))
}

/// Wave-20 Lane `search` — the DUAL-PATH (dense + sparse FTS5) production recall
/// builder. Unlike [`build_recall_unified_search`] (dense-only `RankingUnifiedSearch`,
/// which ignores the query text), this populates a real in-memory SQLite index that
/// the MODULE-004 `R2d2UnifiedSearchImpl` queries with BOTH `vec_distance_cosine`
/// (dense) and `content_fts MATCH` (sparse BM25), bridged to the assembler's
/// `UnifiedSearchPort` by [`R2d2UnifiedSearchAdapter`]. This is what witnesses
/// SYS-AC-009.
///
/// Ingests the SAME corpus as `build_recall_unified_search` (the Wave-16 path:
/// `memory_search_docs` + `walk_workspace_content_docs`) under EACH query alias —
/// content via the `upsert_content_index` trait method (→ content_index + content_fts
/// + content_vec) and memory via the additive `database::upsert_memory_index_row`
/// (→ memory_index + memory_vec). Ingesting under the literal query-alias `agent_id`
/// sidesteps the colon/bare keying seam (R2d2 filters `WHERE agent_id = ?`). The
/// `embedder` MUST be 768-dim (the vec0 tables are fixed `float[768]`); a smaller-dim
/// embedder (e.g. the production `StubEmbedding`'s 16) fails `validate_embedding`, so
/// every row is skipped → empty index → empty recall = byte-identical to the dormant
/// `real_unified_search` path (this is what keeps the default boot DORMANT).
pub async fn build_dual_recall_unified_search(
    memory: &MemoryStore,
    workspace_root: &Path,
    write_agent_id: &str,
    query_aliases: &[String],
    embedder: &dyn EmbeddingPort,
) -> Arc<dyn UnifiedSearchPort> {
    // Per-kind fan-out cap for the R2d2 read path (the impl further caps at its
    // internal DEFAULT_FAN_OUT_LIMIT=50; any value ≥ the corpus size is fine).
    const DUAL_RECALL_FAN_OUT: u32 = 50;

    // In-memory SQLite index: 768-dim default tunables, migrations applied, a
    // single pooled connection (max_size=1) so the ingest writes and the recall
    // reads share ONE in-memory DB. No file I/O (avoids the volume-TCC hazard).
    let handle = match R2d2SqliteIndexHandle::new_in_memory() {
        Ok(h) => h,
        // Fail-safe: a handle/migration failure must NOT abort boot — fall back to
        // the empty-recall stub (byte-identical to the dormant path).
        Err(_) => return Arc::new(StubUnifiedSearch),
    };

    let mut docs: Vec<CorpusDoc> =
        memory_search_docs(memory, write_agent_id, MAX_RECALL_MEMORY_DOCS)
            .into_iter()
            .map(|d| CorpusDoc::memory(d.id, d.text))
            .collect();
    docs.extend(walk_workspace_content_docs(workspace_root));

    for doc in &docs {
        if doc.text.trim().is_empty() {
            continue;
        }
        let emb = match embedder.embed(&doc.text).await {
            Ok(v) if !v.is_empty() && v.iter().all(|x| x.is_finite()) => v,
            // Embed error / empty / non-finite → skip (defensive; matches
            // `build_agent_search_corpus`).
            _ => continue,
        };
        for alias in query_aliases {
            // BEST-EFFORT, FAIL-CLOSED contract (adversarial r10): a single rejected
            // row (a wrong-dim embedder on the dormant production path; an id with a
            // C0/separator byte; a transient SQLite fault) is OMITTED from the index
            // rather than aborting the whole ingest — a corpus-build hiccup must never
            // bring down `advance start`. This is fail-CLOSED, not fail-open: an
            // omitted row simply does not appear in recall (it can never inject a
            // spurious hit), so the SYS-AC-009 witness's presence assertions fail loud
            // if an expected row were dropped. The corpus is the agent's OWN workspace
            // + memory (its own trust boundary). No logger is wired on this dormant
            // boot path; a future production-ON lane that adds a config gate should
            // also thread a partial-index telemetry sink here.
            let _ = match doc.kind {
                CorpusDocKind::Content => {
                    handle.upsert_content_index(alias, &doc.id, &doc.text, Some(&emb), None)
                }
                CorpusDocKind::Memory => {
                    upsert_memory_index_row(&handle, alias, &doc.id, &doc.text, Some(&emb))
                }
            };
        }
    }

    let search = R2d2UnifiedSearchImpl::new(handle, DUAL_RECALL_FAN_OUT);
    Arc::new(R2d2UnifiedSearchAdapter::new(Arc::new(search)))
}

/// Recall-axis assembler builder: identical to the no-history port set of
/// [`build_context_assembler_for_agent_with_decomposition`] EXCEPT it threads the
/// caller-supplied populated `unified_search` + the real `embedding` (e.g.
/// `HashingEmbedding`) instead of `real_unified_search` (empty corpus) +
/// [`StubEmbedding`]. Every other tier port stays stub, so the only memory-derived
/// section is the Tier-3 `# Recalled Context`. Additive: the production boot path
/// (`build_context_assembler_for_agent_with_decomposition`) is untouched + stays
/// DORMANT (empty corpus → `format_recall_section`→None → byte-identical prompt).
#[allow(clippy::too_many_arguments)]
pub fn build_context_assembler_for_agent_with_recall(
    event_bus: Arc<dyn EventBusEmit>,
    callable_inventory: Arc<dyn CallableInventoryReader>,
    host_fn_inventory: Arc<dyn HostFnInventoryReader>,
    agent_tree: Arc<dyn AgentTreeSnapshot>,
    query_aliases: &[String],
    unified_search: Arc<dyn UnifiedSearchPort>,
    embedding: Arc<dyn EmbeddingPort>,
) -> Arc<dyn ContextAssembler> {
    build_with_all_ports(
        event_bus,
        callable_inventory,
        host_fn_inventory,
        agent_tree,
        embedding,                  // the REAL query embedder (symmetric with the corpus)
        Arc::new(StubKnowledgeMap), // Tier-1b inert → recall is the only memory-derived section
        unified_search,             // the POPULATED RankingUnifiedSearch
        Arc::new(StubTaskIndex),
        Arc::new(StubVectorIndex),
        Arc::new(StubL2Digest),
        Arc::new(StubL3Epoch),
        Arc::new(StubL4TaskSummary),
        Arc::new(StubL5Synthesis),
        Arc::new(StubL6Consolidation),
        Arc::new(StubSkillSummary),
        Arc::new(StubAgentIdentity),
        query_aliases,
        Arc::new(EmptyDecomposition),
    )
}

// ─────────────────────────────────────────────────────────────────────────
// B1 backbone — unit tests for the real cap-memory-backed adapters.
// ─────────────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tests {
    use super::*;
    use cap_memory::turn_index::{Importance, LogOffset, TurnEntry, TurnIndexMeta};
    use cap_memory::{
        InMemorySqliteIndex, MemoryEntry, MemoryStatus, MemoryType, SqliteIndex, TaskIndexRow,
        TurnIndexRow,
    };

    fn turn_row(task: &str, turn: u32, digest: &str, emb: &[f32], at: &str) -> TurnIndexRow {
        TurnIndexRow {
            agent_id: "root".into(),
            task_id: task.into(),
            turn,
            digest: digest.into(),
            embedding: emb.to_vec(),
            embedding_model: None,
            reference_count: 0,
            updated_at: at.into(),
        }
    }

    fn task_row(task: &str, brief: &str, emb: &[f32], model: Option<&str>) -> TaskIndexRow {
        TaskIndexRow {
            task_id: task.into(),
            agent_id: "root".into(),
            status: "active".into(),
            last_turn_at: "2026-06-15T00:00:00Z".into(),
            turns_total: 1,
            updated_at: "2026-06-15T00:00:00Z".into(),
            brief_snapshot: brief.into(),
            brief_embedding: Some(emb.to_vec()),
            brief_embedding_model: model.map(str::to_string),
            ..Default::default()
        }
    }

    /// A stored vector is compared only with a query of the SAME embedding model.
    /// Rows of another model never rank, even with the same dimension and
    /// direction; neither do rows that record no model (written before vectors
    /// carried one), nor anything when the model of the query vector is not
    /// known. The model is the one that produced THAT query vector, so two
    /// vectors of two models each read their own rows — whatever was embedded
    /// in between.
    #[tokio::test]
    async fn sqlite_index_recall_compares_only_vectors_of_the_query_model() {
        let idx = Arc::new(InMemorySqliteIndex::default());
        let mut same = turn_row("t", 1, "same model", &[1.0, 0.0], "2026-06-16T00:00:01Z");
        same.embedding_model = Some("embed-a".into());
        let mut other = turn_row("t", 2, "other model", &[1.0, 0.0], "2026-06-16T00:00:02Z");
        other.embedding_model = Some("embed-b".into());
        let legacy = turn_row("t", 3, "no model", &[1.0, 0.0], "2026-06-16T00:00:03Z");
        idx.upsert_turn(same);
        idx.upsert_turn(other);
        idx.upsert_turn(legacy);
        idx.upsert_task(task_row("task-a", "brief a", &[1.0, 0.0], Some("embed-a")));
        idx.upsert_task(task_row("task-b", "brief b", &[1.0, 0.0], Some("embed-b")));
        idx.upsert_task(task_row("task-legacy", "brief l", &[1.0, 0.0], None));

        // The query vector `[1, 0]` comes from embed-a, `[2, 0]` from embed-b (same
        // direction: every row would score 1.0 if models were not told apart);
        // `[3, 0]` is a vector the source does not know.
        let source: QueryVectorModel = Arc::new(|vector: &[f32]| match vector {
            [x, _] if *x == 1.0 => Some("embed-a".to_string()),
            [x, _] if *x == 2.0 => Some("embed-b".to_string()),
            _ => None,
        });
        let aliases = vec!["root".to_string()];
        let recall = SqliteIndexRecall::new(idx.clone(), "root", &aliases).with_query_model(source);

        let turn_ids = |res: &UnifiedSearchResult| {
            let mut ids: Vec<String> = res.turns.iter().map(|t| t.id.clone()).collect();
            ids.sort();
            ids
        };
        let task_ids = |hits: &[TaskHit]| {
            let mut ids: Vec<String> = hits.iter().map(|t| t.task_id.clone()).collect();
            ids.sort();
            ids
        };

        let res = recall.search("root", "q", &[1.0, 0.0]).await.unwrap();
        assert_eq!(turn_ids(&res), vec!["t#turn-1"]);
        assert_eq!(task_ids(&res.tasks), vec!["task-a"]);
        let routed = recall
            .top_n_by_similarity("root", &[1.0, 0.0], 5)
            .await
            .unwrap();
        assert_eq!(task_ids(&routed), vec!["task-a"]);
        let l1 = recall.lookup("root", &[1.0, 0.0]).await.unwrap();
        let l1_ids: Vec<String> = l1.into_iter().map(|h| h.id).collect();
        assert_eq!(l1_ids, vec!["t#turn-1"]);

        // A query vector of the other model reads the other rows.
        let res = recall.search("root", "q", &[2.0, 0.0]).await.unwrap();
        assert_eq!(turn_ids(&res), vec!["t#turn-2"]);
        assert_eq!(task_ids(&res.tasks), vec!["task-b"]);
        // ... and the first one still reads its own (no shared "current model").
        let res = recall.search("root", "q", &[1.0, 0.0]).await.unwrap();
        assert_eq!(turn_ids(&res), vec!["t#turn-1"]);

        // A vector of unknown model is compared with NOTHING — not with the rows
        // of a known model, and not with the rows that record none. Routing cannot
        // settle then: the agent has task briefs, none of them comparable.
        let res = recall.search("root", "q", &[3.0, 0.0]).await.unwrap();
        assert!(res.turns.is_empty() && res.tasks.is_empty(), "{res:?}");
        assert!(recall
            .top_n_by_similarity("root", &[3.0, 0.0], 5)
            .await
            .is_err());
        assert!(recall.lookup("root", &[3.0, 0.0]).await.unwrap().is_empty());

        // With no model binding at all (a harness index), only the rows that
        // record no model are compared.
        let unbound = SqliteIndexRecall::new(idx, "root", &aliases);
        let res = unbound.search("root", "q", &[1.0, 0.0]).await.unwrap();
        assert_eq!(turn_ids(&res), vec!["t#turn-3"]);
        assert_eq!(task_ids(&res.tasks), vec!["task-legacy"]);
    }

    /// A recall read looks at the agent's most recent turn rows — the window the
    /// post-processor keeps in the model in use — and no further back. A row older
    /// than the window is not read even when it is the only row of the query's
    /// model; and the window is the one `list_turns_not_of_model` cuts, row for row.
    #[tokio::test]
    async fn sqlite_index_recall_reads_the_window_the_catch_up_keeps_current() {
        let idx = Arc::new(InMemorySqliteIndex::default());
        let at = |second: usize| {
            format!(
                "2026-06-16T{:02}:{:02}:{:02}+00:00",
                second / 3600,
                second / 60 % 60,
                second % 60
            )
        };
        // The oldest rows: one of the query's model, and a perfect match; one of
        // another model, which a catch-up that reached past the window would list.
        let mut beyond = turn_row("old", 1, "beyond the window", &[1.0, 0.0], &at(0));
        beyond.embedding_model = Some("embed-a".into());
        idx.upsert_turn(beyond);
        let mut stale_beyond = turn_row("old", 2, "stale beyond the window", &[1.0, 0.0], &at(0));
        stale_beyond.embedding_model = Some("embed-b".into());
        idx.upsert_turn(stale_beyond);
        // Then a full window of rows of another model, and — as the most recent
        // row but one — a row of the query's model.
        for number in 1..=MAX_INDEX_SCAN_ROWS {
            let mut row = turn_row("t", number as u32, "recent", &[1.0, 0.0], &at(number));
            row.embedding_model = Some(
                if number == MAX_INDEX_SCAN_ROWS - 1 {
                    "embed-a"
                } else {
                    "embed-b"
                }
                .into(),
            );
            idx.upsert_turn(row);
        }
        let source: QueryVectorModel = Arc::new(|_: &[f32]| Some("embed-a".to_string()));
        let aliases = vec!["root".to_string()];
        let recall = SqliteIndexRecall::new(idx.clone(), "root", &aliases).with_query_model(source);

        let res = recall.search("root", "q", &[1.0, 0.0]).await.unwrap();
        let ids: Vec<&str> = res.turns.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![format!("t#turn-{}", MAX_INDEX_SCAN_ROWS - 1)],
            "the row beyond the window is not read"
        );

        // The rows the catch-up would embed again for a query of `embed-a` are the
        // rest of that same window: every row of it but the one read above — and not
        // the row of another model beyond it.
        let stale = idx
            .list_turns_not_of_model("root", "embed-a", MAX_INDEX_SCAN_ROWS, usize::MAX)
            .unwrap();
        assert_eq!(stale.len(), MAX_INDEX_SCAN_ROWS - 1);
        assert!(stale.iter().all(|row| row.task_id == "t"));
        // The two read the same rows: the window the reader reads is the window the
        // catch-up lists from.
        let read: Vec<(String, u32)> = idx
            .list_recent_turns("root", MAX_INDEX_SCAN_ROWS)
            .into_iter()
            .map(|row| (row.task_id, row.turn))
            .collect();
        assert_eq!(read.len(), MAX_INDEX_SCAN_ROWS);
        assert!(read.iter().all(|(task, _)| task == "t"));
    }

    /// Only "the text is too long" is a refusal of the text; every other failure
    /// of the gateway is a failed request. Neither carries the upstream's words.
    #[test]
    fn only_a_text_too_long_is_a_refusal_of_the_text() {
        use cap_llm::LlmError;
        let secret = "sk-secret body of the upstream".to_string();
        let refused = memory_embedder_error(&LlmError::ContextTooLong(secret.clone()));
        assert!(refused.is_about_the_text(), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the embedding service refused the text: context-too-long"
        );
        for failed in [
            LlmError::RateLimited(secret.clone()),
            LlmError::ProviderError(secret.clone()),
            LlmError::ModelNotAvailable(secret.clone()),
            LlmError::BudgetExceeded(secret.clone()),
        ] {
            let mapped = memory_embedder_error(&failed);
            assert!(!mapped.is_about_the_text(), "{mapped:?}");
            assert!(!mapped.to_string().contains("sk-secret"), "{mapped:?}");
            assert!(
                mapped.to_string().ends_with(failed.variant_name()),
                "{mapped:?}"
            );
        }
    }

    /// Vectors are told apart bit for bit.
    #[test]
    fn same_vector_is_bit_for_bit() {
        assert!(same_vector(&[1.0, -2.5], &[1.0, -2.5]));
        assert!(!same_vector(&[1.0, -2.5], &[1.0, -2.5, 0.0]));
        assert!(!same_vector(&[1.0], &[1.000_000_1]));
        assert!(!same_vector(&[0.0], &[-0.0]), "distinct bit patterns");
        assert!(same_vector(&[f32::NAN], &[f32::NAN]), "same bit pattern");
        assert!(same_vector(&[], &[]));
    }

    /// `SqliteIndexRecall` ranks the turn / task rows the post-processor wrote by
    /// cosine, drops noise + default partitions, carries the digest / brief as the
    /// snippet, and answers under either alias.
    #[tokio::test]
    async fn sqlite_index_recall_ranks_rows_with_snippets() {
        let idx = Arc::new(InMemorySqliteIndex::default());
        idx.upsert_turn(turn_row(
            "_agent-root",
            1,
            "deployed the service",
            &[1.0, 0.0],
            "2026-06-16T00:00:01Z",
        ));
        idx.upsert_turn(turn_row(
            "_agent-root",
            2,
            "unrelated chatter",
            &[0.0, 1.0],
            "2026-06-16T00:00:02Z",
        ));
        idx.upsert_turn(turn_row(
            "_agent-root",
            3,
            "rolled the deploy back",
            &[0.9, 0.1],
            "2026-06-16T00:00:03Z",
        ));
        // A legacy stub-dim row (8-dim) must be skipped, never mis-ranked.
        idx.upsert_turn(turn_row(
            "_agent-root",
            4,
            "legacy",
            &[1.0; 8],
            "2026-06-16T00:00:04Z",
        ));
        idx.upsert_task(TaskIndexRow {
            task_id: "_agent-root".into(),
            agent_id: "root".into(),
            status: "active".into(),
            last_turn_at: "2026-06-16T00:00:03Z".into(),
            turns_total: 3,
            updated_at: "2026-06-16T00:00:03Z".into(),
            brief_snapshot: "default partition brief".into(),
            brief_embedding: Some(vec![1.0, 0.0]),
            brief_embedding_model: None,
            ..Default::default()
        });
        idx.upsert_task(TaskIndexRow {
            task_id: "deploy-task".into(),
            agent_id: "root".into(),
            status: "active".into(),
            last_turn_at: "2026-06-15T00:00:00Z".into(),
            turns_total: 7,
            updated_at: "2026-06-15T00:00:00Z".into(),
            brief_snapshot: "ship the deploy pipeline".into(),
            brief_embedding: Some(vec![0.8, 0.2]),
            brief_embedding_model: None,
            ..Default::default()
        });
        let aliases = vec!["root".to_string(), "agent:root".to_string()];
        let recall = SqliteIndexRecall::new(idx, "root", &aliases);

        let res = recall
            .search("agent:root", "deploy", &[1.0, 0.0])
            .await
            .unwrap();
        let ids: Vec<&str> = res.turns.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["_agent-root#turn-1", "_agent-root#turn-3"],
            "orthogonal + legacy-dim rows drop; best first"
        );
        assert_eq!(
            res.turns[0].snippet.as_deref(),
            Some("deployed the service")
        );
        assert_eq!(
            res.tasks.len(),
            1,
            "the `_agent-*` partition is not a related task"
        );
        assert_eq!(res.tasks[0].task_id, "deploy-task");
        assert_eq!(
            res.tasks[0].snippet.as_deref(),
            Some("ship the deploy pipeline")
        );
        assert!(res.tasks[0].last_turn_at.is_some());

        // Task routing sees the same (non-default) tasks, honoring `n`.
        let hits = recall
            .top_n_by_similarity("root", &[1.0, 0.0], 5)
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].task_id, "deploy-task");

        // Unknown alias / empty query → nothing.
        assert!(recall
            .search("agent:other", "x", &[1.0, 0.0])
            .await
            .unwrap()
            .turns
            .is_empty());
        assert!(recall
            .search("root", "x", &[])
            .await
            .unwrap()
            .turns
            .is_empty());
    }

    fn entry(task: &str, turn: u32, digest: &str, ts: &str) -> TurnEntry {
        TurnEntry {
            turn,
            timestamp: ts.into(),
            agent_id: "root".into(),
            task_id: task.into(),
            log_offset: LogOffset {
                start_line: 0,
                end_line: 0,
            },
            has_user_instruction: false,
            has_user_correction: false,
            has_tool_use: false,
            has_decision: false,
            importance: Importance::Normal,
            digest: digest.into(),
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

    /// An EMPTY task id resolves to the `_agent-{write_id}` default partition
    /// (the one Step 7 writes under), and the L2 read is retention-reranked:
    /// with more turns than `MAX_L2_DIGESTS`, a critical / user-corrected old
    /// turn outranks the oldest normal ones, and the kept set renders in
    /// chronological order.
    #[tokio::test]
    async fn history_reader_default_partition_and_retention_rerank() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let partition = cap_memory::default_task_partition("root").unwrap();
        assert_eq!(partition, "_agent-root");
        let mut turns = Vec::new();
        for n in 1..=(MAX_L2_DIGESTS as u32 + 4) {
            let mut e = entry(
                &partition,
                n,
                &format!("turn {n}"),
                &format!("2026-06-16T00:{n:02}:00Z"),
            );
            if n == 1 {
                // The oldest turn — normally the first to be dropped — carries a
                // user correction + critical importance, so retention keeps it.
                e.importance = Importance::Critical;
                e.has_user_correction = true;
                e.reference_count = 9;
            }
            turns.push(e);
        }
        let index = TurnIndex {
            meta: TurnIndexMeta {
                last_epoch_turn: 0,
                last_epoch_at: "2026-06-16T00:00:00Z".into(),
            },
            turns,
            epochs: vec![],
        };
        let dir = root.join("tasks").join(&partition);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("turn-index.yaml"),
            serde_yml::to_string(&index).unwrap(),
        )
        .unwrap();

        let aliases = vec!["root".to_string(), "agent:root".to_string()];
        let reader = CapMemoryHistoryReader::new(root.join("tasks"), aliases.clone())
            .with_default_task_partition("root");
        let digests = reader.read_digests("agent:root", "").await.unwrap();
        assert_eq!(digests.len(), MAX_L2_DIGESTS, "bounded by the rerank cap");
        let ids: Vec<u64> = digests.iter().map(|d| d.turn_id).collect();
        assert_eq!(ids[0], 1, "the critical corrected turn survives the cut");
        assert!(
            ids.windows(2).all(|w| w[0] < w[1]),
            "kept digests render chronologically: {ids:?}"
        );
        assert_eq!(
            *ids.last().unwrap(),
            MAX_L2_DIGESTS as u64 + 4,
            "the most recent turn is kept"
        );

        // Without the default partition an empty task id reads nothing (pre-fix).
        let bare = CapMemoryHistoryReader::new(root.join("tasks"), aliases);
        assert!(bare
            .read_digests("agent:root", "")
            .await
            .unwrap()
            .is_empty());
    }

    /// ⑯ loads a turn whole or not at all (MODULE-010 B1): a turn comes with its lines only
    /// when the read got every line its entry's `log_offset` names. Turn 2's entry names three
    /// lines and the log's last one does not parse: it comes without lines, and ⑯ loads it as
    /// its digest. Turn 1 comes whole.
    #[tokio::test]
    async fn a_recent_turn_comes_with_its_lines_only_when_every_one_was_read() {
        use advance_context_engine::RecentTurnsReader as _;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("t1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(advance_shared_types::turn_log::TURN_LOG_FILENAME),
            concat!(
                "{\"turn\":1,\"seq\":0,\"ts\":\"t\",\"role\":\"user\",\"content\":\"one\"}\n",
                "{\"turn\":1,\"seq\":1,\"ts\":\"t\",\"role\":\"assistant\",\"content\":\"done\"}\n",
                "{\"turn\":2,\"seq\":0,\"ts\":\"t\",\"role\":\"user\",\"content\":\"two\"}\n",
                "{\"turn\":2,\"seq\":1,\"ts\":\"t\",\"role\":\"assistant\",\"content\":\"half\"}\n",
                "{\"turn\":2,\"seq\":2,\"ts\"\n",
            ),
        )
        .unwrap();
        let mut first = entry("t1", 1, "turn one", "2026-11-21T10:00:00Z");
        first.log_offset = LogOffset {
            start_line: 1,
            end_line: 2,
        };
        let mut second = entry("t1", 2, "turn two", "2026-11-21T10:01:00Z");
        second.log_offset = LogOffset {
            start_line: 3,
            end_line: 5,
        };
        let index = TurnIndex {
            meta: TurnIndexMeta {
                last_epoch_turn: 0,
                last_epoch_at: String::new(),
            },
            turns: vec![first, second],
            epochs: vec![],
        };
        std::fs::write(
            dir.join("turn-index.yaml"),
            serde_yml::to_string(&index).unwrap(),
        )
        .unwrap();
        let reader =
            CapMemoryHistoryReader::new(tmp.path().to_path_buf(), vec!["root".to_string()]);
        let turns = reader.read_recent_turns("root", "t1", 2).await.unwrap();
        let lines: Vec<(u64, usize)> = turns
            .iter()
            .map(|t| (t.turn_id, t.messages.len()))
            .collect();
        assert_eq!(lines, [(1, 2), (2, 0)]);
        assert_eq!(turns[1].digest, "turn two");
    }

    fn fact(id: &str, agent: &str, content: &str) -> MemoryEntry {
        MemoryEntry {
            id: id.into(),
            agent_id: agent.into(),
            entry_type: MemoryType::Fact,
            content: content.into(),
            tags: vec![],
            created_at: "2026-01-01T00:00:00Z".into(),
            task_origin: None,
            is_active: true,
            superseded_by: None,
            status: MemoryStatus::Active,
            supersession_reason: None,
            cluster_id: None,
            sources: vec![],
        }
    }

    fn fact_at(id: &str, agent: &str, content: &str, at: &str) -> MemoryEntry {
        MemoryEntry {
            created_at: at.into(),
            ..fact(id, agent, content)
        }
    }

    /// A bus that keeps what is emitted.
    #[derive(Default)]
    struct KeptEvents(std::sync::Mutex<Vec<advance_shared_types::event::Event>>);

    impl EventBusEmit for KeptEvents {
        fn emit(&self, event: advance_shared_types::event::Event) {
            self.0.lock().unwrap().push(event);
        }
    }

    impl KeptEvents {
        fn errors(&self) -> Vec<String> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.event_type == "component.error")
                .map(|e| {
                    e.payload["message"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string()
                })
                .collect()
        }
    }

    /// The home's store, kept in `<ws>/.agent/memory`.
    fn home_store(ws: &Path) -> Arc<MemoryStore> {
        Arc::new(MemoryStore::open(ws.join(".agent/memory"), 1_000).unwrap())
    }

    fn aliases() -> Vec<String> {
        vec!["root".to_string(), "agent:root".to_string()]
    }

    /// The memory folder of `root` in `<ws>/.agent/memory`.
    fn root_folder(ws: &Path) -> std::path::PathBuf {
        ws.join(".agent/memory")
    }

    /// Put `text` in as the map of `root` the way L6 does: a new file renamed in.
    fn put_map(ws: &Path, text: &str) {
        let dir = root_folder(ws);
        std::fs::create_dir_all(&dir).unwrap();
        let tmp = dir.join("_knowledge_map.yaml.tmp");
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, dir.join("_knowledge_map.yaml")).unwrap();
    }

    fn map_text(slug: &str, summary: &str) -> String {
        format!(
            "generated_at: \"2026-11-14T22:13:20Z\"\n\
             topics:\n\
             - slug: {slug}\n  path: syntheses/{slug}.md\n  summary: {summary}\n  entries: 3\n  freshness: fresh\n  issues: null\n\
             - slug: vendors\n  path: syntheses/vendors.md\n  summary: Two vendors disagree.\n  entries: 2\n  freshness: aging\n  issues: contested\n\
             task_syntheses: []\n"
        )
    }

    fn slugs(km: &KnowledgeMap) -> Vec<&str> {
        km.topics.iter().map(|t| t.slug.as_str()).collect()
    }

    fn facts(km: &KnowledgeMap) -> Vec<&str> {
        km.recent_facts.iter().map(|f| f.content.as_str()).collect()
    }

    /// ⑨ reads the agent's map at each assembly: one L6 writes after the reader was built is
    /// seen at the next, a rewrite of the same length too (another file renamed in), and the
    /// synthesis paths are shown as the agent opens them, relative to its workspace. Before
    /// any map, ⑨ lists the newest facts.
    #[tokio::test]
    async fn the_map_is_read_again_when_l6_writes_a_new_one() {
        let ws = tempfile::tempdir().unwrap();
        let store = home_store(ws.path());
        store
            .insert("root", fact("k1", "root", "The build is green."))
            .unwrap();
        let bus = Arc::new(KeptEvents::default());
        let reader = AgentKnowledgeReader::new(
            &store,
            "root",
            &aliases(),
            Some(ws.path()),
            Some(bus.clone() as Arc<dyn EventBusEmit>),
        );

        let km = reader.read_knowledge_map("agent:root").await.unwrap();
        assert!(km.topics.is_empty());
        assert_eq!(facts(&km), vec!["The build is green."], "no map yet");

        put_map(ws.path(), &map_text("pricing", "Prices rose."));
        let km = reader.read_knowledge_map("agent:root").await.unwrap();
        assert_eq!(slugs(&km), vec!["pricing", "vendors"]);
        assert!(km.recent_facts.is_empty(), "the map shows something");
        let shown = ".agent/memory/syntheses/pricing.md";
        assert_eq!(km.topics[0].path.as_deref(), Some(shown));
        assert_eq!(km.topics[0].freshness, Some(Freshness::Fresh));
        assert_eq!(km.topics[0].issues, None);
        assert_eq!(km.topics[1].freshness, Some(Freshness::Aging));
        assert_eq!(km.topics[1].issues, Some(TopicIssue::Contested));

        put_map(ws.path(), &map_text("pricing", "Prices fell."));
        let km = reader.read_knowledge_map("root").await.unwrap();
        assert_eq!(
            km.topics[0].summary, "Prices fell.",
            "same length, new file"
        );

        put_map(ws.path(), &map_text("costs", "Costs held steady."));
        let km = reader.read_knowledge_map("root").await.unwrap();
        assert_eq!(slugs(&km), vec!["costs", "vendors"]);
        assert!(bus.errors().is_empty());
    }

    /// A map file ⑨ cannot use leaves the newest facts in its place and is reported once per
    /// version, naming the agent and the reason, never the file's text. A map of earlier
    /// builds is not reported.
    #[tokio::test]
    async fn a_file_the_reader_cannot_use_is_reported_once_per_version() {
        let ws = tempfile::tempdir().unwrap();
        let store = home_store(ws.path());
        store
            .insert("root", fact("k1", "root", "The build is green."))
            .unwrap();
        let bus = Arc::new(KeptEvents::default());
        let reader = AgentKnowledgeReader::new(
            &store,
            "root",
            &aliases(),
            Some(ws.path()),
            Some(bus.clone() as Arc<dyn EventBusEmit>),
        );

        put_map(ws.path(), "topics: [ {{ not yaml secret-words");
        for _ in 0..2 {
            let km = reader.read_knowledge_map("root").await.unwrap();
            assert_eq!(facts(&km), vec!["The build is green."]);
        }
        let errors = bus.errors();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("root") && errors[0].contains("not a knowledge map"));
        assert!(!errors[0].contains("secret-words"), "{errors:?}");

        put_map(ws.path(), "generated_at: [1, 2");
        reader.read_knowledge_map("root").await.unwrap();
        assert_eq!(bus.errors().len(), 2, "another version");

        put_map(ws.path(), &"x".repeat(64 * 1024 + 1));
        let km = reader.read_knowledge_map("root").await.unwrap();
        assert_eq!(facts(&km), vec!["The build is green."]);
        assert!(bus.errors()[2].contains("too large"));

        put_map(
            ws.path(),
            "topics:\n- topic_slug: pricing\n  synthesis_path: syntheses/pricing.md\n",
        );
        let km = reader.read_knowledge_map("root").await.unwrap();
        assert_eq!(
            facts(&km),
            vec!["The build is green."],
            "earlier builds' map"
        );
        assert_eq!(bus.errors().len(), 3, "not reported");

        // A link in place of the file, then in place of the agent's folder.
        let elsewhere = tempfile::tempdir().unwrap();
        let real = elsewhere.path().join("map.yaml");
        std::fs::write(&real, map_text("pricing", "Prices rose.")).unwrap();
        let file = root_folder(ws.path()).join("_knowledge_map.yaml");
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&real, &file).unwrap();
        let km = reader.read_knowledge_map("root").await.unwrap();
        assert!(km.topics.is_empty());
        assert!(bus.errors()[3].contains("a link"));

        let ws2 = tempfile::tempdir().unwrap();
        let store2 = home_store(ws2.path());
        store2
            .insert("root", fact("k1", "root", "The build is green."))
            .unwrap();
        let folder = root_folder(ws2.path());
        let moved = elsewhere.path().join("root");
        std::fs::rename(&folder, &moved).unwrap();
        std::fs::copy(&real, moved.join("_knowledge_map.yaml")).unwrap();
        std::os::unix::fs::symlink(&moved, &folder).unwrap();
        let bus2 = Arc::new(KeptEvents::default());
        let reader2 = AgentKnowledgeReader::new(
            &store2,
            "root",
            &aliases(),
            Some(ws2.path()),
            Some(bus2.clone() as Arc<dyn EventBusEmit>),
        );
        let km = reader2.read_knowledge_map("root").await.unwrap();
        assert!(km.topics.is_empty());
        assert_eq!(bus2.errors().len(), 1);
    }

    /// A synthesis path is shown only in the shape L6 writes, and only when the agent's
    /// memory folder is in its workspace (a child's notes are kept in its home's folder).
    #[tokio::test]
    async fn a_synthesis_path_is_shown_as_the_agent_opens_it() {
        assert!(is_synthesis_path("syntheses/pricing-q3_v2.md"));
        for bad in [
            "../syntheses/x.md",
            "syntheses/../x.md",
            "syntheses/a b.md",
            "syntheses/.md",
            "syntheses/x.txt",
            "/abs/syntheses/x.md",
            "syntheses/sub/x.md",
            "notes/x.md",
        ] {
            assert!(!is_synthesis_path(bad), "{bad}");
        }

        let ws = tempfile::tempdir().unwrap();
        let store = home_store(ws.path());
        put_map(ws.path(), &map_text("pricing", "Prices rose."));
        let child_ws = tempfile::tempdir().unwrap();
        for (root, shown) in [
            (Some(ws.path()), true),
            (Some(child_ws.path()), false),
            (None, false),
        ] {
            let reader = AgentKnowledgeReader::new(&store, "root", &aliases(), root, None);
            let km = reader.read_knowledge_map("root").await.unwrap();
            assert_eq!(km.topics[0].path.is_some(), shown, "{root:?}");
            assert_eq!(km.topics[0].slug, "pricing");
        }
    }

    /// Before any map, ⑨ lists the agent's newest learnt facts, the newest first, at most
    /// ten: no user preference (⑧ lists those), file description, row written when no LLM
    /// answered, or forgotten fact; a contested or orphaned one marked. Read under the write
    /// id only, never another bucket; any id but the aliases has none.
    #[tokio::test]
    async fn the_fallback_lists_the_newest_learnt_facts() {
        let store = Arc::new(MemoryStore::new());
        let at = |n: u32| format!("2026-11-{n:02}T00:00:00Z");
        for n in 1..=12 {
            store
                .insert(
                    "root",
                    fact_at(&format!("k{n}"), "root", &format!("fact {n}"), &at(n)),
                )
                .unwrap();
        }
        store.mark_contested("root", "k12").unwrap();
        store.mark_orphaned("root", "k11").unwrap();
        let newer = |id: &str, content: &str| fact_at(id, "root", content, &at(20));
        store
            .insert(
                "root",
                MemoryEntry {
                    entry_type: MemoryType::UserPreference,
                    ..newer("p1", "Short answers.")
                },
            )
            .unwrap();
        store
            .insert(
                "root",
                MemoryEntry {
                    tags: vec!["file-description".into()],
                    ..newer("d1", "A file about prices.")
                },
            )
            .unwrap();
        store
            .insert(
                "root",
                MemoryEntry {
                    tags: vec!["mechanical-digest".into(), "fallback".into()],
                    ..newer("m1", "A turn happened.")
                },
            )
            .unwrap();
        store.insert("root", newer("f1", "Forgotten.")).unwrap();
        store.forget("root", "f1").unwrap();
        store
            .insert(
                "agent:other",
                fact_at("o1", "agent:other", "Not mine.", &at(21)),
            )
            .unwrap();

        let reader = real_knowledge_map_reader(&store, "root", &aliases(), None, None);
        let km = reader.read_knowledge_map("agent:root").await.unwrap();
        assert!(km.topics.is_empty() && km.task_syntheses.is_empty());
        assert_eq!(
            facts(&km),
            (3..=12)
                .rev()
                .map(|n| format!("fact {n}"))
                .collect::<Vec<_>>()
        );
        assert!(km.recent_facts[0].contested && !km.recent_facts[0].orphaned);
        assert!(km.recent_facts[1].orphaned && !km.recent_facts[1].contested);
        assert!(!km.recent_facts[2].contested && !km.recent_facts[2].orphaned);

        assert!(reader.read_knowledge_map("agent:other").await.is_none());
        let empty = Arc::new(MemoryStore::new());
        let reader = real_knowledge_map_reader(&empty, "root", &aliases(), None, None);
        assert!(reader.read_knowledge_map("root").await.is_none());
    }

    /// ⑧ (PRD §11.3.2): the reader lists the user preferences from the store at each
    /// assembly — one learnt after it was built included — under either alias and no other
    /// id, active ones only, a contested one marked; ⑨'s facts leave them out.
    #[tokio::test]
    async fn user_preferences_are_read_at_each_assembly() {
        let store = Arc::new(MemoryStore::new());
        let bare = "root";
        let colon = "agent:root";
        let preference = |id: &str, content: &str| MemoryEntry {
            entry_type: MemoryType::UserPreference,
            ..fact(id, bare, content)
        };
        store
            .insert(bare, preference("p1", "Comparisons as tables."))
            .unwrap();
        store
            .insert(bare, fact("k1", bare, "The build is green."))
            .unwrap();
        let reader = real_knowledge_map_reader(&store, bare, &aliases(), None, None);
        let km = reader
            .read_knowledge_map(colon)
            .await
            .expect("the fact is listed");
        assert_eq!(
            facts(&km),
            vec!["The build is green."],
            "a preference is not a ⑨ fact"
        );

        store
            .insert(bare, preference("p2", "Short answers."))
            .unwrap();
        store.mark_contested(bare, "p2").unwrap();
        store
            .insert(bare, preference("p3", "Long answers."))
            .unwrap();
        store.forget(bare, "p3").unwrap();
        let mut read = reader.user_preferences(colon).await;
        read.sort_by(|a, b| a.content.cmp(&b.content));
        assert_eq!(
            read.iter()
                .map(|p| (p.content.as_str(), p.contested))
                .collect::<Vec<_>>(),
            vec![("Comparisons as tables.", false), ("Short answers.", true)]
        );
        assert_eq!(reader.user_preferences(bare).await.len(), 2);
        assert!(reader.user_preferences("agent:other").await.is_empty());
    }

    /// The unified-search adapter is a real impl fed an EMPTY corpus this slice →
    /// byte-identical-behavior to the stub (an empty result). Without the shared index,
    /// the task index holds no task: routing does not settle (an error), and there is no
    /// current task, so the turn stays in the default partition. Hermetic: no embedding
    /// needed.
    #[tokio::test]
    async fn corpus_ports_inert_this_slice() {
        let aliases = vec!["agent:a".to_string(), "root".to_string()];
        let q = vec![0.1_f32, 0.2, 0.3];

        let search = real_unified_search(&aliases);
        let res = search.search("agent:a", "anything", &q).await.unwrap();
        assert!(
            res.tasks.is_empty()
                && res.turns.is_empty()
                && res.contents.is_empty()
                && res.memories.is_empty(),
            "empty corpus → empty source-separated result (inert, ready for a future index slice)"
        );

        let tasks = StubTaskIndex;
        assert!(
            tasks.top_n_by_similarity("agent:a", &q, 5).await.is_err(),
            "no task index → routing does not settle"
        );
        assert_eq!(tasks.current_task("agent:a").await.unwrap(), None);
    }

    /// Wave-16 Lane 2 — `build_recall_unified_search` POPULATES the corpus from
    /// local memory + workspace files: a query returns hits in BOTH `memories`
    /// (the seeded entry) AND `contents` (a workspace text file), keyed under
    /// EVERY alias; hidden (`.agent/…`) + binary (invalid-UTF-8) files are excluded
    /// by the TOCTOU-safe walk.
    #[tokio::test]
    async fn recall_unified_search_populates_from_memory_and_files() {
        let store = MemoryStore::new();
        store
            .insert(
                "agent:t",
                fact("m1", "agent:t", "the deploy script runs cargo build"),
            )
            .unwrap();

        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("notes.md"),
            b"local recall content about rsync mirrors",
        )
        .unwrap();
        // Hidden control dir → pruned/confined out (never read).
        std::fs::create_dir(dir.path().join(".agent")).unwrap();
        std::fs::write(dir.path().join(".agent/secret.txt"), b"private secret").unwrap();
        // Binary (invalid UTF-8) → skipped.
        std::fs::write(dir.path().join("blob.bin"), [0x00u8, 0x9f, 0x92, 0x96]).unwrap();
        // Empty/whitespace → skipped (un-rankable).
        std::fs::write(dir.path().join("blank.txt"), b"   \n\t").unwrap();

        let embedder = HashingEmbedding::default();
        let aliases = vec!["agent:t".to_string(), "t".to_string()];
        let search =
            build_recall_unified_search(&store, dir.path(), "agent:t", &aliases, &embedder).await;

        // A non-zero query embedding (same 16-dim embedder); RankingUnifiedSearch
        // has no min-score threshold so every non-empty corpus doc surfaces.
        let q = embedder.embed_text("how does the deploy work");
        let res = search
            .search("agent:t", "how does the deploy work", &q)
            .await
            .unwrap();

        assert!(
            res.memories.iter().any(|m| m.id == "m1"),
            "seeded memory entry in ## Memory"
        );
        assert!(
            res.contents.iter().any(|c| c.id == "notes.md"),
            "workspace text file in ## Files; got {:?}",
            res.contents.iter().map(|c| &c.id).collect::<Vec<_>>()
        );
        assert!(
            !res.contents
                .iter()
                .any(|c| c.id.contains("secret") || c.id.contains(".agent")),
            "hidden/.agent file MUST be excluded"
        );
        assert!(
            !res.contents.iter().any(|c| c.id == "blob.bin"),
            "binary file MUST be excluded"
        );
        assert!(
            !res.contents.iter().any(|c| c.id == "blank.txt"),
            "blank file MUST be excluded"
        );

        // Keyed under the BARE alias too (the colon/bare bridge).
        let res_bare = search
            .search("t", "how does the deploy work", &q)
            .await
            .unwrap();
        assert!(
            res_bare.memories.iter().any(|m| m.id == "m1"),
            "corpus keyed under every alias"
        );
    }

    // ── skills-J26 reader satellite — DiskSkillSummaryReader unit tests ──

    // The tests still WRITE skills through the cap-skills `DiskSkillStorage`
    // (proving write/read coincidence); the production reader no longer uses it.
    use cap_skills::persistence::{DiskSkillStorage, SkillBlob, SkillStorage};
    use cap_skills::{Provenance, TrustLevel};

    /// Materialize an active skill on disk at the SAME root the cap-skills WIT
    /// provider uses (`<workspace>/.agent`), so the write path and the reader's
    /// read path coincide exactly (the load-bearing root invariant). The blob's
    /// `content` lands at `<root>/.agent/skills/{id}/SKILL.md`.
    async fn write_skill(
        skills_agent_root: &std::path::Path,
        id: &str,
        version: u32,
        content: &str,
    ) {
        let storage = DiskSkillStorage::with_default_writer(skills_agent_root.to_path_buf());
        storage
            .write_active(&SkillBlob {
                skill_id: id.to_string(),
                version,
                content: content.to_string(),
                tags: vec![],
                provenance: Provenance::AgentCreated,
                trust_level: TrustLevel::Untrusted,
            })
            .await
            .expect("write_active");
    }

    /// RDR-1 — the reader projects a skill written via cap-skills `DiskSkillStorage`
    /// at the SAME `<workspace>/.agent` root: name == skill_id, summary == the
    /// first-paragraph extract, score == version. Validates the reader's read-path
    /// against the writer's write-path at a shared root.
    #[tokio::test]
    async fn rdr1_reader_projects_on_disk_skill_at_shared_root() {
        let tmp = tempfile::tempdir().unwrap();
        // Canonicalize to defuse the macOS /var → /private/var symlink so the
        // write-root and read-root canonicalize identically (matches the wiring
        // test-harness pattern).
        let workspace = std::fs::canonicalize(tmp.path()).unwrap();
        let root = workspace.join(".agent");

        let md = "---\nname: alpha\n---\n# Alpha\n\nThe alpha skill greets the user by name.\n\nMore detail below.\n";
        write_skill(&root, "alpha", 2, md).await;

        let reader = DiskSkillSummaryReader::new(root.clone());
        let entries = reader.list_skill_summaries("agent:ignored").await;
        assert_eq!(entries.len(), 1, "exactly one visible skill");
        let e = &entries[0];
        assert_eq!(e.name, "alpha", "name == skill_id");
        assert_eq!(
            e.summary, "The alpha skill greets the user by name.",
            "summary == first-paragraph extract (frontmatter + heading skipped)"
        );
        assert_eq!(e.score, 2.0_f32, "score == version as f32");
    }

    /// RDR-2 — a root with no `.agent/.agent/skills` dir → empty Vec (graceful
    /// degrade, byte-identical to `StubSkillSummary`).
    #[tokio::test]
    async fn rdr2_missing_skills_dir_yields_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = std::fs::canonicalize(tmp.path()).unwrap();
        // Nothing written — no skills dir exists.
        let reader = DiskSkillSummaryReader::new(workspace.join(".agent"));
        let entries = reader.list_skill_summaries("agent:a").await;
        assert!(
            entries.is_empty(),
            "no skills dir → empty (≡ StubSkillSummary)"
        );
    }

    /// RDR-3 — two skills at distinct SMALL versions carry distinct `score ==
    /// version` (the deterministic signal the SYS-AC-081 harvest asserts
    /// version-ordered truncation against; small versions keep `u32→f32` exact).
    #[tokio::test]
    async fn rdr3_score_reflects_version() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = std::fs::canonicalize(tmp.path()).unwrap();
        let root = workspace.join(".agent");
        write_skill(&root, "low", 1, "Low skill summary paragraph.\n").await;
        write_skill(&root, "high", 3, "High skill summary paragraph.\n").await;

        let reader = DiskSkillSummaryReader::new(root);
        let entries = reader.list_skill_summaries("agent:a").await;
        assert_eq!(entries.len(), 2);
        let high = entries
            .iter()
            .find(|e| e.name == "high")
            .expect("high present");
        let low = entries
            .iter()
            .find(|e| e.name == "low")
            .expect("low present");
        assert_eq!(high.score, 3.0_f32);
        assert_eq!(low.score, 1.0_f32);
        assert!(
            high.score > low.score,
            "higher version → higher score (kept first under truncation)"
        );
    }

    // ── identity satellite — DiskAgentIdentityReader unit tests ──

    /// IDR-1 — full `.agent/AGENTS.md` body, headings and later sections kept.
    #[tokio::test]
    async fn idr1_reader_projects_full_document() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = std::fs::canonicalize(tmp.path()).unwrap();
        let root = workspace.join(".agent");
        std::fs::create_dir_all(&root).unwrap();
        let body = "# Researcher\n\nYou are a research agent that cites sources.\n\n## Guidelines\n\nAlways cite sources.\n";
        std::fs::write(root.join("AGENTS.md"), body).unwrap();

        let reader = DiskAgentIdentityReader::new(root);
        let document = reader
            .agents_md_summary("agent:ignored")
            .await
            .expect("AGENTS.md present → Some");
        assert_eq!(
            document,
            body.trim(),
            "full document, not a first-paragraph extract"
        );
        assert!(
            document.contains("Always cite sources."),
            "later sections must survive"
        );
    }

    /// IDR-2 — missing file → None (≡ StubAgentIdentity).
    #[tokio::test]
    async fn idr2_missing_agents_md_yields_none() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = std::fs::canonicalize(tmp.path()).unwrap();
        let reader = DiskAgentIdentityReader::new(workspace.join(".agent"));
        assert!(
            reader.agents_md_summary("agent:a").await.is_none(),
            "no AGENTS.md → None"
        );
    }

    /// IDR-3 — a symlink at AGENTS.md is refused (never followed).
    #[cfg(unix)]
    #[tokio::test]
    async fn idr3_symlink_agents_md_yields_none() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = std::fs::canonicalize(tmp.path()).unwrap();
        let root = workspace.join(".agent");
        std::fs::create_dir_all(&root).unwrap();
        let secret = workspace.join("secret.txt");
        std::fs::write(&secret, "should never leak into identity").unwrap();
        std::os::unix::fs::symlink(&secret, root.join("AGENTS.md")).unwrap();

        let reader = DiskAgentIdentityReader::new(root);
        assert!(
            reader.agents_md_summary("agent:a").await.is_none(),
            "symlink AGENTS.md must not be followed"
        );
    }

    /// IDR-4 — `agents_md_for_workspace` reads `{workspace}/.agent/AGENTS.md`.
    #[tokio::test]
    async fn idr4_for_workspace_reads_child_agents_md() {
        let tmp = tempfile::tempdir().unwrap();
        let workspace = std::fs::canonicalize(tmp.path()).unwrap();
        let child_ws = workspace.join("children").join("researcher");
        std::fs::create_dir_all(child_ws.join(".agent")).unwrap();
        std::fs::write(
            child_ws.join(".agent").join("AGENTS.md"),
            "# Child\n\nDo research.\n",
        )
        .unwrap();

        let reader = DiskAgentIdentityReader::new(workspace.join(".agent"));
        let document = reader
            .agents_md_for_workspace(&child_ws)
            .await
            .expect("child AGENTS.md present → Some");
        assert!(document.contains("Do research."));
        assert!(
            reader
                .agents_md_for_workspace(&workspace.join("missing"))
                .await
                .is_none(),
            "missing child workspace → None"
        );
    }

    #[test]
    fn the_follow_up_verdict_is_the_one_word_an_answer_holds() {
        for (answer, verdict) in [
            ("follow-up", Some(true)),
            ("Follow-up.", Some(true)),
            ("  **follow-up**", Some(true)),
            ("follow up", Some(true)),
            ("Followup", Some(true)),
            ("new", Some(false)),
            ("New topic", Some(false)),
            ("It is a follow-up", Some(true)),
            ("This starts a new topic", Some(false)),
            ("Following the exchange, this is new.", Some(false)),
            ("It is a follow-up, not new", None),
            // An answer that repeats the choice, or turns a word around, is no answer.
            ("Follow-up or new: new", None),
            ("New? No \u{2014} it follows up.", None),
            ("follow-up, since it goes on with the plan", Some(true)),
            // A negation may turn the word it holds around: no answer.
            ("Not a follow-up.", None),
            ("It isn\u{2019}t new", None),
            ("I don't think it's a follow-up.", None),
            ("It can\u{2019}t be new", None),
            ("This cannot be new", None),
            ("No, it is new.", None),
            ("I wouldn't call it a follow-up.", None),
            ("It hasn\u{2019}t been a follow-up", None),
            ("It shouldnt count as a follow-up", None),
            ("None of it is a follow-up.", None),
            ("Nothing to follow up", None),
            ("A separate question, without any follow-up", None),
            ("Hardly a follow-up", None),
            // A word that only ends in "nt" is no negation.
            ("The current plan's follow-up", Some(true)),
            ("Newly asked: unsure", None),
            ("", None),
            ("unsure", None),
        ] {
            assert_eq!(read_follow_up_verdict(answer), verdict, "{answer:?}");
        }
    }

    #[test]
    fn the_follow_up_prompt_holds_the_exchange_and_the_message() {
        let prompt = follow_up_prompt("and the cost?", "Request: plan it\nAnswer: done");
        assert!(prompt.contains("Request: plan it\nAnswer: done\n\nNew message: and the cost?"));
        assert!(prompt.ends_with("Reply with one word: follow-up or new."));
    }

    #[test]
    fn pick_routing_candidate_prefers_exact_then_contained() {
        let cands = vec!["task-a".into(), "task-b".into()];
        assert_eq!(pick_routing_candidate("task-b", &cands), "task-b");
        assert_eq!(
            pick_routing_candidate("I pick task-a thanks", &cands),
            "task-a"
        );
        assert_eq!(pick_routing_candidate("no match", &cands), "task-a");
        assert_eq!(pick_routing_candidate("", &[]), "");
    }

    #[tokio::test]
    async fn disk_l5_reads_related_syntheses_and_skips_current_task() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let dir = root.clone();
        std::fs::create_dir_all(dir.join("syntheses")).unwrap();
        let yaml = "\
generated_at: \"2026-11-14T22:13:20Z\"
topics:
  - slug: pricing
    path: syntheses/pricing.md
    summary: Prices rose.
    entries: 3
    freshness: fresh
    issues: null
  - slug: vendors
    path: syntheses/vendors.md
    summary: Two vendors disagree.
    entries: 2
    freshness: fresh
    issues: contested
task_syntheses:
  - task_id: task-a
    path: syntheses/task-a.md
    summary: A.
    freshness: fresh
    derived_topics: []
  - task_id: task-b
    path: syntheses/task-b.md
    summary: B.
    freshness: fresh
    derived_topics: []
  - task_id: task-c
    path: ../task-c.md
    summary: C.
    freshness: fresh
    derived_topics: []
";
        std::fs::write(dir.join("_knowledge_map.yaml"), yaml).unwrap();
        std::fs::write(dir.join("syntheses/task-a.md"), "brief of A").unwrap();
        std::fs::write(dir.join("syntheses/task-b.md"), "brief of B").unwrap();
        std::fs::write(dir.join("syntheses/pricing.md"), "pricing topic").unwrap();
        std::fs::write(dir.join("syntheses/vendors.md"), "vendors topic").unwrap();
        std::fs::write(dir.join("task-c.md"), "brief of C").unwrap();

        let reader = DiskL5SynthesisReader::new(root, "root");
        let related = reader.read_syntheses("root", "task-a").await.unwrap();
        assert!(
            related
                .iter()
                .any(|s| s.task_id == "task-b" && s.body.contains("brief of B")),
            "current task is skipped; sibling brief is kept: {related:?}"
        );
        assert!(
            related.iter().all(|s| s.task_id != "task-a"),
            "current task must not appear as a related brief"
        );
        let all = reader.read_syntheses("root", "").await.unwrap();
        assert_eq!(
            all.iter().map(|s| s.task_id.as_str()).collect::<Vec<_>>(),
            vec!["task-a", "task-b", "pricing"],
            "every synthesis, but not a contested topic's nor a path outside syntheses/"
        );
    }

    /// `task`'s turn index, at `<root>/<task>/turn-index.yaml`.
    fn write_turn_index(root: &std::path::Path, task: &str, turns: Vec<TurnEntry>) {
        let index = TurnIndex {
            meta: TurnIndexMeta {
                last_epoch_turn: 0,
                last_epoch_at: String::new(),
            },
            turns,
            epochs: vec![],
        };
        let dir = root.join(task);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("turn-index.yaml"),
            serde_yml::to_string(&index).unwrap(),
        )
        .unwrap();
    }

    /// PRD §11.3.1 ("task_id != 当前 task"): recall leaves the turn's own task
    /// out BEFORE it cuts its lists. Six turns of the current task are the most similar to the
    /// query; the default partition's turn and another task's turn still make the list, and
    /// three other tasks' briefs fill the related tasks. A turn in no task runs in the default
    /// partition, which is left out the same way; the plain search leaves nothing out.
    #[tokio::test]
    async fn sqlite_index_recall_leaves_the_turns_own_task_out_before_it_cuts() {
        use advance_context_engine::UnifiedSearchPort as _;
        let idx = Arc::new(InMemorySqliteIndex::default());
        for n in 1..=6 {
            idx.upsert_turn(turn_row(
                "task-a",
                n,
                &format!("a{n}"),
                &[1.0, 0.0],
                &format!("2026-11-22T00:00:0{n}Z"),
            ));
        }
        idx.upsert_turn(turn_row(
            "task-b",
            1,
            "b1",
            &[0.9, 0.1],
            "2026-11-22T00:00:07Z",
        ));
        idx.upsert_turn(turn_row(
            "_agent-root",
            1,
            "a turn no task was settled for",
            &[1.0, 0.0],
            "2026-11-22T00:00:08Z",
        ));
        for (task, x) in [
            ("task-a", 1.0),
            ("task-b", 0.95),
            ("task-c", 0.9),
            ("task-d", 0.85),
        ] {
            idx.upsert_task(task_row(
                task,
                &format!("brief {task}"),
                &[x, 1.0 - x],
                None,
            ));
        }
        // The default partition is no related task, however close its brief.
        idx.upsert_task(task_row(
            "_agent-root",
            "its latest digest",
            &[1.0, 0.0],
            None,
        ));
        let aliases = vec!["root".to_string()];
        let recall = SqliteIndexRecall::new(idx, "root", &aliases);
        let ids = |res: &UnifiedSearchResult| {
            (
                res.turns.iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
                res.tasks
                    .iter()
                    .map(|t| t.task_id.clone())
                    .collect::<Vec<_>>(),
            )
        };

        let res = recall
            .search_other_tasks("root", "q", &[1.0, 0.0], Some("task-a"))
            .await
            .unwrap();
        let (turns, tasks) = ids(&res);
        assert_eq!(turns, vec!["_agent-root#turn-1", "task-b#turn-1"]);
        assert_eq!(res.turns[1].turn, Some(1));
        assert_eq!(tasks, vec!["task-b", "task-c", "task-d"]);

        let res = recall
            .search_other_tasks("root", "q", &[1.0, 0.0], None)
            .await
            .unwrap();
        let (turns, tasks) = ids(&res);
        assert_eq!(
            turns,
            vec![
                "task-a#turn-6",
                "task-a#turn-5",
                "task-a#turn-4",
                "task-a#turn-3",
                "task-a#turn-2"
            ]
        );
        assert_eq!(tasks, vec!["task-a", "task-b", "task-c"]);

        let res = recall.search("root", "q", &[1.0, 0.0]).await.unwrap();
        let (turns, _) = ids(&res);
        assert_eq!(
            turns,
            vec![
                "_agent-root#turn-1",
                "task-a#turn-6",
                "task-a#turn-5",
                "task-a#turn-4",
                "task-a#turn-3"
            ]
        );
    }

    /// The current task is the agent's task with the latest `last_turn_at`: a later turn in
    /// a default partition or an `auto:` task leaves it as it was, and another agent's task
    /// is not its. An agent with no task has none, and so has one the port does not serve.
    #[tokio::test]
    async fn sqlite_index_recall_names_the_task_of_the_agents_latest_turn() {
        let idx = Arc::new(InMemorySqliteIndex::default());
        let aliases = vec!["root".to_string()];
        let recall = SqliteIndexRecall::new(idx.clone(), "root", &aliases);
        assert_eq!(recall.current_task("root").await.unwrap(), None);
        let at = |task: &str, agent: &str, time: &str| TaskIndexRow {
            agent_id: agent.into(),
            last_turn_at: time.into(),
            ..task_row(task, "a brief", &[1.0, 0.0], None)
        };
        idx.upsert_task(at("task-a", "root", "2026-11-22T10:00:00Z"));
        idx.upsert_task(at("task-b", "root", "2026-11-22T10:05:00Z"));
        idx.upsert_task(at("task-c", "root", "2026-11-22T09:00:00Z"));
        // Later, but none a turn runs in by default: a default partition, an auto task,
        // a row whose time does not parse, another agent's task.
        idx.upsert_task(at("_agent-root", "root", "2026-11-22T11:00:00Z"));
        idx.upsert_task(at("auto:root", "root", "2026-11-22T11:00:00Z"));
        idx.upsert_task(at("task-d", "root", "not a time"));
        idx.upsert_task(at("task-other", "child", "2026-11-22T12:00:00Z"));
        assert_eq!(
            recall.current_task("root").await.unwrap().as_deref(),
            Some("task-b")
        );
        assert_eq!(recall.active_tasks_count("root").await, Some(4));
        // Once task-b is completed, current_task moves to the latest active task (task-a)
        // and active_tasks_count drops to 3.
        let mut finished = at("task-b", "root", "2026-11-22T10:05:00Z");
        finished.status = "completed".into();
        idx.upsert_task(finished);
        assert_eq!(
            recall.current_task("root").await.unwrap().as_deref(),
            Some("task-a")
        );
        assert_eq!(recall.active_tasks_count("root").await, Some(3));
        assert_eq!(recall.current_task("stranger").await.unwrap(), None);
    }

    /// After the agent's embedding model changes, its task briefs are of the old model
    /// until the upkeep re-embeds them: routing cannot settle (an error, so the turn runs
    /// in the current task) rather than finding no task and minting one. An agent with no
    /// task brief vector routes as before: nothing to compare, so a new task. A default
    /// partition's or an `auto:` task's brief does not count.
    #[tokio::test]
    async fn sqlite_index_recall_cannot_route_without_a_brief_of_the_query_model() {
        let idx = Arc::new(InMemorySqliteIndex::default());
        let source: QueryVectorModel = Arc::new(|vector: &[f32]| match vector {
            [x, _] if *x == 1.0 => Some("embed-old".to_string()),
            [x, _] if *x == 2.0 => Some("embed-new".to_string()),
            _ => None,
        });
        let aliases = vec!["root".to_string()];
        let recall = SqliteIndexRecall::new(idx.clone(), "root", &aliases).with_query_model(source);
        let new_query = [2.0, 0.0];

        // No task yet, or only briefs routing never enters: no candidate, no error.
        assert!(recall
            .top_n_by_similarity("root", &new_query, 5)
            .await
            .unwrap()
            .is_empty());
        idx.upsert_task(task_row("_agent-root", "b", &[1.0, 0.0], Some("embed-old")));
        idx.upsert_task(task_row("auto:root", "b", &[1.0, 0.0], Some("embed-old")));
        let mut no_vector = task_row("task-blank", "b", &[1.0, 0.0], None);
        no_vector.brief_embedding = None;
        idx.upsert_task(no_vector);
        assert!(recall
            .top_n_by_similarity("root", &new_query, 5)
            .await
            .unwrap()
            .is_empty());

        // A task whose brief is of the old model: no comparable brief.
        idx.upsert_task(task_row(
            "task-a",
            "brief a",
            &[1.0, 0.0],
            Some("embed-old"),
        ));
        assert!(recall
            .top_n_by_similarity("root", &new_query, 5)
            .await
            .is_err());
        // The old model's queries still compare with it.
        let old = recall
            .top_n_by_similarity("root", &[1.0, 0.0], 5)
            .await
            .unwrap();
        let ids: Vec<&str> = old.iter().map(|hit| hit.task_id.as_str()).collect();
        assert_eq!(ids, ["auto:root", "task-a"]);

        // An `auto:` task re-embedded first is no comparable brief: routing never enters it.
        idx.upsert_task(task_row("auto:root", "b", &[1.0, 0.0], Some("embed-new")));
        assert!(recall
            .top_n_by_similarity("root", &new_query, 5)
            .await
            .is_err());

        // Once one brief is of the new model, routing compares with it again.
        idx.upsert_task(task_row(
            "task-b",
            "brief b",
            &[1.0, 0.0],
            Some("embed-new"),
        ));
        let new = recall
            .top_n_by_similarity("root", &new_query, 5)
            .await
            .unwrap();
        let ids: Vec<&str> = new.iter().map(|hit| hit.task_id.as_str()).collect();
        assert_eq!(ids, ["auto:root", "task-b"]);
    }

    /// PRD §11.3.5 "再用 retention_score rerank": with the tasks' turn indexes, every turn recall
    /// finds is scored by the retention formula from what its task's index records of it — a
    /// critical, corrected, often referenced turn well above a plain old one — and a turn its
    /// task's index does not hold stays unscored, as does every turn without the indexes.
    #[tokio::test]
    async fn sqlite_index_recall_scores_the_turns_it_finds_by_retention() {
        use advance_context_engine::UnifiedSearchPort as _;
        let tmp = tempfile::tempdir().unwrap();
        let mut key = entry("task-b", 1, "b1", "2026-11-22T00:00:00Z");
        key.importance = Importance::Critical;
        key.has_user_correction = true;
        key.reference_count = 12;
        let plain = entry("task-b", 2, "b2", "2026-01-01T00:00:00Z");
        write_turn_index(tmp.path(), "task-b", vec![key, plain]);

        let idx = Arc::new(InMemorySqliteIndex::default());
        idx.upsert_turn(turn_row(
            "task-b",
            1,
            "b1",
            &[1.0, 0.0],
            "2026-11-22T00:00:01Z",
        ));
        idx.upsert_turn(turn_row(
            "task-b",
            2,
            "b2",
            &[1.0, 0.0],
            "2026-11-22T00:00:02Z",
        ));
        idx.upsert_turn(turn_row(
            "task-c",
            1,
            "c1",
            &[1.0, 0.0],
            "2026-11-22T00:00:03Z",
        ));
        let aliases = vec!["root".to_string()];
        let history = Arc::new(CapMemoryHistoryReader::new(
            tmp.path().to_path_buf(),
            aliases.clone(),
        ));
        let recall =
            SqliteIndexRecall::new(idx.clone(), "root", &aliases).with_task_history(history);
        let res = recall
            .search_other_tasks("root", "q", &[1.0, 0.0], Some("task-a"))
            .await
            .unwrap();
        let score = |id: &str| {
            res.turns
                .iter()
                .find(|t| t.id == id)
                .and_then(|t| t.retention)
        };
        let key = score("task-b#turn-1").expect("scored");
        let plain = score("task-b#turn-2").expect("scored");
        assert!(key > plain, "{key} {plain}");
        assert!(key >= 0.5, "a key turn may load whole: {key}");
        assert_eq!(score("task-c#turn-1"), None, "task-c keeps no index");

        let bare = SqliteIndexRecall::new(idx, "root", &aliases);
        let res = bare.search("root", "q", &[1.0, 0.0]).await.unwrap();
        assert_eq!(res.turns.len(), 3);
        assert!(res.turns.iter().all(|t| t.retention.is_none()));
    }

    /// PRD §11.3.5 "同 Task 较早历史": a task's turns are searched two ways — the most similar to
    /// the query vector (rows of the query's model only) and the ones sharing the query's
    /// keywords, a keyword weighing less the more of the task's digests carry it — and only
    /// that task's rows come. An empty task id is the agent's default partition; an unknown
    /// agent searches nothing.
    #[tokio::test]
    async fn sqlite_index_recall_searches_a_tasks_turns_by_meaning_and_by_keyword() {
        use advance_context_engine::UnifiedSearchPort as _;
        let idx = Arc::new(InMemorySqliteIndex::default());
        let rows = [
            ("task-a", 1, "chose a launch date", [1.0, 0.0], "embed-a"),
            (
                "task-a",
                2,
                "the pricing tiers are final",
                [0.0, 1.0],
                "embed-a",
            ),
            ("task-a", 3, "lunch order", [0.0, 1.0], "embed-a"),
            ("task-a", 4, "an old vector", [1.0, 0.0], "embed-b"),
            ("task-b", 1, "pricing elsewhere", [1.0, 0.0], "embed-a"),
            (
                "_agent-root",
                1,
                "pricing by default",
                [1.0, 0.0],
                "embed-a",
            ),
        ];
        for (task, turn, digest, vector, model) in rows {
            let mut row = turn_row(task, turn, digest, &vector, "2026-11-22T00:00:00Z");
            row.embedding_model = Some(model.into());
            idx.upsert_turn(row);
        }
        let source: QueryVectorModel = Arc::new(|_: &[f32]| Some("embed-a".to_string()));
        let aliases = vec!["root".to_string(), "agent:root".to_string()];
        let recall = SqliteIndexRecall::new(idx, "root", &aliases).with_query_model(source);
        let found = |hits: Option<Vec<TurnHit>>| -> Vec<(String, u64)> {
            hits.expect("the port searches a task's turns")
                .into_iter()
                .map(|h| (h.task_id, h.turn.expect("a turn number")))
                .collect()
        };
        let a = |turn: u64| ("task-a".to_string(), turn);

        // One of each half: turn 1 is the most similar (turn 4 is as close, but of another
        // model), turn 2 shares the rarest words ("pricing", "the").
        let hits = recall
            .search_task_turns(
                "agent:root",
                "task-a",
                "the pricing for the launch",
                &[1.0, 0.0],
                1,
            )
            .await
            .unwrap();
        assert_eq!(found(hits.clone()), vec![a(1), a(2)]);
        let hits = hits.unwrap();
        assert_eq!(
            hits[1].snippet.as_deref(),
            Some("the pricing tiers are final")
        );
        assert_eq!(hits[1].id, "task-a#turn-2");

        // Without a query vector, the keyword half alone — and it reads every row of the task,
        // whatever model its vector is of.
        let hits = recall
            .search_task_turns("root", "task-a", "an old pricing", &[], 5)
            .await
            .unwrap();
        assert_eq!(found(hits), vec![a(4), a(2)]);

        // An empty task id: the default partition. A keyword every digest of the task carries
        // weighs nothing.
        let hits = recall
            .search_task_turns("root", "", "pricing", &[1.0, 0.0], 5)
            .await
            .unwrap();
        assert_eq!(found(hits), vec![("_agent-root".to_string(), 1)]);
        let hits = recall
            .search_task_turns("root", "", "pricing", &[], 5)
            .await
            .unwrap();
        assert!(found(hits).is_empty());

        // An unknown agent, or no candidates wanted: nothing.
        let hits = recall
            .search_task_turns("agent:other", "task-a", "pricing", &[1.0, 0.0], 5)
            .await
            .unwrap();
        assert!(found(hits).is_empty());
        let hits = recall
            .search_task_turns("root", "task-a", "pricing", &[1.0, 0.0], 0)
            .await
            .unwrap();
        assert!(found(hits).is_empty());
    }

    /// ⑯ beyond the recent window reads a task's turns by their numbers, each whole as the
    /// window's turns are read; a number the index does not hold, or an unsafe task id,
    /// reads nothing.
    #[tokio::test]
    async fn the_history_reader_reads_turns_by_their_numbers() {
        use advance_context_engine::RecentTurnsReader as _;
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("t1");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(advance_shared_types::turn_log::TURN_LOG_FILENAME),
            concat!(
                "{\"turn\":1,\"seq\":0,\"ts\":\"t\",\"role\":\"user\",\"content\":\"one\"}\n",
                "{\"turn\":1,\"seq\":1,\"ts\":\"t\",\"role\":\"assistant\",\"content\":\"done one\"}\n",
                "{\"turn\":2,\"seq\":0,\"ts\":\"t\",\"role\":\"user\",\"content\":\"two\"}\n",
                "{\"turn\":2,\"seq\":1,\"ts\":\"t\",\"role\":\"assistant\",\"content\":\"done two\"}\n",
                "{\"turn\":3,\"seq\":0,\"ts\":\"t\",\"role\":\"user\",\"content\":\"three\"}\n",
                "{\"turn\":3,\"seq\":1,\"ts\":\"t\",\"role\":\"assistant\",\"content\":\"done three\"}\n",
            ),
        )
        .unwrap();
        let turns = (1..=3u32)
            .map(|n| {
                let mut e = entry("t1", n, &format!("turn {n}"), "2026-11-22T10:00:00Z");
                e.log_offset = LogOffset {
                    start_line: 2 * n - 1,
                    end_line: 2 * n,
                };
                e
            })
            .collect();
        write_turn_index(tmp.path(), "t1", turns);
        let reader =
            CapMemoryHistoryReader::new(tmp.path().to_path_buf(), vec!["root".to_string()]);
        let read = reader.read_turns("root", "t1", &[3, 1]).await.unwrap();
        let got: Vec<(u64, usize)> = read.iter().map(|t| (t.turn_id, t.messages.len())).collect();
        assert_eq!(got, [(1, 2), (3, 2)]);
        assert_eq!(read[1].messages[1].content, "done three");
        assert!(reader
            .read_turns("root", "t1", &[9])
            .await
            .unwrap()
            .is_empty());
        assert!(reader
            .read_turns("root", "../t1", &[1])
            .await
            .unwrap()
            .is_empty());
    }
}

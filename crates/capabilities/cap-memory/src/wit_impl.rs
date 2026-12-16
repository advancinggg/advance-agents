//! 5 `HostFunctionHandler` impls for the `agent-memory` WIT interface
//! (MODULE-011 §1.3.1 + `runtime/wit/advance.wit`). Slice B.
//!
//! WIT result encoding:
//! - `remember` returns `result<memory-id, memory-error>` — non-unit OK arm →
//!   `Val::Result(Ok(Some(Box::new(Val::String(id)))))`.
//! - `recall` / `recall-at` return `result<list<memory-entry>, memory-error>` —
//!   non-unit OK arm with a list payload.
//! - `forget` / `rollback-memory` return `result<_, memory-error>` — UNIT OK
//!   arm → `Val::Result(Ok(None))`. NEVER `Some(payload)` (Wasmtime 43 rejects
//!   `Some` for a unit OK arm).
//! - Errors always lower as `Val::Result(Err(Some(Box::new(memory_error))))`.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use advance_runtime::host_registry::{HostCallContext, HostCallError, HostFunctionHandler};
use advance_shared_types::traits::{EventBusEmit, RememberContentPolicy, RememberDecision};
use uuid::Uuid;
use wasmtime::component::Val;

use crate::clock::{Clock, SystemClock};
use crate::events;

use crate::knowledge::{MemoryEntry, MemorySource, MemoryStatus, MemoryType};
use crate::l6::cursor::L6CursorStore;
use crate::persistence::{parse_knowledge_jsonl, KNOWLEDGE_JSONL_FILENAME};
use crate::rollback::{
    check_views, map_differs, remove_l6_views, remove_map, restore_views_into, MemorySnapshot,
    RollbackPorts,
};
use crate::store::{ForgetError, MemoryStore};
use crate::wit_error::{wit_memory_error_to_val, WitMemoryError};

/// DoS bounds enforced at every WIT-host-fn entry BEFORE allocating the Val
/// conversion. Mirrors the cap-fs MAX_PATH_BYTES / MAX_READ_BYTES pattern.
/// Round-13 adversarial-fix #2: previously every string + list parameter was
/// unbounded, allowing a guest to allocate arbitrary host RAM per call.

/// 1 MiB content cap on `remember(content)`. Above this, the handler rejects
/// before mutating the store. Generous for natural-language memory entries;
/// stricter than the underlying schema (`MemoryEntry.content: String` is
/// unbounded) precisely because the WIT boundary is the trust boundary.
pub const MAX_CONTENT_BYTES: usize = 1024 * 1024;

/// Per-tag max length (256 bytes). Matches typical CONTRACT-001 spec-string
/// caps in MODULE-001.
pub const MAX_TAG_BYTES: usize = 256;

/// Max tags per `remember` call (256). Bounds the `Vec<Val::String>`
/// expansion AND the persistent `MemoryEntry.tags` Vec size.
pub const MAX_TAGS_COUNT: usize = 256;

/// MODULE-005-AC-29 producer-boundary scan admission control: the maximum number of
/// CONCURRENT policy scans (each runs on a tokio blocking thread). A burst of large
/// `remember()` calls beyond this bound FAILS OPEN — the scan is skipped and the write
/// proceeds — rather than saturating the shared blocking pool. Availability of the write
/// path outranks best-effort enforcement (a producer-boundary heuristic, not a security
/// boundary). Only consulted when a policy is wired (`None` path never touches it).
const MAX_CONCURRENT_SCANS: usize = 8;

/// 64 KiB cap on `recall(query)` + `recall-at(query)`. Bounds the
/// `to_lowercase()` allocation per call.
pub const MAX_QUERY_BYTES: usize = 64 * 1024;

/// 64-byte cap on `recall-at(timestamp)` / `rollback-memory(timestamp)` —
/// well above any RFC3339-ish format (`YYYY-MM-DDTHH:MM:SS.sss±HH:MM` is
/// 29 chars).
pub const MAX_TIMESTAMP_BYTES: usize = 64;

/// Cap recall result size at 1024 entries per call. `limit == 0` is also
/// mapped to this cap (round-13 adversarial-fix #3 — previously `0` resolved
/// to `usize::MAX`, returning the entire bucket cloned).
pub const MAX_RECALL_LIMIT: u32 = 1024;

/// Loosely validate that a timestamp string starts with `YYYY-MM-DDT`. Slice
/// B is deliberately lenient (no full RFC3339 parser, no chrono dep), but a
/// minimal shape check protects against accidental empty / wildcard inputs
/// from a guest that would cause `recall-at` / `rollback-memory` to
/// pathologically lex-compare against unrelated `created_at` strings.
fn validate_timestamp_shape(ts: &str) -> Result<(), WitMemoryError> {
    if ts.len() < 11 || ts.len() > MAX_TIMESTAMP_BYTES {
        return Err(WitMemoryError::StorageError(format!(
            "timestamp length {} outside [11, {}]",
            ts.len(),
            MAX_TIMESTAMP_BYTES
        )));
    }
    let bytes = ts.as_bytes();
    // YYYY-MM-DDT prefix check (positions 0-3 digits, 4 dash, 5-6 digits, 7 dash, 8-9 digits, 10 T).
    let valid_prefix = bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit()
        && bytes[4] == b'-'
        && bytes[5].is_ascii_digit()
        && bytes[6].is_ascii_digit()
        && bytes[7] == b'-'
        && bytes[8].is_ascii_digit()
        && bytes[9].is_ascii_digit()
        && bytes[10] == b'T';
    if !valid_prefix {
        return Err(WitMemoryError::StorageError(format!(
            "timestamp '{ts}' does not match YYYY-MM-DDT… shape"
        )));
    }
    Ok(())
}

/// Format a [`Clock`]'s `now()` as a SECOND-granularity `Z`-form RFC3339 string
/// for [`MemoryEntry::created_at`] (slice m011-memory-persist, AC-42).
///
/// Uses `to_rfc3339_opts(Secs, true)` → e.g. `2026-06-06T08:59:43Z`. Two format
/// decisions, both forced by the fact that `created_at` is compared
/// **lexicographically** (raw string) in `recall_at`/`rollback`
/// (`store.rs::recall_at`/`rollback`):
/// 1. **`Z` form, not `+00:00`** (the `true` arg): bare `to_rfc3339()` emits
///    `+00:00`, which would mis-order against the `Z`-form timestamps used
///    everywhere else.
/// 2. **SECOND granularity, not millis** (`Secs`): every `created_at` in the
///    `knowledge.jsonl` schema is second-granularity `Z` (knowledge.rs examples
///    `2026-03-23T10:00:00Z`, all store.rs/test fixtures, the mechanical-digest
///    stub). A millis form (`…43.123Z`) is NOT lexicographically monotonic
///    against a second-granularity bound (`…43Z`), because `'.'` (0x2E) sorts
///    before `'Z'` (0x5A) — so `…43.123Z` < `…43Z`, mis-classifying a
///    same-second entry at a same-second `recall_at`/`rollback` boundary.
///    Matching the schema's second granularity keeps the lexical compare
///    order-preserving for all `created_at`↔`created_at` comparisons.
///
/// No new `chrono` dep — uses the `advance_shared_types::chrono` re-export.
///
/// Slice m011-mem-product: delegates to the shared
/// [`crate::clock::clock_now_rfc3339_z`] helper (byte-identical to the prior
/// inline body) so the remember-handler and the mechanical-digest fallback
/// emit the IDENTICAL `created_at` form.
fn created_at_now(clock: &dyn Clock) -> String {
    crate::clock::clock_now_rfc3339_z(clock)
}

fn ok_payload(payload: Val) -> Vec<Val> {
    vec![Val::Result(Ok(Some(Box::new(payload))))]
}

fn ok_unit() -> Vec<Val> {
    vec![Val::Result(Ok(None))]
}

fn err_variant(err: &WitMemoryError) -> Vec<Val> {
    vec![Val::Result(Err(Some(Box::new(wit_memory_error_to_val(
        err,
    )))))]
}

fn entry_to_val(e: &MemoryEntry) -> Val {
    Val::Record(vec![
        ("id".to_string(), Val::String(e.id.clone())),
        ("content".to_string(), Val::String(e.content.clone())),
        (
            "tags".to_string(),
            Val::List(e.tags.iter().cloned().map(Val::String).collect()),
        ),
        ("created-at".to_string(), Val::String(e.created_at.clone())),
        ("score".to_string(), Val::Option(None)),
        (
            "type".to_string(),
            Val::Option(Some(Box::new(Val::String(memory_type_to_string(
                &e.entry_type,
            ))))),
        ),
        (
            "status".to_string(),
            Val::Option(Some(Box::new(Val::String(memory_status_to_string(
                &e.status,
            ))))),
        ),
        (
            "task-origin".to_string(),
            match &e.task_origin {
                Some(s) => Val::Option(Some(Box::new(Val::String(s.clone())))),
                None => Val::Option(None),
            },
        ),
    ])
}

fn memory_type_to_string(t: &MemoryType) -> String {
    match t {
        MemoryType::Fact => "fact".into(),
        MemoryType::UserPreference => "user-preference".into(),
    }
}

fn memory_status_to_string(s: &MemoryStatus) -> String {
    match s {
        MemoryStatus::Active => "active".into(),
        MemoryStatus::Contested => "contested".into(),
        MemoryStatus::Orphaned => "orphaned".into(),
        MemoryStatus::Superseded => "superseded".into(),
        MemoryStatus::Forgotten => "forgotten".into(),
    }
}

/// Encode a [`MemoryEntry`] directly to its canonical WIT-field JSON representation
/// without constructing a Wasmtime `Val`.
pub fn memory_entry_to_json(e: &MemoryEntry) -> serde_json::Value {
    serde_json::json!({
        "content": e.content,
        "created-at": e.created_at,
        "id": e.id,
        "score": serde_json::Value::Null,
        "status": memory_status_to_string(&e.status),
        "tags": e.tags,
        "task-origin": e.task_origin,
        "type": memory_type_to_string(&e.entry_type),
    })
}

pub struct RememberHandler {
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
    /// Wall-clock source for `created_at` (slice m011-memory-persist, AC-42).
    /// Defaults to [`SystemClock`] via [`RememberHandler::new`] (so production
    /// — incl. the unchanged `register_agent_memory` call sites — gets real
    /// time with no signature change); tests inject a `MutableClock` via
    /// [`RememberHandler::with_clock`] for deterministic timestamps.
    clock: Arc<dyn Clock>,
    /// MODULE-005-AC-29 producer-boundary policy (CONTRACT-214). `None` (the
    /// default via [`RememberHandler::new`] / [`RememberHandler::with_clock`],
    /// and the legacy `register_agent_memory` / `_with_git` registrations) makes
    /// the `remember()` path byte-identical to the pre-guard behaviour. When
    /// `Some`, `call()` runs `check_content` on a blocking thread before building
    /// the entry and rejects raw file-resident bytes. See `register_agent_memory_with_git_and_policy`.
    policy: Option<Arc<dyn RememberContentPolicy>>,
    /// Admission control for the producer-boundary scan ([`MAX_CONCURRENT_SCANS`]
    /// permits). Bounds how many scans run concurrently on the tokio blocking pool so a
    /// burst of large `remember()` calls cannot starve it; over the bound the scan is
    /// skipped (fail-open). Never consulted when `policy` is `None`.
    scan_permits: Arc<tokio::sync::Semaphore>,
}

impl RememberHandler {
    /// Construct with the real [`SystemClock`] and NO producer-boundary policy.
    /// Signature UNCHANGED from the pre-AC-42 2-arg form — `register_agent_memory`
    /// + its call sites compile untouched; `policy = None` keeps the write path
    /// byte-identical.
    pub fn new(store: Arc<MemoryStore>, event_bus: Arc<dyn EventBusEmit + Send + Sync>) -> Self {
        Self {
            store,
            event_bus,
            clock: Arc::new(SystemClock),
            policy: None,
            scan_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SCANS)),
        }
    }

    /// Construct with an injected [`Clock`] (test seam — deterministic
    /// `created_at` via `MutableClock`). `policy = None` (byte-identical).
    pub fn with_clock(
        store: Arc<MemoryStore>,
        event_bus: Arc<dyn EventBusEmit + Send + Sync>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            event_bus,
            clock,
            policy: None,
            scan_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SCANS)),
        }
    }

    /// Construct with a producer-boundary policy (MODULE-005-AC-29 / CONTRACT-214).
    /// Uses the real [`SystemClock`]. Threaded in by
    /// [`crate::host_fn::register_agent_memory_with_git_and_policy`]; production
    /// supplies `Some(cap_lifecycle::WorkspaceFileResidentPolicy)`.
    pub fn with_policy(
        store: Arc<MemoryStore>,
        event_bus: Arc<dyn EventBusEmit + Send + Sync>,
        policy: Option<Arc<dyn RememberContentPolicy>>,
    ) -> Self {
        Self {
            store,
            event_bus,
            clock: Arc::new(SystemClock),
            policy,
            scan_permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SCANS)),
        }
    }

    /// Direct non-Wasmtime `remember` invocation for Layer-3 callables.
    pub async fn remember_direct(
        &self,
        ctx: &HostCallContext,
        content: String,
        tags: Vec<String>,
    ) -> Result<String, WitMemoryError> {
        if content.len() > MAX_CONTENT_BYTES {
            return Err(WitMemoryError::LimitExceeded(format!(
                "remember: content size {} exceeds MAX_CONTENT_BYTES ({})",
                content.len(),
                MAX_CONTENT_BYTES
            )));
        }
        if tags.len() > MAX_TAGS_COUNT {
            return Err(WitMemoryError::LimitExceeded(format!(
                "remember: tags count {} exceeds MAX_TAGS_COUNT ({})",
                tags.len(),
                MAX_TAGS_COUNT
            )));
        }
        for s in &tags {
            if s.len() > MAX_TAG_BYTES {
                return Err(WitMemoryError::LimitExceeded(format!(
                    "remember: tag length {} exceeds MAX_TAG_BYTES ({})",
                    s.len(),
                    MAX_TAG_BYTES
                )));
            }
        }
        if let Some(p) = &self.policy {
            if let Ok(_permit) = Arc::clone(&self.scan_permits).try_acquire_owned() {
                let p = Arc::clone(p);
                let agent = ctx.agent_id.clone();
                let content_for_policy = content.clone();
                let decision = tokio::task::spawn_blocking(move || {
                    p.check_content(&agent, &content_for_policy)
                })
                .await
                .unwrap_or(RememberDecision::Allow);
                if let RememberDecision::Reject(reason) = decision {
                    return Err(WitMemoryError::StorageError(reason));
                }
            }
        }
        let remember_ev = events::memory_remember_event(ctx, &content, &tags);
        let entry = MemoryEntry {
            id: Uuid::new_v4().to_string(),
            agent_id: ctx.agent_id.clone(),
            entry_type: MemoryType::Fact,
            content,
            tags,
            created_at: created_at_now(self.clock.as_ref()),
            task_origin: None,
            is_active: true,
            superseded_by: None,
            status: MemoryStatus::Active,
            supersession_reason: None,
            cluster_id: None,
            sources: vec![MemorySource::manual()],
        };
        let id = self.store.insert(&ctx.agent_id, entry)?;
        self.store.note_remembered(&ctx.agent_id, &id);
        self.event_bus.emit(remember_ev);
        Ok(id)
    }
}

impl HostFunctionHandler for RememberHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        params: Vec<Val>,
        results_len: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>> {
        let store = Arc::clone(&self.store);
        let bus = Arc::clone(&self.event_bus);
        let clock = Arc::clone(&self.clock);
        // Pre-clone the optional producer-boundary policy into an owned local before
        // `Box::pin` — the returned future is `'static`, so the async body may not
        // borrow through `self` (identical to store/bus/clock above). `None` ⇒ no clone.
        let policy = self.policy.clone();
        let scan_permits = Arc::clone(&self.scan_permits);
        Box::pin(async move {
            if results_len != 1 {
                return Err(HostCallError::HandlerError(format!(
                    "expected results_len == 1 for agent-memory.remember, got {results_len}"
                )));
            }
            let (content, tags) = match params.as_slice() {
                [Val::String(c), Val::List(t)] => {
                    // Round-13 adversarial-fix #2: bound EVERY guest-controlled
                    // allocation BEFORE any clone() lands in the host heap.
                    if c.len() > MAX_CONTENT_BYTES {
                        return Ok(err_variant(&WitMemoryError::LimitExceeded(format!(
                            "remember: content size {} exceeds MAX_CONTENT_BYTES ({})",
                            c.len(),
                            MAX_CONTENT_BYTES
                        ))));
                    }
                    if t.len() > MAX_TAGS_COUNT {
                        return Ok(err_variant(&WitMemoryError::LimitExceeded(format!(
                            "remember: tags count {} exceeds MAX_TAGS_COUNT ({})",
                            t.len(),
                            MAX_TAGS_COUNT
                        ))));
                    }
                    let mut tags = Vec::with_capacity(t.len());
                    for v in t {
                        match v {
                            Val::String(s) => {
                                if s.len() > MAX_TAG_BYTES {
                                    return Ok(err_variant(&WitMemoryError::LimitExceeded(
                                        format!(
                                            "remember: tag length {} exceeds MAX_TAG_BYTES ({})",
                                            s.len(),
                                            MAX_TAG_BYTES
                                        ),
                                    )));
                                }
                                tags.push(s.clone());
                            }
                            _ => {
                                return Ok(err_variant(&WitMemoryError::StorageError(
                                    "remember: tags list contained non-string element".into(),
                                )));
                            }
                        }
                    }
                    (c.clone(), tags)
                }
                _ => {
                    return Ok(err_variant(&WitMemoryError::StorageError(
                        "remember: expected (string, list<string>) params".into(),
                    )));
                }
            };
            // MODULE-005-AC-29 producer-boundary guard (CONTRACT-214). When a policy
            // is wired, reject `remember()` content detected as raw file-resident bytes
            // BEFORE building the event or inserting — so a rejected call emits no
            // `memory.remember` and writes nothing. The concrete policy does bounded
            // blocking FS I/O, so it runs on a blocking thread (off the async reactor);
            // a policy panic (`JoinError`) FAILS OPEN (Allow). `None` (default / legacy
            // registration) skips this whole block — byte-identical to the pre-guard path.
            if let Some(p) = &policy {
                // Admission control: only run the scan if a scan permit is free. Over
                // MAX_CONCURRENT_SCANS concurrent scans, `try_acquire_owned` errors and we
                // FAIL OPEN (skip the scan, allow the write) rather than queueing onto the
                // saturated blocking pool. The permit is held across the scan and released
                // when `_permit` drops at the end of this block.
                if let Ok(_permit) = Arc::clone(&scan_permits).try_acquire_owned() {
                    let p = Arc::clone(p);
                    let agent = ctx.agent_id.clone();
                    let content_for_policy = content.clone();
                    let decision = tokio::task::spawn_blocking(move || {
                        p.check_content(&agent, &content_for_policy)
                    })
                    .await
                    .unwrap_or(RememberDecision::Allow);
                    if let RememberDecision::Reject(reason) = decision {
                        return Ok(err_variant(&WitMemoryError::StorageError(reason)));
                    }
                }
            }
            // Build the bounded `memory.remember` event NOW (holds only a
            // ≤64-char preview + tags, NOT the full content) so it can be
            // emitted on the success arm without re-borrowing the
            // entry-consumed `content`. Emission is success-scoped.
            let remember_ev = events::memory_remember_event(&ctx, &content, &tags);
            let entry = MemoryEntry {
                id: Uuid::new_v4().to_string(),
                agent_id: ctx.agent_id.clone(),
                entry_type: MemoryType::Fact,
                content,
                tags,
                created_at: created_at_now(clock.as_ref()),
                task_origin: None,
                is_active: true,
                superseded_by: None,
                status: MemoryStatus::Active,
                supersession_reason: None,
                cluster_id: None,
                // PRD §11.1.2: written as outside a task; the turn's end traces it to the
                // turn when the turn ran in a task (`MemoryStore::note_remembered`).
                sources: vec![MemorySource::manual()],
            };
            match store.insert(&ctx.agent_id, entry) {
                Ok(id) => {
                    store.note_remembered(&ctx.agent_id, &id);
                    bus.emit(remember_ev);
                    Ok(ok_payload(Val::String(id)))
                }
                Err(e) => Ok(err_variant(&e.into())),
            }
        })
    }
}

pub struct RecallHandler {
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
}

impl RecallHandler {
    pub fn new(store: Arc<MemoryStore>, event_bus: Arc<dyn EventBusEmit + Send + Sync>) -> Self {
        Self { store, event_bus }
    }

    /// Direct non-Wasmtime `recall` invocation for Layer-3 callables.
    pub fn recall_direct(
        &self,
        ctx: &HostCallContext,
        query: &str,
        limit: u32,
    ) -> Result<Vec<MemoryEntry>, WitMemoryError> {
        if query.len() > MAX_QUERY_BYTES {
            return Err(WitMemoryError::LimitExceeded(format!(
                "recall: query length {} exceeds MAX_QUERY_BYTES ({})",
                query.len(),
                MAX_QUERY_BYTES
            )));
        }
        let capped = if limit == 0 || limit > MAX_RECALL_LIMIT {
            MAX_RECALL_LIMIT
        } else {
            limit
        };
        let hits = self.store.recall(&ctx.agent_id, query, capped);
        self.event_bus
            .emit(events::memory_recall_event(ctx, query, hits.len()));
        Ok(hits)
    }
}

impl HostFunctionHandler for RecallHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        params: Vec<Val>,
        results_len: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>> {
        let store = Arc::clone(&self.store);
        let bus = Arc::clone(&self.event_bus);
        Box::pin(async move {
            if results_len != 1 {
                return Err(HostCallError::HandlerError(format!(
                    "expected results_len == 1 for agent-memory.recall, got {results_len}"
                )));
            }
            let (query, limit) = match params.as_slice() {
                [Val::String(q), Val::U32(n)] => (q.clone(), *n),
                _ => {
                    return Ok(err_variant(&WitMemoryError::StorageError(
                        "recall: expected (string, u32) params".into(),
                    )));
                }
            };
            if query.len() > MAX_QUERY_BYTES {
                return Ok(err_variant(&WitMemoryError::LimitExceeded(format!(
                    "recall: query length {} exceeds MAX_QUERY_BYTES ({})",
                    query.len(),
                    MAX_QUERY_BYTES
                ))));
            }
            // Round-13 adversarial-fix #3: cap recall page size. limit == 0 was
            // previously resolving to usize::MAX in the store, allowing a guest
            // to request the entire bucket cloned per call.
            let capped = if limit == 0 || limit > MAX_RECALL_LIMIT {
                MAX_RECALL_LIMIT
            } else {
                limit
            };
            let hits = store.recall(&ctx.agent_id, &query, capped);
            let list = Val::List(hits.iter().map(entry_to_val).collect());
            bus.emit(events::memory_recall_event(&ctx, &query, hits.len()));
            Ok(ok_payload(list))
        })
    }
}

pub struct ForgetHandler {
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
}

impl ForgetHandler {
    pub fn new(store: Arc<MemoryStore>, event_bus: Arc<dyn EventBusEmit + Send + Sync>) -> Self {
        Self { store, event_bus }
    }

    /// Direct non-Wasmtime `forget` invocation for Layer-3 callables.
    pub fn forget_direct(&self, ctx: &HostCallContext, id: &str) -> Result<(), WitMemoryError> {
        match self.store.forget(&ctx.agent_id, id) {
            Ok(()) => {
                self.event_bus.emit(events::memory_forget_event(ctx, id));
                Ok(())
            }
            Err(ForgetError::NotFound(msg)) => Err(WitMemoryError::NotFound(msg)),
            Err(ForgetError::Invalid(msg)) => Err(WitMemoryError::StorageError(msg)),
        }
    }
}

impl HostFunctionHandler for ForgetHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        params: Vec<Val>,
        results_len: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>> {
        let store = Arc::clone(&self.store);
        let bus = Arc::clone(&self.event_bus);
        Box::pin(async move {
            if results_len != 1 {
                return Err(HostCallError::HandlerError(format!(
                    "expected results_len == 1 for agent-memory.forget, got {results_len}"
                )));
            }
            let id = match params.as_slice() {
                [Val::String(s)] => s.clone(),
                _ => {
                    return Ok(err_variant(&WitMemoryError::StorageError(
                        "forget: expected (string) param".into(),
                    )));
                }
            };
            match store.forget(&ctx.agent_id, &id) {
                Ok(()) => {
                    bus.emit(events::memory_forget_event(&ctx, &id));
                    Ok(ok_unit())
                }
                Err(ForgetError::NotFound(msg)) => Ok(err_variant(&WitMemoryError::NotFound(msg))),
                Err(ForgetError::Invalid(msg)) => {
                    Ok(err_variant(&WitMemoryError::StorageError(msg)))
                }
            }
        })
    }
}

pub struct RecallAtHandler {
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
}

impl RecallAtHandler {
    pub fn new(store: Arc<MemoryStore>, event_bus: Arc<dyn EventBusEmit + Send + Sync>) -> Self {
        Self { store, event_bus }
    }
}

impl HostFunctionHandler for RecallAtHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        params: Vec<Val>,
        results_len: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>> {
        let store = Arc::clone(&self.store);
        let bus = Arc::clone(&self.event_bus);
        Box::pin(async move {
            if results_len != 1 {
                return Err(HostCallError::HandlerError(format!(
                    "expected results_len == 1 for agent-memory.recall-at, got {results_len}"
                )));
            }
            let (query, ts, limit) = match params.as_slice() {
                [Val::String(q), Val::String(t), Val::U32(n)] => (q.clone(), t.clone(), *n),
                _ => {
                    return Ok(err_variant(&WitMemoryError::StorageError(
                        "recall-at: expected (string, string, u32) params".into(),
                    )));
                }
            };
            if query.len() > MAX_QUERY_BYTES {
                return Ok(err_variant(&WitMemoryError::LimitExceeded(format!(
                    "recall-at: query length {} exceeds MAX_QUERY_BYTES ({})",
                    query.len(),
                    MAX_QUERY_BYTES
                ))));
            }
            if let Err(e) = validate_timestamp_shape(&ts) {
                return Ok(err_variant(&e));
            }
            let capped = if limit == 0 || limit > MAX_RECALL_LIMIT {
                MAX_RECALL_LIMIT
            } else {
                limit
            };
            let hits = store.recall_at(&ctx.agent_id, &query, &ts, capped);
            let list = Val::List(hits.iter().map(entry_to_val).collect());
            bus.emit(events::memory_recall_at_event(
                &ctx,
                &query,
                &ts,
                hits.len(),
            ));
            Ok(ok_payload(list))
        })
    }
}

/// `rollback-memory(timestamp)` (PRD §11.6): the agent's knowledge and the views L6 compiles
/// from it go back to the time together, its L6 cursor is reset, and `memory.rollback`
/// reports how many entries are no longer active. See [`crate::rollback`].
pub struct RollbackMemoryHandler {
    store: Arc<MemoryStore>,
    event_bus: Arc<dyn EventBusEmit + Send + Sync>,
    /// The L6 cursors: the agent's is reset to its initial state (PRD §11.6 step 3), so the
    /// next turn end runs L6 on the restored knowledge.
    cursor_store: Arc<L6CursorStore>,
    /// History and the agent's L6 run.
    ports: RollbackPorts,
}

impl RollbackMemoryHandler {
    /// Without history: the entries created after the time are dropped.
    pub fn new(
        store: Arc<MemoryStore>,
        event_bus: Arc<dyn EventBusEmit + Send + Sync>,
        cursor_store: Arc<L6CursorStore>,
    ) -> Self {
        Self::with_ports(store, event_bus, cursor_store, RollbackPorts::default())
    }

    /// With the history and the L6 run control the composition root injects.
    pub fn with_ports(
        store: Arc<MemoryStore>,
        event_bus: Arc<dyn EventBusEmit + Send + Sync>,
        cursor_store: Arc<L6CursorStore>,
        ports: RollbackPorts,
    ) -> Self {
        Self {
            store,
            event_bus,
            cursor_store,
            ports,
        }
    }
}

/// Reset the agent's L6 cursor; a failure is logged (the rollback itself stands).
fn reset_l6_cursor(cursor_store: &L6CursorStore, agent_id: &str) {
    if let Err(e) = cursor_store.reset_to_epoch(agent_id) {
        eprintln!("cap-memory: the L6 cursor was not reset: {e}");
    }
}

impl HostFunctionHandler for RollbackMemoryHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        params: Vec<Val>,
        results_len: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>> {
        let store = Arc::clone(&self.store);
        let bus = Arc::clone(&self.event_bus);
        let cursor_store = Arc::clone(&self.cursor_store);
        let ports = self.ports.clone();
        Box::pin(async move {
            if results_len != 1 {
                return Err(HostCallError::HandlerError(format!(
                    "expected results_len == 1 for agent-memory.rollback-memory, got {results_len}"
                )));
            }
            let ts = match params.as_slice() {
                [Val::String(t)] => t.clone(),
                _ => {
                    return Ok(err_variant(&WitMemoryError::StorageError(
                        "rollback-memory: expected (string) param".into(),
                    )));
                }
            };
            // Round-13 adversarial-fix #1: a guest string such as "9999…" or "~" would
            // sort above every date and wipe the bucket; reject malformed timestamps here.
            if let Err(e) = validate_timestamp_shape(&ts) {
                return Ok(err_variant(&e));
            }
            // Adversarial-round F3 fix (2026-06-13): the knowledge and the history must act
            // on the same instant, so only the canonical Z form of RFC3339 is taken, before
            // anything changes (the read-only recall-at keeps the shape gate alone).
            {
                use advance_shared_types::chrono::DateTime;
                let parses = DateTime::parse_from_rfc3339(&ts).is_ok();
                if !parses || !ts.ends_with('Z') {
                    return Ok(err_variant(&WitMemoryError::StorageError(format!(
                        "rollback-memory: timestamp must be canonical Z-form \
                         RFC3339 (e.g. 2026-06-13T00:00:00Z); got shape \
                         len={}",
                        ts.len()
                    ))));
                }
            }
            // The agent's L6 writes the files the rollback restores: it is held until the
            // rollback returns — its run going on has ended, and none starts meanwhile.
            let _l6_held = match &ports.l6 {
                Some(l6) => Some(l6.hold(&ctx.agent_id).await),
                None => None,
            };
            let folder = store.agent_dir(&ctx.agent_id);
            let Some((git, folder)) = ports.git.clone().zip(folder.clone()) else {
                // No history to read, or a store not kept on disk: the entries created after
                // the time are dropped. When one is to be dropped, the map and the syntheses
                // compiled from it go first, checked as with history before anything changes;
                // the cursor is reset before they go (L6 compiles them again at the next turn
                // end). A stop part-way leaves no map over facts the agent no longer holds, and
                // a map that cannot go drops no entry.
                let drops = store
                    .list(&ctx.agent_id)
                    .iter()
                    .any(|entry| entry.created_at.as_str() > ts.as_str());
                let views = folder.filter(|_| drops);
                if let Some(folder) = &views {
                    if let Err(reason) = check_views(folder, &MemorySnapshot::default()) {
                        return Ok(err_variant(&WitMemoryError::StorageError(format!(
                            "rollback-memory: the map and the syntheses cannot be removed \
                             ({reason}); nothing was changed"
                        ))));
                    }
                }
                reset_l6_cursor(&cursor_store, &ctx.agent_id);
                if let Some(folder) = &views {
                    if let Err(reason) = remove_l6_views(folder) {
                        // The map at least: the syntheses left are named by no map.
                        if let Err(also) = remove_map(folder) {
                            return Ok(err_variant(&WitMemoryError::StorageError(format!(
                                "rollback-memory: the map cannot be removed ({reason}; \
                                 {also}); no entry was dropped"
                            ))));
                        }
                        eprintln!(
                            "cap-memory: rollback-memory: the syntheses were not removed \
                             ({reason})"
                        );
                    }
                }
                return Ok(match store.rollback(&ctx.agent_id, &ts) {
                    Ok(dropped) => {
                        bus.emit(events::memory_rollback_event(&ctx, &ts, dropped));
                        ok_unit()
                    }
                    Err(e) => err_variant(&e.into()),
                });
            };
            let legacy_folder = store.legacy_agent_dir(&ctx.agent_id);
            let snapshot = match git
                .snapshot_at_for_agent(&ctx.agent_id, &folder, legacy_folder.as_deref(), &ts)
                .await
            {
                Ok(snapshot) => snapshot,
                Err(reason) => {
                    return Ok(err_variant(&WitMemoryError::StorageError(format!(
                        "rollback-memory: the memory of that time could not be read \
                         ({reason}); nothing was changed"
                    ))));
                }
            };
            let rows = match snapshot
                .files
                .iter()
                .find(|(path, _)| path == KNOWLEDGE_JSONL_FILENAME)
            {
                None => Vec::new(),
                Some((_, bytes)) => match parse_knowledge_jsonl(bytes) {
                    Ok(rows) => rows,
                    Err(e) => {
                        return Ok(err_variant(&WitMemoryError::StorageError(format!(
                            "rollback-memory: the knowledge of that time cannot be read \
                             ({e}); nothing was changed"
                        ))));
                    }
                },
            };
            // The views and the entries are checked before anything changes: the knowledge
            // does not go back under views that cannot.
            if let Err(reason) = check_views(&folder, &snapshot) {
                return Ok(err_variant(&WitMemoryError::StorageError(format!(
                    "rollback-memory: the map and the syntheses of that time cannot be put \
                     back ({reason}); nothing was changed"
                ))));
            }
            if let Err(e) = MemoryStore::check_snapshot(&ctx.agent_id, &rows) {
                return Ok(err_variant(&e.into()));
            }
            // 1. The cursor is reset, then the map goes, unless it is the one of that time: a
            //    stop from here on leaves L6 due at the next turn end, which compiles the map
            //    again, and no map over facts the agent no longer holds. A map that cannot go
            //    changes nothing but the cursor.
            reset_l6_cursor(&cursor_store, &ctx.agent_id);
            let mut written: Vec<PathBuf> = Vec::new();
            if map_differs(&folder, &snapshot) {
                match remove_map(&folder) {
                    Ok(removed) => written.extend(removed),
                    Err(reason) => {
                        return Ok(err_variant(&WitMemoryError::StorageError(format!(
                            "rollback-memory: the map cannot be removed ({reason}); the \
                             knowledge was not changed"
                        ))));
                    }
                }
            }
            // 2. The knowledge: the store writes knowledge.jsonl under its own lock, and marks
            //    the agent's memory rows to be written again, on disk too. A write that fails
            //    leaves the knowledge as it was, without its map until L6 compiles it again.
            let rolled = match store.rollback_to_snapshot(&ctx.agent_id, rows, &ts) {
                Ok(rolled) => rolled,
                Err(e) => return Ok(err_variant(&e.into())),
            };
            if rolled.rewritten {
                written.push(folder.join(KNOWLEDGE_JSONL_FILENAME));
            }
            // 3. The views. When one cannot be put back, the map goes: the agent is shown its
            //    newest facts, not a newer map, until L6 compiles the map again.
            let views_failed = match restore_views_into(&folder, &snapshot, &mut written) {
                Ok(()) => None,
                Err(reason) => Some(match remove_map(&folder) {
                    Ok(removed) => {
                        written.extend(removed);
                        format!("{reason}; the map is removed")
                    }
                    Err(also) => format!("{reason}; and the map was not removed: {also}"),
                }),
            };
            written.sort();
            written.dedup();
            bus.emit(events::memory_rollback_event(&ctx, &ts, rolled.deactivated));
            // 4. The commit, last. What the rollback wrote is on disk whether or not it is
            //    committed; a commit that fails is logged, and the next commit of these files
            //    carries them.
            if !written.is_empty() {
                if let Err(reason) = git.commit_restored(&ctx.agent_id, &ts, &written).await {
                    eprintln!(
                        "cap-memory: rollback-memory: the restored memory was not committed ({reason})"
                    );
                }
            }
            Ok(match views_failed {
                None => ok_unit(),
                Some(reason) => err_variant(&WitMemoryError::StorageError(format!(
                    "rollback-memory: the knowledge is back at that time, but its map and \
                     syntheses could not be restored ({reason}); L6 compiles them again at \
                     the next turn end, and calling rollback-memory again retries"
                ))),
            })
        })
    }
}

/// `agent-memory.complete-task` host-function handler.
///
/// With `task_id = None`, marks the task this turn runs in for completion at turn end (Step 7).
/// With `task_id = Some(id)`, validates `id` against the caller's tasks directory immediately
/// (refusing unknown ids, another agent's task, unsafe segments, `_agent-*` default partitions,
/// and `auto:*` partitions as `not-found`) and schedules the completion for Step 7.
pub struct CompleteTaskHandler {
    cursor_store: Arc<L6CursorStore>,
}

impl CompleteTaskHandler {
    pub fn new(cursor_store: Arc<L6CursorStore>) -> Self {
        Self { cursor_store }
    }

    /// Direct non-Wasmtime `complete-task` invocation for Layer-3 callables.
    pub fn complete_task_direct(
        &self,
        ctx: &HostCallContext,
        requested: Option<&str>,
    ) -> Result<String, WitMemoryError> {
        let validated = match requested {
            None => None,
            Some(raw) => {
                let root = self.cursor_store.tasks_root_of(&ctx.agent_id);
                Some(validate_named_task_for_caller(
                    root.as_deref(),
                    &ctx.agent_id,
                    raw,
                )?)
            }
        };
        let label = validated
            .clone()
            .unwrap_or_else(|| "current-task".to_string());
        self.cursor_store.queue_pending_completion(
            &ctx.agent_id,
            crate::l6::cursor::PendingTaskCompletion {
                task_id: validated,
                trace_id: ctx.trace_id.clone(),
                run_id: ctx.run_id.clone(),
            },
        );
        Ok(label)
    }
}

const MAX_TASK_ID_BYTES: usize = 256;

fn validate_named_task_for_caller(
    tasks_root: Option<&std::path::Path>,
    caller: &str,
    raw: &str,
) -> Result<String, WitMemoryError> {
    if raw.len() > MAX_TASK_ID_BYTES {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    }
    let Some(clean) = crate::post_processor::sanitize_task_segment(raw) else {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    };
    if crate::post_processor::is_default_task_partition(&clean) || clean.starts_with("auto:") {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    }
    let Some(root) = tasks_root else {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    };
    let Ok(root_meta) = std::fs::symlink_metadata(root) else {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    };
    if !root_meta.file_type().is_dir() {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    }
    let dir = root.join(&clean);
    let Ok(dir_meta) = std::fs::symlink_metadata(&dir) else {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    };
    if !dir_meta.file_type().is_dir() {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    }
    let (Ok(canon_root), Ok(canon_dir)) = (root.canonicalize(), dir.canonicalize()) else {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    };
    if !canon_dir.starts_with(&canon_root) {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    };
    let summary_path = dir.join(crate::task_storage::TASK_SUMMARY_FILENAME);
    let Some(summary) = crate::post_processor::read_existing_summary_for_check(&summary_path)
    else {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    };
    if !summary.meta.agent_id.is_empty() && summary.meta.agent_id != caller {
        return Err(WitMemoryError::NotFound(
            "complete-task: task not found".into(),
        ));
    }
    Ok(clean)
}

impl HostFunctionHandler for CompleteTaskHandler {
    fn call(
        &self,
        ctx: HostCallContext,
        params: Vec<Val>,
        results_len: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Val>, HostCallError>> + Send + 'static>> {
        let cursor_store = Arc::clone(&self.cursor_store);
        Box::pin(async move {
            if results_len != 1 {
                return Err(HostCallError::HandlerError(format!(
                    "expected results_len == 1 for agent-memory.complete-task, got {results_len}"
                )));
            }
            let requested = match params.as_slice() {
                [Val::Option(None)] => None,
                [Val::Option(Some(inner))] => match inner.as_ref() {
                    Val::String(s) => Some(s.clone()),
                    _ => {
                        return Ok(err_variant(&WitMemoryError::StorageError(
                            "complete-task: expected option<string> param".into(),
                        )));
                    }
                },
                _ => {
                    return Ok(err_variant(&WitMemoryError::StorageError(
                        "complete-task: expected (option<string>) param".into(),
                    )));
                }
            };
            let validated = match requested {
                None => None,
                Some(raw) => {
                    let root = cursor_store.tasks_root_of(&ctx.agent_id);
                    match validate_named_task_for_caller(root.as_deref(), &ctx.agent_id, &raw) {
                        Ok(clean) => Some(clean),
                        Err(e) => return Ok(err_variant(&e)),
                    }
                }
            };
            let label = validated
                .clone()
                .unwrap_or_else(|| "current-task".to_string());
            cursor_store.queue_pending_completion(
                &ctx.agent_id,
                crate::l6::cursor::PendingTaskCompletion {
                    task_id: validated,
                    trace_id: ctx.trace_id.clone(),
                    run_id: ctx.run_id.clone(),
                },
            );
            Ok(ok_payload(Val::String(label)))
        })
    }
}

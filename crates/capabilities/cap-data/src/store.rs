//! [`DataStore`] — the entity operations and the one host-owned write transaction.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use advance_shared_types::entity::{
    EntityId, EntityIndex, EntityQuery, EntityRow, OrderKey, DEFAULT_ENTITY_QUERY_LIMIT,
    ENTITY_ID_PREFIX, MAX_ENTITY_QUERY_LIMIT,
};
use advance_shared_types::event::Event;
use advance_shared_types::traits::EventBusEmit;
use async_trait::async_trait;
use cap_fs::entity_projection::{project_entities, project_entry_with_meta};
use cap_fs::frontmatter::{
    canonicalize, normalize_doc, parse_frontmatter, FrontmatterDoc, FrontmatterError, IdSource,
    MAX_ITEMS_PER_FILE,
};
use cap_fs::meta_schema::{
    AspectSpec, FieldDisplay, FieldType, MetaSchema, MetaSchemaLoader, QuerySpec, ValueExpr,
    WhereClause,
};
use cap_fs::schema_v2::{
    eval_expr, format_datetime, parse_datetime, promoted_column_type, yaml_to_json,
};
use cap_tools::DeterministicCtx;
use chrono::{DateTime, Duration, LocalResult, NaiveDate, NaiveTime, SecondsFormat, TimeZone, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use serde_yml::{Mapping, Value as Yaml};
use sha2::{Digest, Sha256};

use crate::effects::{Effect, ReducerOutput, MAX_REDUCER_INPUT_BYTES};

/// The event type every committed transaction emits.
pub const ENTITY_CHANGED_EVENT: &str = "data.entity_changed";
/// Pre-allocated ids handed to a reducer per `apply`.
pub const IDS_PER_APPLY: usize = 8;
/// Bound on the in-process idempotency table.
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 1024;
/// The commit-message trailer that names the operation (read back by `history`).
pub const OP_TRAILER: &str = "Advance-Data-Op";
const SKILL_TOOL_PREFIX: &str = "skill::";

// ── seams ───────────────────────────────────────────────────────────────────────────────────

/// The clock every derived timestamp / event / reducer input comes from.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// The production clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Shared id supply (interior mutability so one source can back many stores).
pub trait EntityIds: Send + Sync {
    fn next_id(&self) -> String;
}

/// The production id supply (`e-` + ULID).
#[derive(Debug, Default, Clone, Copy)]
pub struct UlidEntityIds;

impl EntityIds for UlidEntityIds {
    fn next_id(&self) -> String {
        format!("{ENTITY_ID_PREFIX}{}", ulid_new())
    }
}

fn ulid_new() -> String {
    // cap-fs owns the `ulid` dependency; reuse its source so both mint identically.
    let mut src = cap_fs::frontmatter::UlidIdSource;
    src.next_id()
        .strip_prefix(ENTITY_ID_PREFIX)
        .unwrap_or_default()
        .to_string()
}

/// What a committed write reports back.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WriteReceipt {
    /// The git commit that recorded the write, when the workspace is git-backed.
    pub commit: Option<String>,
}

/// One historical version of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileVersion {
    pub commit: String,
    pub message: String,
    pub bytes: Vec<u8>,
}

/// Which side of a receipt a caller wants (kept for API symmetry of the cli adapter).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptKind {
    Write,
    Remove,
    Rename,
}

/// The workspace filesystem the store writes through. The production implementation composes
/// cap-fs's primitives (territory resolver, atomic writer, `.meta.yaml` maintainer, SQLite +
/// git sync); tests use a plain directory. Paths are workspace-relative, no leading slash.
#[async_trait]
pub trait WorkspaceFs: Send + Sync {
    /// Map `(caller_agent, caller_rel_path)` to `(index_agent, index_rel_path)` when a root
    /// workspace and its child territories share one physical tree and entity index.
    fn resolve_index_path(&self, agent: &str, path: &str) -> Result<(String, String), DataError> {
        Ok((agent.to_string(), path.trim_start_matches('/').to_string()))
    }
    /// Map `caller_agent` to `(index_agent, territory_prefix)` (`""` for workspace root,
    /// `"build"` for a child territory at `<workspace_root>/build`).
    fn resolve_index_territory(&self, agent: &str) -> Result<(String, String), DataError> {
        Ok((agent.to_string(), String::new()))
    }
    async fn read(&self, agent: &str, path: &str) -> Result<Option<Vec<u8>>, DataError>;
    /// Optional `.meta.yaml` entry lookup for `path`, enabling unified single-track entity
    /// projection across Frontmatter `.md`, plain `.md`, and non-`.md` (`asset`) files.
    async fn read_entry_meta(&self, _agent: &str, _path: &str) -> Option<cap_fs::EntryMetaValues> {
        None
    }
    /// Atomic write + commit; `message` is the commit message (carries the op trailer).
    async fn write(
        &self,
        agent: &str,
        path: &str,
        bytes: &[u8],
        message: &str,
    ) -> Result<WriteReceipt, DataError>;
    async fn remove(
        &self,
        agent: &str,
        path: &str,
        message: &str,
    ) -> Result<WriteReceipt, DataError>;
    async fn rename(
        &self,
        agent: &str,
        from: &str,
        to: &str,
        message: &str,
    ) -> Result<WriteReceipt, DataError>;
    /// Newest first, at most `limit` versions.
    async fn history(
        &self,
        agent: &str,
        path: &str,
        limit: usize,
    ) -> Result<Vec<FileVersion>, DataError>;
}

/// Runs a pack's pure reducer tool. The production implementation wraps
/// `LazyToolRegistry::invoke_deterministic`.
#[async_trait]
pub trait PureReducer: Send + Sync {
    /// `true` iff `tool_id` (e.g. `skill::agenda`) is registered.
    async fn available(&self, tool_id: &str) -> bool;
    async fn reduce(
        &self,
        tool_id: &str,
        method: &str,
        input: &[u8],
        ctx: DeterministicCtx,
    ) -> Result<Vec<u8>, String>;
}

// ── request / result types ──────────────────────────────────────────────────────────────────

/// `"path"` (a file / directory record) or `"path#e-…"` (an inline item).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Target {
    Path(String),
    Anchored { path: String, id: EntityId },
}

impl Target {
    pub fn parse(text: &str) -> Result<Self, DataError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(DataError::Invalid("empty target".into()));
        }
        match text.split_once('#') {
            None => Ok(Target::Path(normalize_path(text)?)),
            Some((path, id)) => {
                if !id.starts_with(ENTITY_ID_PREFIX) {
                    return Err(DataError::Invalid(format!("malformed entity id {id:?}")));
                }
                Ok(Target::Anchored {
                    path: normalize_path(path)?,
                    id: EntityId(id.to_string()),
                })
            }
        }
    }
    pub fn path(&self) -> &str {
        match self {
            Target::Path(p) => p,
            Target::Anchored { path, .. } => path,
        }
    }
    pub fn render(&self) -> String {
        match self {
            Target::Path(p) => p.clone(),
            Target::Anchored { path, id } => format!("{path}#{}", id.0),
        }
    }
}

fn normalize_path(p: &str) -> Result<String, DataError> {
    let p = p.trim().trim_start_matches('/');
    if p.is_empty() || p.contains("..") || p.contains('\0') || p.len() > 4096 {
        return Err(DataError::Invalid(format!("invalid path {p:?}")));
    }
    Ok(p.to_string())
}

/// A record as supplied by a caller (JSON object of declared / free-form fields).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Record(pub serde_json::Map<String, Value>);

impl Record {
    pub fn from_json(v: Value) -> Self {
        match v {
            Value::Object(m) => Record(m),
            _ => Record(serde_json::Map::new()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PatchOp {
    Set(String, Value),
    Unset(String),
}

/// Promotion target tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    File,
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IdempotencyKey(pub String);

/// A named query with arguments, or an ad-hoc [`EntityQuery`].
#[derive(Debug, Clone, PartialEq)]
pub enum QueryRequest {
    Named { name: String, args: Value },
    AdHoc(EntityQuery),
}

impl QueryRequest {
    pub fn named(name: &str, args: Value) -> Self {
        Self::Named {
            name: name.to_string(),
            args,
        }
    }
    pub fn ad_hoc(q: EntityQuery) -> Self {
        Self::AdHoc(q)
    }
}

/// One version of one record (newest first from `history`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordVersion {
    pub commit: String,
    pub op: Option<String>,
    pub record: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApplyResult {
    pub op: String,
    /// Every record the apply touched or created, after the write.
    pub rows: Vec<EntityRow>,
    pub commit: Option<String>,
}

// ── describe ────────────────────────────────────────────────────────────────────────────────

/// One field of an aspect: a declared field, or a promoted column (`title`, `type`,
/// `updated_at`) the aspect presents, under its fixed type. Presentation keys are left out
/// when the aspect declares none.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldDescription {
    pub name: String,
    pub r#type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#enum: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transitions: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    pub inherit: bool,
    #[serde(default)]
    pub derived: bool,
    /// How clients present the field (`display.fields.<name>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<FieldDisplayDescription>,
}

/// How clients present one field: a format from the closed vocabulary, a label, an icon and,
/// for an enum, the presentation of each value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldDisplayDescription {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// The values the aspect presents, in the enum's declared order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<ValueDisplayDescription>,
}

/// How clients present one enum value: a tone from the closed vocabulary, a label, an icon.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValueDisplayDescription {
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryDescription {
    pub name: String,
    pub args: BTreeMap<String, String>,
    /// The order the query returns its rows in; empty = newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<OrderKey>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ViewDescription {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<String>,
    #[serde(default)]
    pub columns: Vec<String>,
    /// The order a client presents the query's rows in; empty = the query's own order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub order: Vec<OrderKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperationDescription {
    pub name: String,
    /// The registry id of the bound tool (`skill::<tool>`).
    pub tool: String,
    pub method: String,
    /// `true` iff the tool is registered right now (`apply` would run).
    pub available: bool,
    /// Why `apply` would not run, when `available` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

/// The reason an operation bound to `tool` cannot run.
fn unavailable_reason(tool: &str, wired: bool) -> String {
    if wired {
        format!(
            "tool {tool} is not registered: the installed pack ships no tool.wasm for it, or the \
             tool failed to load (see the runtime log)"
        )
    } else {
        "no operation reducer is wired into this runtime".to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AspectDescription {
    pub name: String,
    pub key: Vec<String>,
    /// Declared fields and presented promoted columns, sorted by name.
    pub fields: Vec<FieldDescription>,
    pub queries: Vec<QueryDescription>,
    pub views: Vec<ViewDescription>,
    pub operations: Vec<OperationDescription>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// The view a client opens first (never a form).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_view: Option<String>,
    /// The order a client lists the views in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub view_order: Vec<String>,
}

fn default_inline_items_key() -> String {
    "items".to_string()
}

/// Per-agent live timezone oracle for `DataStore` queries (`overdue`, `day`, `upcoming`) and
/// `describe` time snapshots. Defaults to [`Tz::UTC`] when omitted.
pub type TimezoneSource = Arc<dyn Fn(&str) -> Tz + Send + Sync>;

/// Live wall-clock snapshot included in `data.describe` (`SchemaDescription.now`) when a
/// [`TimezoneSource`] is wired so agents can read exact local time without busting Tier 1/2
/// prompt caches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaTimeSnapshot {
    pub utc: String,
    pub local: String,
    pub today: String,
    pub timezone: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SchemaDescription {
    pub hash: String,
    /// Reserved frontmatter sequence key (`"items"`) holding multiple inline records inside one
    /// Markdown file (`data.create` with `parent`).
    #[serde(default = "default_inline_items_key")]
    pub inline_items_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now: Option<SchemaTimeSnapshot>,
    pub aspects: Vec<AspectDescription>,
}

// ── errors ──────────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataError {
    Invalid(String),
    NotFound(String),
    Transition {
        field: String,
        from: String,
        to: String,
    },
    PreconditionFailed {
        op: String,
        reason: String,
    },
    PromoteRequired {
        path: String,
        items: usize,
    },
    Forbidden(String),
    OpUnavailable(String),
    Io(String),
}

impl std::fmt::Display for DataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) => write!(f, "invalid: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Transition { field, from, to } => {
                write!(f, "transition {field}: {from} -> {to} is not declared")
            }
            Self::PreconditionFailed { op, reason } => {
                write!(f, "{op}: precondition failed: {reason}")
            }
            Self::PromoteRequired { path, items } => {
                write!(
                    f,
                    "{path} holds {items} inline items; promote before adding more"
                )
            }
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
            Self::OpUnavailable(m) => write!(f, "operation unavailable: {m}"),
            Self::Io(m) => write!(f, "io: {m}"),
        }
    }
}

impl std::error::Error for DataError {}

impl From<FrontmatterError> for DataError {
    fn from(e: FrontmatterError) -> Self {
        match e {
            FrontmatterError::Transition {
                field, from, to, ..
            } => DataError::Transition { field, from, to },
            other => DataError::Invalid(other.to_string()),
        }
    }
}

// ── the store ───────────────────────────────────────────────────────────────────────────────

struct IdsAdapter<'a>(&'a dyn EntityIds);

impl IdSource for IdsAdapter<'_> {
    fn next_id(&mut self) -> String {
        self.0.next_id()
    }
}

#[derive(Clone)]
struct IdemEntry {
    request_hash: String,
    result: ApplyResult,
}

pub struct DataStore {
    fs: Arc<dyn WorkspaceFs>,
    index: Arc<dyn EntityIndex>,
    schema: Arc<MetaSchemaLoader>,
    ids: Arc<dyn EntityIds>,
    clock: Arc<dyn Clock>,
    events: Option<Arc<dyn EventBusEmit>>,
    reducer: Option<Arc<dyn PureReducer>>,
    timezone_source: Option<TimezoneSource>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    idempotency: Mutex<Vec<(String, IdemEntry)>>,
}

impl DataStore {
    pub fn new(
        fs: Arc<dyn WorkspaceFs>,
        index: Arc<dyn EntityIndex>,
        schema: Arc<MetaSchemaLoader>,
        ids: Arc<dyn EntityIds>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            fs,
            index,
            schema,
            ids,
            clock,
            events: None,
            reducer: None,
            timezone_source: None,
            locks: Mutex::new(HashMap::new()),
            idempotency: Mutex::new(Vec::new()),
        }
    }

    pub fn with_events(mut self, events: Arc<dyn EventBusEmit>) -> Self {
        self.events = Some(events);
        self
    }

    pub fn with_reducer(mut self, reducer: Arc<dyn PureReducer>) -> Self {
        self.reducer = Some(reducer);
        self
    }

    pub fn with_timezone_source(mut self, source: TimezoneSource) -> Self {
        self.timezone_source = Some(source);
        self
    }

    fn effective_timezone(&self, agent: &str) -> Tz {
        self.timezone_source
            .as_ref()
            .map(|src| src(agent))
            .unwrap_or(Tz::UTC)
    }

    pub fn schema_loader(&self) -> Arc<MetaSchemaLoader> {
        Arc::clone(&self.schema)
    }

    pub fn index(&self) -> Arc<dyn EntityIndex> {
        Arc::clone(&self.index)
    }

    fn schema(&self) -> Arc<MetaSchema> {
        self.schema.current()
    }

    fn lock_for(&self, path: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.locks.lock().unwrap_or_else(|p| p.into_inner());
        Arc::clone(locks.entry(path.to_string()).or_default())
    }

    async fn read_doc(
        &self,
        agent: &str,
        path: &str,
    ) -> Result<(FrontmatterDoc, Vec<u8>), DataError> {
        let bytes = self
            .fs
            .read(agent, path)
            .await?
            .ok_or_else(|| DataError::NotFound(path.to_string()))?;
        let (doc, offset) = parse_frontmatter(&bytes)?
            .ok_or_else(|| DataError::Invalid(format!("{path}: no frontmatter block")))?;
        Ok((doc, bytes[offset..].to_vec()))
    }

    fn render(&self, doc: &FrontmatterDoc, body: &[u8], schema: &MetaSchema) -> Vec<u8> {
        let mut out = Vec::with_capacity(body.len() + 256);
        out.extend_from_slice(b"---\n");
        out.extend_from_slice(canonicalize(doc, schema).as_bytes());
        out.extend_from_slice(b"---\n");
        out.extend_from_slice(body);
        out
    }

    /// The transaction tail shared by every write: normalize against the previous document,
    /// write + commit, replace the path's rows, emit ONE event. Returns the projected rows.
    #[allow(clippy::too_many_arguments)]
    async fn commit_doc(
        &self,
        agent: &str,
        path: &str,
        mut doc: FrontmatterDoc,
        previous: Option<&FrontmatterDoc>,
        body: &[u8],
        op: &str,
        touched: &[EntityId],
    ) -> Result<(Vec<EntityRow>, Option<String>), DataError> {
        let (index_agent, index_path) = self.fs.resolve_index_path(agent, path)?;
        let (_, prefix) = self.fs.resolve_index_territory(agent)?;
        let schema = self.schema();
        let now = self.clock.now();
        let mut ids = IdsAdapter(self.ids.as_ref());
        normalize_doc(&mut doc, previous, &schema, &mut ids, now)?;
        let bytes = self.render(&doc, body, &schema);
        let receipt = self
            .fs
            .write(agent, path, &bytes, &commit_message(op, path))
            .await?;
        let meta_entry = self.fs.read_entry_meta(agent, path).await;
        let index_rows = project_entry_with_meta(
            Some(&bytes),
            meta_entry.as_ref(),
            &schema,
            &index_agent,
            &index_path,
            now,
        )
        .unwrap_or_else(|_| project_entities(&doc, &schema, &index_agent, &index_path, now));
        self.index
            .replace_path(&index_agent, &index_path, index_rows.clone())
            .await
            .map_err(|e| DataError::Io(e.to_string()))?;
        self.emit(
            &index_agent,
            &index_path,
            op,
            touched,
            receipt.commit.as_deref(),
        );
        let caller_rows = if prefix.is_empty() && index_agent == agent {
            index_rows
        } else {
            index_rows
                .into_iter()
                .filter_map(|r| scope_row_to_caller(r, agent, &prefix))
                .collect()
        };
        Ok((caller_rows, receipt.commit))
    }

    /// Bring the index in line with `path` as it is on disk now, after a write or delete that
    /// did not go through this store (a raw `fs.write` / `fs.delete`): replace the path's rows
    /// with the file's current projection, or drop them when the file is gone or holds no
    /// record, and emit one `data.entity_changed`. Best-effort: the file is the source of
    /// truth, so a failure here leaves a stale index, never a failed write.
    pub async fn sync_path(&self, agent: &str, path: &str) {
        let path = path.trim_start_matches('/');
        let Ok((index_agent, index_path)) = self.fs.resolve_index_path(agent, path) else {
            return;
        };
        let _guard = self.lock_for(&index_path);
        let _guard = _guard.lock().await;
        let bytes = match self.fs.read(agent, path).await {
            Ok(b) => b,
            Err(_) => return,
        };
        let meta_entry = if bytes.is_some() {
            self.fs.read_entry_meta(agent, path).await
        } else {
            None
        };
        let rows = if bytes.is_some() {
            project_entry_with_meta(
                bytes.as_deref(),
                meta_entry.as_ref(),
                &self.schema(),
                &index_agent,
                &index_path,
                self.clock.now(),
            )
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        let ids: Vec<EntityId> = rows.iter().map(|r| r.id.clone()).collect();
        let outcome = if rows.is_empty() {
            self.index.delete_path(&index_agent, &index_path).await
        } else {
            self.index
                .replace_path(&index_agent, &index_path, rows)
                .await
        };
        if outcome.is_ok() {
            let op = if bytes.is_some() {
                "fs_write"
            } else {
                "fs_delete"
            };
            self.emit(&index_agent, &index_path, op, &ids, None);
        }
    }

    /// C5: re-read under the per-path lock through `read` (never bytes captured
    /// before the commit wait). Skips projected ids whose existing row belongs
    /// to a different path. `event_agent` / `op` become the `data.entity_changed`
    /// attribution (`user:<h>` / `user_write|user_delete`).
    pub async fn sync_path_with<F>(
        &self,
        index_agent: &str,
        path: &str,
        event_agent: &str,
        op: &str,
        read: F,
    ) where
        F: Fn() -> Option<Vec<u8>>,
    {
        let path = advance_shared_types::workspace_path::to_nfc(path.trim_start_matches('/'));
        let _guard = self.lock_for(&path);
        let _guard = _guard.lock().await;
        let bytes = read();
        let meta_entry = if bytes.is_some() {
            self.fs.read_entry_meta(index_agent, &path).await
        } else {
            None
        };
        let rows = if bytes.is_some() {
            project_entry_with_meta(
                bytes.as_deref(),
                meta_entry.as_ref(),
                &self.schema(),
                index_agent,
                &path,
                self.clock.now(),
            )
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut kept = Vec::new();
        for row in rows {
            match self.index.get(index_agent, &row.id).await {
                Ok(Some(existing)) if existing.path != path => {
                    if let Some(bus) = &self.events {
                        bus.emit(Event::observability(
                            "runtime.degraded.entity_duplicate_id",
                            event_agent,
                            json!({
                                "path": path,
                                "id": row.id.0,
                                "existing_path": existing.path,
                            }),
                            None,
                        ));
                    }
                }
                _ => kept.push(row),
            }
        }
        let ids: Vec<EntityId> = kept.iter().map(|r| r.id.clone()).collect();
        let outcome = if kept.is_empty() && bytes.is_none() {
            self.index.delete_path(index_agent, &path).await
        } else if kept.is_empty() {
            self.index.delete_path(index_agent, &path).await
        } else {
            self.index.replace_path(index_agent, &path, kept).await
        };
        if outcome.is_ok() {
            self.emit(event_agent, &path, op, &ids, None);
        }
    }

    fn emit(&self, agent: &str, path: &str, op: &str, touched: &[EntityId], commit: Option<&str>) {
        let Some(bus) = &self.events else { return };
        let ids: Vec<&str> = touched.iter().map(|t| t.0.as_str()).collect();
        bus.emit(Event::observability(
            ENTITY_CHANGED_EVENT,
            agent,
            json!({
                "agent_id": agent,
                "path": path,
                "entity_id": ids.first().copied().unwrap_or_default(),
                "entity_ids": ids,
                "op": op,
                "kind": "record",
                "commit": commit,
            }),
            None,
        ));
    }

    // ── describe ────────────────────────────────────────────────────────────────────────────

    /// The merged schema for `agent`, with each operation's `available` flag taken from the
    /// wired reducer (no reducer ⇒ every operation is unavailable).
    pub async fn describe(&self, agent: &str) -> SchemaDescription {
        self.describe_async(agent).await
    }

    /// `describe` with an availability oracle for operation tools (sync callers).
    pub fn describe_with(&self, available: impl Fn(&str) -> bool) -> SchemaDescription {
        let schema = self.schema();
        let aspects = schema
            .aspects
            .iter()
            .map(|(name, a)| AspectDescription {
                name: name.clone(),
                key: a.key.clone(),
                fields: describe_fields(a),
                queries: a
                    .queries
                    .iter()
                    .map(|(n, q)| QueryDescription {
                        name: n.clone(),
                        args: q
                            .args
                            .iter()
                            .map(|(k, t)| (k.clone(), type_name(t)))
                            .collect(),
                        order: q.order.clone(),
                    })
                    .collect(),
                views: a
                    .views
                    .iter()
                    .map(|(n, v)| {
                        let shown = a.display.views.get(n);
                        ViewDescription {
                            name: n.clone(),
                            kind: v.kind.as_str().to_string(),
                            query: v.query.clone(),
                            group_by: v.group_by.clone(),
                            columns: v.columns.clone(),
                            order: v.order.clone(),
                            label: shown.and_then(|s| s.label.clone()),
                            icon: shown.and_then(|s| s.icon.clone()),
                        }
                    })
                    .collect(),
                operations: a
                    .operations
                    .iter()
                    .map(|(n, o)| {
                        let tool = format!("{SKILL_TOOL_PREFIX}{}", o.tool);
                        let available = available(&tool);
                        OperationDescription {
                            name: n.clone(),
                            available,
                            unavailable_reason: (!available)
                                .then(|| unavailable_reason(&tool, true)),
                            tool,
                            method: o.method.clone(),
                        }
                    })
                    .collect(),
                label: a.display.label.clone(),
                icon: a.display.icon.clone(),
                default_view: a.display.default_view.clone(),
                view_order: a.display.view_order.clone(),
            })
            .collect();
        SchemaDescription {
            hash: schema.schema_hash(),
            inline_items_key: default_inline_items_key(),
            now: None,
            aspects,
        }
    }

    /// `describe` that consults the wired reducer for operation availability.
    pub async fn describe_async(&self, agent: &str) -> SchemaDescription {
        let mut d = self.describe_with(|_| false);
        if self.timezone_source.is_some() {
            let tz = self.effective_timezone(agent);
            let now_utc = self.clock.now();
            let now_local = now_utc.with_timezone(&tz);
            d.now = Some(SchemaTimeSnapshot {
                utc: now_utc.to_rfc3339_opts(SecondsFormat::Secs, true),
                local: now_local.to_rfc3339_opts(SecondsFormat::Secs, false),
                today: now_local.format("%Y-%m-%d").to_string(),
                timezone: tz.name().to_string(),
            });
        }
        for a in &mut d.aspects {
            for o in &mut a.operations {
                o.available = match &self.reducer {
                    Some(r) => r.available(&o.tool).await,
                    None => false,
                };
                o.unavailable_reason =
                    (!o.available).then(|| unavailable_reason(&o.tool, self.reducer.is_some()));
            }
        }
        d
    }

    // ── reads ───────────────────────────────────────────────────────────────────────────────

    pub async fn get(&self, agent: &str, target: Target) -> Result<EntityRow, DataError> {
        match &target {
            Target::Anchored {
                path: target_path,
                id,
            } => {
                let (index_agent, expected_index_path) =
                    self.fs.resolve_index_path(agent, target_path)?;
                let (_, prefix) = self.fs.resolve_index_territory(agent)?;
                let row = self
                    .index
                    .get(&index_agent, id)
                    .await
                    .map_err(|e| DataError::Io(e.to_string()))?
                    .ok_or_else(|| DataError::NotFound(target.render()))?;
                let expected_dir = cap_fs::entity_projection::dir_of_index(&expected_index_path);
                let path_matches = row.path == expected_index_path
                    || expected_dir.as_deref() == Some(row.path.as_str());
                if !path_matches {
                    return Err(DataError::NotFound(target.render()));
                }
                scope_row_to_caller(row, agent, &prefix)
                    .ok_or_else(|| DataError::NotFound(target.render()))
            }
            Target::Path(path) => {
                let (doc, _) = self.read_doc(agent, path).await?;
                let schema = self.schema();
                let mut rows =
                    project_entities(&doc, &schema, agent, path, self.clock.now()).into_iter();
                let mut file_row = rows
                    .next()
                    .ok_or_else(|| DataError::NotFound(format!("{path}: record has no id")))?;
                let inline: Vec<Value> = rows
                    .map(|item| {
                        let target_ref = match &item.anchor {
                            Some(anchor) => format!("{}#{}", item.path, anchor.0),
                            None => item.path.clone(),
                        };
                        json!({
                            "id": item.id.0,
                            "target": target_ref,
                            "type": item.r#type,
                            "title": item.title,
                            "aspects": item.aspects,
                            "status": item.status,
                            "priority": item.priority,
                            "due_at": item.due_at,
                            "starts_at": item.starts_at,
                            "ends_at": item.ends_at,
                        })
                    })
                    .collect();
                if !inline.is_empty() {
                    let rollup =
                        cap_fs::frontmatter::derive_parent_status_rollup(&doc.items, &schema);
                    if let Some(r) = rollup {
                        if file_row.status.is_none() {
                            file_row.status = Some(r.derived.to_string());
                        }
                    }
                    if let Value::Object(ref mut map) = file_row.fields {
                        map.entry("items".to_string())
                            .or_insert_with(|| Value::Array(inline));
                        if let Some(r) = rollup {
                            map.insert(
                                "items_rollup".to_string(),
                                json!({
                                    "status": r.derived,
                                    "total": r.total,
                                    "todo": r.todo,
                                    "doing": r.doing,
                                    "done": r.done,
                                    "cancelled": r.cancelled,
                                }),
                            );
                        }
                    }
                }
                Ok(file_row)
            }
        }
    }

    pub async fn query(&self, agent: &str, req: QueryRequest) -> Result<Vec<EntityRow>, DataError> {
        self.query_with_timezone(agent, req, None).await
    }

    pub async fn query_with_timezone(
        &self,
        agent: &str,
        req: QueryRequest,
        tz_override: Option<Tz>,
    ) -> Result<Vec<EntityRow>, DataError> {
        let tz = tz_override.unwrap_or_else(|| self.effective_timezone(agent));
        let (index_agent, prefix) = self.fs.resolve_index_territory(agent)?;
        let (mut q, post) = match req {
            QueryRequest::AdHoc(mut q) => {
                if q.agent_id != agent {
                    return Err(DataError::Forbidden(
                        "query agent does not match caller".into(),
                    ));
                }
                q.agent_id = index_agent.clone();
                if q.timezone.is_none() {
                    q.timezone = Some(tz.name().to_string());
                }
                (q, Vec::new())
            }
            QueryRequest::Named { name, args } => {
                self.compile_query(&index_agent, &name, &args, tz)?
            }
        };
        let requested_limit = q.limit;
        if requested_limit == 0 || requested_limit > MAX_ENTITY_QUERY_LIMIT {
            return Err(DataError::Invalid(format!(
                "limit must be 1..={MAX_ENTITY_QUERY_LIMIT}"
            )));
        }
        if !prefix.is_empty() {
            q.limit = MAX_ENTITY_QUERY_LIMIT;
        }
        let rows = self.index.query(&q).await.map_err(|e| match e {
            advance_shared_types::entity::EntityIndexError::InvalidQuery(m) => {
                DataError::Invalid(m)
            }
            other => DataError::Io(other.to_string()),
        })?;
        let scoped_iter = rows.into_iter().filter_map(|r| {
            if prefix.is_empty() && index_agent == agent {
                Some(r)
            } else {
                scope_row_to_caller(r, agent, &prefix)
            }
        });
        if post.is_empty() {
            return Ok(scoped_iter.take(requested_limit).collect());
        }
        Ok(scoped_iter
            .filter(|r| {
                post.iter()
                    .all(|(field, clause)| where_holds(r, field, clause, tz))
            })
            .take(requested_limit)
            .collect())
    }

    /// Named query → `EntityQuery` + in-memory post-filters (for `where` fields the index does
    /// not promote).
    fn compile_query(
        &self,
        agent: &str,
        name: &str,
        args: &Value,
        tz: Tz,
    ) -> Result<(EntityQuery, Vec<(String, ResolvedClause)>), DataError> {
        let schema = self.schema();
        let (aspect_name, spec): (&str, &QuerySpec) = schema
            .aspects
            .iter()
            .find_map(|(a, s)| s.queries.get(name).map(|q| (a.as_str(), q)))
            .ok_or_else(|| DataError::Invalid(format!("unknown query {name:?}")))?;
        let args_map: BTreeMap<String, Yaml> = match args {
            Value::Object(m) => m
                .iter()
                .map(|(k, v)| (k.clone(), json_to_yaml(v)))
                .collect(),
            Value::Null => BTreeMap::new(),
            _ => return Err(DataError::Invalid("query args must be an object".into())),
        };
        for (aname, atype) in &spec.args {
            let v = args_map.get(aname).ok_or_else(|| {
                DataError::Invalid(format!("query {name}: missing argument {aname:?}"))
            })?;
            if !cap_fs::frontmatter::value_matches(atype, v) {
                return Err(DataError::Invalid(format!(
                    "query {name}: argument {aname:?} is not a {}",
                    type_name(atype)
                )));
            }
        }
        let now = self.clock.now();
        let empty = Mapping::new();
        let eval = |e: &ValueExpr| -> Result<Yaml, DataError> {
            eval_expr(e, now, &empty, &args_map)
                .map_err(|m| DataError::Invalid(format!("query {name}: {m}")))
        };
        let window = |w: &Option<(ValueExpr, ValueExpr)>| -> Result<Option<(DateTime<Utc>, DateTime<Utc>)>, DataError> {
            match w {
                None => Ok(None),
                Some((a, b)) => {
                    let a = eval_window_bound_in_tz(a, now, &empty, &args_map, tz)
                        .map_err(|m| DataError::Invalid(format!("query {name}: {m}")))?;
                    let b = eval_window_bound_in_tz(b, now, &empty, &args_map, tz)
                        .map_err(|m| DataError::Invalid(format!("query {name}: {m}")))?;
                    Ok(Some((a, b)))
                }
            }
        };
        let mut q = EntityQuery::for_agent(agent);
        q.aspect = Some(aspect_name.to_string());
        q.timezone = Some(tz.name().to_string());
        q.due_between = window(&spec.due_between)?;
        q.occurs_between = window(&spec.occurs_between)?;
        q.any_between = window(&spec.any_between)?;
        q.order = spec
            .order
            .iter()
            .map(|o| OrderKey {
                field: o.field.clone(),
                ascending: o.ascending,
            })
            .collect();
        q.limit = DEFAULT_ENTITY_QUERY_LIMIT;
        let mut post = Vec::new();
        for (field, clause) in &spec.where_ {
            let resolved = match clause {
                WhereClause::Eq(v) => ResolvedClause::Eq(yaml_to_json(v)),
                WhereClause::In(vs) => ResolvedClause::In(vs.iter().map(yaml_to_json).collect()),
                WhereClause::Cmp(op, e) => ResolvedClause::Cmp(*op, yaml_to_json(&eval(e)?)),
            };
            match (field.as_str(), &resolved) {
                ("status", ResolvedClause::In(vs)) => {
                    q.status = Some(
                        vs.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect(),
                    );
                }
                ("status", ResolvedClause::Eq(v)) => {
                    q.status = Some(vec![v.as_str().unwrap_or_default().to_string()]);
                }
                ("type", ResolvedClause::Eq(v)) => q.r#type = v.as_str().map(str::to_string),
                _ => post.push((field.clone(), resolved)),
            }
        }
        Ok((q, post))
    }

    pub async fn history(
        &self,
        agent: &str,
        target: Target,
        limit: usize,
    ) -> Result<Vec<RecordVersion>, DataError> {
        let limit = limit.clamp(1, 200);
        let versions = self.fs.history(agent, target.path(), limit * 4).await?;
        let mut out: Vec<RecordVersion> = Vec::new();
        for v in versions {
            let Ok(Some((doc, _))) = parse_frontmatter(&v.bytes) else {
                continue;
            };
            let record = match &target {
                Target::Path(_) => Some(&doc.fields),
                Target::Anchored { id, .. } => doc.item(&id.0),
            };
            let Some(record) = record else { continue };
            let json = mapping_to_json(record);
            if out.last().map(|l| l.record == json).unwrap_or(false) {
                continue;
            }
            out.push(RecordVersion {
                commit: v.commit,
                op: op_from_message(&v.message),
                record: json,
            });
            if out.len() >= limit {
                break;
            }
        }
        Ok(out)
    }

    // ── writes ──────────────────────────────────────────────────────────────────────────────

    pub async fn create(
        &self,
        agent: &str,
        parent: Target,
        record: Record,
    ) -> Result<EntityId, DataError> {
        let Target::Path(parent_path) = parent else {
            return Err(DataError::Invalid(
                "create parent must be a file path".into(),
            ));
        };
        if record.0.contains_key("items") {
            return Err(DataError::Invalid("a record cannot carry `items`".into()));
        }
        let (_, index_path) = self.fs.resolve_index_path(agent, &parent_path)?;
        let lock = self.lock_for(&index_path);
        let _guard = lock.lock().await;
        let (prev, body) = self.read_doc(agent, &parent_path).await?;
        if prev.items.len() >= MAX_ITEMS_PER_FILE {
            return Err(DataError::PromoteRequired {
                path: parent_path,
                items: prev.items.len(),
            });
        }
        let mut doc = prev.clone();
        let mut item = json_map_to_yaml(&record.0);
        if !item.contains_key(Yaml::String("id".into())) {
            item.insert(Yaml::String("id".into()), Yaml::String(self.ids.next_id()));
        }
        let id = EntityId(
            item.get(Yaml::String("id".into()))
                .and_then(Yaml::as_str)
                .unwrap_or_default()
                .to_string(),
        );
        doc.items.push(item);
        self.commit_doc(
            agent,
            &parent_path,
            doc,
            Some(&prev),
            &body,
            "create",
            &[id.clone()],
        )
        .await?;
        Ok(id)
    }

    /// Create a new Markdown file at `path` whose frontmatter record is `record`, with
    /// `body` as its text. The file must not exist; its directory must.
    pub async fn create_file(
        &self,
        agent: &str,
        path: Target,
        record: Record,
        body: &str,
    ) -> Result<EntityId, DataError> {
        let Target::Path(path) = path else {
            return Err(DataError::Invalid("create path must be a file path".into()));
        };
        if !cap_fs::meta_schema::is_markdown_name(&path) {
            return Err(DataError::Invalid(format!(
                "{path}: a record file is a Markdown file"
            )));
        }
        if record.0.contains_key("items") {
            return Err(DataError::Invalid("a record cannot carry `items`".into()));
        }
        let (_, index_path) = self.fs.resolve_index_path(agent, &path)?;
        let lock = self.lock_for(&index_path);
        let _guard = lock.lock().await;
        if self.fs.read(agent, &path).await?.is_some() {
            return Err(DataError::Invalid(format!("{path} already exists")));
        }
        let mut fields = json_map_to_yaml(&record.0);
        if !fields.contains_key(Yaml::String("id".into())) {
            fields.insert(Yaml::String("id".into()), Yaml::String(self.ids.next_id()));
        }
        let file_name = path.rsplit('/').next().unwrap_or(path.as_str());
        cap_fs::frontmatter::backfill_file_core_fields(
            &mut fields,
            file_name,
            body.as_bytes(),
            None,
            &self.schema(),
        );
        let id = EntityId(
            fields
                .get(Yaml::String("id".into()))
                .and_then(Yaml::as_str)
                .unwrap_or_default()
                .to_string(),
        );
        let doc = FrontmatterDoc {
            fields,
            items: Vec::new(),
        };
        self.commit_doc(
            agent,
            &path,
            doc,
            None,
            body.as_bytes(),
            "create",
            &[id.clone()],
        )
        .await?;
        Ok(id)
    }

    /// Delete a record: an inline item is removed from its file; a file record deletes the
    /// file (and with it every inline item it holds).
    pub async fn delete(&self, agent: &str, target: Target) -> Result<(), DataError> {
        let path = target.path().to_string();
        let (index_agent, index_path) = self.fs.resolve_index_path(agent, &path)?;
        let lock = self.lock_for(&index_path);
        let _guard = lock.lock().await;
        let (prev, body) = self.read_doc(agent, &path).await?;
        match &target {
            Target::Anchored { id, .. } => {
                let mut doc = prev.clone();
                let before = doc.items.len();
                doc.items.retain(|it| {
                    it.get(Yaml::String("id".into())).and_then(Yaml::as_str) != Some(id.0.as_str())
                });
                if doc.items.len() == before {
                    return Err(DataError::NotFound(target.render()));
                }
                self.commit_doc(
                    agent,
                    &path,
                    doc,
                    Some(&prev),
                    &body,
                    "delete",
                    std::slice::from_ref(id),
                )
                .await?;
            }
            Target::Path(_) => {
                let mut ids: Vec<EntityId> = prev
                    .id()
                    .map(|i| EntityId(i.to_string()))
                    .into_iter()
                    .collect();
                ids.extend(prev.items.iter().filter_map(|it| {
                    it.get(Yaml::String("id".into()))
                        .and_then(Yaml::as_str)
                        .map(|i| EntityId(i.to_string()))
                }));
                let receipt = self
                    .fs
                    .remove(agent, &path, &commit_message("delete", &path))
                    .await?;
                self.index
                    .delete_path(&index_agent, &index_path)
                    .await
                    .map_err(|e| DataError::Io(e.to_string()))?;
                self.emit(
                    &index_agent,
                    &index_path,
                    "delete",
                    &ids,
                    receipt.commit.as_deref(),
                );
            }
        }
        Ok(())
    }

    pub async fn patch(
        &self,
        agent: &str,
        target: Target,
        ops: Vec<PatchOp>,
    ) -> Result<EntityRow, DataError> {
        if ops.is_empty() {
            return Err(DataError::Invalid("patch needs at least one op".into()));
        }
        let path = target.path().to_string();
        let (_, index_path) = self.fs.resolve_index_path(agent, &path)?;
        let lock = self.lock_for(&index_path);
        let _guard = lock.lock().await;
        let (prev, body) = self.read_doc(agent, &path).await?;
        if matches!(target, Target::Path(_)) {
            let schema = self.schema();
            if let Some(rollup) =
                cap_fs::frontmatter::derive_parent_status_rollup(&prev.items, &schema)
            {
                for op in &ops {
                    match op {
                        PatchOp::Set(field, value) if field == "status" => {
                            if value.as_str() != Some(rollup.derived) {
                                return Err(DataError::Invalid(format!(
                                    "{path}: status cannot be set to {:?} while inline items derive status {:?} ({} done, {} doing, {} todo, {} cancelled); patch individual inline items via {path}#<item-id> instead",
                                    value.as_str().unwrap_or_default(),
                                    rollup.derived,
                                    rollup.done,
                                    rollup.doing,
                                    rollup.todo,
                                    rollup.cancelled,
                                )));
                            }
                        }
                        PatchOp::Unset(field) if field == "status" => {
                            return Err(DataError::Invalid(format!(
                                "{path}: status is derived from {} inline items ({:?}) and cannot be unset while status-bearing inline items exist",
                                rollup.total,
                                rollup.derived,
                            )));
                        }
                        _ => {}
                    }
                }
            }
        }
        let mut doc = prev.clone();
        let record = record_mut(&mut doc, &target)?;
        for op in &ops {
            match op {
                PatchOp::Set(field, value) => {
                    check_patch_field(field)?;
                    record.insert(Yaml::String(field.clone()), json_to_yaml(value));
                }
                PatchOp::Unset(field) => {
                    check_patch_field(field)?;
                    record.remove(Yaml::String(field.clone()));
                }
            }
        }
        let id = record_id(&doc, &target)?;
        let (rows, _) = self
            .commit_doc(
                agent,
                &path,
                doc,
                Some(&prev),
                &body,
                "patch",
                &[id.clone()],
            )
            .await?;
        rows.into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| DataError::Io("patched record missing from projection".into()))
    }

    pub async fn promote(
        &self,
        agent: &str,
        target: Target,
        to: Tier,
    ) -> Result<Target, DataError> {
        match (&target, to) {
            (Target::Anchored { path, id }, Tier::File) => self.promote_item(agent, path, id).await,
            (Target::Path(path), Tier::Dir) => self.promote_file_to_dir(agent, path).await,
            (Target::Path(_), Tier::File) => {
                Err(DataError::Invalid("a file is already a file".into()))
            }
            (Target::Anchored { .. }, Tier::Dir) => {
                Err(DataError::Invalid("promote an item to a file first".into()))
            }
        }
    }

    async fn promote_item(
        &self,
        agent: &str,
        parent_path: &str,
        id: &EntityId,
    ) -> Result<Target, DataError> {
        let (_, index_parent_path) = self.fs.resolve_index_path(agent, parent_path)?;
        let lock = self.lock_for(&index_parent_path);
        let _guard = lock.lock().await;
        let (prev, body) = self.read_doc(agent, parent_path).await?;
        let item = prev
            .item(&id.0)
            .cloned()
            .ok_or_else(|| DataError::NotFound(format!("{parent_path}#{}", id.0)))?;
        // The child lives in the parent's container: beside `dir/launch.md` (as
        // `dir/<slug>.md`) or, when the parent is a directory entity `dir/launch/index.md`,
        // inside that directory. Turning a file into a directory entity is the separate
        // `promote(file, Tier::Dir)`.
        let container_dir = match cap_fs::entity_projection::dir_of_index(parent_path) {
            Some(dir) => dir,
            None => parent_path
                .rsplit_once('/')
                .map(|(d, _)| d.to_string())
                .unwrap_or_default(),
        };
        let parent_new_path = parent_path.to_string();
        let child_name = format!("{}.md", slug_of(&item).unwrap_or_else(|| id.0.clone()));
        let child_path = if container_dir.is_empty() {
            child_name
        } else {
            format!("{container_dir}/{child_name}")
        };
        if child_path == parent_new_path || self.fs.read(agent, &child_path).await?.is_some() {
            return Err(DataError::Invalid(format!("{child_path} already exists")));
        }
        // Child file: the item's record as its frontmatter, plus a `parent` back-reference.
        let mut child_fields = item.clone();
        child_fields.insert(
            Yaml::String("parent".into()),
            Yaml::String(parent_new_path.clone()),
        );
        let child_doc = FrontmatterDoc {
            fields: child_fields,
            items: Vec::new(),
        };
        let (child_rows, _) = self
            .commit_doc(
                agent,
                &child_path,
                child_doc,
                None,
                b"",
                "promote",
                &[id.clone()],
            )
            .await?;
        // Parent keeps a stub `{id, ref}`.
        let mut doc = prev.clone();
        for it in &mut doc.items {
            if it.get(Yaml::String("id".into())).and_then(Yaml::as_str) == Some(id.0.as_str()) {
                let mut stub = Mapping::new();
                stub.insert(Yaml::String("id".into()), Yaml::String(id.0.clone()));
                stub.insert(
                    Yaml::String("type".into()),
                    it.get(Yaml::String("type".into()))
                        .cloned()
                        .unwrap_or(Yaml::String("ref".into())),
                );
                stub.insert(
                    Yaml::String("ref".into()),
                    Yaml::String(format!("./{}", child_name_of(&child_path))),
                );
                *it = stub;
            }
        }
        self.commit_doc(
            agent,
            &parent_new_path,
            doc,
            Some(&prev),
            &body,
            "promote",
            &[id.clone()],
        )
        .await?;
        let _ = child_rows;
        Ok(Target::Path(child_path))
    }

    async fn promote_file_to_dir(&self, agent: &str, path: &str) -> Result<Target, DataError> {
        if cap_fs::entity_projection::dir_of_index(path).is_some() {
            return Err(DataError::Invalid("already a directory entity".into()));
        }
        let (index_agent, index_path) = self.fs.resolve_index_path(agent, path)?;
        let lock = self.lock_for(&index_path);
        let _guard = lock.lock().await;
        let (prev, body) = self.read_doc(agent, path).await?;
        let stem = path.strip_suffix(".md").unwrap_or(path).to_string();
        let new_path = format!("{stem}/index.md");
        let message = commit_message("promote", path);
        self.fs.rename(agent, path, &new_path, &message).await?;
        self.index
            .delete_path(&index_agent, &index_path)
            .await
            .map_err(|e| DataError::Io(e.to_string()))?;
        let id = EntityId(prev.id().unwrap_or_default().to_string());
        self.commit_doc(
            agent,
            &new_path,
            prev.clone(),
            Some(&prev),
            &body,
            "promote",
            &[id],
        )
        .await?;
        Ok(Target::Path(new_path))
    }

    pub async fn demote(&self, agent: &str, target: Target) -> Result<Target, DataError> {
        let Target::Path(child_path) = target else {
            return Err(DataError::Invalid("demote takes a file path".into()));
        };
        let (index_agent, index_child_path) = self.fs.resolve_index_path(agent, &child_path)?;
        let child_lock = self.lock_for(&index_child_path);
        let _child_guard = child_lock.lock().await;
        let (child, _) = self.read_doc(agent, &child_path).await?;
        if !child.items.is_empty() {
            return Err(DataError::Invalid(
                "a file with inline items cannot be demoted".into(),
            ));
        }
        let parent_path = child
            .fields
            .get(Yaml::String("parent".into()))
            .and_then(Yaml::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                DataError::Invalid(format!("{child_path} has no `parent` back-reference"))
            })?;
        let id = EntityId(child.id().unwrap_or_default().to_string());
        let (_, index_parent_path) = self.fs.resolve_index_path(agent, &parent_path)?;
        let parent_lock = self.lock_for(&index_parent_path);
        let _parent_guard = parent_lock.lock().await;
        let (prev, body) = self.read_doc(agent, &parent_path).await?;
        let mut record = child.fields.clone();
        record.remove(Yaml::String("parent".into()));
        let mut doc = prev.clone();
        let mut replaced = false;
        for it in &mut doc.items {
            if it.get(Yaml::String("id".into())).and_then(Yaml::as_str) == Some(id.0.as_str()) {
                *it = record.clone();
                replaced = true;
            }
        }
        if !replaced {
            if doc.items.len() >= MAX_ITEMS_PER_FILE {
                return Err(DataError::PromoteRequired {
                    path: parent_path,
                    items: doc.items.len(),
                });
            }
            doc.items.push(record);
        }
        let message = commit_message("demote", &child_path);
        self.fs.remove(agent, &child_path, &message).await?;
        self.index
            .delete_path(&index_agent, &index_child_path)
            .await
            .map_err(|e| DataError::Io(e.to_string()))?;
        self.commit_doc(
            agent,
            &parent_path,
            doc,
            Some(&prev),
            &body,
            "demote",
            &[id.clone()],
        )
        .await?;
        Ok(Target::Anchored {
            path: parent_path,
            id,
        })
    }

    // ── apply ───────────────────────────────────────────────────────────────────────────────

    pub async fn apply(
        &self,
        agent: &str,
        op: &str,
        target: Target,
        args: Value,
        key: Option<IdempotencyKey>,
    ) -> Result<ApplyResult, DataError> {
        let request_hash = hash_request(agent, op, &target, &args);
        if let Some(k) = &key {
            if let Some(hit) = self.idempotency_lookup(agent, k) {
                if hit.request_hash != request_hash {
                    return Err(DataError::Invalid(format!(
                        "idempotency key {:?} was used for a different request",
                        k.0
                    )));
                }
                return Ok(hit.result);
            }
        }
        let schema = self.schema();
        let binding = schema
            .aspects
            .values()
            .find_map(|a| a.operations.get(op))
            .ok_or_else(|| DataError::OpUnavailable(format!("unknown operation {op:?}")))?;
        let tool_id = format!("{SKILL_TOOL_PREFIX}{}", binding.tool);
        let reducer = self
            .reducer
            .as_ref()
            .ok_or_else(|| DataError::OpUnavailable(format!("{op}: no reducer wired")))?;
        if !reducer.available(&tool_id).await {
            return Err(DataError::OpUnavailable(format!(
                "{op}: tool {tool_id} is not registered"
            )));
        }

        let path = target.path().to_string();
        let (_, index_path) = self.fs.resolve_index_path(agent, &path)?;
        let lock = self.lock_for(&index_path);
        let _guard = lock.lock().await;
        let (prev, body) = self.read_doc(agent, &path).await?;
        let self_record = match &target {
            Target::Path(_) => prev.fields.clone(),
            Target::Anchored { id, .. } => prev
                .item(&id.0)
                .cloned()
                .ok_or_else(|| DataError::NotFound(target.render()))?,
        };
        let parent_record = match &target {
            Target::Path(_) => None,
            Target::Anchored { .. } => Some(mapping_to_json(&prev.fields)),
        };
        let now = self.clock.now();
        let ids: Vec<String> = (0..IDS_PER_APPLY).map(|_| self.ids.next_id()).collect();
        let input = json!({
            "op": op,
            "target": target.render(),
            "self": mapping_to_json(&self_record),
            "parent": parent_record,
            "args": args,
            "now": format_datetime(now),
            "ids": ids,
        });
        let input_bytes = serde_json::to_vec(&input).map_err(|e| DataError::Io(e.to_string()))?;
        if input_bytes.len() > MAX_REDUCER_INPUT_BYTES {
            return Err(DataError::Invalid(
                "reducer input exceeds the size cap".into(),
            ));
        }
        let seed = {
            let mut h = Sha256::new();
            h.update(key.as_ref().map(|k| k.0.as_bytes()).unwrap_or(&input_bytes));
            let d = h.finalize();
            u64::from_le_bytes(d[..8].try_into().unwrap_or([0; 8]))
        };
        let output = reducer
            .reduce(
                &tool_id,
                &binding.method,
                &input_bytes,
                DeterministicCtx { now, seed },
            )
            .await
            .map_err(|e| DataError::Io(format!("{op}: reducer: {e}")))?;
        let parsed = ReducerOutput::parse(&output).map_err(DataError::Invalid)?;
        if let Some(reason) = parsed.error {
            return Err(DataError::PreconditionFailed {
                op: op.to_string(),
                reason,
            });
        }

        // Apply the effects to an in-memory copy; every target must be this file.
        let mut doc = prev.clone();
        let mut touched: Vec<EntityId> = Vec::new();
        let self_id = record_id(&prev, &target)?;
        touched.push(self_id.clone());
        let mut created: Vec<EntityId> = Vec::new();
        for effect in parsed.effects {
            match effect {
                Effect::Set {
                    target: t,
                    field,
                    value,
                } => {
                    let t = Target::parse(&t)?;
                    check_effect_target(&t, &path)?;
                    check_patch_field(&field)?;
                    let rec = record_mut(&mut doc, &t)?;
                    rec.insert(Yaml::String(field), json_to_yaml(&value));
                    touched.push(record_id(&doc, &t)?);
                }
                Effect::Unset { target: t, field } => {
                    let t = Target::parse(&t)?;
                    check_effect_target(&t, &path)?;
                    check_patch_field(&field)?;
                    let rec = record_mut(&mut doc, &t)?;
                    rec.remove(Yaml::String(field));
                    touched.push(record_id(&doc, &t)?);
                }
                Effect::Create { parent, record } => {
                    let parent = normalize_path(&parent)?;
                    if parent != path {
                        return Err(DataError::Forbidden(format!(
                            "effect creates under {parent}, outside the transaction's file {path}"
                        )));
                    }
                    if doc.items.len() >= MAX_ITEMS_PER_FILE {
                        return Err(DataError::PromoteRequired {
                            path: path.clone(),
                            items: doc.items.len(),
                        });
                    }
                    let Value::Object(m) = record else {
                        return Err(DataError::Invalid(
                            "create effect record must be an object".into(),
                        ));
                    };
                    let mut item = json_map_to_yaml(&m);
                    if !item.contains_key(Yaml::String("id".into())) {
                        item.insert(Yaml::String("id".into()), Yaml::String(self.ids.next_id()));
                    }
                    let id = EntityId(
                        item.get(Yaml::String("id".into()))
                            .and_then(Yaml::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    );
                    created.push(id.clone());
                    touched.push(id);
                    doc.items.push(item);
                }
                Effect::Promote { .. } | Effect::Demote { .. } => {
                    return Err(DataError::Invalid(
                        "promote / demote effects are not supported inside apply yet".into(),
                    ));
                }
            }
        }
        touched.dedup();
        let (rows, commit) = self
            .commit_doc(agent, &path, doc, Some(&prev), &body, op, &touched)
            .await?;
        let rows: Vec<EntityRow> = rows
            .into_iter()
            .filter(|r| touched.contains(&r.id))
            .collect();
        let result = ApplyResult {
            op: op.to_string(),
            rows,
            commit,
        };
        if let Some(k) = key {
            self.idempotency_store(agent, k, request_hash, result.clone());
        }
        Ok(result)
    }

    fn idempotency_lookup(&self, agent: &str, key: &IdempotencyKey) -> Option<IdemEntry> {
        let table = self.idempotency.lock().unwrap_or_else(|p| p.into_inner());
        let k = format!("{agent}\u{1f}{}", key.0);
        table
            .iter()
            .find(|(kk, _)| *kk == k)
            .map(|(_, e)| e.clone())
    }

    fn idempotency_store(
        &self,
        agent: &str,
        key: IdempotencyKey,
        request_hash: String,
        result: ApplyResult,
    ) {
        let mut table = self.idempotency.lock().unwrap_or_else(|p| p.into_inner());
        if table.len() >= MAX_IDEMPOTENCY_ENTRIES {
            table.remove(0);
        }
        table.push((
            format!("{agent}\u{1f}{}", key.0),
            IdemEntry {
                request_hash,
                result,
            },
        ));
    }
}

// ── helpers ─────────────────────────────────────────────────────────────────────────────────

fn commit_message(op: &str, path: &str) -> String {
    format!("data: {op} {path}\n\n{OP_TRAILER}: {op}\n")
}

fn op_from_message(message: &str) -> Option<String> {
    message.lines().find_map(|l| {
        l.strip_prefix(&format!("{OP_TRAILER}: "))
            .map(|s| s.trim().to_string())
    })
}

fn hash_request(agent: &str, op: &str, target: &Target, args: &Value) -> String {
    let mut h = Sha256::new();
    h.update(agent.as_bytes());
    h.update([0x1f]);
    h.update(op.as_bytes());
    h.update([0x1f]);
    h.update(target.render().as_bytes());
    h.update([0x1f]);
    h.update(serde_json::to_vec(args).unwrap_or_default());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn check_patch_field(field: &str) -> Result<(), DataError> {
    if field == "id" || field == "items" {
        return Err(DataError::Invalid(format!(
            "field {field:?} cannot be patched"
        )));
    }
    if field.is_empty()
        || field.len() > 64
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DataError::Invalid(format!("bad field name {field:?}")));
    }
    Ok(())
}

fn check_effect_target(t: &Target, path: &str) -> Result<(), DataError> {
    if t.path() != path {
        return Err(DataError::Forbidden(format!(
            "effect targets {}, outside the transaction's file {path}",
            t.render()
        )));
    }
    Ok(())
}

fn record_mut<'a>(
    doc: &'a mut FrontmatterDoc,
    target: &Target,
) -> Result<&'a mut Mapping, DataError> {
    match target {
        Target::Path(_) => Ok(&mut doc.fields),
        Target::Anchored { id, .. } => doc
            .items
            .iter_mut()
            .find(|m| {
                m.get(Yaml::String("id".into())).and_then(Yaml::as_str) == Some(id.0.as_str())
            })
            .ok_or_else(|| DataError::NotFound(target.render())),
    }
}

fn record_id(doc: &FrontmatterDoc, target: &Target) -> Result<EntityId, DataError> {
    match target {
        Target::Path(p) => doc
            .id()
            .map(|s| EntityId(s.to_string()))
            .ok_or_else(|| DataError::Invalid(format!("{p}: record has no id"))),
        Target::Anchored { id, .. } => Ok(id.clone()),
    }
}

fn slug_of(record: &Mapping) -> Option<String> {
    let title = record.get(Yaml::String("title".into()))?.as_str()?;
    let mut out = String::new();
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let out = out.trim_matches('-').to_string();
    if out.is_empty() {
        None
    } else {
        Some(out.chars().take(48).collect())
    }
}

fn child_name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub(crate) fn json_to_yaml(v: &Value) -> Yaml {
    match v {
        Value::Null => Yaml::Null,
        Value::Bool(b) => Yaml::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Yaml::Number(i.into())
            } else if let Some(u) = n.as_u64() {
                Yaml::Number(u.into())
            } else {
                Yaml::Number(n.as_f64().unwrap_or(0.0).into())
            }
        }
        Value::String(s) => Yaml::String(s.clone()),
        Value::Array(a) => Yaml::Sequence(a.iter().map(json_to_yaml).collect()),
        Value::Object(m) => Yaml::Mapping(json_map_to_yaml(m)),
    }
}

pub(crate) fn json_map_to_yaml(m: &serde_json::Map<String, Value>) -> Mapping {
    let mut out = Mapping::new();
    for (k, v) in m {
        out.insert(Yaml::String(k.clone()), json_to_yaml(v));
    }
    out
}

pub(crate) fn mapping_to_json(m: &Mapping) -> Value {
    let mut out = serde_json::Map::new();
    for (k, v) in m {
        if let Some(name) = k.as_str() {
            out.insert(name.to_string(), yaml_to_json(v));
        }
    }
    Value::Object(out)
}

fn type_name(t: &FieldType) -> String {
    match t {
        FieldType::String => "string".into(),
        FieldType::Integer => "integer".into(),
        FieldType::Boolean => "boolean".into(),
        FieldType::DateTime => "datetime".into(),
        FieldType::Duration => "duration".into(),
        FieldType::ListString => "list<string>".into(),
        FieldType::ListDateTime => "list<datetime>".into(),
        FieldType::EnumString(_) => "enum".into(),
    }
}

/// An aspect's declared fields, plus each promoted column its `display` presents (under the
/// column's fixed type; `updated_at` is maintained by the host, so it is derived), sorted by
/// name.
fn describe_fields(a: &AspectSpec) -> Vec<FieldDescription> {
    let mut out: BTreeMap<&str, FieldDescription> = a
        .fields
        .iter()
        .map(|(n, f)| {
            let shown = a.display.fields.get(n);
            let described = FieldDescription {
                name: n.clone(),
                r#type: type_name(&f.field_type),
                r#enum: match &f.field_type {
                    FieldType::EnumString(v) => Some(v.clone()),
                    _ => None,
                },
                default: f.default.as_ref().map(yaml_to_json),
                transitions: f.transitions.clone(),
                inherit: f.inherit,
                derived: f.derive.is_some(),
                display: shown.and_then(|s| describe_display(s, &f.field_type)),
            };
            (n.as_str(), described)
        })
        .collect();
    for (n, shown) in &a.display.fields {
        if a.fields.contains_key(n) {
            continue;
        }
        let Some(column_type) = promoted_column_type(n) else {
            continue;
        };
        let described = FieldDescription {
            name: n.clone(),
            r#type: type_name(&column_type),
            r#enum: None,
            default: None,
            transitions: None,
            inherit: false,
            derived: n == "updated_at",
            display: describe_display(shown, &column_type),
        };
        out.insert(n.as_str(), described);
    }
    out.into_values().collect()
}

/// A field's presentation, with an enum's values in declared order. `None` when it declares
/// nothing; a value that declares nothing is left out.
fn describe_display(shown: &FieldDisplay, t: &FieldType) -> Option<FieldDisplayDescription> {
    let values = match t {
        FieldType::EnumString(variants) => variants
            .iter()
            .filter_map(|v| {
                let d = shown.values.get(v)?;
                let described = ValueDisplayDescription {
                    value: v.clone(),
                    tone: d.tone.map(|tone| tone.as_str().to_string()),
                    label: d.label.clone(),
                    icon: d.icon.clone(),
                };
                let empty = described.tone.is_none()
                    && described.label.is_none()
                    && described.icon.is_none();
                (!empty).then_some(described)
            })
            .collect(),
        _ => Vec::new(),
    };
    let described = FieldDisplayDescription {
        format: shown.format.map(|f| f.as_str().to_string()),
        label: shown.label.clone(),
        icon: shown.icon.clone(),
        values,
    };
    (described != FieldDisplayDescription::default()).then_some(described)
}

/// A `where` clause with its expressions evaluated (post-filter form).
#[derive(Debug, Clone)]
pub enum ResolvedClause {
    Eq(Value),
    In(Vec<Value>),
    Cmp(cap_fs::meta_schema::Cmp, Value),
}

fn local_midnight_utc(date: NaiveDate, tz: Tz) -> DateTime<Utc> {
    let naive = date.and_time(NaiveTime::MIN);
    match tz.from_local_datetime(&naive) {
        LocalResult::Single(dt) => dt.with_timezone(&Utc),
        LocalResult::Ambiguous(earliest, _) => earliest.with_timezone(&Utc),
        LocalResult::None => {
            // Midnight DST spring-forward gap (e.g. `00:00 -> 01:00` local): step forward
            // minute-by-minute to the first valid instant of that calendar day.
            for mins in 1..=180 {
                let candidate = naive + Duration::minutes(mins);
                match tz.from_local_datetime(&candidate) {
                    LocalResult::Single(dt) => return dt.with_timezone(&Utc),
                    LocalResult::Ambiguous(earliest, _) => return earliest.with_timezone(&Utc),
                    LocalResult::None => continue,
                }
            }
            naive.and_utc()
        }
    }
}

fn parse_pure_ymd(s: &str) -> Option<NaiveDate> {
    let trimmed = s.trim();
    if trimmed.len() != 10 {
        return None;
    }
    NaiveDate::parse_from_str(trimmed, "%Y-%m-%d").ok()
}

fn eval_window_bound_in_tz(
    expr: &ValueExpr,
    now: DateTime<Utc>,
    record: &Mapping,
    args: &BTreeMap<String, Yaml>,
    tz: Tz,
) -> Result<DateTime<Utc>, String> {
    if let ValueExpr::Arg { name, offset } = expr {
        if let Some(raw_str) = args.get(name).and_then(Yaml::as_str) {
            if let Some(date) = parse_pure_ymd(raw_str) {
                return Ok(match offset {
                    None => local_midnight_utc(date, tz),
                    Some(dur) if dur.num_seconds() % 86_400 == 0 => {
                        local_midnight_utc(date + Duration::days(dur.num_days()), tz)
                    }
                    Some(dur) => local_midnight_utc(date, tz) + *dur,
                });
            }
        }
    }
    let val = eval_expr(expr, now, record, args)?;
    let raw = val
        .as_str()
        .ok_or_else(|| "window bound is not a datetime".to_string())?;
    if let Some(date) = parse_pure_ymd(raw) {
        return Ok(local_midnight_utc(date, tz));
    }
    parse_datetime(raw).ok_or_else(|| "window bound is not a datetime".to_string())
}

fn parse_field_instant_in_tz(raw: &str, field: &str, tz: Tz) -> Option<DateTime<Utc>> {
    if let Some(date) = parse_pure_ymd(raw) {
        if field == "due" {
            // A date-only deadline (`due: YYYY-MM-DD`) remains valid through the end of that
            // calendar day in `tz` (`23:59:59.999999999` local) and becomes overdue only once
            // the clock enters the next local calendar day (`00:00:00`).
            return Some(
                local_midnight_utc(date + Duration::days(1), tz) - Duration::nanoseconds(1),
            );
        }
        return Some(local_midnight_utc(date, tz));
    }
    parse_datetime(raw)
}

fn where_holds(row: &EntityRow, field: &str, clause: &ResolvedClause, tz: Tz) -> bool {
    let value = match field {
        "title" => row.title.clone().map(Value::String),
        "type" => Some(Value::String(row.r#type.clone())),
        _ => row.fields.get(field).cloned(),
    };
    match clause {
        ResolvedClause::Eq(v) => value.as_ref() == Some(v),
        ResolvedClause::In(vs) => value.map(|v| vs.contains(&v)).unwrap_or(false),
        ResolvedClause::Cmp(op, bound) => {
            let (Some(a), Some(b)) = (
                value
                    .as_ref()
                    .and_then(|v| v.as_str())
                    .and_then(|s| parse_field_instant_in_tz(s, field, tz)),
                bound
                    .as_str()
                    .and_then(|s| parse_field_instant_in_tz(s, "", tz)),
            ) else {
                return match (value.as_ref().and_then(Value::as_i64), bound.as_i64()) {
                    (Some(a), Some(b)) => op.holds(&a, &b),
                    _ => false,
                };
            };
            op.holds(&a, &b)
        }
    }
}

fn scope_row_to_caller(mut row: EntityRow, caller_agent: &str, prefix: &str) -> Option<EntityRow> {
    if prefix.is_empty() {
        row.agent_id = caller_agent.to_string();
        return Some(row);
    }
    let rel = if row.path == prefix {
        String::new()
    } else {
        row.path
            .strip_prefix(prefix)
            .and_then(|s| s.strip_prefix('/'))?
            .to_string()
    };
    row.agent_id = caller_agent.to_string();
    row.path = rel;
    Some(row)
}

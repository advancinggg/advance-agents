//! Composition-root wiring of the `data` host tool.
//!
//! - [`ChainedWorkspaceFs`]: cap-data's `WorkspaceFs` over the SAME cap-fs primitives the
//!   `fs.*` host functions use (territory resolver, `.meta.yaml` maintainer + its write lock,
//!   atomic writer, git commit queue), so a `data.patch` and an `fs.write` of the same file
//!   serialize on one lock and produce the same `.meta.yaml` / commit shape.
//! - [`DeterministicToolReducer`]: cap-data's `PureReducer` over the production
//!   `LazyToolRegistry` (`invoke_deterministic` — frozen clock + seed).
//! - [`register_data_tool`]: registers `DataTool` under id `data`; it MUST run before
//!   `start.rs` snapshots `ToolRegistry::list()` into the context assembler's tool inventory,
//!   or the model never sees the tool.
//! - [`seed_entity_index`]: a one-shot projection of every Markdown file into the entity index
//!   at boot (the production index is not rebuilt from disk anywhere else).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use advance_shared_types::entity::{EntityIndex, EntityProjector, DATA_TOOL_ID};
use advance_shared_types::traits::{EventBusEmit, GrantCheck};
use async_trait::async_trait;
use cap_data::{
    Clock, DataError, DataStore, DataTool, FileVersion, PureReducer, SystemClock, TimezoneSource,
    UlidEntityIds, WorkspaceFs, WriteReceipt,
};
use cap_fs::{
    AtomicWriter, FileHistoryProvider, FsError, GitSync, GitSyncError, GitSyncOp, MetaMaintainer,
    MetaSchemaLoader, PendingFsCommit, SchemaEntityProjector, VirtualPathResolver,
};
use cap_tools::{DeterministicCtx, LazyToolRegistry, ToolError, ToolRegistry};

use crate::api::log_keys;
use crate::compose_log::LogHandle;

/// Bound on the files [`seed_entity_index`] projects at boot.
pub const MAX_SEED_FILES: usize = 10_000;

/// The cap-fs primitives the data store writes through (all shared with `register_agent_fs`).
pub struct DataFsParts {
    pub workspace_root: PathBuf,
    pub resolver: Arc<dyn VirtualPathResolver>,
    pub schema: Arc<MetaSchemaLoader>,
    pub writer: Arc<dyn AtomicWriter>,
    pub maintainer: Arc<MetaMaintainer>,
    pub git_sync: Option<Arc<dyn GitSync>>,
    pub history: Arc<dyn FileHistoryProvider>,
}

fn fs_err(e: FsError) -> DataError {
    match e {
        FsError::NotFound(m) => DataError::NotFound(m),
        FsError::PermissionDenied(m) => DataError::Forbidden(m),
        FsError::InvalidPath(m) => DataError::Forbidden(m),
        other => DataError::Io(format!("{other:?}")),
    }
}

fn split(physical: &Path) -> Result<(PathBuf, String), DataError> {
    let parent = physical
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| DataError::Io("no parent dir".into()))?;
    let name = physical
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .ok_or_else(|| DataError::Io("invalid file name".into()))?;
    Ok((parent, name))
}

/// Production [`WorkspaceFs`].
pub struct ChainedWorkspaceFs {
    parts: DataFsParts,
    index_agent_id: Option<String>,
}

impl ChainedWorkspaceFs {
    pub fn new(parts: DataFsParts) -> Self {
        Self {
            parts,
            index_agent_id: None,
        }
    }

    pub fn with_index_agent(parts: DataFsParts, index_agent_id: impl Into<String>) -> Self {
        let id = index_agent_id.into();
        Self {
            parts,
            index_agent_id: (!id.is_empty()).then_some(id),
        }
    }

    fn territory_prefix_for(&self, agent: &str) -> Result<Option<String>, DataError> {
        let Some(territory) = self
            .parts
            .resolver
            .territory_root(agent)
            .or_else(|| self.parts.resolver.resolve_read(agent, ".").ok())
        else {
            return Err(DataError::NotFound("agent territory not found".into()));
        };
        let Ok(rel) = territory.strip_prefix(&self.parts.workspace_root) else {
            return Ok(None);
        };
        let raw = rel.to_string_lossy().replace('\\', "/");
        let trimmed = raw.trim_matches('/');
        let prefix = if trimmed.is_empty() || trimmed == "." {
            String::new()
        } else {
            cap_fs::operator::stored_nfc(trimmed)
        };
        Ok(Some(prefix))
    }

    /// R-c: submit while the caller still holds L1; `None` when git is unwired.
    async fn enqueue(
        &self,
        agent: &str,
        op: GitSyncOp,
        vpath: &str,
        paths: Vec<PathBuf>,
        message: &str,
    ) -> Option<Result<PendingFsCommit, GitSyncError>> {
        let git = self.parts.git_sync.as_ref()?;
        Some(
            git.enqueue_commit_with_message(agent, op, vpath, paths, message)
                .await,
        )
    }

    async fn finish(pending: Option<Result<PendingFsCommit, GitSyncError>>) -> WriteReceipt {
        let Some(result) = pending else {
            return WriteReceipt { commit: None };
        };
        // Git is best-effort audit (same posture as fs.write): a queue failure never fails
        // the data write, whose source of truth is already on disk.
        match result {
            Ok(pending) => match pending.wait_commit().await {
                Ok(commit) => WriteReceipt { commit },
                Err(_) => WriteReceipt { commit: None },
            },
            Err(_) => WriteReceipt { commit: None },
        }
    }
}

#[async_trait]
impl WorkspaceFs for ChainedWorkspaceFs {
    fn resolve_index_territory(&self, agent: &str) -> Result<(String, String), DataError> {
        let Some(root_agent) = self.index_agent_id.as_deref() else {
            return Ok((agent.to_string(), String::new()));
        };
        match self.territory_prefix_for(agent)? {
            Some(prefix) => Ok((root_agent.to_string(), prefix)),
            None => Ok((agent.to_string(), String::new())),
        }
    }

    fn resolve_index_path(&self, agent: &str, path: &str) -> Result<(String, String), DataError> {
        let clean = cap_fs::operator::stored_nfc(path.trim_start_matches('/'));
        let Some(root_agent) = self.index_agent_id.as_deref() else {
            return Ok((agent.to_string(), clean));
        };
        match self.territory_prefix_for(agent)? {
            Some(prefix) if prefix.is_empty() => Ok((root_agent.to_string(), clean)),
            Some(prefix) if clean.is_empty() => Ok((root_agent.to_string(), prefix)),
            Some(prefix) => Ok((root_agent.to_string(), format!("{prefix}/{clean}"))),
            None => Ok((agent.to_string(), clean)),
        }
    }

    async fn read(&self, agent: &str, path: &str) -> Result<Option<Vec<u8>>, DataError> {
        let physical = self
            .parts
            .resolver
            .resolve_read(agent, path)
            .map_err(fs_err)?;
        match tokio::fs::read(&physical).await {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(DataError::Io(e.to_string())),
        }
    }

    async fn read_entry_meta(&self, agent: &str, path: &str) -> Option<cap_fs::EntryMetaValues> {
        let physical = self.parts.resolver.resolve_read(agent, path).ok()?;
        let (parent_dir, file_name) = split(&physical).ok()?;
        let mut meta = self
            .parts
            .maintainer
            .load(&parent_dir)
            .await
            .ok()
            .flatten()?;
        meta.entries.remove(&file_name)
    }

    async fn write(
        &self,
        agent: &str,
        path: &str,
        bytes: &[u8],
        message: &str,
    ) -> Result<WriteReceipt, DataError> {
        let physical = self
            .parts
            .resolver
            .resolve_write(agent, path)
            .map_err(fs_err)?;
        let (parent_dir, file_name) = split(&physical)?;
        if !tokio::fs::metadata(&parent_dir)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            let folder = path.rsplit_once('/').map_or("", |(dir, _)| dir);
            return Err(DataError::Invalid(format!(
                "the folder `{folder}` of {path} does not exist: create it first (`fs.mkdir`)"
            )));
        }
        let maintainer = &self.parts.maintainer;
        let meta_path = MetaMaintainer::meta_path(&parent_dir);
        let pending = {
            // Meta-first commit under the shared `.meta.yaml` lock (mirrors FsWriteHandler).
            let _guard = maintainer.acquire().await;
            let meta_pre = maintainer.load(&parent_dir).await.map_err(fs_err)?;
            let (meta_new, _) = maintainer
                .add_entry_for_write(meta_pre.clone(), &file_name, bytes)
                .map_err(fs_err)?;
            maintainer
                .write(&parent_dir, &meta_new)
                .await
                .map_err(fs_err)?;
            if let Err(e) = self.parts.writer.write(&physical, bytes).await {
                let _ = match &meta_pre {
                    None => maintainer.delete_meta_file(&parent_dir).await,
                    Some(pre) => maintainer.write(&parent_dir, pre).await.map(|_| ()),
                };
                return Err(fs_err(e));
            }
            // R-c: enqueue under L1, then drop the guard (same as cap-fs host_fn).
            let pending = self
                .enqueue(
                    agent,
                    GitSyncOp::Write,
                    path,
                    vec![physical.clone(), meta_path],
                    message,
                )
                .await;
            drop(_guard);
            pending
        };
        Ok(Self::finish(pending).await)
    }

    async fn remove(
        &self,
        agent: &str,
        path: &str,
        message: &str,
    ) -> Result<WriteReceipt, DataError> {
        let physical = self
            .parts
            .resolver
            .resolve_write(agent, path)
            .map_err(fs_err)?;
        let (parent_dir, file_name) = split(&physical)?;
        let maintainer = &self.parts.maintainer;
        let meta_path = MetaMaintainer::meta_path(&parent_dir);
        let pending = {
            let _guard = maintainer.acquire().await;
            if let Some(meta) = maintainer.load(&parent_dir).await.map_err(fs_err)? {
                let (meta_new, changed) = maintainer.remove_entry(meta, &file_name);
                if !changed.is_empty() {
                    maintainer
                        .write(&parent_dir, &meta_new)
                        .await
                        .map_err(fs_err)?;
                }
            }
            match tokio::fs::remove_file(&physical).await {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(DataError::Io(e.to_string())),
            }
            let pending = self
                .enqueue(
                    agent,
                    GitSyncOp::Delete,
                    path,
                    vec![physical.clone(), meta_path],
                    message,
                )
                .await;
            drop(_guard);
            pending
        };
        Ok(Self::finish(pending).await)
    }

    async fn rename(
        &self,
        agent: &str,
        from: &str,
        to: &str,
        message: &str,
    ) -> Result<WriteReceipt, DataError> {
        // Two commits (write the new path, remove the old one): the commit queue has no
        // multi-path move primitive; the entity id in the frontmatter keeps identity stable.
        let bytes = self
            .read(agent, from)
            .await?
            .ok_or_else(|| DataError::NotFound(from.to_string()))?;
        let receipt = self.write(agent, to, &bytes, message).await?;
        self.remove(agent, from, message).await?;
        Ok(receipt)
    }

    async fn history(
        &self,
        agent: &str,
        path: &str,
        limit: usize,
    ) -> Result<Vec<FileVersion>, DataError> {
        let physical = self
            .parts
            .resolver
            .resolve_read(agent, path)
            .map_err(fs_err)?;
        let entries = self.parts.history.file_history(&physical).map_err(fs_err)?;
        let mut out = Vec::new();
        for entry in entries.into_iter().take(limit) {
            let bytes = match self.parts.history.read_at(&physical, &entry.version) {
                Ok(b) => b,
                Err(_) => continue,
            };
            out.push(FileVersion {
                commit: entry.version,
                message: entry.message.unwrap_or_default(),
                bytes,
            });
        }
        Ok(out)
    }
}

/// `PureReducer` over the production tool registry.
pub struct DeterministicToolReducer {
    registry: Arc<LazyToolRegistry>,
}

impl DeterministicToolReducer {
    pub fn registry(&self) -> Arc<LazyToolRegistry> {
        Arc::clone(&self.registry)
    }
}

#[async_trait]
impl PureReducer for DeterministicToolReducer {
    async fn available(&self, tool_id: &str) -> bool {
        tool_available(&self.registry, tool_id).await
    }

    async fn reduce(
        &self,
        tool_id: &str,
        method: &str,
        input: &[u8],
        ctx: DeterministicCtx,
    ) -> Result<Vec<u8>, String> {
        reduce_with(&self.registry, tool_id, method, input, ctx).await
    }
}

/// Build the reducer over `registry`.
pub fn deterministic_reducer(registry: Arc<LazyToolRegistry>) -> Arc<DeterministicToolReducer> {
    Arc::new(DeterministicToolReducer { registry })
}

/// [`DeterministicToolReducer`] over a registry it does not keep alive. The composition
/// registers the `data` tool, which holds the store, which holds this reducer, in that same
/// registry: a strong reference here would make the registry and the store keep each other
/// (and everything the store writes through) alive after every owner let go. While the
/// registry lives it answers exactly as [`DeterministicToolReducer`]; once it is gone no tool
/// is available.
pub(crate) struct RegistryBoundReducer {
    registry: Weak<LazyToolRegistry>,
}

#[async_trait]
impl PureReducer for RegistryBoundReducer {
    async fn available(&self, tool_id: &str) -> bool {
        match self.registry.upgrade() {
            Some(registry) => tool_available(&registry, tool_id).await,
            None => false,
        }
    }

    async fn reduce(
        &self,
        tool_id: &str,
        method: &str,
        input: &[u8],
        ctx: DeterministicCtx,
    ) -> Result<Vec<u8>, String> {
        match self.registry.upgrade() {
            Some(registry) => reduce_with(&registry, tool_id, method, input, ctx).await,
            None => Err(format!(
                "tool {tool_id} is unavailable: the tool registry is gone"
            )),
        }
    }
}

/// [`deterministic_reducer`] over a registry the reducer does not keep alive
/// ([`RegistryBoundReducer`]).
pub(crate) fn registry_bound_reducer(registry: &Arc<LazyToolRegistry>) -> Arc<dyn PureReducer> {
    Arc::new(RegistryBoundReducer {
        registry: Arc::downgrade(registry),
    })
}

async fn tool_available(registry: &LazyToolRegistry, tool_id: &str) -> bool {
    registry.list().await.iter().any(|t| t.id == tool_id)
}

async fn reduce_with(
    registry: &LazyToolRegistry,
    tool_id: &str,
    method: &str,
    input: &[u8],
    ctx: DeterministicCtx,
) -> Result<Vec<u8>, String> {
    registry
        .invoke_deterministic(tool_id, method, input, ctx)
        .await
        .map_err(|e| e.to_string())
}

/// Build the production `DataStore` (system clock, ULID ids, event bus, reducer) and seed the
/// entity index from the workspace's Markdown files.
pub async fn build_data_store(
    parts: DataFsParts,
    index: Arc<dyn EntityIndex>,
    events: Arc<dyn EventBusEmit>,
    reducer: Arc<DeterministicToolReducer>,
    seed_agent_id: &str,
) -> Arc<DataStore> {
    build_data_store_with(parts, index, events, reducer, seed_agent_id).await
}

/// [`build_data_store`] over any reducer (the composition passes a
/// [`registry_bound_reducer`]).
pub(crate) async fn build_data_store_with(
    parts: DataFsParts,
    index: Arc<dyn EntityIndex>,
    events: Arc<dyn EventBusEmit>,
    reducer: Arc<dyn PureReducer>,
    seed_agent_id: &str,
) -> Arc<DataStore> {
    build_data_store_with_timezone(parts, index, events, reducer, seed_agent_id, None).await
}

pub(crate) async fn build_data_store_with_timezone(
    parts: DataFsParts,
    index: Arc<dyn EntityIndex>,
    events: Arc<dyn EventBusEmit>,
    reducer: Arc<dyn PureReducer>,
    seed_agent_id: &str,
    timezone_source: Option<TimezoneSource>,
) -> Arc<DataStore> {
    let schema = Arc::clone(&parts.schema);
    let workspace_root = parts.workspace_root.clone();
    let maintainer = Arc::clone(&parts.maintainer);
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let mut store = DataStore::new(
        Arc::new(ChainedWorkspaceFs::with_index_agent(parts, seed_agent_id)),
        Arc::clone(&index),
        Arc::clone(&schema),
        Arc::new(UlidEntityIds),
        clock,
    )
    .with_events(events)
    .with_reducer(reducer);
    if let Some(tz_source) = timezone_source {
        store = store.with_timezone_source(tz_source);
    }
    let projector = SchemaEntityProjector::new(schema).with_workspace_root(workspace_root.clone());
    seed_entity_index(&workspace_root, seed_agent_id, &projector, index.as_ref()).await;
    let store = Arc::new(store);
    // The `fs.*` handlers, `OperatorFiles` (Vault), and `VlmDescriptionIndexer` share this
    // maintainer: from here on, for as long as the store lives, writes, deletes, and metadata
    // updates across both Markdown and non-Markdown files reach the unified entity index.
    maintainer.set_record_observer(Arc::new(WeakStoreRecordObserver {
        store: Arc::downgrade(&store),
        default_agent_id: seed_agent_id.to_string(),
        workspace_root,
    }));
    store
}

/// Project every workspace file (`.md` and non-`.md`, hidden/system files skipped) under
/// `workspace_root` for `agent_id`. Best-effort: unreadable / unparsable files are skipped,
/// never fatal. Returns the number of files projected.
pub async fn seed_entity_index(
    workspace_root: &Path,
    agent_id: &str,
    projector: &dyn EntityProjector,
    index: &dyn EntityIndex,
) -> usize {
    // The index is derived: start from nothing so rows of files that are gone do not linger.
    let _ = index.truncate(agent_id).await;
    let mut files = Vec::new();
    for entry in walkdir::WalkDir::new(workspace_root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let name = e.file_name().to_string_lossy();
            !name.starts_with('.') && !cap_fs::is_reconciler_skipped_name(&name)
        })
    {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy();
        if cap_fs::is_reconciler_skipped_name(&fname) {
            continue;
        }
        files.push(entry.path().to_path_buf());
        if files.len() >= MAX_SEED_FILES {
            break;
        }
    }
    let now = chrono::Utc::now();
    let mut projected = 0usize;
    for path in files {
        let is_md = path
            .extension()
            .and_then(|x| x.to_str())
            .map(|x| x.eq_ignore_ascii_case("md") || x.eq_ignore_ascii_case("markdown"))
            .unwrap_or(false);
        let bytes = if is_md {
            let Ok(b) = std::fs::read(&path) else {
                continue;
            };
            b
        } else {
            // Non-Markdown assets project directly from `.meta.yaml` without reading multi-MB blobs.
            Vec::new()
        };
        let rel = path
            .strip_prefix(workspace_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let rel = cap_fs::operator::stored_nfc(&rel);
        let Ok(rows) = projector.project(agent_id, &rel, &bytes, now) else {
            continue;
        };
        if rows.is_empty() {
            continue;
        }
        if index.replace_path(agent_id, &rel, rows).await.is_ok() {
            projected += 1;
        }
    }
    projected
}

/// Keeps the entity index in step with raw `fs.write` / `fs.delete` / `fs.update-entry-meta`.
pub struct StoreRecordObserver(pub Arc<DataStore>);

#[async_trait]
impl cap_fs::RecordObserver for StoreRecordObserver {
    async fn record_file_changed(&self, agent_id: &str, path: &str) {
        self.0.sync_path(agent_id, path).await;
    }
}

/// [`StoreRecordObserver`] over a store it does not keep alive: once the store is gone a
/// change is not recorded (nothing reads the index without the store).
struct WeakStoreRecordObserver {
    store: Weak<DataStore>,
    default_agent_id: String,
    workspace_root: PathBuf,
}

#[async_trait]
impl cap_fs::RecordObserver for WeakStoreRecordObserver {
    async fn record_file_changed(&self, agent_id: &str, path: &str) {
        if let Some(store) = self.store.upgrade() {
            let target = if agent_id.is_empty() {
                self.default_agent_id.as_str()
            } else {
                agent_id
            };
            store.sync_path(target, path).await;
        }
    }

    async fn record_file_changed_from(&self, change: cap_fs::RecordChange<'_>) {
        let Some(store) = self.store.upgrade() else {
            return;
        };
        let target = if change.index_agent.is_empty() {
            self.default_agent_id.as_str()
        } else {
            change.index_agent
        };
        if change.op.starts_with("user_")
            || change.op == "vlm_meta_writeback"
            || change.op == "contractor_import"
        {
            let abs = self
                .workspace_root
                .join(change.index_path.trim_start_matches('/'));
            let is_md = cap_fs::meta_schema::is_markdown_name(change.index_path);
            store
                .sync_path_with(
                    target,
                    change.index_path,
                    change.event_agent,
                    change.op,
                    move || {
                        if !abs.is_file() {
                            return None;
                        }
                        if is_md {
                            std::fs::read(&abs).ok()
                        } else {
                            Some(Vec::new())
                        }
                    },
                )
                .await;
        } else {
            store.sync_path(target, change.index_path).await;
        }
    }
}

/// Register the `data` host tool. Call BEFORE the tool-inventory snapshot. An
/// operation bound to a missing tool is not reported; the composition uses
/// [`register_data_tool_with_log`].
pub async fn register_data_tool(
    registry: &LazyToolRegistry,
    store: Arc<DataStore>,
    grant: Arc<dyn GrantCheck>,
) -> Result<(), ToolError> {
    register_data_tool_with_log(registry, store, grant, &LogHandle::null()).await
}

/// [`register_data_tool`] reporting each operation bound to a missing tool to `log`.
pub async fn register_data_tool_with_log(
    registry: &LazyToolRegistry,
    store: Arc<DataStore>,
    grant: Arc<dyn GrantCheck>,
    log: &LogHandle,
) -> Result<(), ToolError> {
    // A declared operation whose bound skill tool is not registered is reported once at boot
    // (WARN, never blocks); `describe` shows it as unavailable and `apply` answers
    // `op_unavailable` until the pack's tool is present.
    for aspect in store.describe("boot").await.aspects {
        for op in aspect.operations.iter().filter(|o| !o.available) {
            log.err(
                log_keys::DATA_OP_TOOL_MISSING,
                format!(
                    "advance: WARN data operation {}.{} is bound to tool {} ({}), which is not \
                     registered — install the pack that provides it",
                    aspect.name, op.name, op.tool, op.method
                ),
            );
        }
    }
    registry
        .register_host(DATA_TOOL_ID, Arc::new(DataTool::new(store, grant)))
        .await
}

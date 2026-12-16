//! Vault maintenance coordinator: one-click legacy Vault reconciliation (`reconcile_vault`) plus
//! bounded background LLM/VLM `description` enrichment for external uploads, sandboxed contractor
//! deliverable imports, and on-demand Vault sync.
//!
//! Spawns ZERO background tasks while idle: a short-lived drain worker is spawned onto the
//! composition's Tokio runtime handle only when `[pending]` paths are enqueued, and exits as soon
//! as the queue empties or the runtime tears down.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use cap_fs::operator::{FilesActor, OperatorFiles, VaultReconcileOptions};
use cap_fs::{EnrichmentObserver, FilesError, MetaMaintainer};
use cap_memory::DescriptionIndexer;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

const MAX_ENRICHMENT_QUEUE: usize = 1024;
const ENRICHMENT_PREFS_REL: &str = ".advance/vault-enrichment.json";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMaintenanceStatus {
    pub auto_enrich_descriptions: bool,
    pub enricher_available: bool,
    pub pending_queue_len: u32,
    pub in_flight: bool,
    pub completed_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultReconcileSummary {
    pub scanned_files: u32,
    pub scanned_dirs: u32,
    pub ghost_meta_pruned: u32,
    pub meta_entries_repaired: u32,
    pub frontmatter_normalized: u32,
    pub pending_enrichment_queued: u32,
    pub commit_sha: Option<String>,
    pub status: VaultMaintenanceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedEnrichmentPrefs {
    auto_enrich_descriptions: bool,
}

impl Default for PersistedEnrichmentPrefs {
    fn default() -> Self {
        Self {
            auto_enrich_descriptions: true,
        }
    }
}

struct QueueState {
    auto_enrich_descriptions: bool,
    queue: VecDeque<String>,
    queued_set: HashSet<String>,
    current_path: Option<String>,
    worker_active: bool,
    completed_total: u64,
}

pub struct VaultMaintenanceHandle {
    workspace_root: PathBuf,
    root_agent_id: String,
    files_core: Option<Weak<OperatorFiles>>,
    maintainer: Weak<MetaMaintainer>,
    indexer: Option<Arc<dyn DescriptionIndexer>>,
    rt_handle: Option<tokio::runtime::Handle>,
    cancel: CancellationToken,
    state: Mutex<QueueState>,
}

struct WeakEnrichmentObserver {
    handle: Weak<VaultMaintenanceHandle>,
}

impl EnrichmentObserver for WeakEnrichmentObserver {
    fn enqueue_enrichment(&self, paths: Vec<String>, force: bool) {
        if let Some(arc) = self.handle.upgrade() {
            arc.enqueue_paths(paths, force);
        }
    }
}

/// Teardown guard stored in `WiringHandles`: cancels any active enrichment worker and unregisters
/// the workspace handle on drop.
pub struct VaultMaintenanceRegistration {
    canon_key: PathBuf,
    handle: Arc<VaultMaintenanceHandle>,
}

impl VaultMaintenanceRegistration {
    pub fn handle(&self) -> &Arc<VaultMaintenanceHandle> {
        &self.handle
    }
}

impl Drop for VaultMaintenanceRegistration {
    fn drop(&mut self) {
        self.handle.cancel.cancel();
        let mut reg = registry_lock();
        if let Some(existing) = reg.get(&self.canon_key) {
            if existing.strong_count() == 0
                || existing
                    .upgrade()
                    .is_some_and(|arc| Arc::ptr_eq(&arc, &self.handle))
            {
                reg.remove(&self.canon_key);
            }
        }
    }
}

fn registry() -> &'static Mutex<HashMap<PathBuf, Weak<VaultMaintenanceHandle>>> {
    static REG: OnceLock<Mutex<HashMap<PathBuf, Weak<VaultMaintenanceHandle>>>> = OnceLock::new();
    REG.get_or_init(|| Mutex::new(HashMap::new()))
}

fn registry_lock() -> std::sync::MutexGuard<'static, HashMap<PathBuf, Weak<VaultMaintenanceHandle>>>
{
    registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn canonical_key(home: &Path) -> PathBuf {
    std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf())
}

/// Look up the active [`VaultMaintenanceHandle`] for a composed workspace `home`.
pub fn vault_maintenance_for(home: &Path) -> Option<Arc<VaultMaintenanceHandle>> {
    let key = canonical_key(home);
    let reg = registry_lock();
    reg.get(&key).and_then(Weak::upgrade)
}

fn load_persisted_prefs(workspace_root: &Path) -> PersistedEnrichmentPrefs {
    let path = workspace_root.join(ENRICHMENT_PREFS_REL);
    std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<PersistedEnrichmentPrefs>(&bytes).ok())
        .unwrap_or_default()
}

fn save_persisted_prefs(
    workspace_root: &Path,
    prefs: &PersistedEnrichmentPrefs,
) -> Result<(), String> {
    let path = workspace_root.join(ENRICHMENT_PREFS_REL);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let bytes = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(())
}

impl VaultMaintenanceHandle {
    pub fn register(
        workspace_root: PathBuf,
        root_agent_id: String,
        files_core: Option<Arc<OperatorFiles>>,
        maintainer: Arc<MetaMaintainer>,
        indexer: Option<Arc<dyn DescriptionIndexer>>,
    ) -> VaultMaintenanceRegistration {
        let prefs = load_persisted_prefs(&workspace_root);
        let canon_key = canonical_key(&workspace_root);
        let handle = Arc::new(Self {
            workspace_root,
            root_agent_id,
            files_core: files_core.as_ref().map(Arc::downgrade),
            maintainer: Arc::downgrade(&maintainer),
            indexer,
            rt_handle: tokio::runtime::Handle::try_current().ok(),
            cancel: CancellationToken::new(),
            state: Mutex::new(QueueState {
                auto_enrich_descriptions: prefs.auto_enrich_descriptions,
                queue: VecDeque::new(),
                queued_set: HashSet::new(),
                current_path: None,
                worker_active: false,
                completed_total: 0,
            }),
        });
        maintainer.set_enrichment_observer(Arc::new(WeakEnrichmentObserver {
            handle: Arc::downgrade(&handle),
        }));
        registry_lock().insert(canon_key.clone(), Arc::downgrade(&handle));
        VaultMaintenanceRegistration { canon_key, handle }
    }

    pub fn status(&self) -> VaultMaintenanceStatus {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        VaultMaintenanceStatus {
            auto_enrich_descriptions: guard.auto_enrich_descriptions,
            enricher_available: self.indexer.is_some(),
            pending_queue_len: guard.queue.len() as u32,
            in_flight: guard.worker_active,
            completed_total: guard.completed_total,
        }
    }

    pub fn set_auto_enrich_descriptions(
        &self,
        enabled: bool,
    ) -> Result<VaultMaintenanceStatus, String> {
        save_persisted_prefs(
            &self.workspace_root,
            &PersistedEnrichmentPrefs {
                auto_enrich_descriptions: enabled,
            },
        )?;
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.auto_enrich_descriptions = enabled;
            if !enabled {
                guard.queue.clear();
                guard.queued_set.clear();
            }
        }
        Ok(self.status())
    }

    pub async fn reconcile(
        &self,
        actor: &FilesActor,
        normalize_markdown_frontmatter: bool,
        enrich_descriptions: bool,
    ) -> Result<VaultReconcileSummary, FilesError> {
        let Some(core) = self.files_core.as_ref().and_then(Weak::upgrade) else {
            return Err(FilesError::Unsupported);
        };
        let res = core
            .reconcile_vault(
                actor,
                &VaultReconcileOptions {
                    normalize_markdown_frontmatter,
                    enrich_descriptions,
                },
            )
            .await?;
        Ok(VaultReconcileSummary {
            scanned_files: res.scanned_files,
            scanned_dirs: res.scanned_dirs,
            ghost_meta_pruned: res.ghost_meta_pruned,
            meta_entries_repaired: res.meta_entries_repaired,
            frontmatter_normalized: res.frontmatter_normalized,
            pending_enrichment_queued: res.pending_enrichment_queued,
            commit_sha: res.commit_sha,
            status: self.status(),
        })
    }

    fn enqueue_paths(self: &Arc<Self>, paths: Vec<String>, force: bool) {
        if self.indexer.is_none() || self.cancel.is_cancelled() {
            return;
        }
        let should_spawn = {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !force && !guard.auto_enrich_descriptions {
                return;
            }
            for raw in paths {
                let clean = raw.trim_matches('/').to_string();
                if clean.is_empty() || guard.queue.len() >= MAX_ENRICHMENT_QUEUE {
                    continue;
                }
                if guard.current_path.as_deref() == Some(clean.as_str()) {
                    continue;
                }
                if guard.queued_set.insert(clean.clone()) {
                    guard.queue.push_back(clean);
                }
            }
            if guard.queue.is_empty() || guard.worker_active {
                false
            } else {
                guard.worker_active = true;
                true
            }
        };

        if should_spawn {
            let runner = Arc::clone(self);
            if let Some(rt) = self
                .rt_handle
                .clone()
                .or_else(|| tokio::runtime::Handle::try_current().ok())
            {
                rt.spawn(async move {
                    runner.drain_worker().await;
                });
            } else {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.worker_active = false;
            }
        }
    }

    async fn drain_worker(self: Arc<Self>) {
        let Some(indexer) = self.indexer.clone() else {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.worker_active = false;
            return;
        };

        loop {
            if self.cancel.is_cancelled() {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.current_path = None;
                guard.worker_active = false;
                return;
            }

            let next_path = {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let popped = guard.queue.pop_front();
                if let Some(p) = popped.as_ref() {
                    guard.queued_set.remove(p);
                    guard.current_path = Some(p.clone());
                } else {
                    guard.current_path = None;
                    guard.worker_active = false;
                }
                popped
            };

            let Some(rel_path) = next_path else {
                return;
            };

            if !self.still_needs_description(&rel_path).await {
                continue;
            }

            let enriched = tokio::select! {
                _ = self.cancel.cancelled() => None,
                out = indexer.index_description(&self.root_agent_id, &rel_path) => out,
            };

            if enriched.is_some() {
                let mut guard = self
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.completed_total = guard.completed_total.saturating_add(1);
            }
        }
    }

    async fn still_needs_description(&self, rel_path: &str) -> bool {
        let abs = self.workspace_root.join(rel_path);
        if !abs.is_file() {
            return false;
        }
        let (Some(parent), Some(name)) = (abs.parent(), abs.file_name().and_then(|n| n.to_str()))
        else {
            return false;
        };
        let Some(maintainer) = self.maintainer.upgrade() else {
            return false;
        };
        let Ok(Some(meta)) = maintainer.load(parent).await else {
            return true;
        };
        match meta.entries.get(name) {
            None => true,
            Some(entry) => {
                entry.description.trim().is_empty() || entry.description.starts_with("[pending] ")
            }
        }
    }
}

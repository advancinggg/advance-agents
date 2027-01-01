//! System Standard Provider Slots (`SystemProviderSlots`).
//!
//! Replaces open-ended pairwise plugin RPC bridges with a small set of OS-grade, user-transparent,
//! reorderable L0 service slots (analogous to macOS Default Browser / Audio Input slots):
//! - **`slot:market.quote/v1`** (`SLOT_MARKET_QUOTE_V1`): real-time financial & onchain quote lookup;
//! - **`slot:media.asr/v1`** (`SLOT_MEDIA_ASR_V1`): streaming media chunking & speech-to-text ASR;
//! - **`slot:web.search/v1`** (`SLOT_WEB_SEARCH_V1`): web search & article content extraction.
//!
//! Both built-in host providers (`Arc<dyn SystemSlotProvider>`) and dynamically installed `.pack`
//! WASM providers (`skills/<skill>/templates/runtime.yaml` -> `slots.implements`) compete in the
//! exact same slot chain, ordered by user preferences in
//! `<home>/.advance/pack-data/_slots/slot_preferences.json` (falling back to declared `priority`
//! descending), with `visited_packs` cycle protection.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::byok::discover_installed_pack_dirs;
use super::runtime_manifest::load_installed_runtime_manifest;

pub const SLOT_MARKET_QUOTE_V1: &str = "market.quote/v1";
pub const SLOT_MEDIA_ASR_V1: &str = "media.asr/v1";
pub const SLOT_WEB_SEARCH_V1: &str = "web.search/v1";

pub const CANONICAL_SYSTEM_SLOTS: &[(&str, &str)] = &[
    (
        SLOT_MARKET_QUOTE_V1,
        "Real-time equity, crypto, and DEX liquidity-pool quotes",
    ),
    (
        SLOT_MEDIA_ASR_V1,
        "Audio/video chunking and local or cloud speech-to-text transcription",
    ),
    (
        SLOT_WEB_SEARCH_V1,
        "Web search and clean Markdown article extraction",
    ),
];

pub fn normalize_slot_id(raw: &str) -> &str {
    raw.trim()
        .strip_prefix("slot:")
        .unwrap_or_else(|| raw.trim())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlotInvokeRequest {
    pub slot_id: String,
    pub target_key: String,
    #[serde(default)]
    pub payload: Value,
    /// Pack names already on the active call stack (prevents `A -> B -> A` mutual recursion).
    #[serde(default)]
    pub exclude_packs: HashSet<String>,
}

impl SlotInvokeRequest {
    pub fn new(slot_id: impl Into<String>, target_key: impl Into<String>) -> Self {
        Self {
            slot_id: normalize_slot_id(&slot_id.into()).to_string(),
            target_key: target_key.into(),
            payload: Value::Null,
            exclude_packs: HashSet::new(),
        }
    }

    pub fn with_payload(mut self, payload: Value) -> Self {
        self.payload = payload;
        self
    }

    pub fn excluding<I, S>(mut self, packs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for p in packs {
            self.exclude_packs.insert(p.into());
        }
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlotInvokeResponse {
    pub slot_id: String,
    pub provider_id: String,
    pub source_pack: String,
    pub effective_priority: u8,
    pub data: Value,
}

#[async_trait]
pub trait SystemSlotProvider: Send + Sync {
    fn provider_id(&self) -> &str;
    fn label(&self) -> &str;
    fn source_pack(&self) -> &str;
    fn slot_id(&self) -> &str;
    fn default_priority(&self) -> u8 {
        50
    }
    async fn invoke(&self, home: &Path, req: &SlotInvokeRequest) -> Option<Value>;
}

/// Executor hook supplied by the host WASM engine so declarative `.pack` `slots.implements`
/// entries in `runtime.yaml` are invoked identically beside native host slot providers.
#[async_trait]
pub trait WasmPackSlotExecutor: Send + Sync {
    async fn invoke_pack_slot_wasm(
        &self,
        home: &Path,
        pack_name: &str,
        pack_dir: &Path,
        wasm_method: &str,
        req: &SlotInvokeRequest,
    ) -> Option<Value>;
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SlotPreferenceRule {
    /// Explicit provider ordering (`provider_id` list, highest priority first).
    #[serde(default)]
    pub ordered_providers: Vec<String>,
    /// Explicitly disabled `provider_id`s for this slot on this workspace.
    #[serde(default)]
    pub disabled_providers: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SlotPreferencesDoc {
    #[serde(default)]
    pub slots: BTreeMap<String, SlotPreferenceRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlotProviderStatusEntry {
    pub provider_id: String,
    pub label: String,
    pub source_pack: String,
    pub kind: String, // "wasm_pack" | "host_native"
    pub default_priority: u8,
    pub effective_rank: usize,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemSlotStatusView {
    pub slot_id: String,
    pub description: String,
    pub providers: Vec<SlotProviderStatusEntry>,
}

#[derive(Default)]
struct GlobalSlotState {
    native_providers: Vec<Arc<dyn SystemSlotProvider>>,
    wasm_executor: Option<Arc<dyn WasmPackSlotExecutor>>,
    home_native: HashMap<PathBuf, Vec<Arc<dyn SystemSlotProvider>>>,
}

fn global_slots() -> &'static RwLock<GlobalSlotState> {
    static STATE: OnceLock<RwLock<GlobalSlotState>> = OnceLock::new();
    STATE.get_or_init(|| RwLock::new(GlobalSlotState::default()))
}

pub fn register_native_slot_provider(provider: Arc<dyn SystemSlotProvider>) {
    let mut guard = global_slots()
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    guard
        .native_providers
        .retain(|p| p.provider_id() != provider.provider_id());
    guard.native_providers.push(provider);
}

pub fn register_home_native_slot_provider(home: &Path, provider: Arc<dyn SystemSlotProvider>) {
    let canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut guard = global_slots()
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let list = guard.home_native.entry(canon).or_default();
    list.retain(|p| p.provider_id() != provider.provider_id());
    list.push(provider);
}

pub fn register_wasm_pack_slot_executor(executor: Arc<dyn WasmPackSlotExecutor>) {
    let mut guard = global_slots()
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    guard.wasm_executor = Some(executor);
}

fn preferences_path(home: &Path) -> PathBuf {
    home.join(".advance")
        .join("pack-data")
        .join("_slots")
        .join("slot_preferences.json")
}

pub fn load_slot_preferences(home: &Path) -> SlotPreferencesDoc {
    let path = preferences_path(home);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return SlotPreferencesDoc::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
        return SlotPreferencesDoc::default();
    }
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_slot_preferences(home: &Path, prefs: &SlotPreferencesDoc) -> Result<(), String> {
    let path = preferences_path(home);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create _slots dir: {e}"))?;
    }
    let bytes = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
    fs::write(&path, bytes).map_err(|e| format!("write slot_preferences.json: {e}"))
}

enum CandidateKind {
    Native(Arc<dyn SystemSlotProvider>),
    WasmPack {
        provider_id: String,
        label: String,
        pack_name: String,
        pack_dir: PathBuf,
        method: String,
        priority: u8,
    },
}

impl CandidateKind {
    fn provider_id(&self) -> &str {
        match self {
            Self::Native(p) => p.provider_id(),
            Self::WasmPack { provider_id, .. } => provider_id,
        }
    }
    fn label(&self) -> &str {
        match self {
            Self::Native(p) => p.label(),
            Self::WasmPack { label, .. } => label,
        }
    }
    fn source_pack(&self) -> &str {
        match self {
            Self::Native(p) => p.source_pack(),
            Self::WasmPack { pack_name, .. } => pack_name,
        }
    }
    fn default_priority(&self) -> u8 {
        match self {
            Self::Native(p) => p.default_priority(),
            Self::WasmPack { priority, .. } => *priority,
        }
    }
    fn kind_str(&self) -> &'static str {
        match self {
            Self::Native(_) => "host_native",
            Self::WasmPack { .. } => "wasm_pack",
        }
    }
}

fn collect_ordered_candidates(
    home: &Path,
    slot_id: &str,
    prefs: &SlotPreferencesDoc,
) -> Vec<(CandidateKind, bool)> {
    let norm_slot = normalize_slot_id(slot_id);
    let canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let mut raw: Vec<CandidateKind> = Vec::new();

    // 1. Discover installed `.pack` WASM slot implementations from `runtime.yaml`.
    for (pack_name, pack_dir) in discover_installed_pack_dirs(home) {
        if let Some((_, rt)) = load_installed_runtime_manifest(&pack_dir) {
            for imp in rt.slots.implements {
                if normalize_slot_id(&imp.slot) == norm_slot {
                    let pid = format!("pack:{pack_name}:{}", imp.method);
                    let lbl = imp
                        .label
                        .unwrap_or_else(|| format!("{pack_name} ({})", imp.method));
                    raw.push(CandidateKind::WasmPack {
                        provider_id: pid,
                        label: lbl,
                        pack_name: pack_name.clone(),
                        pack_dir: pack_dir.clone(),
                        method: imp.method,
                        priority: imp.priority,
                    });
                }
            }
        }
    }

    // 2. Merge per-Home and global native host slot providers.
    {
        let guard = global_slots()
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(local_list) = guard.home_native.get(&canon) {
            for p in local_list {
                if normalize_slot_id(p.slot_id()) == norm_slot {
                    raw.push(CandidateKind::Native(Arc::clone(p)));
                }
            }
        }
        for p in &guard.native_providers {
            if normalize_slot_id(p.slot_id()) == norm_slot
                && !raw
                    .iter()
                    .any(|existing| existing.provider_id() == p.provider_id())
            {
                raw.push(CandidateKind::Native(Arc::clone(p)));
            }
        }
    }

    let rule = prefs.slots.get(norm_slot);
    raw.sort_by(|a, b| {
        let rank_a = rule.and_then(|r| {
            r.ordered_providers
                .iter()
                .position(|id| id == a.provider_id())
        });
        let rank_b = rule.and_then(|r| {
            r.ordered_providers
                .iter()
                .position(|id| id == b.provider_id())
        });
        match (rank_a, rank_b) {
            (Some(ra), Some(rb)) => ra.cmp(&rb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => b
                .default_priority()
                .cmp(&a.default_priority())
                .then_with(|| a.provider_id().cmp(b.provider_id())),
        }
    });

    raw.into_iter()
        .map(|cand| {
            let disabled =
                rule.is_some_and(|r| r.disabled_providers.iter().any(|d| d == cand.provider_id()));
            (cand, !disabled)
        })
        .collect()
}

/// Invoke the highest-priority enabled provider registered on `req.slot_id` for `home`,
/// falling through transparently when higher-priority providers return `None`.
pub async fn invoke_system_slot(
    home: &Path,
    req: &SlotInvokeRequest,
) -> Option<SlotInvokeResponse> {
    let prefs = load_slot_preferences(home);
    let candidates = collect_ordered_candidates(home, &req.slot_id, &prefs);
    let wasm_exec = {
        let guard = global_slots()
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.wasm_executor.clone()
    };

    for (cand, enabled) in candidates {
        if !enabled || req.exclude_packs.contains(cand.source_pack()) {
            continue;
        }
        let pid = cand.provider_id().to_string();
        let spack = cand.source_pack().to_string();
        let prio = cand.default_priority();

        let mut child_req = req.clone();
        child_req.exclude_packs.insert(spack.clone());

        let out = match cand {
            CandidateKind::Native(p) => p.invoke(home, &child_req).await,
            CandidateKind::WasmPack {
                pack_name,
                pack_dir,
                method,
                ..
            } => match &wasm_exec {
                Some(exec) => {
                    exec.invoke_pack_slot_wasm(home, &pack_name, &pack_dir, &method, &child_req)
                        .await
                }
                None => None,
            },
        };
        if let Some(data) = out {
            return Some(SlotInvokeResponse {
                slot_id: normalize_slot_id(&req.slot_id).to_string(),
                provider_id: pid,
                source_pack: spack,
                effective_priority: prio,
                data,
            });
        }
    }
    None
}

/// Project all canonical System Provider Slots and their currently mounted providers for UI inspection.
pub fn list_system_slots_status(home: &Path) -> Vec<SystemSlotStatusView> {
    let prefs = load_slot_preferences(home);
    CANONICAL_SYSTEM_SLOTS
        .iter()
        .map(|(slot_id, desc)| {
            let ordered = collect_ordered_candidates(home, slot_id, &prefs);
            let providers = ordered
                .into_iter()
                .enumerate()
                .map(|(idx, (c, enabled))| SlotProviderStatusEntry {
                    provider_id: c.provider_id().to_string(),
                    label: c.label().to_string(),
                    source_pack: c.source_pack().to_string(),
                    kind: c.kind_str().to_string(),
                    default_priority: c.default_priority(),
                    effective_rank: idx + 1,
                    enabled,
                })
                .collect();
            SystemSlotStatusView {
                slot_id: (*slot_id).to_string(),
                description: (*desc).to_string(),
                providers,
            }
        })
        .collect()
}

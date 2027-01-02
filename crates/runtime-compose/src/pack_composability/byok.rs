//! Generic Pack BYOK Credential Protocol & Declarative `SharedProviderKeyring` (`v1.3`).
//!
//! Any installed pack may ship a declarative BYOK credential manifest at
//! `skills/<skill>/templates/byok.yaml`. Hosts project safe non-secret metadata and serve
//! write-only credential intake with preflight verification over [`ExtensionSecrets`].
//!
//! ### Cross-Pack `shared_provider` Keyring & Publisher Trust Domains
//! Fields declaring `shared_provider: "<provider_id>"` automatically share credentials across
//! installed peer packs that belong to the **same verified trust domain** (governed by an
//! embedder-injected [`PackTrustPolicy`], or explicit per-home operator grants stored in
//! `<home>/.advance/pack-data/_keyring/shared_grants.json`). Untrusted third-party packs remain
//! strictly isolated in their own per-pack secret slots and can never read or overwrite another
//! pack's credentials.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use advance_client_api::{ClientError, ClientErrorCode};
use reqwest::header::{HeaderName, HeaderValue, AUTHORIZATION, USER_AGENT};
use secrecy::{ExposeSecret, Secret};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::watch;

use crate::api::ExtensionSecrets;

const MAX_BYOK_YAML_BYTES: u64 = 64 * 1024;
const MAX_GRANTS_JSON_BYTES: u64 = 64 * 1024;
const MAX_SKILL_SCAN_DIRS: usize = 16;
const MAX_BYOK_GROUPS: usize = 16;
const MAX_BYOK_FIELDS: usize = 32;
const MAX_PROFILES_PER_GROUP: usize = 32;
const MAX_PROFILE_LABEL_CHARS: usize = 48;
const MAX_SECRET_VALUE_BYTES: usize = 8 * 1024;
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(12);
const PROFILES_INDEX_FIELD: &str = "__profiles_index_v1";

pub const DEFAULT_BYOK_PROFILE_ID: &str = "default";

/// Host-injected publisher trust-domain policy governing automatic `shared_provider` keyring
/// sharing across installed packs.
pub trait PackTrustPolicy: Send + Sync {
    /// Return `Some(domain_id)` when `pack_name` belongs to a verified publisher trust domain
    /// (for example `"official"` or `"publisher:<pubkey_fingerprint>"`). Two packs returning the
    /// exact same `Some(domain_id)` may share fields declaring identical `shared_provider` tags.
    /// Return `None` to keep a pack isolated unless explicitly granted in `shared_grants.json`.
    fn trust_domain(&self, home: &Path, pack_name: &str, pack_dir: Option<&Path>)
        -> Option<String>;
}

/// Default fail-closed OSS trust policy: packs are isolated unless explicitly granted in
/// `<home>/.advance/pack-data/_keyring/shared_grants.json`.
pub struct ExplicitGrantsOnlyTrustPolicy;

impl PackTrustPolicy for ExplicitGrantsOnlyTrustPolicy {
    fn trust_domain(
        &self,
        _home: &Path,
        _pack_name: &str,
        _pack_dir: Option<&Path>,
    ) -> Option<String> {
        None
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct SharedKeyringGrantsDoc {
    /// Map of `pack_name -> ["shared_provider_a", "shared_provider_b"]` explicitly approved by the
    /// workspace owner.
    #[serde(default)]
    pub grants: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct StoredByokProfileMeta {
    pub group_id: String,
    pub profile_id: String,
    pub label: String,
}

pub type CustomPreflightFn =
    Arc<dyn Fn(&Path, &BTreeMap<String, Secret<String>>) -> Result<Value, String> + Send + Sync>;

/// Scoped custom preflight hook receiving `(home, incoming_fields, effective_merged_fields)`.
pub type ScopedCustomPreflightFn = Arc<
    dyn Fn(
            &Path,
            &BTreeMap<String, Secret<String>>,
            &BTreeMap<String, Secret<String>>,
        ) -> Result<Value, String>
        + Send
        + Sync,
>;

pub type RuntimeStatusFn = Arc<dyn Fn(&Path) -> Option<Value> + Send + Sync>;

/// Query freshness mode for optional pack BYOK balance / quota / telemetry providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaQueryMode {
    CachedOnly,
    RefreshIfStale,
    ForceRefresh,
    Clear,
}

pub type QuotaProviderFn = Arc<dyn Fn(&Path, QuotaQueryMode) -> Option<Value> + Send + Sync>;
pub type TelemetryProviderFn = Arc<dyn Fn(&Path, QuotaQueryMode) -> Option<Value> + Send + Sync>;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackByokGroup {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub docs_url: Option<String>,
    #[serde(default)]
    pub repeatable: bool,
    #[serde(default)]
    pub instance_label: Option<String>,
    #[serde(default)]
    pub oauth2: Option<super::oauth::PackByokOAuthSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackByokManifest {
    pub title: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub docs_url: Option<String>,
    #[serde(default)]
    pub require_any_group: bool,
    #[serde(default)]
    pub oauth2: Option<super::oauth::PackByokOAuthSpec>,
    #[serde(default)]
    pub groups: Vec<PackByokGroup>,
    pub fields: Vec<PackByokField>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackByokField {
    pub key: String,
    pub label: String,
    #[serde(default)]
    pub group: Option<String>,
    /// Optional cross-pack provider keyring slot identifier (e.g. `"helius_rpc"`,
    /// `"cloudflare_api"`, `"github_pat"`).
    #[serde(default)]
    pub shared_provider: Option<String>,
    /// When `true`, this field holds non-secret public metadata (such as region, account label,
    /// or query identifier) that may be projected safely to the pack's own sandboxed WASM runtime.
    /// Defaults to `false` (strict write-only secret).
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub placeholder: Option<String>,
    #[serde(default = "default_true")]
    pub required: bool,
    #[serde(default)]
    pub help: Option<String>,
    #[serde(default)]
    pub preflight: Option<PackByokPreflightSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PackByokPreflightSpec {
    HttpBearerGet {
        url: String,
        #[serde(default)]
        url_env_override: Option<String>,
        #[serde(default)]
        override_path: Option<String>,
    },
    HttpHeaderGet {
        url: String,
        header: String,
        #[serde(default)]
        url_env_override: Option<String>,
        #[serde(default)]
        override_path: Option<String>,
    },
    NonEmpty {
        #[serde(default = "default_min_len")]
        min_len: usize,
    },
}

fn default_true() -> bool {
    true
}

fn default_min_len() -> usize {
    8
}

struct HomeByokState {
    secrets: Option<ExtensionSecrets>,
    change_tx: watch::Sender<u64>,
    change_seq: u64,
}

impl Default for HomeByokState {
    fn default() -> Self {
        let (change_tx, _) = watch::channel(0u64);
        Self {
            secrets: None,
            change_tx,
            change_seq: 0,
        }
    }
}

struct GlobalByokRegistry {
    homes: HashMap<PathBuf, HomeByokState>,
    last_prefix: Option<String>,
    trust_policy: Arc<dyn PackTrustPolicy>,
    custom_preflights: HashMap<String, CustomPreflightFn>,
    scoped_preflights: HashMap<String, ScopedCustomPreflightFn>,
    status_providers: HashMap<String, RuntimeStatusFn>,
    quota_providers: HashMap<String, QuotaProviderFn>,
    telemetry_providers: HashMap<String, TelemetryProviderFn>,
}

fn registry() -> &'static Mutex<GlobalByokRegistry> {
    static REG: OnceLock<Mutex<GlobalByokRegistry>> = OnceLock::new();
    REG.get_or_init(|| {
        Mutex::new(GlobalByokRegistry {
            homes: HashMap::new(),
            last_prefix: None,
            trust_policy: Arc::new(ExplicitGrantsOnlyTrustPolicy),
            custom_preflights: HashMap::new(),
            scoped_preflights: HashMap::new(),
            status_providers: HashMap::new(),
            quota_providers: HashMap::new(),
            telemetry_providers: HashMap::new(),
        })
    })
}

/// Active `ExtensionSecrets` prefix used to namespace BYOK credential slots.
pub fn active_byok_secret_prefix() -> String {
    let guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard
        .last_prefix
        .clone()
        .unwrap_or_else(|| "ext/pack-chrome/".to_string())
}

/// Register the host's [`PackTrustPolicy`] governing cross-pack `shared_provider` keyring access.
pub fn register_pack_trust_policy(policy: Arc<dyn PackTrustPolicy>) {
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard.trust_policy = policy;
}

fn current_trust_policy() -> Arc<dyn PackTrustPolicy> {
    let guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(&guard.trust_policy)
}

fn canonical_or_owned(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

pub fn is_safe_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub fn is_valid_profile_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
}

fn home_secrets(home: &Path) -> Option<ExtensionSecrets> {
    let key = canonical_or_owned(home);
    let guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard.homes.get(&key).and_then(|s| s.secrets.clone())
}

fn secret_slot_for(
    secrets: &ExtensionSecrets,
    pack_name: &str,
    field_key: &str,
) -> Result<String, ClientError> {
    if !is_safe_segment(pack_name) || !is_safe_segment(field_key) {
        return Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "invalid pack or credential field key",
        ));
    }
    Ok(format!("{}byok/{pack_name}/{field_key}", secrets.prefix()))
}

fn profile_secret_slot_for(
    secrets: &ExtensionSecrets,
    pack_name: &str,
    group_id: &str,
    profile_id: &str,
    field_key: &str,
) -> Result<String, ClientError> {
    if profile_id == DEFAULT_BYOK_PROFILE_ID {
        return secret_slot_for(secrets, pack_name, field_key);
    }
    if !is_safe_segment(pack_name)
        || !is_safe_segment(group_id)
        || !is_valid_profile_id(profile_id)
        || !is_safe_segment(field_key)
    {
        return Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "invalid pack, group, profile_id, or credential field key",
        ));
    }
    Ok(format!(
        "{}byok/{pack_name}/profiles/{group_id}/{profile_id}/{field_key}",
        secrets.prefix()
    ))
}

fn load_profiles_index_with(
    secrets: &ExtensionSecrets,
    pack_name: &str,
) -> Vec<StoredByokProfileMeta> {
    let Ok(slot) = secret_slot_for(secrets, pack_name, PROFILES_INDEX_FIELD) else {
        return Vec::new();
    };
    let Ok(raw) = secrets.resolve(&slot) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<StoredByokProfileMeta>>(raw.expose_secret()).unwrap_or_default()
}

fn load_profiles_index(home: &Path, pack_name: &str) -> Vec<StoredByokProfileMeta> {
    let Some(secrets) = home_secrets(home) else {
        return Vec::new();
    };
    load_profiles_index_with(&secrets, pack_name)
}

fn save_profiles_index(
    secrets: &ExtensionSecrets,
    pack_name: &str,
    entries: &[StoredByokProfileMeta],
) -> Result<(), ClientError> {
    let slot = secret_slot_for(secrets, pack_name, PROFILES_INDEX_FIELD)?;
    if entries.is_empty() {
        let _ = secrets.remove(&slot);
        return Ok(());
    }
    let payload = serde_json::to_string(entries).map_err(|_| {
        ClientError::new(
            ClientErrorCode::InvalidState,
            "failed to serialize BYOK profiles index",
        )
    })?;
    secrets.store(&slot, &payload).map_err(|_| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "failed to persist BYOK profiles index",
        )
    })
}

fn derive_profile_id_from_label(
    label: &str,
    group_id: &str,
    existing: &[StoredByokProfileMeta],
    default_occupied: bool,
) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in label.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace()) && !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 24 {
            break;
        }
    }
    let base = slug.trim_matches('-').to_string();
    let base = if base.is_empty() || base == DEFAULT_BYOK_PROFILE_ID {
        if !default_occupied
            && !existing
                .iter()
                .any(|e| e.group_id == group_id && e.profile_id == DEFAULT_BYOK_PROFILE_ID)
        {
            return DEFAULT_BYOK_PROFILE_ID.to_string();
        }
        "profile".to_string()
    } else {
        base
    };
    if !existing
        .iter()
        .any(|e| e.group_id == group_id && e.profile_id == base)
    {
        return base;
    }
    for idx in 2..=99 {
        let candidate = format!("{base}-{idx}");
        if is_valid_profile_id(&candidate)
            && !existing
                .iter()
                .any(|e| e.group_id == group_id && e.profile_id == candidate)
        {
            return candidate;
        }
    }
    format!("profile-{}", existing.len() + 2)
}

/// Bind a Home's [`ExtensionSecrets`] handle during `ComposeExtension::client_families`.
pub fn bind_home_secrets(home: &Path, secrets: Option<ExtensionSecrets>) {
    let key = canonical_or_owned(home);
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(ref s) = secrets {
        guard.last_prefix = Some(s.prefix().to_string());
    }
    let entry = guard.homes.entry(key).or_default();
    entry.secrets = secrets;
}

/// Subscribe to BYOK credential mutations (`:set` / `:clear`) on `home`.
pub fn subscribe_credential_changes(home: &Path) -> watch::Receiver<u64> {
    let key = canonical_or_owned(home);
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    let entry = guard.homes.entry(key).or_default();
    entry.change_tx.subscribe()
}

pub fn register_custom_preflight(pack_name: &str, hook: CustomPreflightFn) {
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard.custom_preflights.insert(pack_name.to_string(), hook);
}

pub fn register_scoped_custom_preflight(pack_name: &str, hook: ScopedCustomPreflightFn) {
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard.scoped_preflights.insert(pack_name.to_string(), hook);
}

pub fn register_runtime_status_provider(pack_name: &str, hook: RuntimeStatusFn) {
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard.status_providers.insert(pack_name.to_string(), hook);
}

pub fn register_quota_provider(pack_name: &str, hook: QuotaProviderFn) {
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard.quota_providers.insert(pack_name.to_string(), hook);
}

pub fn register_telemetry_provider(pack_name: &str, hook: TelemetryProviderFn) {
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard
        .telemetry_providers
        .insert(pack_name.to_string(), hook);
}

pub fn has_telemetry_provider(pack_name: &str) -> bool {
    let guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    guard.telemetry_providers.contains_key(pack_name)
}

pub fn get_pack_telemetry_view(
    home: &Path,
    pack_name: &str,
    _pack_dest: &Path,
    query_params: &Value,
) -> Result<Value, ClientError> {
    let mode = if query_wants_force_refresh(query_params) {
        QuotaQueryMode::ForceRefresh
    } else {
        QuotaQueryMode::RefreshIfStale
    };
    let hook = {
        let guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
        guard.telemetry_providers.get(pack_name).cloned()
    };
    match hook.and_then(|h| h(home, mode)) {
        Some(payload) => Ok(payload),
        None => Ok(json!({
            "available": false,
            "topology": { "nodes": [], "edges": [], "groups": [] },
            "load": { "summary_stats": [], "node_gauges": [] }
        })),
    }
}

fn notify_changed(home: &Path) {
    let key = canonical_or_owned(home);
    let mut guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(entry) = guard.homes.get_mut(&key) {
        entry.change_seq = entry.change_seq.wrapping_add(1);
        let _ = entry.change_tx.send(entry.change_seq);
    }
}

pub(crate) fn notify_byok_changed_internal(home: &Path) {
    notify_changed(home);
}

fn oauth_meta_slot_for(
    secrets: &ExtensionSecrets,
    pack_name: &str,
    group_id: Option<&str>,
    profile_id: &str,
    field_key: &str,
) -> Result<String, ClientError> {
    if !is_safe_segment(pack_name) || !is_safe_segment(field_key) {
        return Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "invalid pack or OAuth field key",
        ));
    }
    if let Some(gid) = group_id {
        if profile_id != DEFAULT_BYOK_PROFILE_ID {
            if !is_safe_segment(gid) || !is_valid_profile_id(profile_id) {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "invalid OAuth group or profile_id",
                ));
            }
            return Ok(format!(
                "{}byok/{pack_name}/profiles/{gid}/{profile_id}/__oauth_state_v1__{field_key}",
                secrets.prefix()
            ));
        }
    }
    Ok(format!(
        "{}byok/{pack_name}/__oauth_state_v1__{field_key}",
        secrets.prefix()
    ))
}

pub(crate) fn load_pack_oauth_meta_internal(
    home: &Path,
    pack_name: &str,
    group_id: Option<&str>,
    profile_id: &str,
    field_key: &str,
) -> Option<super::oauth::StoredOAuthTokenMeta> {
    let secrets = home_secrets(home)?;
    let slot = oauth_meta_slot_for(&secrets, pack_name, group_id, profile_id, field_key).ok()?;
    let raw = secrets.resolve(&slot).ok()?;
    serde_json::from_str::<super::oauth::StoredOAuthTokenMeta>(raw.expose_secret()).ok()
}

pub(crate) fn clear_pack_oauth_meta_internal(
    home: &Path,
    pack_name: &str,
    group_id: Option<&str>,
    profile_id: &str,
    field_key: &str,
) {
    let Some(secrets) = home_secrets(home) else {
        return;
    };
    if let Ok(slot) = oauth_meta_slot_for(&secrets, pack_name, group_id, profile_id, field_key) {
        let _ = secrets.remove(&slot);
    }
}

pub(crate) fn store_single_byok_field_internal(
    home: &Path,
    pack_name: &str,
    group_id: Option<&str>,
    profile_id: &str,
    profile_label: Option<&str>,
    field_key: &str,
    value: &str,
) -> Result<(), ClientError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SECRET_VALUE_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "invalid OAuth client credential value",
        ));
    }
    let secrets = home_secrets(home).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "secret store unavailable on this runtime",
        )
    })?;
    let slot = match group_id {
        Some(gid) if profile_id != DEFAULT_BYOK_PROFILE_ID => {
            profile_secret_slot_for(&secrets, pack_name, gid, profile_id, field_key)?
        }
        _ => secret_slot_for(&secrets, pack_name, field_key)?,
    };
    secrets.store(&slot, trimmed).map_err(|_| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "failed to persist OAuth client credential into workspace secret store",
        )
    })?;
    if let Some(gid) = group_id {
        if profile_id != DEFAULT_BYOK_PROFILE_ID || profile_label.is_some() {
            let mut idx = load_profiles_index_with(&secrets, pack_name);
            if let Some(existing) = idx
                .iter_mut()
                .find(|e| e.group_id == gid && e.profile_id == profile_id)
            {
                if let Some(lbl) = profile_label {
                    existing.label = lbl.to_string();
                    save_profiles_index(&secrets, pack_name, &idx)?;
                }
            } else {
                idx.push(StoredByokProfileMeta {
                    group_id: gid.to_string(),
                    profile_id: profile_id.to_string(),
                    label: profile_label.unwrap_or(profile_id).to_string(),
                });
                save_profiles_index(&secrets, pack_name, &idx)?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn store_pack_oauth_tokens_internal(
    home: &Path,
    pack_name: &str,
    group_id: Option<&str>,
    profile_id: &str,
    profile_label: Option<&str>,
    field_key: &str,
    access_token: &str,
    meta: &super::oauth::StoredOAuthTokenMeta,
) -> Result<(), ClientError> {
    store_single_byok_field_internal(
        home,
        pack_name,
        group_id,
        profile_id,
        profile_label,
        field_key,
        access_token,
    )?;
    let secrets = home_secrets(home).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "secret store unavailable on this runtime",
        )
    })?;
    let meta_slot = oauth_meta_slot_for(&secrets, pack_name, group_id, profile_id, field_key)?;
    let meta_json = serde_json::to_string(meta).map_err(|_| {
        ClientError::new(
            ClientErrorCode::InvalidState,
            "failed to serialize OAuth metadata",
        )
    })?;
    secrets.store(&meta_slot, &meta_json).map_err(|_| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "failed to persist OAuth metadata into workspace secret store",
        )
    })?;
    Ok(())
}

pub(crate) fn resolve_oauth_refresh_target_pack(
    home: &Path,
    pack_name: &str,
    group_id: Option<&str>,
    profile_id: &str,
    field_key: &str,
) -> Option<String> {
    if let Some(gid) = group_id {
        if profile_id != DEFAULT_BYOK_PROFILE_ID {
            return pack_profile_secret_exists(home, pack_name, gid, profile_id, field_key)
                .then(|| pack_name.to_string());
        }
    }
    if pack_direct_secret_exists(home, pack_name, field_key) {
        return Some(pack_name.to_string());
    }
    resolve_shared_secret_source_pack(home, pack_name, field_key)
}

// ── Declarative `SharedProviderKeyring` Discovery & Trust Verification ───────────────────────

fn read_capped_regular_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn load_explicit_shared_grants(home: &Path) -> SharedKeyringGrantsDoc {
    let path = home
        .join(".advance")
        .join("pack-data")
        .join("_keyring")
        .join("shared_grants.json");
    read_capped_regular_utf8(&path, MAX_GRANTS_JSON_BYTES)
        .and_then(|raw| serde_json::from_str::<SharedKeyringGrantsDoc>(&raw).ok())
        .unwrap_or_default()
}

/// Write or update an explicit operator grant permitting `pack_name` to participate in
/// `shared_provider` keyring sharing on `home`.
pub fn grant_shared_provider_to_pack(
    home: &Path,
    pack_name: &str,
    shared_provider: &str,
) -> Result<(), String> {
    if !is_safe_segment(pack_name) || !is_safe_segment(shared_provider) {
        return Err("invalid pack_name or shared_provider identifier".into());
    }
    let dir = home.join(".advance").join("pack-data").join("_keyring");
    fs::create_dir_all(&dir).map_err(|e| format!("create keyring grants dir: {e}"))?;
    let path = dir.join("shared_grants.json");
    let mut doc = load_explicit_shared_grants(home);
    doc.grants
        .entry(pack_name.to_string())
        .or_default()
        .insert(shared_provider.to_string());
    let bytes = serde_json::to_vec_pretty(&doc).map_err(|e| e.to_string())?;
    fs::write(&path, bytes).map_err(|e| format!("write shared_grants.json: {e}"))
}

/// Enumerate installed packs `<home>/.advance/packs/<name>@<version>` keeping the highest lexical
/// version directory per canonical `pack_name`.
pub fn discover_installed_pack_dirs(home: &Path) -> BTreeMap<String, PathBuf> {
    let packs_root = home.join(".advance").join("packs");
    let Ok(meta) = fs::symlink_metadata(&packs_root) else {
        return BTreeMap::new();
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return BTreeMap::new();
    }
    let Ok(entries) = fs::read_dir(&packs_root) else {
        return BTreeMap::new();
    };
    let mut all_dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            fs::symlink_metadata(p)
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                .unwrap_or(false)
        })
        .collect();
    all_dirs.sort();
    let mut map = BTreeMap::new();
    for dir in all_dirs {
        let Some(fname) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let canonical = fname.split('@').next().unwrap_or(fname).trim();
        if is_safe_segment(canonical) {
            map.insert(canonical.to_string(), dir);
        }
    }
    map
}

fn can_packs_share_provider(
    home: &Path,
    policy: &dyn PackTrustPolicy,
    grants: &SharedKeyringGrantsDoc,
    requester_pack: &str,
    requester_dir: Option<&Path>,
    donor_pack: &str,
    donor_dir: Option<&Path>,
    shared_provider: &str,
) -> bool {
    if requester_pack == donor_pack || shared_provider.is_empty() {
        return false;
    }
    let req_domain = policy.trust_domain(home, requester_pack, requester_dir);
    let donor_domain = policy.trust_domain(home, donor_pack, donor_dir);
    if let (Some(rd), Some(dd)) = (&req_domain, &donor_domain) {
        if rd == dd {
            return true;
        }
    }
    let req_explicit = grants
        .grants
        .get(requester_pack)
        .is_some_and(|set| set.contains(shared_provider));
    let donor_trusted_or_explicit = donor_domain.is_some()
        || grants
            .grants
            .get(donor_pack)
            .is_some_and(|set| set.contains(shared_provider));
    req_explicit && donor_trusted_or_explicit
}

/// Check whether `pack_name`'s own direct slot (without peer fallback) holds `field_key`.
pub fn pack_direct_secret_exists(home: &Path, pack_name: &str, field_key: &str) -> bool {
    let Some(secrets) = home_secrets(home) else {
        return false;
    };
    let Ok(slot) = secret_slot_for(&secrets, pack_name, field_key) else {
        return false;
    };
    secrets.exists(&slot).unwrap_or(false)
}

fn lookup_field_shared_provider(
    home: &Path,
    pack_name: &str,
    field_key: &str,
    manifest_hint: Option<&PackByokManifest>,
    installed_dirs: &BTreeMap<String, PathBuf>,
) -> Option<String> {
    if let Some(m) = manifest_hint {
        return m
            .fields
            .iter()
            .find(|f| f.key == field_key)
            .and_then(|f| f.shared_provider.clone());
    }
    let dir = installed_dirs.get(pack_name)?;
    let _ = home;
    let m = load_installed_byok_manifest(dir)?;
    m.fields
        .iter()
        .find(|f| f.key == field_key)
        .and_then(|f| f.shared_provider.clone())
}

fn resolve_donor_secret_for_provider(
    home: &Path,
    secrets: &ExtensionSecrets,
    requester_pack: &str,
    shared_provider: &str,
    installed_dirs: &BTreeMap<String, PathBuf>,
) -> Option<(String, Secret<String>)> {
    let policy = current_trust_policy();
    let grants = load_explicit_shared_grants(home);
    let req_dir = installed_dirs.get(requester_pack).map(PathBuf::as_path);

    for (donor_pack, donor_dir) in installed_dirs {
        if donor_pack == requester_pack {
            continue;
        }
        if !can_packs_share_provider(
            home,
            policy.as_ref(),
            &grants,
            requester_pack,
            req_dir,
            donor_pack,
            Some(donor_dir.as_path()),
            shared_provider,
        ) {
            continue;
        }
        let Some(donor_manifest) = load_installed_byok_manifest(donor_dir) else {
            continue;
        };
        for dfield in donor_manifest
            .fields
            .iter()
            .filter(|f| f.shared_provider.as_deref() == Some(shared_provider))
        {
            // 1. Check donor's default/flat slot first.
            if let Ok(slot) = secret_slot_for(secrets, donor_pack, &dfield.key) {
                if let Ok(sec) = secrets.resolve(&slot) {
                    return Some((donor_pack.clone(), sec));
                }
            }
            // 2. Check donor's named repeatable group profiles (`PackByok v1.2`).
            if let Some(ref gid) = dfield.group {
                for meta in load_profiles_index_with(secrets, donor_pack)
                    .into_iter()
                    .filter(|e| &e.group_id == gid && e.profile_id != DEFAULT_BYOK_PROFILE_ID)
                {
                    if let Ok(pslot) = profile_secret_slot_for(
                        secrets,
                        donor_pack,
                        gid,
                        &meta.profile_id,
                        &dfield.key,
                    ) {
                        if let Ok(sec) = secrets.resolve(&pslot) {
                            return Some((donor_pack.clone(), sec));
                        }
                    }
                }
            }
        }
    }
    None
}

/// Return the donor peer pack name providing a shared provider secret when `pack_name` inherits it
/// without holding a local override.
pub fn resolve_shared_secret_source_pack(
    home: &Path,
    pack_name: &str,
    field_key: &str,
) -> Option<String> {
    resolve_shared_secret_source_with_manifest(home, pack_name, field_key, None)
}

fn resolve_shared_secret_source_with_manifest(
    home: &Path,
    pack_name: &str,
    field_key: &str,
    manifest_hint: Option<&PackByokManifest>,
) -> Option<String> {
    let secrets = home_secrets(home)?;
    if pack_direct_secret_exists(home, pack_name, field_key) {
        return None;
    }
    if let Some(m) = manifest_hint {
        if let Some(field) = m.fields.iter().find(|f| f.key == field_key) {
            if let Some(ref gid) = field.group {
                let idx = load_profiles_index_with(&secrets, pack_name);
                let has_local_named = idx
                    .iter()
                    .filter(|e| &e.group_id == gid && e.profile_id != DEFAULT_BYOK_PROFILE_ID)
                    .any(|e| {
                        pack_profile_secret_exists(home, pack_name, gid, &e.profile_id, field_key)
                    });
                if has_local_named {
                    return None;
                }
            }
        }
    }
    let installed_dirs = discover_installed_pack_dirs(home);
    let sp =
        lookup_field_shared_provider(home, pack_name, field_key, manifest_hint, &installed_dirs)?;
    resolve_donor_secret_for_provider(home, &secrets, pack_name, &sp, &installed_dirs)
        .map(|(donor, _)| donor)
}

/// Resolve a stored BYOK secret for in-process host extensions, falling back to authorized
/// `shared_provider` peer packs when unset locally.
pub fn resolve_pack_secret(
    home: &Path,
    pack_name: &str,
    field_key: &str,
) -> Option<Secret<String>> {
    let secrets = home_secrets(home)?;
    if let Ok(slot) = secret_slot_for(&secrets, pack_name, field_key) {
        if let Ok(sec) = secrets.resolve(&slot) {
            return Some(sec);
        }
    }
    let installed_dirs = discover_installed_pack_dirs(home);
    let sp = lookup_field_shared_provider(home, pack_name, field_key, None, &installed_dirs)?;
    resolve_donor_secret_for_provider(home, &secrets, pack_name, &sp, &installed_dirs)
        .map(|(_, sec)| sec)
}

/// Check whether a specific BYOK secret slot exists (directly or via an authorized
/// `shared_provider` peer pack).
pub fn pack_secret_exists(home: &Path, pack_name: &str, field_key: &str) -> bool {
    if pack_direct_secret_exists(home, pack_name, field_key) {
        return true;
    }
    resolve_shared_secret_source_pack(home, pack_name, field_key).is_some()
}

/// Resolve the underlying `SecretStore` slot name (`ext/<prefix>/byok/<pack>/<field>`) that an
/// MCP server of `pack_name` referencing `byok:<field_key>` should bind to, automatically falling
/// back to an authorized `shared_provider` donor pack's slot when `pack_name` inherits credentials
/// within the same verified publisher trust domain or explicit operator grant.
pub fn resolve_effective_mcp_secret_slot(
    home: Option<&Path>,
    pack_name: &str,
    field_key: &str,
) -> String {
    let fallback_prefix = active_byok_secret_prefix();
    let Some(ws) = home else {
        return format!("{fallback_prefix}byok/{pack_name}/{field_key}");
    };
    let Some(secrets) = home_secrets(ws) else {
        return format!("{fallback_prefix}byok/{pack_name}/{field_key}");
    };
    if let Ok(local_slot) = secret_slot_for(&secrets, pack_name, field_key) {
        if secrets.exists(&local_slot).unwrap_or(false) {
            return local_slot;
        }
    }
    let installed_dirs = discover_installed_pack_dirs(ws);
    if let Some(sp) = lookup_field_shared_provider(ws, pack_name, field_key, None, &installed_dirs)
    {
        let policy = current_trust_policy();
        let grants = load_explicit_shared_grants(ws);
        let req_dir = installed_dirs.get(pack_name).map(PathBuf::as_path);
        for (donor_pack, donor_dir) in &installed_dirs {
            if donor_pack == pack_name {
                continue;
            }
            if !can_packs_share_provider(
                ws,
                policy.as_ref(),
                &grants,
                pack_name,
                req_dir,
                donor_pack,
                Some(donor_dir.as_path()),
                &sp,
            ) {
                continue;
            }
            let Some(donor_manifest) = load_installed_byok_manifest(donor_dir) else {
                continue;
            };
            for dfield in donor_manifest
                .fields
                .iter()
                .filter(|f| f.shared_provider.as_deref() == Some(sp.as_str()))
            {
                if let Ok(slot) = secret_slot_for(&secrets, donor_pack, &dfield.key) {
                    if secrets.exists(&slot).unwrap_or(false) {
                        return slot;
                    }
                }
                if let Some(ref gid) = dfield.group {
                    for meta in load_profiles_index_with(&secrets, donor_pack)
                        .into_iter()
                        .filter(|e| &e.group_id == gid && e.profile_id != DEFAULT_BYOK_PROFILE_ID)
                    {
                        if let Ok(pslot) = profile_secret_slot_for(
                            &secrets,
                            donor_pack,
                            gid,
                            &meta.profile_id,
                            &dfield.key,
                        ) {
                            if secrets.exists(&pslot).unwrap_or(false) {
                                return pslot;
                            }
                        }
                    }
                }
            }
        }
    }
    format!("{}byok/{pack_name}/{field_key}", secrets.prefix())
}

/// Resolve a stored BYOK secret for a specific `(group_id, profile_id)` (`v1.2`).
pub fn resolve_pack_profile_secret(
    home: &Path,
    pack_name: &str,
    group_id: &str,
    profile_id: &str,
    field_key: &str,
) -> Option<Secret<String>> {
    let pid = if profile_id.trim().is_empty() {
        DEFAULT_BYOK_PROFILE_ID
    } else {
        profile_id.trim()
    };
    let secrets = home_secrets(home)?;
    let slot = profile_secret_slot_for(&secrets, pack_name, group_id, pid, field_key).ok()?;
    secrets.resolve(&slot).ok()
}

/// Check whether a specific `(group_id, profile_id, field_key)` secret exists locally.
pub fn pack_profile_secret_exists(
    home: &Path,
    pack_name: &str,
    group_id: &str,
    profile_id: &str,
    field_key: &str,
) -> bool {
    let pid = if profile_id.trim().is_empty() {
        DEFAULT_BYOK_PROFILE_ID
    } else {
        profile_id.trim()
    };
    let Some(secrets) = home_secrets(home) else {
        return false;
    };
    let Ok(slot) = profile_secret_slot_for(&secrets, pack_name, group_id, pid, field_key) else {
        return false;
    };
    secrets.exists(&slot).unwrap_or(false)
}

/// Enumerate all configured credential profiles `(profile_id, profile_label, field_values)` for
/// `group_id` where every key in `required_field_keys` is present.
///
/// If `pack_name` has no local profiles configured for `group_id`, transparently falls back to
/// complete profiles from authorized `shared_provider` peer packs!
pub fn list_configured_group_profiles(
    home: &Path,
    pack_name: &str,
    group_id: &str,
    required_field_keys: &[&str],
) -> Vec<(String, String, BTreeMap<String, Secret<String>>)> {
    if required_field_keys.is_empty() {
        return Vec::new();
    }
    let Some(secrets) = home_secrets(home) else {
        return Vec::new();
    };
    let index = load_profiles_index_with(&secrets, pack_name);
    let mut out = Vec::new();

    // 1. Direct `"default"` slot on `pack_name` itself.
    let mut local_default = BTreeMap::new();
    for &fkey in required_field_keys {
        if let Ok(slot) = secret_slot_for(&secrets, pack_name, fkey) {
            if let Ok(sec) = secrets.resolve(&slot) {
                local_default.insert(fkey.to_string(), sec);
            }
        }
    }
    if local_default.len() == required_field_keys.len() {
        let default_label = index
            .iter()
            .find(|e| e.group_id == group_id && e.profile_id == DEFAULT_BYOK_PROFILE_ID)
            .map(|e| e.label.clone())
            .unwrap_or_else(|| "Default".to_string());
        out.push((
            DEFAULT_BYOK_PROFILE_ID.to_string(),
            default_label,
            local_default,
        ));
    }

    // 2. Named local profiles on `pack_name`.
    for entry in index
        .iter()
        .filter(|e| e.group_id == group_id && e.profile_id != DEFAULT_BYOK_PROFILE_ID)
    {
        let mut map = BTreeMap::new();
        for &fkey in required_field_keys {
            if let Some(sec) =
                resolve_pack_profile_secret(home, pack_name, group_id, &entry.profile_id, fkey)
            {
                map.insert(fkey.to_string(), sec);
            }
        }
        if map.len() == required_field_keys.len() {
            out.push((entry.profile_id.clone(), entry.label.clone(), map));
        }
    }

    // 3. If no local profiles exist on `pack_name`, resolve via `shared_provider` keyring fallback!
    if out.is_empty() {
        let mut shared_map = BTreeMap::new();
        for &fkey in required_field_keys {
            if let Some(sec) = resolve_pack_secret(home, pack_name, fkey) {
                shared_map.insert(fkey.to_string(), sec);
            }
        }
        if shared_map.len() == required_field_keys.len() {
            out.push((
                DEFAULT_BYOK_PROFILE_ID.to_string(),
                "Shared".to_string(),
                shared_map,
            ));
        }
    }

    out
}

// ── Manifest Loading, Validation & Projection ────────────────────────────────────────────────

pub fn load_installed_byok_manifest(pack_dest: &Path) -> Option<PackByokManifest> {
    let skills_dir = pack_dest.join("skills");
    let meta = fs::symlink_metadata(&skills_dir).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return None;
    }
    let mut skill_dirs: Vec<PathBuf> = fs::read_dir(&skills_dir)
        .ok()?
        .flatten()
        .take(MAX_SKILL_SCAN_DIRS)
        .map(|e| e.path())
        .collect();
    skill_dirs.sort();
    for skill_dir in skill_dirs {
        let Ok(smeta) = fs::symlink_metadata(&skill_dir) else {
            continue;
        };
        if smeta.file_type().is_symlink() || !smeta.file_type().is_dir() {
            continue;
        }
        let templates_dir = skill_dir.join("templates");
        let Ok(tmeta) = fs::symlink_metadata(&templates_dir) else {
            continue;
        };
        if tmeta.file_type().is_symlink() || !tmeta.file_type().is_dir() {
            continue;
        }
        let byok_path = templates_dir.join("byok.yaml");
        let Some(raw) = read_capped_regular_utf8(&byok_path, MAX_BYOK_YAML_BYTES) else {
            continue;
        };
        if let Some(manifest) = parse_and_validate_byok_yaml(&raw) {
            return Some(manifest);
        }
    }
    None
}

pub fn parse_and_validate_byok_yaml(raw: &str) -> Option<PackByokManifest> {
    let manifest: PackByokManifest = serde_yml::from_str(raw).ok()?;
    if manifest.title.trim().is_empty()
        || manifest.fields.is_empty()
        || manifest.fields.len() > MAX_BYOK_FIELDS
        || manifest.groups.len() > MAX_BYOK_GROUPS
    {
        return None;
    }
    if manifest.require_any_group && manifest.groups.is_empty() {
        return None;
    }
    let mut seen_groups = HashSet::new();
    for g in &manifest.groups {
        if !is_safe_segment(&g.id) || g.label.trim().is_empty() {
            return None;
        }
        if !seen_groups.insert(g.id.clone()) {
            return None;
        }
    }
    let mut seen_keys = HashSet::new();
    for field in &manifest.fields {
        if !is_safe_segment(&field.key) || field.label.trim().is_empty() {
            return None;
        }
        if let Some(sp) = &field.shared_provider {
            if !is_safe_segment(sp) {
                return None;
            }
        }
        if let Some(gid) = &field.group {
            if !seen_groups.contains(gid) {
                return None;
            }
        }
        if !seen_keys.insert(field.key.clone()) {
            return None;
        }
    }
    if let Some(ref top_oauth) = manifest.oauth2 {
        if !super::oauth::validate_oauth_spec(top_oauth, &seen_keys) {
            return None;
        }
    }
    for g in &manifest.groups {
        if let Some(ref group_oauth) = g.oauth2 {
            if !super::oauth::validate_oauth_spec(group_oauth, &seen_keys) {
                return None;
            }
        }
    }
    Some(manifest)
}

fn is_group_profile_configured(
    home: &Path,
    pack_name: &str,
    manifest: &PackByokManifest,
    gid: &str,
    profile_id: &str,
) -> bool {
    let group_fields: Vec<&PackByokField> = manifest
        .fields
        .iter()
        .filter(|f| f.group.as_deref() == Some(gid))
        .collect();
    if group_fields.is_empty() {
        return false;
    }
    let check_field = |f: &PackByokField| -> bool {
        if profile_id == DEFAULT_BYOK_PROFILE_ID {
            pack_direct_secret_exists(home, pack_name, &f.key)
                || resolve_shared_secret_source_with_manifest(
                    home,
                    pack_name,
                    &f.key,
                    Some(manifest),
                )
                .is_some()
        } else {
            pack_profile_secret_exists(home, pack_name, gid, profile_id, &f.key)
        }
    };
    let has_required = group_fields.iter().any(|f| f.required);
    if has_required {
        group_fields
            .iter()
            .filter(|f| f.required)
            .all(|f| check_field(f))
    } else {
        group_fields.iter().any(|f| check_field(f))
    }
}

fn project_group_profiles(
    home: &Path,
    pack_name: &str,
    manifest: &PackByokManifest,
    gid: &str,
    index: &[StoredByokProfileMeta],
) -> Vec<Value> {
    let group_fields: Vec<&PackByokField> = manifest
        .fields
        .iter()
        .filter(|f| f.group.as_deref() == Some(gid))
        .collect();
    if group_fields.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();

    let default_configured_fields: Vec<Value> = group_fields
        .iter()
        .filter(|f| {
            pack_direct_secret_exists(home, pack_name, &f.key)
                || resolve_shared_secret_source_with_manifest(
                    home,
                    pack_name,
                    &f.key,
                    Some(manifest),
                )
                .is_some()
        })
        .map(|f| Value::String(f.key.clone()))
        .collect();
    if !default_configured_fields.is_empty() {
        let label = index
            .iter()
            .find(|e| e.group_id == gid && e.profile_id == DEFAULT_BYOK_PROFILE_ID)
            .map(|e| e.label.clone())
            .unwrap_or_else(|| "Default".to_string());
        let complete =
            is_group_profile_configured(home, pack_name, manifest, gid, DEFAULT_BYOK_PROFILE_ID);
        out.push(json!({
            "id": DEFAULT_BYOK_PROFILE_ID,
            "label": label,
            "configured": complete,
            "configured_fields": default_configured_fields,
        }));
    }

    for entry in index
        .iter()
        .filter(|e| e.group_id == gid && e.profile_id != DEFAULT_BYOK_PROFILE_ID)
    {
        let cfields: Vec<Value> = group_fields
            .iter()
            .filter(|f| pack_profile_secret_exists(home, pack_name, gid, &entry.profile_id, &f.key))
            .map(|f| Value::String(f.key.clone()))
            .collect();
        if !cfields.is_empty() {
            let complete =
                is_group_profile_configured(home, pack_name, manifest, gid, &entry.profile_id);
            out.push(json!({
                "id": entry.profile_id,
                "label": entry.label,
                "configured": complete,
                "configured_fields": cfields,
            }));
        }
    }
    out
}

pub fn project_installed_byok(home: &Path, pack_name: &str, pack_dest: &Path) -> Option<Value> {
    let manifest = load_installed_byok_manifest(pack_dest)?;
    Some(project_byok_manifest_with_mode(
        home,
        pack_name,
        &manifest,
        QuotaQueryMode::CachedOnly,
    ))
}

fn project_byok_manifest_with_mode(
    home: &Path,
    pack_name: &str,
    manifest: &PackByokManifest,
    quota_mode: QuotaQueryMode,
) -> Value {
    let profiles_index = load_profiles_index(home, pack_name);
    let mut fields_json = Vec::with_capacity(manifest.fields.len());
    let mut any_required = manifest.require_any_group;
    let mut any_configured = false;
    let mut ungrouped_required_ok = true;
    for field in &manifest.fields {
        let direct_conf = pack_direct_secret_exists(home, pack_name, &field.key);
        let named_conf = field.group.as_deref().is_some_and(|gid| {
            profiles_index
                .iter()
                .filter(|e| e.group_id == gid && e.profile_id != DEFAULT_BYOK_PROFILE_ID)
                .any(|e| {
                    pack_profile_secret_exists(home, pack_name, gid, &e.profile_id, &field.key)
                })
        });
        let shared_src = if !direct_conf && !named_conf {
            resolve_shared_secret_source_with_manifest(home, pack_name, &field.key, Some(manifest))
        } else {
            None
        };
        let configured = direct_conf || named_conf || shared_src.is_some();
        if field.required {
            any_required = true;
            if !configured && (!manifest.require_any_group || field.group.is_none()) {
                ungrouped_required_ok = false;
            }
        }
        if configured {
            any_configured = true;
        }
        let mut f = Map::new();
        f.insert("key".into(), Value::String(field.key.clone()));
        f.insert("label".into(), Value::String(field.label.clone()));
        f.insert("required".into(), Value::Bool(field.required));
        f.insert("configured".into(), Value::Bool(configured));
        if let Some(sp) = &field.shared_provider {
            f.insert("shared_provider".into(), Value::String(sp.clone()));
        }
        if let Some(peer_src) = shared_src {
            f.insert("shared_from".into(), Value::String(peer_src));
        }
        if let Some(gid) = &field.group {
            f.insert("group".into(), Value::String(gid.clone()));
        }
        if let Some(ph) = &field.placeholder {
            f.insert("placeholder".into(), Value::String(ph.clone()));
        }
        if let Some(help) = &field.help {
            f.insert("help".into(), Value::String(help.clone()));
        }
        fields_json.push(Value::Object(f));
    }

    let mut groups_json = Vec::with_capacity(manifest.groups.len());
    let mut any_group_configured = false;
    for g in &manifest.groups {
        let profiles = project_group_profiles(home, pack_name, manifest, &g.id, &profiles_index);
        let g_conf = profiles
            .iter()
            .any(|p| p.get("configured").and_then(Value::as_bool) == Some(true));
        if g_conf {
            any_group_configured = true;
        }
        let fkeys: Vec<Value> = manifest
            .fields
            .iter()
            .filter(|f| f.group.as_deref() == Some(g.id.as_str()))
            .map(|f| Value::String(f.key.clone()))
            .collect();
        let mut g_obj = Map::new();
        g_obj.insert("id".into(), Value::String(g.id.clone()));
        g_obj.insert("label".into(), Value::String(g.label.clone()));
        g_obj.insert("configured".into(), Value::Bool(g_conf));
        g_obj.insert("repeatable".into(), Value::Bool(g.repeatable));
        if let Some(inst_lbl) = &g.instance_label {
            g_obj.insert("instance_label".into(), Value::String(inst_lbl.clone()));
        }
        g_obj.insert("field_keys".into(), Value::Array(fkeys));
        g_obj.insert("profiles".into(), Value::Array(profiles));
        if let Some(desc) = &g.description {
            g_obj.insert("description".into(), Value::String(desc.clone()));
        }
        if let Some(durl) = &g.docs_url {
            g_obj.insert("docs_url".into(), Value::String(durl.clone()));
        }
        if let Some(ref goauth) = g.oauth2 {
            g_obj.insert(
                "oauth2".into(),
                super::oauth::project_oauth_spec_view(
                    home,
                    pack_name,
                    goauth,
                    Some(&g.id),
                    DEFAULT_BYOK_PROFILE_ID,
                ),
            );
        }
        groups_json.push(Value::Object(g_obj));
    }

    let effective_configured = if manifest.require_any_group {
        ungrouped_required_ok && any_group_configured
    } else if any_required {
        ungrouped_required_ok
    } else {
        any_configured
    };

    let (status_hook, quota_hook) = {
        let guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
        (
            guard.status_providers.get(pack_name).cloned(),
            guard.quota_providers.get(pack_name).cloned(),
        )
    };
    let runtime_status = status_hook.and_then(|hook| hook(home));
    let quota = match (effective_configured, quota_hook) {
        (true, Some(hook)) => hook(home, quota_mode),
        (false, Some(hook)) => {
            if quota_mode == QuotaQueryMode::Clear {
                let _ = hook(home, QuotaQueryMode::Clear);
            }
            None
        }
        (_, None) => None,
    };

    let mut out = Map::new();
    out.insert("required".into(), Value::Bool(any_required));
    out.insert("configured".into(), Value::Bool(effective_configured));
    if manifest.require_any_group {
        out.insert("require_any_group".into(), Value::Bool(true));
    }
    out.insert("title".into(), Value::String(manifest.title.clone()));
    if let Some(desc) = &manifest.description {
        out.insert("description".into(), Value::String(desc.clone()));
    }
    if let Some(docs_url) = &manifest.docs_url {
        out.insert("docs_url".into(), Value::String(docs_url.clone()));
    }
    if let Some(ref top_oauth) = manifest.oauth2 {
        let fg = manifest
            .fields
            .iter()
            .find(|f| f.key == top_oauth.access_token_field)
            .and_then(|f| f.group.as_deref());
        out.insert(
            "oauth2".into(),
            super::oauth::project_oauth_spec_view(
                home,
                pack_name,
                top_oauth,
                fg,
                DEFAULT_BYOK_PROFILE_ID,
            ),
        );
    } else if let Some(grp) = manifest.groups.iter().find(|g| g.oauth2.is_some()) {
        if let Some(ref goauth) = grp.oauth2 {
            out.insert(
                "oauth2".into(),
                super::oauth::project_oauth_spec_view(
                    home,
                    pack_name,
                    goauth,
                    Some(&grp.id),
                    DEFAULT_BYOK_PROFILE_ID,
                ),
            );
        }
    }
    if !groups_json.is_empty() {
        out.insert("groups".into(), Value::Array(groups_json));
    }
    out.insert("fields".into(), Value::Array(fields_json));
    if let Some(st) = runtime_status {
        out.insert("runtime_status".into(), st);
    }
    if let Some(q) = quota {
        out.insert("quota".into(), q);
    }
    Value::Object(out)
}

fn query_wants_force_refresh(query_params: &Value) -> bool {
    let Some(val) = query_params.get("refresh") else {
        return false;
    };
    match val {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        _ => false,
    }
}

pub fn get_pack_credentials_view(
    home: &Path,
    pack_name: &str,
    pack_dest: &Path,
    query_params: &Value,
) -> Result<Value, ClientError> {
    let mode = if query_wants_force_refresh(query_params) {
        QuotaQueryMode::ForceRefresh
    } else {
        QuotaQueryMode::RefreshIfStale
    };
    match load_installed_byok_manifest(pack_dest) {
        Some(manifest) => Ok(project_byok_manifest_with_mode(
            home, pack_name, &manifest, mode,
        )),
        None => Ok(json!({
            "required": false,
            "configured": true,
            "fields": []
        })),
    }
}

/// Set BYOK credentials on `pack_name` after running preflight verification.
/// Writes strictly to `pack_name`'s own slot(s), never mutating a donor peer's slot.
pub fn set_pack_credentials(
    home: &Path,
    pack_name: &str,
    pack_dest: &Path,
    body: &Value,
) -> Result<Value, ClientError> {
    let manifest = load_installed_byok_manifest(pack_dest).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::InvalidRequest,
            "pack does not declare BYOK credentials",
        )
    })?;
    let secrets = home_secrets(home).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "secret store unavailable on this runtime",
        )
    })?;
    let root = body.as_object().ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::InvalidRequest,
            "credentials:set body must be a JSON object",
        )
    })?;
    let values_obj = root
        .get("values")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            ClientError::new(
                ClientErrorCode::InvalidRequest,
                "credentials:set requires a `values` object",
            )
        })?;
    let skip_preflight = root
        .get("skip_preflight")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let requested_group_id = root
        .get("group_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let requested_profile_id = root
        .get("profile_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let requested_profile_label = root
        .get("profile_label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(lbl) = requested_profile_label {
        if lbl.chars().count() > MAX_PROFILE_LABEL_CHARS || lbl.chars().any(|c| c.is_control()) {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "profile_label exceeds length limit or contains control characters",
            ));
        }
    }

    let declared_by_key: HashMap<&str, &PackByokField> = manifest
        .fields
        .iter()
        .map(|f| (f.key.as_str(), f))
        .collect();

    if values_obj.is_empty() {
        return Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "values must provide at least one credential field",
        ));
    }

    let mut incoming: BTreeMap<String, Secret<String>> = BTreeMap::new();
    for (k, v) in values_obj {
        let Some(field_spec) = declared_by_key.get(k.as_str()) else {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                format!("undeclared credential field: {k}"),
            ));
        };
        let raw_val = v.as_str().ok_or_else(|| {
            ClientError::new(
                ClientErrorCode::InvalidRequest,
                format!("credential field `{}` must be a string", field_spec.key),
            )
        })?;
        let trimmed = raw_val.trim();
        if trimmed.is_empty() {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                format!("{} cannot be empty", field_spec.label),
            ));
        }
        if trimmed.len() > MAX_SECRET_VALUE_BYTES || trimmed.chars().any(|c| c.is_control()) {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                format!(
                    "{} contains invalid characters or exceeds size cap",
                    field_spec.label
                ),
            ));
        }
        incoming.insert(field_spec.key.clone(), Secret::new(trimmed.to_string()));
    }

    let touched_groups: HashSet<&str> = manifest
        .fields
        .iter()
        .filter(|f| incoming.contains_key(&f.key))
        .filter_map(|f| f.group.as_deref())
        .collect();

    let mut profiles_index = load_profiles_index_with(&secrets, pack_name);
    let scoped_profile_target: Option<(String, String, Option<String>)> = if requested_group_id
        .is_some()
        || requested_profile_id.is_some()
        || requested_profile_label.is_some()
    {
        let target_gid = if let Some(gid) = requested_group_id {
            gid.to_string()
        } else if touched_groups.len() == 1 {
            (*touched_groups.iter().next().unwrap()).to_string()
        } else {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                "group_id is required when setting a named credential profile across multiple groups",
            ));
        };
        let group_spec = manifest
            .groups
            .iter()
            .find(|g| g.id == target_gid)
            .ok_or_else(|| {
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("undeclared credential group: {target_gid}"),
                )
            })?;
        for fkey in incoming.keys() {
            if declared_by_key
                .get(fkey.as_str())
                .and_then(|f| f.group.as_deref())
                != Some(target_gid.as_str())
            {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("field `{fkey}` does not belong to group `{target_gid}`"),
                ));
            }
        }
        let default_occupied = manifest
            .fields
            .iter()
            .filter(|f| f.group.as_deref() == Some(target_gid.as_str()))
            .any(|f| pack_direct_secret_exists(home, pack_name, &f.key));

        let target_pid = if let Some(pid) = requested_profile_id {
            if pid != DEFAULT_BYOK_PROFILE_ID && !is_valid_profile_id(pid) {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    "profile_id must be 1..=32 lowercase alphanumeric, `-`, or `_` characters",
                ));
            }
            pid.to_string()
        } else if let Some(lbl) = requested_profile_label {
            if !default_occupied && lbl.eq_ignore_ascii_case("default") {
                DEFAULT_BYOK_PROFILE_ID.to_string()
            } else {
                derive_profile_id_from_label(lbl, &target_gid, &profiles_index, default_occupied)
            }
        } else {
            DEFAULT_BYOK_PROFILE_ID.to_string()
        };

        if target_pid != DEFAULT_BYOK_PROFILE_ID && !group_spec.repeatable {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                format!(
                    "credential group `{}` does not support multiple profiles",
                    group_spec.label
                ),
            ));
        }

        let existing_group_profile_count = profiles_index
            .iter()
            .filter(|e| e.group_id == target_gid && e.profile_id != target_pid)
            .count();
        if existing_group_profile_count >= MAX_PROFILES_PER_GROUP {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                format!(
                    "maximum of {MAX_PROFILES_PER_GROUP} profiles reached for `{}`",
                    group_spec.label
                ),
            ));
        }

        Some((
            target_gid,
            target_pid,
            requested_profile_label.map(str::to_string),
        ))
    } else {
        None
    };

    if let Some((ref target_gid, ref target_pid, _)) = scoped_profile_target {
        for field in manifest
            .fields
            .iter()
            .filter(|f| f.group.as_deref() == Some(target_gid.as_str()) && f.required)
        {
            if !incoming.contains_key(&field.key)
                && !pack_profile_secret_exists(home, pack_name, target_gid, target_pid, &field.key)
            {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("missing required credential: {}", field.label),
                ));
            }
        }
    } else {
        for field in &manifest.fields {
            if !field.required {
                continue;
            }
            if manifest.require_any_group {
                if let Some(gid) = field.group.as_deref() {
                    if !touched_groups.contains(gid) {
                        continue;
                    }
                }
            }
            if !incoming.contains_key(&field.key)
                && !pack_secret_exists(home, pack_name, &field.key)
            {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("missing required credential: {}", field.label),
                ));
            }
        }
    }

    let mut effective = incoming.clone();
    if let Some((ref target_gid, ref target_pid, _)) = scoped_profile_target {
        for field in manifest
            .fields
            .iter()
            .filter(|f| f.group.as_deref() == Some(target_gid.as_str()))
        {
            if !effective.contains_key(&field.key) {
                if let Some(existing) =
                    resolve_pack_profile_secret(home, pack_name, target_gid, target_pid, &field.key)
                {
                    effective.insert(field.key.clone(), existing);
                }
            }
        }
    } else {
        for field in &manifest.fields {
            if !effective.contains_key(&field.key) {
                if let Some(existing) = resolve_pack_secret(home, pack_name, &field.key) {
                    effective.insert(field.key.clone(), existing);
                }
            }
        }
    }

    let mut preflight_summary = Value::Null;
    if !skip_preflight {
        for (k, val) in &incoming {
            if let Some(spec) = declared_by_key
                .get(k.as_str())
                .and_then(|f| f.preflight.as_ref())
            {
                let info = run_declarative_preflight(spec, val.expose_secret())?;
                if preflight_summary.is_null() {
                    preflight_summary = info;
                }
            }
        }
        let (scoped_hook, custom_hook) = {
            let guard = registry().lock().unwrap_or_else(PoisonError::into_inner);
            (
                guard.scoped_preflights.get(pack_name).cloned(),
                guard.custom_preflights.get(pack_name).cloned(),
            )
        };
        if let Some(hook) = scoped_hook {
            preflight_summary = hook(home, &incoming, &effective).map_err(|msg| {
                let redacted = sanitize_preflight_err(&msg, &effective);
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("credential verification failed: {redacted}"),
                )
            })?;
        } else if let Some(hook) = custom_hook {
            preflight_summary = hook(home, &effective).map_err(|msg| {
                let redacted = sanitize_preflight_err(&msg, &effective);
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("credential verification failed: {redacted}"),
                )
            })?;
        }
    }

    if let Some((ref target_gid, ref target_pid, ref label_opt)) = scoped_profile_target {
        for (k, val) in &incoming {
            let slot = profile_secret_slot_for(&secrets, pack_name, target_gid, target_pid, k)?;
            secrets.store(&slot, val.expose_secret()).map_err(|_| {
                ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    "failed to persist credential into workspace secret store",
                )
            })?;
            // Manual overwrite of an OAuth token field clears stale refresh metadata.
            if let Ok(mslot) =
                oauth_meta_slot_for(&secrets, pack_name, Some(target_gid), target_pid, k)
            {
                let _ = secrets.remove(&mslot);
            }
        }
        if let Some(existing_entry) = profiles_index
            .iter_mut()
            .find(|e| &e.group_id == target_gid && &e.profile_id == target_pid)
        {
            if let Some(new_lbl) = label_opt {
                existing_entry.label = new_lbl.clone();
                save_profiles_index(&secrets, pack_name, &profiles_index)?;
            }
        } else if target_pid != DEFAULT_BYOK_PROFILE_ID || label_opt.is_some() {
            let final_label = label_opt.clone().unwrap_or_else(|| {
                if target_pid == DEFAULT_BYOK_PROFILE_ID {
                    "Default".to_string()
                } else {
                    target_pid.clone()
                }
            });
            profiles_index.push(StoredByokProfileMeta {
                group_id: target_gid.clone(),
                profile_id: target_pid.clone(),
                label: final_label,
            });
            save_profiles_index(&secrets, pack_name, &profiles_index)?;
        }
    } else {
        for (k, val) in &incoming {
            let slot = secret_slot_for(&secrets, pack_name, k)?;
            secrets.store(&slot, val.expose_secret()).map_err(|_| {
                ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    "failed to persist credential into workspace secret store",
                )
            })?;
            if let Ok(mslot) =
                oauth_meta_slot_for(&secrets, pack_name, None, DEFAULT_BYOK_PROFILE_ID, k)
            {
                let _ = secrets.remove(&mslot);
            }
        }
    }

    notify_changed(home);

    let mut view =
        project_byok_manifest_with_mode(home, pack_name, &manifest, QuotaQueryMode::ForceRefresh);
    if let Some(obj) = view.as_object_mut() {
        if let Some((gid, pid, _)) = scoped_profile_target {
            obj.insert("saved_group_id".into(), Value::String(gid));
            obj.insert("saved_profile_id".into(), Value::String(pid));
        }
        if !preflight_summary.is_null() {
            obj.insert("preflight".into(), preflight_summary);
        }
    }
    Ok(view)
}

/// Clear BYOK credentials stored directly on `pack_name` (never deletes a donor peer pack's slot).
pub fn clear_pack_credentials(
    home: &Path,
    pack_name: &str,
    pack_dest: &Path,
    body: &Value,
) -> Result<Value, ClientError> {
    let manifest = load_installed_byok_manifest(pack_dest).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::InvalidRequest,
            "pack does not declare BYOK credentials",
        )
    })?;
    let secrets = home_secrets(home).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "secret store unavailable on this runtime",
        )
    })?;

    let target_keys: Option<Vec<String>> = body
        .get("keys")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .filter(|v: &Vec<String>| !v.is_empty());

    let target_group: Option<&str> = body
        .get("group_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_profile: Option<&str> = body
        .get("profile_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut profiles_index = load_profiles_index_with(&secrets, pack_name);
    let mut index_dirty = false;

    if let Some(pid) = target_profile {
        let gid = target_group.ok_or_else(|| {
            ClientError::new(
                ClientErrorCode::InvalidRequest,
                "group_id is required when clearing a specific profile_id",
            )
        })?;
        for field in manifest
            .fields
            .iter()
            .filter(|f| f.group.as_deref() == Some(gid))
        {
            if let Some(ref only) = target_keys {
                if !only.iter().any(|k| k == &field.key) {
                    continue;
                }
            }
            let slot = profile_secret_slot_for(&secrets, pack_name, gid, pid, &field.key)?;
            let _ = secrets.remove(&slot);
            if let Ok(mslot) = oauth_meta_slot_for(&secrets, pack_name, Some(gid), pid, &field.key)
            {
                let _ = secrets.remove(&mslot);
            }
        }
        if target_keys.is_none() {
            let before = profiles_index.len();
            profiles_index.retain(|e| !(e.group_id == gid && e.profile_id == pid));
            if profiles_index.len() != before {
                index_dirty = true;
            }
        }
    } else if let Some(gid) = target_group {
        for field in manifest
            .fields
            .iter()
            .filter(|f| f.group.as_deref() == Some(gid))
        {
            if let Some(ref only) = target_keys {
                if !only.iter().any(|k| k == &field.key) {
                    continue;
                }
            }
            let default_slot = secret_slot_for(&secrets, pack_name, &field.key)?;
            let _ = secrets.remove(&default_slot);
            if let Ok(mslot) = oauth_meta_slot_for(
                &secrets,
                pack_name,
                Some(gid),
                DEFAULT_BYOK_PROFILE_ID,
                &field.key,
            ) {
                let _ = secrets.remove(&mslot);
            }
            for entry in profiles_index.iter().filter(|e| e.group_id == gid) {
                if let Ok(pslot) =
                    profile_secret_slot_for(&secrets, pack_name, gid, &entry.profile_id, &field.key)
                {
                    let _ = secrets.remove(&pslot);
                }
                if let Ok(mslot) = oauth_meta_slot_for(
                    &secrets,
                    pack_name,
                    Some(gid),
                    &entry.profile_id,
                    &field.key,
                ) {
                    let _ = secrets.remove(&mslot);
                }
            }
        }
        if target_keys.is_none() {
            let before = profiles_index.len();
            profiles_index.retain(|e| e.group_id != gid);
            if profiles_index.len() != before {
                index_dirty = true;
            }
        }
    } else {
        for field in &manifest.fields {
            if let Some(ref only) = target_keys {
                if !only.iter().any(|k| k == &field.key) {
                    continue;
                }
            }
            let slot = secret_slot_for(&secrets, pack_name, &field.key)?;
            let _ = secrets.remove(&slot);
            if let Ok(mslot) = oauth_meta_slot_for(
                &secrets,
                pack_name,
                field.group.as_deref(),
                DEFAULT_BYOK_PROFILE_ID,
                &field.key,
            ) {
                let _ = secrets.remove(&mslot);
            }
            if let Some(ref gid) = field.group {
                for entry in profiles_index.iter().filter(|e| &e.group_id == gid) {
                    if let Ok(pslot) = profile_secret_slot_for(
                        &secrets,
                        pack_name,
                        gid,
                        &entry.profile_id,
                        &field.key,
                    ) {
                        let _ = secrets.remove(&pslot);
                    }
                    if let Ok(mslot) = oauth_meta_slot_for(
                        &secrets,
                        pack_name,
                        Some(gid),
                        &entry.profile_id,
                        &field.key,
                    ) {
                        let _ = secrets.remove(&mslot);
                    }
                }
            }
        }
        if target_keys.is_none() && !profiles_index.is_empty() {
            profiles_index.clear();
            index_dirty = true;
        }
    }

    if index_dirty {
        save_profiles_index(&secrets, pack_name, &profiles_index)?;
    }

    notify_changed(home);
    let refreshed =
        project_byok_manifest_with_mode(home, pack_name, &manifest, QuotaQueryMode::ForceRefresh);
    let still_configured = refreshed
        .get("configured")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !still_configured {
        let _ = project_byok_manifest_with_mode(home, pack_name, &manifest, QuotaQueryMode::Clear);
    }
    Ok(refreshed)
}

fn run_declarative_preflight(
    spec: &PackByokPreflightSpec,
    secret_val: &str,
) -> Result<Value, ClientError> {
    match spec {
        PackByokPreflightSpec::NonEmpty { min_len } => {
            if secret_val.len() < *min_len {
                return Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("credential must be at least {min_len} characters"),
                ));
            }
            Ok(json!({ "verified": true, "mode": "syntax" }))
        }
        PackByokPreflightSpec::HttpBearerGet {
            url,
            url_env_override,
            override_path,
        } => {
            let effective_url =
                resolve_preflight_url(url, url_env_override.as_deref(), override_path.as_deref());
            run_http_preflight(
                &effective_url,
                AUTHORIZATION.as_str(),
                &format!("Bearer {secret_val}"),
            )
        }
        PackByokPreflightSpec::HttpHeaderGet {
            url,
            header,
            url_env_override,
            override_path,
        } => {
            let effective_url =
                resolve_preflight_url(url, url_env_override.as_deref(), override_path.as_deref());
            run_http_preflight(&effective_url, header, secret_val)
        }
    }
}

fn resolve_preflight_url(
    default_url: &str,
    env_override: Option<&str>,
    override_path: Option<&str>,
) -> String {
    if let Some(var_name) = env_override {
        if let Ok(base) = std::env::var(var_name) {
            let trimmed = base.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return match override_path {
                    Some(p) => format!("{trimmed}/{}", p.trim_start_matches('/')),
                    None => trimmed.to_string(),
                };
            }
        }
    }
    default_url.to_string()
}

fn run_http_preflight(
    url: &str,
    header_name: &str,
    header_value: &str,
) -> Result<Value, ClientError> {
    let url_owned = url.to_string();
    let hname = HeaderName::from_bytes(header_name.as_bytes()).map_err(|_| {
        ClientError::new(
            ClientErrorCode::InvalidRequest,
            "invalid preflight HTTP header name",
        )
    })?;
    let hval = HeaderValue::from_str(header_value).map_err(|_| {
        ClientError::new(
            ClientErrorCode::InvalidRequest,
            "credential contains characters not permitted in HTTP headers",
        )
    })?;

    let join = std::thread::spawn(move || -> Result<Value, ClientError> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| {
                ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    "preflight runtime unavailable",
                )
            })?;
        rt.block_on(async move {
            let client = reqwest::Client::builder()
                .timeout(PREFLIGHT_TIMEOUT)
                .build()
                .map_err(|_| {
                    ClientError::new(
                        ClientErrorCode::ModuleUnavailable,
                        "failed to build HTTP client",
                    )
                })?;
            let resp = client
                .get(&url_owned)
                .header(USER_AGENT, "AdvancePackByok/1.3")
                .header(hname, hval)
                .send()
                .await
                .map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::ModuleUnavailable,
                        format!(
                            "unable to reach provider endpoint ({}): {}",
                            redact_error_url(&url_owned),
                            if e.is_timeout() {
                                "request timed out"
                            } else {
                                "connection failed"
                            }
                        ),
                    )
                })?;
            let status = resp.status();
            if status.is_success() {
                Ok(json!({
                    "verified": true,
                    "http_status": status.as_u16(),
                }))
            } else if status.as_u16() == 401 || status.as_u16() == 403 {
                Err(ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!(
                        "provider rejected credential with HTTP {} (check token permissions and validity)",
                        status.as_u16()
                    ),
                ))
            } else if status.as_u16() == 429 {
                Ok(json!({
                    "verified": true,
                    "rate_limited": true,
                    "http_status": 429,
                }))
            } else {
                Err(ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    format!("provider preflight returned HTTP {}", status.as_u16()),
                ))
            }
        })
    });

    join.join().map_err(|_| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "credential preflight worker panicked",
        )
    })?
}

fn redact_error_url(raw: &str) -> String {
    raw.split('?').next().unwrap_or(raw).to_string()
}

fn sanitize_preflight_err(msg: &str, secrets: &BTreeMap<String, Secret<String>>) -> String {
    let mut cleaned = msg.to_string();
    for val in secrets.values() {
        let raw = val.expose_secret();
        if !raw.is_empty() && cleaned.contains(raw.as_str()) {
            cleaned = cleaned.replace(raw.as_str(), "[REDACTED]");
        }
    }
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_shared_provider_and_rejects_unsafe_tags() {
        let valid = r#"
title: Chain RPC Providers
fields:
  - key: helius_api_key
    label: Helius RPC Key
    shared_provider: helius_rpc
    required: false
"#;
        let m = parse_and_validate_byok_yaml(valid).expect("valid manifest");
        assert_eq!(m.fields[0].shared_provider.as_deref(), Some("helius_rpc"));

        let unsafe_sp = r#"
title: Bad
fields:
  - key: helius_api_key
    label: Helius
    shared_provider: "../escape"
"#;
        assert!(parse_and_validate_byok_yaml(unsafe_sp).is_none());
    }

    #[test]
    fn enforces_trust_domain_isolation_and_explicit_shared_grants() {
        struct MockPublisherPolicy;
        impl PackTrustPolicy for MockPublisherPolicy {
            fn trust_domain(
                &self,
                _home: &Path,
                pack_name: &str,
                _pack_dir: Option<&Path>,
            ) -> Option<String> {
                match pack_name {
                    "pack-alpha" | "pack-beta" => Some("publisher:verified".into()),
                    _ => None,
                }
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();
        let policy = MockPublisherPolicy;
        let mut grants = SharedKeyringGrantsDoc::default();

        // Trusted siblings share automatically:
        assert!(can_packs_share_provider(
            home,
            &policy,
            &grants,
            "pack-beta",
            None,
            "pack-alpha",
            None,
            "github_pat"
        ));

        // Untrusted third-party pack CANNOT borrow from trusted pack without explicit grant:
        assert!(!can_packs_share_provider(
            home,
            &policy,
            &grants,
            "untrusted-community-pack",
            None,
            "pack-alpha",
            None,
            "github_pat"
        ));

        // Explicit operator grant enables borrowing for that specific provider only:
        grants
            .grants
            .entry("untrusted-community-pack".into())
            .or_default()
            .insert("github_pat".into());
        assert!(can_packs_share_provider(
            home,
            &policy,
            &grants,
            "untrusted-community-pack",
            None,
            "pack-alpha",
            None,
            "github_pat"
        ));
        assert!(!can_packs_share_provider(
            home,
            &policy,
            &grants,
            "untrusted-community-pack",
            None,
            "pack-alpha",
            None,
            "other_secret"
        ));
    }
}

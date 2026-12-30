//! Declarative Pack Microkernel Runtime Manifest (`skills/<skill>/templates/runtime.yaml`).
//!
//! Keeps `pack.yaml` 100% conformant with upstream `PackManifest` (`#[serde(deny_unknown_fields)]`)
//! and `layout.rs` (`CANONICAL_TOP_LEVEL`) while allowing any pure dynamic `.pack` bundle to
//! declare:
//! 1. Four-dimensional security permissions (`permissions`);
//! 2. Blind-signing outbound HTTP allowlist & signing profiles (`egress`);
//! 3. Zero-resident host-managed execution triggers (`triggers`: `interval`, `frontmatter`,
//!    `stream`, `byok_preflight`);
//! 4. System Provider Slot implementations & consumptions (`slots`);
//! 5. Dynamic pack queries, actions, status, quota, and telemetry WASM entrypoints (`hooks`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const MAX_RUNTIME_YAML_BYTES: u64 = 128 * 1024;
const MAX_SKILL_SCAN_DIRS: usize = 16;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRuntimeManifest {
    #[serde(default)]
    pub skill: Option<String>,
    #[serde(default)]
    pub permissions: PackPermissionDecl,
    #[serde(default)]
    pub egress: PackEgressDecl,
    #[serde(default)]
    pub triggers: PackTriggersDecl,
    #[serde(default)]
    pub slots: PackSlotsDecl,
    #[serde(default)]
    pub hooks: PackHooksDecl,
    #[serde(default)]
    pub actions: BTreeMap<String, PackActionDecl>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackPermissionDecl {
    #[serde(default)]
    pub frontmatter_read: Vec<String>,
    #[serde(default)]
    pub frontmatter_write: Vec<String>,
    #[serde(default)]
    pub storage_tables: Vec<String>,
    #[serde(default)]
    pub requires_ssh: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackEgressDecl {
    /// Allowed destination hostnames (`"api.vendor.example"` or `"*.vendor.example"`).
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    /// Named blind-signing outbound HTTP profiles referenced by WASM `http__fetch` or `stream`.
    #[serde(default)]
    pub profiles: BTreeMap<String, BlindSignProfileSpec>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlindSignEncoding {
    #[default]
    Hex,
    Base64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "scheme", rename_all = "snake_case", deny_unknown_fields)]
pub enum BlindSignProfileSpec {
    /// Unauthenticated public HTTP request (still subject to `allow_hosts` & SSRF guard).
    None {
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        relay_capable: bool,
    },
    /// `Authorization: Bearer <secret>` plus optional static/templated headers & query params.
    Bearer {
        secret_field: String,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        query_params: BTreeMap<String, String>,
        #[serde(default)]
        relay_capable: bool,
    },
    /// Arbitrary templated headers/query/URL placeholders (`{secret:<field>}`, `{ts_ms}`, `{ts_sec}`, `{ts_iso}`).
    Template {
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        query_params: BTreeMap<String, String>,
        #[serde(default)]
        relay_capable: bool,
    },
    /// RFC 7617 HTTP Basic authentication (`Authorization: Basic base64(user:pass)`).
    Basic {
        username_template: String,
        password_field: String,
        #[serde(default)]
        group: Option<String>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
    /// Generic parameterized `HMAC-SHA256` signer (supports query-string signing and canonical
    /// header prehash signing with zero plaintext key exposure to WASM).
    HmacSha256 {
        secret_field: String,
        #[serde(default)]
        group: Option<String>,
        /// Canonical string template using `{method}`, `{path}`, `{query}`, `{path_and_query}`,
        /// `{body}`, `{body_sha256}`, `{ts_sec}`, `{ts_ms}`, `{ts_iso}`, `{nonce}`, `{secret:<key>}`.
        canonical_template: String,
        /// Optional second-stage wrapper over `{canonical_sha256}` before computing HMAC.
        #[serde(default)]
        prehash_sha256_template: Option<String>,
        #[serde(default)]
        encoding: BlindSignEncoding,
        /// Optional query parameter appended prior to signing (e.g. `("timestamp", "{ts_ms}")`).
        #[serde(default)]
        timestamp_query_param: Option<(String, String)>,
        /// Append computed signature to query string under this parameter name.
        #[serde(default)]
        signature_query_param: Option<String>,
        /// Inject computed signature into an HTTP header `(header_name, value_template_with_{signature})`.
        #[serde(default)]
        signature_header: Option<(String, String)>,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
    /// Standard `AWS4-HMAC-SHA256` canonical request signing.
    AwsSigv4 {
        access_key_field: String,
        secret_key_field: String,
        #[serde(default)]
        group: Option<String>,
        default_region: String,
        default_service: String,
    },
    /// Standard `ACS3-HMAC-SHA256` canonical request signing.
    AliyunAcs3 {
        access_key_field: String,
        secret_key_field: String,
        #[serde(default)]
        group: Option<String>,
        default_version: String,
    },
    /// Standard `TC3-HMAC-SHA256` canonical request signing.
    TencentTc3 {
        secret_id_field: String,
        secret_key_field: String,
        #[serde(default)]
        group: Option<String>,
        default_service: String,
        default_version: String,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackTriggersDecl {
    #[serde(default)]
    pub interval: Vec<IntervalTriggerSpec>,
    #[serde(default)]
    pub frontmatter: Vec<FrontmatterTriggerSpec>,
    #[serde(default)]
    pub stream: Vec<StreamTriggerSpec>,
    #[serde(default)]
    pub byok_preflight: Option<ByokPreflightHookSpec>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntervalTriggerSpec {
    pub id: String,
    pub every_secs: u64,
    pub method: String,
    #[serde(default = "default_true")]
    pub primary_host_only: bool,
    #[serde(default)]
    pub fuel_limit: Option<u64>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrontmatterTriggerSpec {
    pub id: String,
    pub watch_keys: Vec<String>,
    #[serde(default = "default_debounce_ms")]
    pub debounce_ms: u64,
    pub method: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamFramingKind {
    #[default]
    Ndjson,
    Sse,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamTriggerSpec {
    pub id: String,
    pub egress_profile: String,
    /// Either a static stream URL or resolved dynamically via `setup_method`.
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub setup_method: Option<String>,
    #[serde(default)]
    pub framing: StreamFramingKind,
    pub on_event_method: String,
    #[serde(default = "default_max_backoff_secs")]
    pub reconnect_max_backoff_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByokPreflightHookSpec {
    pub method: String,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackSlotsDecl {
    #[serde(default)]
    pub implements: Vec<ImplementedSlotSpec>,
    #[serde(default)]
    pub consumes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImplementedSlotSpec {
    pub slot: String,
    #[serde(default = "default_slot_priority")]
    pub priority: u8,
    pub method: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackHooksDecl {
    #[serde(default)]
    pub status_method: Option<String>,
    #[serde(default)]
    pub telemetry_method: Option<String>,
    #[serde(default)]
    pub quota_method: Option<String>,
    #[serde(default)]
    pub write_method: Option<String>,
    #[serde(default)]
    pub custom_queries: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackActionDecl {
    pub method: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub fuel_limit: Option<u64>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Optional legacy Client API path suffix (e.g. `":poll"`, `":sync"`, `"/wallets:add"`).
    #[serde(default)]
    pub legacy_route: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_debounce_ms() -> u64 {
    1_500
}

fn default_max_backoff_secs() -> u64 {
    120
}

fn default_slot_priority() -> u8 {
    50
}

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

/// Discover and parse `skills/<skill>/templates/runtime.yaml` inside an installed or staged pack.
pub fn load_installed_runtime_manifest(pack_dest: &Path) -> Option<(String, PackRuntimeManifest)> {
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
        let skill_name = skill_dir.file_name()?.to_str()?.to_string();
        let rt_path = skill_dir.join("templates").join("runtime.yaml");
        let Some(raw) = read_capped_regular_utf8(&rt_path, MAX_RUNTIME_YAML_BYTES) else {
            continue;
        };
        if advance_pack_manager::manifest::yaml_has_alias_refs(&raw) {
            continue;
        }
        if let Ok(mut parsed) = serde_yml::from_str::<PackRuntimeManifest>(&raw) {
            if parsed.skill.is_none() {
                parsed.skill = Some(skill_name.clone());
            }
            return Some((skill_name, parsed));
        }
    }
    None
}

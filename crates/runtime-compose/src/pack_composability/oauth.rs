//! Universal Pack OAuth 2.1 + PKCE (`RFC 7636`) + MCP Authorization Discovery
//! (`RFC 9728` / `RFC 8414` / `RFC 7591` Dynamic Client Registration) + Automatic
//! `refresh_token` Renewal (`pack_composability::oauth`).
//!
//! Integrates directly with `pack_composability::byok` (`ExtensionSecrets` + `SharedProviderKeyring`),
//! `HostBlindSigningProxy` (`egress.rs`), and `McpRuntime` (`mcp_wiring.rs`):
//! - **Zero Plaintext Exposure**: OAuth `access_token` and `refresh_token` values are persisted
//!   exclusively inside the workspace's encrypted `SecretStore` under the pack's own BYOK namespace,
//!   never returned over Client API projections or passed raw into WASM guests.
//! - **Strict SSRF Guard**: Discovery, Dynamic Client Registration, Token Exchange, UserInfo, and
//!   Token Refresh requests enforce `https://` + globally routable DNS/IP resolution unless the
//!   exact origin was explicitly exempted by the workspace operator in
//!   `<home>/.advance/pack-data/<pack>/endpoints.json`.
//! - **Zero-Restart Hot-Mounting**: Completing an OAuth 2.1 browser callback or rotating an
//!   expiring `access_token` updates `SecretStore` and fires `byok::notify_changed(home)`,
//!   immediately hot-mounting/refreshing any bound MCP servers in `McpRuntime`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use advance_client_api::{ClientError, ClientErrorCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use rand::RngCore;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use secrecy::{ExposeSecret, Secret};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::byok::{
    clear_pack_oauth_meta_internal, is_safe_segment, is_valid_profile_id,
    load_installed_byok_manifest, load_pack_oauth_meta_internal, notify_byok_changed_internal,
    pack_direct_secret_exists, pack_profile_secret_exists, resolve_oauth_refresh_target_pack,
    resolve_pack_profile_secret, resolve_pack_secret, store_pack_oauth_tokens_internal,
    store_single_byok_field_internal, PackByokManifest, DEFAULT_BYOK_PROFILE_ID,
};
use super::egress::is_globally_routable_ip;

const OAUTH_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_FLOW_TIMEOUT_SECS: u64 = 300;
const MAX_OAUTH_SESSIONS: usize = 32;
const TOKEN_EXPIRY_SKEW_SECS: i64 = 60;
const PROACTIVE_REFRESH_SKEW_SECS: i64 = 120;

fn default_access_token_field() -> String {
    "access_token".to_string()
}

fn default_oauth_client_name() -> String {
    "Along".to_string()
}

fn default_oauth_callback_path() -> String {
    "/oauth/callback".to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackByokOAuthMode {
    /// MCP Authorization Discovery (`RFC 9728` `.well-known/oauth-protected-resource` +
    /// `RFC 8414` `.well-known/oauth-authorization-server` + `RFC 7591` DCR + PKCE S256).
    McpDiscovery,
    /// Explicit OAuth 2.0 / 2.1 Authorization Code + PKCE S256 endpoints (e.g. Google Workspace,
    /// GitHub OAuth App, Slack, Figma, Custom OAuth Provider).
    Explicit,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackByokOAuthSpec {
    pub mode: PackByokOAuthMode,
    pub provider_label: String,
    #[serde(default)]
    pub button_label: Option<String>,
    /// Protected MCP resource URL for `mcp_discovery` mode (e.g. `https://mcp.notion.com/mcp`).
    #[serde(default)]
    pub resource_url: Option<String>,
    /// Explicit authorization URL (e.g. `https://accounts.google.com/o/oauth2/v2/auth`).
    #[serde(default)]
    pub authorization_url: Option<String>,
    /// Explicit token exchange & refresh URL (e.g. `https://oauth2.googleapis.com/token`).
    #[serde(default)]
    pub token_url: Option<String>,
    /// Optional RFC 7591 Dynamic Client Registration endpoint.
    #[serde(default)]
    pub registration_url: Option<String>,
    /// Optional userinfo GET endpoint queried once after authorization to display connected account
    /// identity (e.g. `https://www.googleapis.com/oauth2/v3/userinfo` or `https://api.github.com/user`).
    #[serde(default)]
    pub userinfo_url: Option<String>,
    /// Optional built-in public/installed-app OAuth `client_id`.
    #[serde(default)]
    pub default_client_id: Option<String>,
    /// Optional environment variable supplying an operator/app default `client_id`.
    #[serde(default)]
    pub client_id_env: Option<String>,
    /// Optional environment variable supplying an operator/app `client_secret`.
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// Optional BYOK field key in `fields:` holding a user-configured OAuth `client_id`.
    #[serde(default)]
    pub client_id_field: Option<String>,
    /// Optional BYOK field key in `fields:` holding a user-configured OAuth `client_secret`.
    #[serde(default)]
    pub client_secret_field: Option<String>,
    /// Field key in `fields:` where the active OAuth `access_token` is stored.
    #[serde(default = "default_access_token_field")]
    pub access_token_field: String,
    /// Requested OAuth 2.0 / 2.1 scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Extra query parameters appended to the authorization redirect URL
    /// (for example `access_type: offline`, `prompt: consent`).
    #[serde(default)]
    pub extra_authorize_params: BTreeMap<String, String>,
    /// Client display name sent during RFC 7591 Dynamic Client Registration.
    #[serde(default = "default_oauth_client_name")]
    pub client_name: String,
    /// Loopback callback path (defaults to `"/oauth/callback"`).
    #[serde(default = "default_oauth_callback_path")]
    pub callback_path: String,
    /// Whether the authorization URL requires launching the user's system default browser
    /// (`RFC 8252`; automatically `true` for `accounts.google.com`).
    #[serde(default)]
    pub requires_system_browser: Option<bool>,
}

/// Encrypted OAuth token lifecycle record stored inside `ExtensionSecrets` alongside the pack's
/// BYOK `access_token` slot.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StoredOAuthTokenMeta {
    pub provider_label: String,
    pub access_token_field: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    pub token_endpoint: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub obtained_at_epoch_secs: i64,
    #[serde(default)]
    pub expires_at_epoch_secs: Option<i64>,
    #[serde(default)]
    pub account_label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuthFlowStatus {
    Pending,
    Authorized,
    Failed,
    Expired,
}

#[derive(Clone, Debug)]
struct OAuthSessionRecord {
    session_id: String,
    home: PathBuf,
    pack_name: String,
    group_id: Option<String>,
    profile_id: String,
    provider_label: String,
    authorize_url: String,
    callback_url: String,
    requires_system_browser: bool,
    status: OAuthFlowStatus,
    error: Option<String>,
    account_label: Option<String>,
    created_at_epoch_secs: i64,
    expires_at_epoch_secs: i64,
}

fn sessions_registry() -> &'static Mutex<HashMap<String, OAuthSessionRecord>> {
    static SESSIONS: OnceLock<Mutex<HashMap<String, OAuthSessionRecord>>> = OnceLock::new();
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn refresh_locks() -> &'static Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn slot_refresh_mutex(
    home: &Path,
    pack_name: &str,
    group_id: Option<&str>,
    profile_id: &str,
    field_key: &str,
) -> Arc<tokio::sync::Mutex<()>> {
    let canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let key = format!(
        "{}::{}::{}::{}::{}",
        canon.display(),
        pack_name,
        group_id.unwrap_or(""),
        profile_id,
        field_key
    );
    let mut guard = refresh_locks()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    Arc::clone(
        guard
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

pub fn validate_oauth_spec(spec: &PackByokOAuthSpec, declared_fields: &HashSet<String>) -> bool {
    let label = spec.provider_label.trim();
    if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
        return false;
    }
    if !is_safe_segment(&spec.access_token_field)
        || !declared_fields.contains(&spec.access_token_field)
    {
        return false;
    }
    if let Some(ref cid_f) = spec.client_id_field {
        if !is_safe_segment(cid_f) || !declared_fields.contains(cid_f) {
            return false;
        }
    }
    if let Some(ref cs_f) = spec.client_secret_field {
        if !is_safe_segment(cs_f) || !declared_fields.contains(cs_f) {
            return false;
        }
    }
    if !spec.callback_path.starts_with('/')
        || spec.callback_path.len() > 128
        || spec.callback_path.chars().any(char::is_control)
    {
        return false;
    }
    let valid_https = |u: &Option<String>| -> bool {
        u.as_deref().is_some_and(|s| {
            let t = s.trim();
            t.starts_with("https://")
                && t.len() <= 2048
                && !t.chars().any(|c| c.is_control() || c.is_whitespace())
        })
    };
    match spec.mode {
        PackByokOAuthMode::McpDiscovery => {
            if !valid_https(&spec.resource_url) {
                return false;
            }
        }
        PackByokOAuthMode::Explicit => {
            if !valid_https(&spec.authorization_url) || !valid_https(&spec.token_url) {
                return false;
            }
        }
    }
    if spec.registration_url.is_some() && !valid_https(&spec.registration_url) {
        return false;
    }
    if spec.userinfo_url.is_some() && !valid_https(&spec.userinfo_url) {
        return false;
    }
    true
}

fn load_operator_endpoint_map(home: &Path, pack_name: &str) -> Map<String, Value> {
    let mut merged = Map::new();
    let pack_data = home.join(".advance").join("pack-data");
    for candidate in [
        pack_data.join("_endpoints.json"),
        pack_data.join(pack_name).join("endpoints.json"),
    ] {
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&candidate) {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
                for (k, v) in map {
                    merged.insert(k, v);
                }
            }
        }
    }
    merged
}

/// Read an operator-configured MCP endpoint override (`"mcp_endpoint_url"`) from
/// `<home>/.advance/pack-data/<pack_name>/endpoints.json`, when present.
pub fn lookup_operator_mcp_endpoint_override(home: &Path, pack_name: &str) -> Option<String> {
    let map = load_operator_endpoint_map(home, pack_name);
    map.get("mcp_endpoint_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Enumerate all operator-configured loopback `"mcp_endpoint_url"` overrides under
/// `<home>/.advance/pack-data/*/endpoints.json` so `compose_mcp` can exempt them at boot.
pub fn collect_operator_loopback_mcp_endpoints(home: &Path) -> Vec<String> {
    let mut urls = Vec::new();
    let pack_data = home.join(".advance").join("pack-data");
    let Ok(meta) = fs::symlink_metadata(&pack_data) else {
        return urls;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return urls;
    }
    let check_file = |path: &Path, out: &mut Vec<String>| {
        let Ok(m) = fs::symlink_metadata(path) else {
            return;
        };
        if m.file_type().is_symlink() || !m.is_file() || m.len() > 64 * 1024 {
            return;
        }
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
                if let Some(u) = map.get("mcp_endpoint_url").and_then(Value::as_str) {
                    let trimmed = u.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
    };
    check_file(&pack_data.join("_endpoints.json"), &mut urls);
    if let Ok(entries) = fs::read_dir(&pack_data) {
        for entry in entries.flatten().take(128) {
            let p = entry.path();
            if fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir()) {
                check_file(&p.join("endpoints.json"), &mut urls);
            }
        }
    }
    urls
}

fn collect_exempt_origins_from_map(map: &Map<String, Value>, out: &mut HashSet<String>) {
    for val in map.values() {
        match val {
            Value::String(s) => {
                if let Ok(u) = reqwest::Url::parse(s.trim()) {
                    if let Some(host) = u.host_str() {
                        let origin = match u.port() {
                            Some(port) => {
                                format!("{}://{}:{}", u.scheme(), host.to_ascii_lowercase(), port)
                            }
                            None => format!("{}://{}", u.scheme(), host.to_ascii_lowercase()),
                        };
                        out.insert(origin);
                    }
                }
            }
            Value::Object(sub) => collect_exempt_origins_from_map(sub, out),
            _ => {}
        }
    }
}

async fn validate_oauth_http_url(
    home: &Path,
    pack_name: &str,
    raw_url: &str,
) -> Result<reqwest::Url, String> {
    let parsed =
        reqwest::Url::parse(raw_url.trim()).map_err(|e| format!("invalid OAuth URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("OAuth URL must not contain userinfo credentials".into());
    }
    let Some(host) = parsed.host_str() else {
        return Err("OAuth URL has no host".into());
    };
    let origin = match parsed.port() {
        Some(port) => format!(
            "{}://{}:{}",
            parsed.scheme(),
            host.to_ascii_lowercase(),
            port
        ),
        None => format!("{}://{}", parsed.scheme(), host.to_ascii_lowercase()),
    };
    let op_map = load_operator_endpoint_map(home, pack_name);
    let mut exempt = HashSet::new();
    collect_exempt_origins_from_map(&op_map, &mut exempt);
    if exempt.contains(&origin) {
        return Ok(parsed);
    }

    if parsed.scheme() != "https" {
        return Err(format!(
            "OAuth endpoint requires https:// (got {}://)",
            parsed.scheme()
        ));
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let trimmed_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
        if !is_globally_routable_ip(ip) {
            return Err(format!("SSRF blocked: non-public OAuth IP `{ip}`"));
        }
        return Ok(parsed);
    }
    let addrs: Vec<_> = tokio::net::lookup_host((trimmed_host, port))
        .await
        .map_err(|e| format!("DNS resolution failed for OAuth host `{trimmed_host}`: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for `{trimmed_host}`"));
    }
    for sa in addrs {
        if !is_globally_routable_ip(sa.ip()) {
            return Err(format!(
                "SSRF blocked: OAuth host `{trimmed_host}` resolved to non-public IP `{}`",
                sa.ip()
            ));
        }
    }
    Ok(parsed)
}

fn load_workspace_oauth_client_config(
    home: &Path,
    pack_name: &str,
) -> (Option<String>, Option<String>) {
    let path = home
        .join(".advance")
        .join("pack-data")
        .join("_keyring")
        .join("oauth_clients.json");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return (None, None);
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
        return (None, None);
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return (None, None);
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return (None, None);
    };
    let Some(entry) = doc.get(pack_name).and_then(Value::as_object) else {
        return (None, None);
    };
    let cid = entry
        .get("client_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let csec = entry
        .get("client_secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (cid, csec)
}

fn resolve_configured_oauth_client_credentials(
    home: &Path,
    pack_name: &str,
    spec: &PackByokOAuthSpec,
    group_id: Option<&str>,
    profile_id: &str,
) -> (Option<String>, Option<String>) {
    let resolve_field = |fkey: &str| -> Option<String> {
        if let Some(gid) = group_id {
            if profile_id != DEFAULT_BYOK_PROFILE_ID {
                if let Some(sec) =
                    resolve_pack_profile_secret(home, pack_name, gid, profile_id, fkey)
                {
                    let v = sec.expose_secret().trim().to_string();
                    if !v.is_empty() {
                        return Some(v);
                    }
                }
            }
        }
        resolve_pack_secret(home, pack_name, fkey)
            .map(|s| s.expose_secret().trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let byok_cid = spec.client_id_field.as_deref().and_then(resolve_field);
    let byok_csec = spec.client_secret_field.as_deref().and_then(resolve_field);
    if byok_cid.is_some() {
        return (byok_cid, byok_csec);
    }

    let (ws_cid, ws_csec) = load_workspace_oauth_client_config(home, pack_name);
    if ws_cid.is_some() {
        return (ws_cid, ws_csec.or(byok_csec));
    }

    let env_cid = spec
        .client_id_env
        .as_deref()
        .and_then(|var| std::env::var(var).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_csec = spec
        .client_secret_env
        .as_deref()
        .and_then(|var| std::env::var(var).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if env_cid.is_some() {
        return (env_cid, env_csec.or(byok_csec));
    }

    let def_cid = spec
        .default_client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (def_cid, byok_csec.or(env_csec))
}

fn infer_requires_system_browser(spec: &PackByokOAuthSpec, authorize_url: Option<&str>) -> bool {
    if let Some(explicit) = spec.requires_system_browser {
        return explicit;
    }
    for candidate in [authorize_url, spec.authorization_url.as_deref()]
        .into_iter()
        .flatten()
    {
        if let Ok(parsed) = reqwest::Url::parse(candidate) {
            if let Some(host) = parsed.host_str() {
                let lower = host.to_ascii_lowercase();
                if lower == "accounts.google.com" || lower.ends_with(".google.com") {
                    return true;
                }
            }
        }
    }
    true
}

/// Project safe, non-secret OAuth 2.1 metadata & connection state onto a BYOK manifest or group JSON.
pub fn project_oauth_spec_view(
    home: &Path,
    pack_name: &str,
    spec: &PackByokOAuthSpec,
    group_id: Option<&str>,
    profile_id: &str,
) -> Value {
    let token_exists = if let Some(gid) = group_id {
        if profile_id != DEFAULT_BYOK_PROFILE_ID {
            pack_profile_secret_exists(home, pack_name, gid, profile_id, &spec.access_token_field)
        } else {
            pack_direct_secret_exists(home, pack_name, &spec.access_token_field)
                || resolve_pack_secret(home, pack_name, &spec.access_token_field).is_some()
        }
    } else {
        pack_direct_secret_exists(home, pack_name, &spec.access_token_field)
            || resolve_pack_secret(home, pack_name, &spec.access_token_field).is_some()
    };

    let target_pack = resolve_oauth_refresh_target_pack(
        home,
        pack_name,
        group_id,
        profile_id,
        &spec.access_token_field,
    )
    .unwrap_or_else(|| pack_name.to_string());
    let meta = load_pack_oauth_meta_internal(
        home,
        &target_pack,
        if target_pack == pack_name {
            group_id
        } else {
            None
        },
        if target_pack == pack_name {
            profile_id
        } else {
            DEFAULT_BYOK_PROFILE_ID
        },
        &spec.access_token_field,
    );

    let (resolved_cid, _) =
        resolve_configured_oauth_client_credentials(home, pack_name, spec, group_id, profile_id);
    let needs_client_id = spec.mode == PackByokOAuthMode::Explicit
        && spec.registration_url.is_none()
        && resolved_cid.is_none();

    let button_label = spec
        .button_label
        .clone()
        .unwrap_or_else(|| format!("Connect with {}", spec.provider_label));
    let connected_via_oauth = token_exists && meta.is_some();
    let has_refresh = meta
        .as_ref()
        .and_then(|m| m.refresh_token.as_ref())
        .is_some_and(|r| !r.is_empty());

    let mut out = Map::new();
    out.insert("supported".into(), Value::Bool(true));
    out.insert(
        "mode".into(),
        serde_json::to_value(spec.mode).unwrap_or_else(|_| Value::String("explicit".into())),
    );
    out.insert(
        "provider_label".into(),
        Value::String(spec.provider_label.clone()),
    );
    out.insert("button_label".into(), Value::String(button_label));
    out.insert(
        "access_token_field".into(),
        Value::String(spec.access_token_field.clone()),
    );
    if let Some(ref cid_f) = spec.client_id_field {
        out.insert("client_id_field".into(), Value::String(cid_f.clone()));
    }
    if let Some(ref cs_f) = spec.client_secret_field {
        out.insert("client_secret_field".into(), Value::String(cs_f.clone()));
    }
    out.insert("needs_client_id".into(), Value::Bool(needs_client_id));
    out.insert(
        "requires_system_browser".into(),
        Value::Bool(infer_requires_system_browser(spec, None)),
    );
    out.insert("connected".into(), Value::Bool(connected_via_oauth));
    out.insert("token_configured".into(), Value::Bool(token_exists));
    out.insert("has_refresh_token".into(), Value::Bool(has_refresh));
    out.insert(
        "auto_refresh".into(),
        Value::Bool(connected_via_oauth && has_refresh),
    );
    if let Some(ref m) = meta {
        if let Some(ref acct) = m.account_label {
            out.insert("account_label".into(), Value::String(acct.clone()));
        }
        if let Some(exp) = m.expires_at_epoch_secs {
            out.insert("expires_at_epoch_secs".into(), json!(exp));
        }
        if !m.scopes.is_empty() {
            out.insert("scopes".into(), json!(m.scopes));
        } else if !spec.scopes.is_empty() {
            out.insert("scopes".into(), json!(spec.scopes));
        }
    } else if !spec.scopes.is_empty() {
        out.insert("scopes".into(), json!(spec.scopes));
    }
    if target_pack != pack_name && token_exists {
        out.insert("shared_from".into(), Value::String(target_pack));
    }
    Value::Object(out)
}

#[derive(Debug)]
struct DiscoveredOAuthEndpoints {
    authorization_endpoint: String,
    token_endpoint: String,
    registration_endpoint: Option<String>,
    discovered_scopes: Vec<String>,
    resource_indicator: Option<String>,
}

async fn discover_mcp_oauth_endpoints(
    client: &reqwest::Client,
    home: &Path,
    pack_name: &str,
    resource_url_raw: &str,
) -> Result<DiscoveredOAuthEndpoints, String> {
    let resource_url = validate_oauth_http_url(home, pack_name, resource_url_raw).await?;
    let origin = match resource_url.port() {
        Some(p) => format!(
            "{}://{}:{}",
            resource_url.scheme(),
            resource_url.host_str().unwrap_or(""),
            p
        ),
        None => format!(
            "{}://{}",
            resource_url.scheme(),
            resource_url.host_str().unwrap_or("")
        ),
    };
    let res_path = resource_url.path().trim_end_matches('/');

    // Step 1: RFC 9728 Protected Resource Metadata discovery.
    let mut prm_candidates = Vec::new();
    if !res_path.is_empty() {
        prm_candidates.push(format!(
            "{origin}/.well-known/oauth-protected-resource{res_path}"
        ));
    }
    prm_candidates.push(format!("{origin}/.well-known/oauth-protected-resource"));

    let mut auth_server_issuer: Option<String> = None;
    let mut discovered_scopes: Vec<String> = Vec::new();

    for candidate in prm_candidates {
        if validate_oauth_http_url(home, pack_name, &candidate)
            .await
            .is_err()
        {
            continue;
        }
        let Ok(resp) = client
            .get(&candidate)
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, "AlongPackOAuth/1.0")
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        if let Ok(doc) = resp.json::<Value>().await {
            if let Some(first_as) = doc
                .get("authorization_servers")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                auth_server_issuer = Some(first_as.to_string());
            }
            if let Some(sc) = doc.get("scopes_supported").and_then(Value::as_array) {
                discovered_scopes = sc
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
            }
            if auth_server_issuer.is_some() {
                break;
            }
        }
    }

    // Fallback per MCP Authorization spec when protected-resource metadata is omitted: use origin.
    let as_base_raw = auth_server_issuer.unwrap_or_else(|| origin.clone());
    let as_url = validate_oauth_http_url(home, pack_name, &as_base_raw).await?;
    let as_origin = match as_url.port() {
        Some(p) => format!(
            "{}://{}:{}",
            as_url.scheme(),
            as_url.host_str().unwrap_or(""),
            p
        ),
        None => format!("{}://{}", as_url.scheme(), as_url.host_str().unwrap_or("")),
    };
    let as_path = as_url.path().trim_end_matches('/');

    // Step 2: RFC 8414 / OIDC Authorization Server Metadata discovery.
    let mut asm_candidates = Vec::new();
    if !as_path.is_empty() {
        asm_candidates.push(format!(
            "{as_origin}/.well-known/oauth-authorization-server{as_path}"
        ));
        asm_candidates.push(format!(
            "{as_origin}{as_path}/.well-known/openid-configuration"
        ));
    }
    asm_candidates.push(format!(
        "{as_origin}/.well-known/oauth-authorization-server"
    ));
    asm_candidates.push(format!("{as_origin}/.well-known/openid-configuration"));

    for candidate in asm_candidates {
        if validate_oauth_http_url(home, pack_name, &candidate)
            .await
            .is_err()
        {
            continue;
        }
        let Ok(resp) = client
            .get(&candidate)
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, "AlongPackOAuth/1.0")
            .send()
            .await
        else {
            continue;
        };
        if !resp.status().is_success() {
            continue;
        }
        let Ok(doc) = resp.json::<Value>().await else {
            continue;
        };
        let Some(auth_ep) = doc
            .get("authorization_endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(tok_ep) = doc
            .get("token_endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        validate_oauth_http_url(home, pack_name, auth_ep).await?;
        validate_oauth_http_url(home, pack_name, tok_ep).await?;

        let reg_ep = doc
            .get("registration_endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref r) = reg_ep {
            validate_oauth_http_url(home, pack_name, r).await?;
        }

        if let Some(methods) = doc
            .get("code_challenge_methods_supported")
            .and_then(Value::as_array)
        {
            let supports_s256 = methods
                .iter()
                .filter_map(Value::as_str)
                .any(|m| m.eq_ignore_ascii_case("S256"));
            if !methods.is_empty() && !supports_s256 {
                return Err("authorization server does not support OAuth 2.1 PKCE S256".to_string());
            }
        }

        return Ok(DiscoveredOAuthEndpoints {
            authorization_endpoint: auth_ep.to_string(),
            token_endpoint: tok_ep.to_string(),
            registration_endpoint: reg_ep,
            discovered_scopes,
            resource_indicator: Some(resource_url.to_string()),
        });
    }

    Err(format!(
        "MCP server `{}` does not advertise OAuth 2.1 `.well-known/oauth-authorization-server` metadata",
        resource_url.host_str().unwrap_or("remote")
    ))
}

async fn dynamic_client_register(
    client: &reqwest::Client,
    home: &Path,
    pack_name: &str,
    registration_url: &str,
    client_name: &str,
    redirect_uri: &str,
) -> Result<(String, Option<String>), String> {
    validate_oauth_http_url(home, pack_name, registration_url).await?;
    let payload = json!({
        "client_name": client_name,
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
    });
    let resp = client
        .post(registration_url)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "AlongPackOAuth/1.0")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("dynamic client registration failed: {e}"))?;
    let status = resp.status();
    let doc: Value = resp
        .json()
        .await
        .map_err(|e| format!("invalid DCR response (HTTP {}): {e}", status.as_u16()))?;
    if !status.is_success() {
        let desc = doc
            .get("error_description")
            .or_else(|| doc.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("registration rejected");
        return Err(format!(
            "OAuth dynamic client registration failed (HTTP {}): {desc}",
            status.as_u16()
        ));
    }
    let client_id = doc
        .get("client_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "DCR response missing `client_id`".to_string())?
        .to_string();
    let client_secret = doc
        .get("client_secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok((client_id, client_secret))
}

fn generate_pkce_pair() -> (Zeroizing<String>, String) {
    let mut verifier_bytes = Zeroizing::new([0u8; 32]);
    rand::thread_rng().fill_bytes(&mut *verifier_bytes);
    let verifier = Zeroizing::new(URL_SAFE_NO_PAD.encode(*verifier_bytes));
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = URL_SAFE_NO_PAD.encode(digest);
    (verifier, challenge)
}

fn generate_csrf_state() -> String {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn select_manifest_oauth_spec<'a>(
    manifest: &'a PackByokManifest,
    requested_group_id: Option<&str>,
) -> Result<(Option<String>, &'a PackByokOAuthSpec), ClientError> {
    if let Some(gid) = requested_group_id {
        let grp = manifest
            .groups
            .iter()
            .find(|g| g.id == gid)
            .ok_or_else(|| {
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("unknown BYOK group `{gid}`"),
                )
            })?;
        if let Some(ref spec) = grp.oauth2 {
            return Ok((Some(grp.id.clone()), spec));
        }
        if let Some(ref top) = manifest.oauth2 {
            return Ok((Some(grp.id.clone()), top));
        }
        return Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            format!("group `{gid}` does not declare OAuth 2.1 support"),
        ));
    }
    if let Some(ref top) = manifest.oauth2 {
        let field_group = manifest
            .fields
            .iter()
            .find(|f| f.key == top.access_token_field)
            .and_then(|f| f.group.clone());
        return Ok((field_group, top));
    }
    if let Some(grp) = manifest.groups.iter().find(|g| g.oauth2.is_some()) {
        if let Some(ref spec) = grp.oauth2 {
            return Ok((Some(grp.id.clone()), spec));
        }
    }
    Err(ClientError::new(
        ClientErrorCode::InvalidRequest,
        "pack does not declare OAuth 2.1 authorization",
    ))
}

fn prune_expired_sessions(map: &mut HashMap<String, OAuthSessionRecord>, now: i64) {
    for rec in map.values_mut() {
        if rec.status == OAuthFlowStatus::Pending && now >= rec.expires_at_epoch_secs {
            rec.status = OAuthFlowStatus::Expired;
            rec.error = Some("OAuth authorization window expired".into());
        }
    }
    if map.len() >= MAX_OAUTH_SESSIONS {
        map.retain(|_, r| now - r.created_at_epoch_secs < 900);
    }
    while map.len() >= MAX_OAUTH_SESSIONS {
        if let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, r)| r.created_at_epoch_secs)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        } else {
            break;
        }
    }
}

/// Start an interactive OAuth 2.1 + PKCE S256 loopback authorization session for `pack_name`.
pub fn start_pack_oauth_flow(
    home: &Path,
    pack_name: &str,
    pack_dest: &Path,
    body: &Value,
) -> Result<Value, ClientError> {
    let manifest = load_installed_byok_manifest(pack_dest).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::InvalidRequest,
            "pack does not declare BYOK / OAuth credentials",
        )
    })?;
    let requested_group = body
        .get("group_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let requested_profile = body
        .get("profile_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BYOK_PROFILE_ID);
    if requested_profile != DEFAULT_BYOK_PROFILE_ID && !is_valid_profile_id(requested_profile) {
        return Err(ClientError::new(
            ClientErrorCode::InvalidRequest,
            "invalid profile_id",
        ));
    }
    let requested_profile_label = body
        .get("profile_label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (resolved_group_id, spec_ref) = select_manifest_oauth_spec(&manifest, requested_group)?;
    let spec = spec_ref.clone();
    let profile_id = requested_profile.to_string();

    // Allow inline `client_id` / `client_secret` submission right inside `oauth:start` so users
    // configuring a BYO OAuth Client ID (e.g. Google Desktop App) can connect in a single click.
    if let Some(inline_cid) = body
        .get("client_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(ref cid_field) = spec.client_id_field {
            store_single_byok_field_internal(
                home,
                pack_name,
                resolved_group_id.as_deref(),
                &profile_id,
                requested_profile_label.as_deref(),
                cid_field,
                inline_cid,
            )?;
        }
    }
    if let Some(inline_csec) = body
        .get("client_secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(ref csec_field) = spec.client_secret_field {
            store_single_byok_field_internal(
                home,
                pack_name,
                resolved_group_id.as_deref(),
                &profile_id,
                requested_profile_label.as_deref(),
                csec_field,
                inline_csec,
            )?;
        }
    }

    let timeout_secs = body
        .get("timeout_secs")
        .and_then(Value::as_u64)
        .unwrap_or(DEFAULT_FLOW_TIMEOUT_SECS)
        .clamp(30, 600);

    let home_owned = home.to_path_buf();
    let pack_owned = pack_name.to_string();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<Value, ClientError>>(1);

    std::thread::Builder::new()
        .name(format!("along-oauth-{pack_owned}"))
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => {
                    let _ = ready_tx.send(Err(ClientError::new(
                        ClientErrorCode::ModuleUnavailable,
                        "OAuth runtime unavailable",
                    )));
                    return;
                }
            };
            rt.block_on(run_oauth_flow_worker(
                home_owned,
                pack_owned,
                resolved_group_id,
                profile_id,
                requested_profile_label,
                spec,
                timeout_secs,
                ready_tx,
            ));
        })
        .map_err(|_| {
            ClientError::new(
                ClientErrorCode::ModuleUnavailable,
                "failed to spawn OAuth listener worker",
            )
        })?;

    ready_rx
        .recv_timeout(Duration::from_secs(20))
        .map_err(|_| {
            ClientError::new(
                ClientErrorCode::ModuleUnavailable,
                "timed out preparing OAuth 2.1 authorization session",
            )
        })?
}

#[allow(clippy::too_many_arguments)]
async fn run_oauth_flow_worker(
    home: PathBuf,
    pack_name: String,
    group_id: Option<String>,
    profile_id: String,
    profile_label: Option<String>,
    spec: PackByokOAuthSpec,
    timeout_secs: u64,
    ready_tx: std::sync::mpsc::SyncSender<Result<Value, ClientError>>,
) {
    let setup: Result<
        (
            TcpListener,
            reqwest::Client,
            String,            // session_id
            String,            // redirect_uri
            String,            // authorize_url
            String,            // token_endpoint
            String,            // client_id
            Option<String>,    // client_secret
            Zeroizing<String>, // code_verifier
            String,            // expected_state
            Vec<String>,       // effective_scopes
            Option<String>,    // resource_indicator
            Option<String>,    // userinfo_url
            bool,              // requires_system_browser
        ),
        ClientError,
    > = async {
        let client = reqwest::Client::builder()
            .timeout(OAUTH_HTTP_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| {
                ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    "failed to initialize OAuth HTTP client",
                )
            })?;

        let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| {
            ClientError::new(
                ClientErrorCode::ModuleUnavailable,
                format!("failed to bind local OAuth callback listener: {e}"),
            )
        })?;
        let port = listener
            .local_addr()
            .map_err(|e| {
                ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    format!("failed to inspect local OAuth callback port: {e}"),
                )
            })?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}{}", spec.callback_path);

        let op_map = load_operator_endpoint_map(&home, &pack_name);
        let op_str = |key: &str| -> Option<String> {
            op_map
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };

        let discovered = match spec.mode {
            PackByokOAuthMode::McpDiscovery => {
                let res_url = op_str("oauth_resource_url")
                    .or_else(|| spec.resource_url.clone())
                    .ok_or_else(|| {
                        ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "MCP OAuth discovery requires `resource_url`",
                        )
                    })?;
                discover_mcp_oauth_endpoints(&client, &home, &pack_name, &res_url)
                    .await
                    .map_err(|msg| ClientError::new(ClientErrorCode::InvalidRequest, msg))?
            }
            PackByokOAuthMode::Explicit => {
                let auth_ep = op_str("oauth_authorization_url")
                    .or_else(|| spec.authorization_url.clone())
                    .ok_or_else(|| {
                        ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "OAuth spec missing `authorization_url`",
                        )
                    })?;
                let tok_ep = op_str("oauth_token_url")
                    .or_else(|| spec.token_url.clone())
                    .ok_or_else(|| {
                        ClientError::new(
                            ClientErrorCode::InvalidRequest,
                            "OAuth spec missing `token_url`",
                        )
                    })?;
                let reg_ep =
                    op_str("oauth_registration_url").or_else(|| spec.registration_url.clone());
                validate_oauth_http_url(&home, &pack_name, &auth_ep)
                    .await
                    .map_err(|msg| ClientError::new(ClientErrorCode::InvalidRequest, msg))?;
                validate_oauth_http_url(&home, &pack_name, &tok_ep)
                    .await
                    .map_err(|msg| ClientError::new(ClientErrorCode::InvalidRequest, msg))?;
                if let Some(ref r) = reg_ep {
                    validate_oauth_http_url(&home, &pack_name, r)
                        .await
                        .map_err(|msg| ClientError::new(ClientErrorCode::InvalidRequest, msg))?;
                }
                DiscoveredOAuthEndpoints {
                    authorization_endpoint: auth_ep,
                    token_endpoint: tok_ep,
                    registration_endpoint: reg_ep,
                    discovered_scopes: Vec::new(),
                    resource_indicator: None,
                }
            }
        };

        let userinfo_url = op_str("oauth_userinfo_url").or_else(|| spec.userinfo_url.clone());
        if let Some(ref uurl) = userinfo_url {
            validate_oauth_http_url(&home, &pack_name, uurl)
                .await
                .map_err(|msg| ClientError::new(ClientErrorCode::InvalidRequest, msg))?;
        }

        let (configured_cid, configured_csec) = resolve_configured_oauth_client_credentials(
            &home,
            &pack_name,
            &spec,
            group_id.as_deref(),
            &profile_id,
        );
        let (client_id, client_secret) = if let Some(cid) = configured_cid {
            (cid, configured_csec)
        } else if let Some(ref reg_url) = discovered.registration_endpoint {
            dynamic_client_register(
                &client,
                &home,
                &pack_name,
                reg_url,
                &spec.client_name,
                &redirect_uri,
            )
            .await
            .map_err(|msg| ClientError::new(ClientErrorCode::InvalidRequest, msg))?
        } else {
            return Err(ClientError::new(
                ClientErrorCode::InvalidRequest,
                format!(
                    "{} requires an OAuth Client ID before connecting",
                    spec.provider_label
                ),
            ));
        };

        let effective_scopes = if !spec.scopes.is_empty() {
            spec.scopes.clone()
        } else {
            discovered.discovered_scopes
        };

        let (code_verifier, code_challenge) = generate_pkce_pair();
        let expected_state = generate_csrf_state();
        let session_id = Uuid::new_v4().to_string();

        let mut auth_url =
            reqwest::Url::parse(&discovered.authorization_endpoint).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::InvalidRequest,
                    format!("invalid authorization_endpoint: {e}"),
                )
            })?;
        {
            let mut qp = auth_url.query_pairs_mut();
            qp.append_pair("response_type", "code");
            qp.append_pair("client_id", &client_id);
            qp.append_pair("redirect_uri", &redirect_uri);
            qp.append_pair("state", &expected_state);
            qp.append_pair("code_challenge", &code_challenge);
            qp.append_pair("code_challenge_method", "S256");
            if !effective_scopes.is_empty() {
                qp.append_pair("scope", &effective_scopes.join(" "));
            }
            if let Some(ref res) = discovered.resource_indicator {
                if !spec.extra_authorize_params.contains_key("resource") {
                    qp.append_pair("resource", res);
                }
            }
            for (ek, ev) in &spec.extra_authorize_params {
                qp.append_pair(ek, ev);
            }
        }

        let authorize_url_str = auth_url.to_string();
        let requires_sys_browser = infer_requires_system_browser(&spec, Some(&authorize_url_str));

        Ok((
            listener,
            client,
            session_id,
            redirect_uri,
            authorize_url_str,
            discovered.token_endpoint,
            client_id,
            client_secret,
            code_verifier,
            expected_state,
            effective_scopes,
            discovered.resource_indicator,
            userinfo_url,
            requires_sys_browser,
        ))
    }
    .await;

    let (
        listener,
        client,
        session_id,
        redirect_uri,
        authorize_url,
        token_endpoint,
        client_id,
        client_secret,
        code_verifier,
        expected_state,
        effective_scopes,
        resource_indicator,
        userinfo_url,
        requires_system_browser,
    ) = match setup {
        Ok(parts) => parts,
        Err(err) => {
            let _ = ready_tx.send(Err(err));
            return;
        }
    };

    let now = Utc::now().timestamp();
    let expires_at = now + timeout_secs as i64;
    {
        let mut guard = sessions_registry()
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        prune_expired_sessions(&mut guard, now);
        guard.insert(
            session_id.clone(),
            OAuthSessionRecord {
                session_id: session_id.clone(),
                home: fs::canonicalize(&home).unwrap_or_else(|_| home.clone()),
                pack_name: pack_name.clone(),
                group_id: group_id.clone(),
                profile_id: profile_id.clone(),
                provider_label: spec.provider_label.clone(),
                authorize_url: authorize_url.clone(),
                callback_url: redirect_uri.clone(),
                requires_system_browser,
                status: OAuthFlowStatus::Pending,
                error: None,
                account_label: None,
                created_at_epoch_secs: now,
                expires_at_epoch_secs: expires_at,
            },
        );
    }

    let _ = ready_tx.send(Ok(json!({
        "session_id": session_id,
        "provider_label": spec.provider_label,
        "authorize_url": authorize_url,
        "callback_url": redirect_uri,
        "requires_system_browser": requires_system_browser,
        "expires_in_secs": timeout_secs,
        "status": "pending",
    })));

    // Wait for the browser loopback callback (`GET /oauth/callback?code=...&state=...`).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let accepted = tokio::time::timeout_at(deadline, listener.accept()).await;
        let Ok(Ok((mut stream, _peer))) = accepted else {
            mark_session_failed(
                &session_id,
                OAuthFlowStatus::Expired,
                "OAuth sign-in timed out",
            );
            return;
        };

        let mut buf = vec![0u8; 16 * 1024];
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await
        else {
            continue;
        };
        if n == 0 {
            continue;
        }
        let req_text = String::from_utf8_lossy(&buf[..n]);
        let Some(first_line) = req_text.lines().next() else {
            continue;
        };
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        if method != "GET" {
            let _ = write_html_response(
                &mut stream,
                405,
                "Method Not Allowed",
                "Expected OAuth GET callback.",
            )
            .await;
            continue;
        }
        let Ok(parsed_cb) = reqwest::Url::parse(&format!("http://127.0.0.1{target}")) else {
            continue;
        };
        if parsed_cb.path() != spec.callback_path {
            // Ignore `/favicon.ico` probes from browsers without consuming the OAuth session!
            let _ = write_html_response(&mut stream, 404, "Not Found", "").await;
            continue;
        }

        let qmap: HashMap<String, String> = parsed_cb
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        if let Some(err_code) = qmap.get("error") {
            let desc = qmap
                .get("error_description")
                .cloned()
                .unwrap_or_else(|| err_code.clone());
            let _ = write_html_response(
                &mut stream,
                400,
                "Authorization Declined",
                &format!(
                    "{} authorization was cancelled or declined ({}). You may close this window.",
                    html_escape(&spec.provider_label),
                    html_escape(&desc)
                ),
            )
            .await;
            mark_session_failed(&session_id, OAuthFlowStatus::Failed, &desc);
            return;
        }

        let Some(got_state) = qmap.get("state") else {
            let _ = write_html_response(
                &mut stream,
                400,
                "Invalid OAuth Callback",
                "Missing OAuth state parameter.",
            )
            .await;
            mark_session_failed(
                &session_id,
                OAuthFlowStatus::Failed,
                "OAuth callback missing CSRF state",
            );
            return;
        };
        let state_ok = got_state.len() == expected_state.len()
            && bool::from(got_state.as_bytes().ct_eq(expected_state.as_bytes()));
        if !state_ok {
            let _ = write_html_response(
                &mut stream,
                400,
                "Invalid OAuth State",
                "CSRF state verification failed. Please retry from Along.",
            )
            .await;
            mark_session_failed(
                &session_id,
                OAuthFlowStatus::Failed,
                "OAuth CSRF state mismatch",
            );
            return;
        }

        let Some(code) = qmap.get("code").filter(|c| !c.trim().is_empty()) else {
            let _ = write_html_response(
                &mut stream,
                400,
                "Invalid OAuth Callback",
                "Missing authorization code.",
            )
            .await;
            mark_session_failed(
                &session_id,
                OAuthFlowStatus::Failed,
                "OAuth callback missing authorization code",
            );
            return;
        };

        // Exchange `code` + `code_verifier` for tokens at `token_endpoint`.
        let exchange_res = exchange_authorization_code(
            &client,
            &home,
            &pack_name,
            &token_endpoint,
            code,
            &redirect_uri,
            &client_id,
            client_secret.as_deref(),
            code_verifier.as_str(),
            resource_indicator.as_deref(),
        )
        .await;

        match exchange_res {
            Ok(tokens) => {
                let mut account_label = tokens.inline_account_label;
                if account_label.is_none() {
                    if let Some(ref uurl) = userinfo_url {
                        account_label = fetch_oauth_userinfo_label(
                            &client,
                            &home,
                            &pack_name,
                            uurl,
                            tokens.access_token.as_str(),
                        )
                        .await;
                    }
                }
                let final_scopes = if !tokens.granted_scopes.is_empty() {
                    tokens.granted_scopes
                } else {
                    effective_scopes
                };
                let obtained_at = Utc::now().timestamp();
                let expires_at_opt = tokens
                    .expires_in_secs
                    .filter(|&s| s > 0)
                    .map(|s| obtained_at + s as i64);

                let meta = StoredOAuthTokenMeta {
                    provider_label: spec.provider_label.clone(),
                    access_token_field: spec.access_token_field.clone(),
                    refresh_token: tokens.refresh_token.map(|z| z.as_str().to_string()),
                    token_endpoint,
                    client_id,
                    client_secret,
                    scopes: final_scopes,
                    obtained_at_epoch_secs: obtained_at,
                    expires_at_epoch_secs: expires_at_opt,
                    account_label: account_label.clone(),
                };

                let effective_profile_label = profile_label.or_else(|| account_label.clone());

                match store_pack_oauth_tokens_internal(
                    &home,
                    &pack_name,
                    group_id.as_deref(),
                    &profile_id,
                    effective_profile_label.as_deref(),
                    &spec.access_token_field,
                    tokens.access_token.as_str(),
                    &meta,
                ) {
                    Ok(()) => {
                        let subtitle = match &account_label {
                            Some(acct) => format!(
                                "Connected {} ({}) to Along. You can close this tab now.",
                                html_escape(&spec.provider_label),
                                html_escape(acct)
                            ),
                            None => format!(
                                "Connected {} to Along. You can close this tab now.",
                                html_escape(&spec.provider_label)
                            ),
                        };
                        let _ =
                            write_html_response(&mut stream, 200, "Connected to Along", &subtitle)
                                .await;
                        mark_session_authorized(&session_id, account_label);
                        notify_byok_changed_internal(&home);
                    }
                    Err(err) => {
                        let _ = write_html_response(
                            &mut stream,
                            500,
                            "Failed to Save Credentials",
                            "Along could not persist the OAuth token into SecretStore.",
                        )
                        .await;
                        mark_session_failed(&session_id, OAuthFlowStatus::Failed, &err.message);
                    }
                }
            }
            Err(reason) => {
                let _ = write_html_response(
                    &mut stream,
                    400,
                    "Token Exchange Failed",
                    &format!(
                        "{} token exchange failed: {}",
                        html_escape(&spec.provider_label),
                        html_escape(&reason)
                    ),
                )
                .await;
                mark_session_failed(&session_id, OAuthFlowStatus::Failed, &reason);
            }
        }
        return;
    }
}

struct ExchangedTokens {
    access_token: Zeroizing<String>,
    refresh_token: Option<Zeroizing<String>>,
    expires_in_secs: Option<u64>,
    granted_scopes: Vec<String>,
    inline_account_label: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn exchange_authorization_code(
    client: &reqwest::Client,
    home: &Path,
    pack_name: &str,
    token_endpoint: &str,
    code: &str,
    redirect_uri: &str,
    client_id: &str,
    client_secret: Option<&str>,
    code_verifier: &str,
    resource_indicator: Option<&str>,
) -> Result<ExchangedTokens, String> {
    validate_oauth_http_url(home, pack_name, token_endpoint).await?;
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", client_id),
        ("code_verifier", code_verifier),
    ];
    if let Some(sec) = client_secret.filter(|s| !s.is_empty()) {
        form.push(("client_secret", sec));
    }
    if let Some(res) = resource_indicator.filter(|s| !s.is_empty()) {
        form.push(("resource", res));
    }

    let resp = client
        .post(token_endpoint)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "AlongPackOAuth/1.0")
        .form(&form)
        .send()
        .await
        .map_err(|e| format!("token endpoint request failed: {e}"))?;
    let status = resp.status();
    let body_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("failed reading token response: {e}"))?;
    let doc = parse_token_endpoint_body(&body_bytes)?;
    if !status.is_success() {
        let desc = doc
            .get("error_description")
            .or_else(|| doc.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("token exchange rejected");
        return Err(format!("HTTP {}: {desc}", status.as_u16()));
    }
    parse_exchanged_tokens_doc(&doc)
}

fn parse_token_endpoint_body(bytes: &[u8]) -> Result<Value, String> {
    if let Ok(json_val) = serde_json::from_slice::<Value>(bytes) {
        return Ok(json_val);
    }
    // GitHub's legacy `/login/oauth/access_token` fallback if `Accept: application/json` isn't honored.
    let text = std::str::from_utf8(bytes).map_err(|_| "non-UTF8 token response".to_string())?;
    let mut map = Map::new();
    for pair in text.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if !k.is_empty() {
                map.insert(k.to_string(), Value::String(percent_decode(v)));
            }
        }
    }
    if map.is_empty() {
        return Err("unparseable token endpoint response".into());
    }
    Ok(Value::Object(map))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_exchanged_tokens_doc(doc: &Value) -> Result<ExchangedTokens, String> {
    if let Some(err) = doc.get("error").and_then(Value::as_str) {
        let desc = doc
            .get("error_description")
            .and_then(Value::as_str)
            .unwrap_or(err);
        return Err(desc.to_string());
    }
    let access_token = doc
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "token response missing `access_token`".to_string())?;
    let refresh_token = doc
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_string()));
    let expires_in_secs = doc
        .get("expires_in")
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse::<u64>().ok()));
    let granted_scopes = doc
        .get("scope")
        .and_then(Value::as_str)
        .map(|s| {
            s.split([' ', ','])
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    // Notion and Slack often return workspace/owner name inline in the token response!
    let inline_account_label = doc
        .get("workspace_name")
        .and_then(Value::as_str)
        .or_else(|| {
            doc.pointer("/owner/user/person/email")
                .and_then(Value::as_str)
        })
        .or_else(|| doc.pointer("/owner/user/name").and_then(Value::as_str))
        .or_else(|| doc.pointer("/team/name").and_then(Value::as_str))
        .or_else(|| doc.get("email").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(ExchangedTokens {
        access_token: Zeroizing::new(access_token.to_string()),
        refresh_token,
        expires_in_secs,
        granted_scopes,
        inline_account_label,
    })
}

async fn fetch_oauth_userinfo_label(
    client: &reqwest::Client,
    home: &Path,
    pack_name: &str,
    userinfo_url: &str,
    access_token: &str,
) -> Option<String> {
    validate_oauth_http_url(home, pack_name, userinfo_url)
        .await
        .ok()?;
    let resp = client
        .get(userinfo_url)
        .header(AUTHORIZATION, format!("Bearer {access_token}"))
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "AlongPackOAuth/1.0")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let doc: Value = resp.json().await.ok()?;
    for pointer in [
        "/email",
        "/login",
        "/name",
        "/preferred_username",
        "/user/email",
    ] {
        if let Some(s) = doc
            .pointer(pointer)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

fn mark_session_authorized(session_id: &str, account_label: Option<String>) {
    let mut guard = sessions_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(rec) = guard.get_mut(session_id) {
        rec.status = OAuthFlowStatus::Authorized;
        rec.error = None;
        rec.account_label = account_label;
    }
}

fn mark_session_failed(session_id: &str, status: OAuthFlowStatus, reason: &str) {
    let mut guard = sessions_registry()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if let Some(rec) = guard.get_mut(session_id) {
        rec.status = status;
        rec.error = Some(reason.to_string());
    }
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn write_html_response(
    stream: &mut tokio::net::TcpStream,
    status_code: u16,
    heading: &str,
    message: &str,
) -> std::io::Result<()> {
    let reason = match status_code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Internal Server Error",
    };
    let auto_close = if status_code == 200 {
        "<script>setTimeout(function(){try{window.close();}catch(_){}},1200);</script>"
    } else {
        ""
    };
    let accent = if status_code == 200 {
        "#16a34a"
    } else {
        "#d97706"
    };
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title>\
         <style>body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;\
         align-items:center;justify-content:center;min-height:92vh;margin:0;background:#f8fafc;\
         color:#0f172a}}.card{{max-width:440px;padding:28px 32px;border-radius:18px;\
         background:#fff;box-shadow:0 10px 30px rgba(15,23,42,.08);text-align:center}}\
         h1{{font-size:19px;margin:0 0 10px;color:{accent}}}p{{font-size:14px;line-height:1.5;\
         color:#475569;margin:0}}</style></head><body><div class=\"card\"><h1>{}</h1>\
         <p>{}</p></div>{auto_close}</body></html>",
        html_escape(heading),
        html_escape(heading),
        message
    );
    let resp = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Poll an in-flight or completed OAuth 2.1 loopback session (`GET .../oauth:status`).
pub fn get_pack_oauth_session_status(
    home: &Path,
    pack_name: &str,
    pack_dest: &Path,
    query_params: &Value,
) -> Result<Value, ClientError> {
    let home_canon = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    let session_id = query_params
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let now = Utc::now().timestamp();
    if let Some(sid) = session_id {
        let rec_opt = {
            let mut guard = sessions_registry()
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            prune_expired_sessions(&mut guard, now);
            guard.get(sid).cloned()
        };
        let rec = rec_opt.ok_or_else(|| {
            ClientError::new(ClientErrorCode::NotFound, "OAuth session not found")
        })?;
        if rec.home != home_canon || rec.pack_name != pack_name {
            return Err(ClientError::new(
                ClientErrorCode::NotFound,
                "OAuth session does not belong to this pack",
            ));
        }
        let mut resp = Map::new();
        resp.insert("session_id".into(), Value::String(rec.session_id));
        resp.insert("provider_label".into(), Value::String(rec.provider_label));
        resp.insert("profile_id".into(), Value::String(rec.profile_id));
        if let Some(gid) = rec.group_id {
            resp.insert("group_id".into(), Value::String(gid));
        }
        if rec.status == OAuthFlowStatus::Pending {
            resp.insert("authorize_url".into(), Value::String(rec.authorize_url));
            resp.insert("callback_url".into(), Value::String(rec.callback_url));
        }
        resp.insert(
            "status".into(),
            serde_json::to_value(&rec.status).unwrap_or_else(|_| Value::String("pending".into())),
        );
        resp.insert(
            "requires_system_browser".into(),
            Value::Bool(rec.requires_system_browser),
        );
        if let Some(err) = rec.error {
            resp.insert("error".into(), Value::String(err));
        }
        if let Some(acct) = rec.account_label {
            resp.insert("account_label".into(), Value::String(acct));
        }
        if rec.status == OAuthFlowStatus::Authorized {
            if let Ok(byok_view) =
                super::byok::get_pack_credentials_view(home, pack_name, pack_dest, &json!({}))
            {
                resp.insert("byok".into(), byok_view);
            }
        }
        return Ok(Value::Object(resp));
    }

    // Without `session_id`, return the pack's current OAuth 2.1 projection + BYOK credentials view.
    super::byok::get_pack_credentials_view(home, pack_name, pack_dest, query_params)
}

/// Disconnect an OAuth 2.1 connection on `pack_name` (clears `access_token` + encrypted
/// `refresh_token` metadata while preserving any BYO `oauth_client_id` unless `clear_all: true`).
pub fn disconnect_pack_oauth(
    home: &Path,
    pack_name: &str,
    pack_dest: &Path,
    body: &Value,
) -> Result<Value, ClientError> {
    let manifest = load_installed_byok_manifest(pack_dest).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::InvalidRequest,
            "pack does not declare BYOK / OAuth credentials",
        )
    })?;
    let requested_group = body
        .get("group_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let requested_profile = body
        .get("profile_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let clear_all = body
        .get("clear_all")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let (resolved_gid, spec) = select_manifest_oauth_spec(&manifest, requested_group)?;
    let pid = requested_profile.unwrap_or(DEFAULT_BYOK_PROFILE_ID);
    clear_pack_oauth_meta_internal(
        home,
        pack_name,
        resolved_gid.as_deref(),
        pid,
        &spec.access_token_field,
    );

    let clear_body = if clear_all {
        let mut m = Map::new();
        if let Some(ref gid) = resolved_gid {
            m.insert("group_id".into(), Value::String(gid.clone()));
        }
        if let Some(p) = requested_profile {
            m.insert("profile_id".into(), Value::String(p.to_string()));
        }
        Value::Object(m)
    } else {
        let mut m = Map::new();
        m.insert("keys".into(), json!([spec.access_token_field]));
        if let Some(ref gid) = resolved_gid {
            m.insert("group_id".into(), Value::String(gid.clone()));
        }
        if let Some(p) = requested_profile {
            m.insert("profile_id".into(), Value::String(p.to_string()));
        }
        Value::Object(m)
    };
    super::byok::clear_pack_credentials(home, pack_name, pack_dest, &clear_body)
}

/// Ensure the OAuth 2.1 `access_token` backing `(pack_name, group_opt, profile_id, field_key)` is
/// fresh, transparently exchanging its `refresh_token` when expired (within a 60s skew buffer) or
/// when `force_refresh` is `true` (e.g. after an upstream `HTTP 401`).
pub async fn ensure_fresh_pack_secret_async(
    home: &Path,
    pack_name: &str,
    group_opt: Option<&str>,
    profile_id: Option<&str>,
    field_key: &str,
    force_refresh: bool,
) -> Option<Secret<String>> {
    let pid = profile_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_BYOK_PROFILE_ID);

    let target_pack = resolve_oauth_refresh_target_pack(home, pack_name, group_opt, pid, field_key)
        .unwrap_or_else(|| pack_name.to_string());
    let target_gid = if target_pack == pack_name {
        group_opt
    } else {
        None
    };
    let target_pid = if target_pack == pack_name {
        pid
    } else {
        DEFAULT_BYOK_PROFILE_ID
    };

    let current_secret = || -> Option<Secret<String>> {
        if let Some(gid) = target_gid {
            if target_pid != DEFAULT_BYOK_PROFILE_ID {
                if let Some(sec) =
                    resolve_pack_profile_secret(home, &target_pack, gid, target_pid, field_key)
                {
                    return Some(sec);
                }
            }
        }
        resolve_pack_secret(home, pack_name, field_key)
    };

    let Some(initial_meta) =
        load_pack_oauth_meta_internal(home, &target_pack, target_gid, target_pid, field_key)
    else {
        return current_secret();
    };
    let has_refresh = initial_meta
        .refresh_token
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty());
    if !has_refresh {
        return current_secret();
    }

    let now = Utc::now().timestamp();
    let needs_refresh = force_refresh
        || initial_meta
            .expires_at_epoch_secs
            .is_some_and(|exp| now >= exp - TOKEN_EXPIRY_SKEW_SECS);
    if !needs_refresh {
        return current_secret();
    }

    let lock = slot_refresh_mutex(home, &target_pack, target_gid, target_pid, field_key);
    let _guard = lock.lock().await;

    // Re-check inside mutex in case a concurrent caller already rotated the token!
    let Some(mut meta) =
        load_pack_oauth_meta_internal(home, &target_pack, target_gid, target_pid, field_key)
    else {
        return current_secret();
    };
    let now_after_lock = Utc::now().timestamp();
    let still_needs = if force_refresh {
        now_after_lock - meta.obtained_at_epoch_secs >= 2
            || meta
                .expires_at_epoch_secs
                .is_some_and(|exp| now_after_lock >= exp - TOKEN_EXPIRY_SKEW_SECS)
    } else {
        meta.expires_at_epoch_secs
            .is_some_and(|exp| now_after_lock >= exp - TOKEN_EXPIRY_SKEW_SECS)
    };
    if !still_needs {
        return current_secret();
    }

    let Some(refresh_tok) = meta.refresh_token.clone().filter(|s| !s.trim().is_empty()) else {
        return current_secret();
    };

    if validate_oauth_http_url(home, &target_pack, &meta.token_endpoint)
        .await
        .is_err()
    {
        return current_secret();
    }
    let Ok(client) = reqwest::Client::builder()
        .timeout(OAUTH_HTTP_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return current_secret();
    };

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_tok.as_str()),
        ("client_id", meta.client_id.as_str()),
    ];
    if let Some(ref csec) = meta.client_secret {
        if !csec.is_empty() {
            form.push(("client_secret", csec.as_str()));
        }
    }

    let Ok(resp) = client
        .post(&meta.token_endpoint)
        .header(ACCEPT, "application/json")
        .header(USER_AGENT, "AlongPackOAuth/1.0")
        .form(&form)
        .send()
        .await
    else {
        return current_secret();
    };
    if !resp.status().is_success() {
        return current_secret();
    }
    let Ok(bytes) = resp.bytes().await else {
        return current_secret();
    };
    let Ok(doc) = parse_token_endpoint_body(&bytes) else {
        return current_secret();
    };
    let Ok(refreshed) = parse_exchanged_tokens_doc(&doc) else {
        return current_secret();
    };

    let refreshed_at = Utc::now().timestamp();
    meta.obtained_at_epoch_secs = refreshed_at;
    if let Some(new_rt) = refreshed.refresh_token {
        meta.refresh_token = Some(new_rt.as_str().to_string());
    }
    if let Some(exp_in) = refreshed.expires_in_secs.filter(|&s| s > 0) {
        meta.expires_at_epoch_secs = Some(refreshed_at + exp_in as i64);
    }
    if !refreshed.granted_scopes.is_empty() {
        meta.scopes = refreshed.granted_scopes;
    }

    let new_access = refreshed.access_token.as_str().to_string();
    if store_pack_oauth_tokens_internal(
        home,
        &target_pack,
        target_gid,
        target_pid,
        None,
        field_key,
        &new_access,
        &meta,
    )
    .is_ok()
    {
        return Some(Secret::new(new_access));
    }

    current_secret()
}

/// Proactively refresh any installed pack OAuth 2.1 tokens on `home` whose `expires_at` is within
/// [`PROACTIVE_REFRESH_SKEW_SECS`] (called periodically by `McpRuntime` so HTTP MCP connections
/// always read a live `access_token` from `SecretStore`).
pub async fn refresh_expiring_oauth_tokens_for_home(home: &Path) -> usize {
    let installed = super::byok::discover_installed_pack_dirs(home);
    let now = Utc::now().timestamp();
    let mut refreshed_count = 0usize;

    for (pack_name, pack_dir) in installed {
        let Some(manifest) = load_installed_byok_manifest(&pack_dir) else {
            continue;
        };
        let mut oauth_targets: Vec<(Option<String>, String)> = Vec::new();
        if let Some(ref top) = manifest.oauth2 {
            let fg = manifest
                .fields
                .iter()
                .find(|f| f.key == top.access_token_field)
                .and_then(|f| f.group.clone());
            oauth_targets.push((fg, top.access_token_field.clone()));
        }
        for grp in &manifest.groups {
            if let Some(ref gspec) = grp.oauth2 {
                oauth_targets.push((Some(grp.id.clone()), gspec.access_token_field.clone()));
            }
        }
        for (gid_opt, field_key) in oauth_targets {
            if let Some(meta) = load_pack_oauth_meta_internal(
                home,
                &pack_name,
                gid_opt.as_deref(),
                DEFAULT_BYOK_PROFILE_ID,
                &field_key,
            ) {
                if meta.refresh_token.is_some()
                    && meta
                        .expires_at_epoch_secs
                        .is_some_and(|exp| now >= exp - PROACTIVE_REFRESH_SKEW_SECS)
                {
                    if ensure_fresh_pack_secret_async(
                        home,
                        &pack_name,
                        gid_opt.as_deref(),
                        Some(DEFAULT_BYOK_PROFILE_ID),
                        &field_key,
                        true,
                    )
                    .await
                    .is_some()
                    {
                        refreshed_count += 1;
                    }
                }
            }
        }
    }
    refreshed_count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ExtensionSecrets;
    use crate::extension::set::Revocation;
    use crate::pack_composability::byok::{bind_home_secrets, project_installed_byok};
    use crate::pack_composability::egress::{execute_blind_signed_http, BlindHttpRequest};
    use crate::pack_composability::runtime_manifest::{BlindSignProfileSpec, PackEgressDecl};
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Form, Json, Router};
    use cap_secrets::{InMemorySecretStorage, SecretStore};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct MockOAuthState {
        base_url: String,
        last_code_challenge: Arc<Mutex<Option<String>>>,
        dcr_calls: Arc<AtomicUsize>,
        refresh_calls: Arc<AtomicUsize>,
    }

    async fn spawn_mock_oauth_and_api_server() -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let dcr_calls = Arc::new(AtomicUsize::new(0));
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let st = MockOAuthState {
            base_url: base_url.clone(),
            last_code_challenge: Arc::new(Mutex::new(None)),
            dcr_calls: Arc::clone(&dcr_calls),
            refresh_calls: Arc::clone(&refresh_calls),
        };

        let app = Router::new()
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(|State(st): State<MockOAuthState>| async move {
                    Json(json!({
                        "resource": format!("{}/mcp", st.base_url),
                        "authorization_servers": [st.base_url],
                        "scopes_supported": ["mcp:read", "mcp:write"],
                    }))
                }),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(|State(st): State<MockOAuthState>| async move {
                    Json(json!({
                        "issuer": st.base_url,
                        "authorization_endpoint": format!("{}/oauth/authorize", st.base_url),
                        "token_endpoint": format!("{}/oauth/token", st.base_url),
                        "registration_endpoint": format!("{}/oauth/register", st.base_url),
                        "code_challenge_methods_supported": ["S256"],
                    }))
                }),
            )
            .route(
                "/oauth/register",
                post(
                    |State(st): State<MockOAuthState>, Json(payload): Json<Value>| async move {
                        st.dcr_calls.fetch_add(1, Ordering::SeqCst);
                        let redirs = payload
                            .get("redirect_uris")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        assert_eq!(redirs.len(), 1);
                        Json(json!({
                            "client_id": "dcr-along-client-001",
                            "redirect_uris": redirs,
                            "token_endpoint_auth_method": "none",
                        }))
                    },
                ),
            )
            .route(
                "/oauth/token",
                post(
                    |State(st): State<MockOAuthState>,
                     Form(form): Form<HashMap<String, String>>| async move {
                        let grant_type = form.get("grant_type").map(String::as_str).unwrap_or("");
                        if grant_type == "authorization_code" {
                            assert_eq!(
                                form.get("client_id").map(String::as_str),
                                Some("dcr-along-client-001")
                            );
                            assert_eq!(
                                form.get("code").map(String::as_str),
                                Some("test-auth-code")
                            );
                            let verifier = form.get("code_verifier").expect("PKCE code_verifier");
                            let expected_challenge =
                                URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                            let recorded = st.last_code_challenge.lock().unwrap().clone();
                            assert_eq!(recorded.as_deref(), Some(expected_challenge.as_str()));
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "access_token": "oauth-access-v1",
                                    "refresh_token": "oauth-refresh-v1",
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "scope": "mcp:read mcp:write",
                                    "workspace_name": "Advance Studio",
                                })),
                            )
                        } else if grant_type == "refresh_token" {
                            st.refresh_calls.fetch_add(1, Ordering::SeqCst);
                            assert_eq!(
                                form.get("refresh_token").map(String::as_str),
                                Some("oauth-refresh-v1")
                            );
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "access_token": "oauth-access-v2-rotated",
                                    "refresh_token": "oauth-refresh-v2",
                                    "token_type": "Bearer",
                                    "expires_in": 3600,
                                    "scope": "mcp:read mcp:write",
                                })),
                            )
                        } else {
                            (
                                StatusCode::BAD_REQUEST,
                                Json(json!({ "error": "unsupported_grant_type" })),
                            )
                        }
                    },
                ),
            )
            .route(
                "/v1/protected-resource",
                get(|headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    // Simulate `oauth-access-v1` having been revoked/expired server-side (401),
                    // while `oauth-access-v2-rotated` succeeds with 200!
                    if auth == "Bearer oauth-access-v2-rotated" {
                        (StatusCode::OK, Json(json!({ "ok": true, "token_gen": 2 })))
                    } else {
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({ "error": "token_expired" })),
                        )
                    }
                }),
            )
            .with_state({
                let st_clone = st.clone();
                // Expose `last_code_challenge` setter via global map keyed by base_url
                TEST_CHALLENGES
                    .get_or_init(|| Mutex::new(HashMap::new()))
                    .lock()
                    .unwrap()
                    .insert(base_url.clone(), Arc::clone(&st.last_code_challenge));
                st_clone
            });

        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        (base_url, dcr_calls, refresh_calls)
    }

    static TEST_CHALLENGES: OnceLock<Mutex<HashMap<String, Arc<Mutex<Option<String>>>>>> =
        OnceLock::new();

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn oauth21_dcr_pkce_loopback_and_blind_proxy_401_auto_refresh_end_to_end() {
        let _ = TEST_CHALLENGES.get_or_init(|| Mutex::new(HashMap::new()));
        let (mock_base, dcr_calls, refresh_calls) = spawn_mock_oauth_and_api_server().await;

        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let store = Arc::new(SecretStore::new(
            Zeroizing::new([9u8; 32]),
            Arc::new(InMemorySecretStorage::new()),
        ));
        let ext_secrets = ExtensionSecrets::new(
            "test-microkernel",
            Arc::downgrade(&store),
            Revocation::new(),
        );
        bind_home_secrets(home, Some(ext_secrets));

        let pack_dest = home.join(".advance/packs/notion@0.2.0");
        fs::create_dir_all(pack_dest.join("skills/notion/templates")).unwrap();
        fs::write(
            pack_dest.join("skills/notion/templates/byok.yaml"),
            r#"
title: "Notion Official MCP"
oauth2:
  mode: mcp_discovery
  provider_label: "Notion"
  resource_url: "https://mcp.notion.com/mcp"
  access_token_field: access_token
fields:
  - key: access_token
    label: "Notion Access / Integration Token"
    required: true
"#,
        )
        .unwrap();

        // Operator test override allowing our local mock server on loopback.
        let op_dir = home.join(".advance/pack-data/notion");
        fs::create_dir_all(&op_dir).unwrap();
        fs::write(
            op_dir.join("endpoints.json"),
            serde_json::to_string(&json!({
                "oauth_resource_url": format!("{mock_base}/mcp"),
                "api_base": mock_base,
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. Start OAuth 2.1 flow (runs RFC 9728 -> RFC 8414 -> RFC 7591 DCR + binds loopback listener).
        let started = start_pack_oauth_flow(home, "notion", &pack_dest, &json!({}))
            .expect("start_pack_oauth_flow");
        assert_eq!(dcr_calls.load(Ordering::SeqCst), 1);
        let session_id = started["session_id"].as_str().unwrap().to_string();
        let authorize_url =
            reqwest::Url::parse(started["authorize_url"].as_str().unwrap()).unwrap();
        let qp: HashMap<String, String> = authorize_url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            qp.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let challenge = qp.get("code_challenge").unwrap().clone();
        let state = qp.get("state").unwrap().clone();
        let redirect_uri = qp.get("redirect_uri").unwrap().clone();

        // Record `code_challenge` on our mock authorization server, then simulate user approval redirect!
        {
            let map = TEST_CHALLENGES.get().unwrap().lock().unwrap();
            *map.get(&mock_base).unwrap().lock().unwrap() = Some(challenge);
        }
        let cb_resp = reqwest::get(format!("{redirect_uri}?code=test-auth-code&state={state}"))
            .await
            .expect("loopback callback");
        assert_eq!(cb_resp.status().as_u16(), 200);

        // 2. Poll session status -> Authorized, and verify BYOK OAuth 2.1 projection!
        let status = get_pack_oauth_session_status(
            home,
            "notion",
            &pack_dest,
            &json!({ "session_id": session_id }),
        )
        .expect("oauth:status");
        assert_eq!(status["status"].as_str(), Some("authorized"));
        assert_eq!(status["account_label"].as_str(), Some("Advance Studio"));

        let projected = project_installed_byok(home, "notion", &pack_dest).unwrap();
        assert_eq!(projected["configured"].as_bool(), Some(true));
        assert_eq!(projected["oauth2"]["connected"].as_bool(), Some(true));
        assert_eq!(projected["oauth2"]["auto_refresh"].as_bool(), Some(true));
        assert_eq!(
            projected["oauth2"]["account_label"].as_str(),
            Some("Advance Studio")
        );

        // 3. Wait 2 seconds so `obtained_at` cooldown permits forced 401 rotation, then invoke
        //    `HostBlindSigningProxy::execute_blind_signed_http`: mock returns 401 for v1 token,
        //    proxy transparently refreshes via `refresh_token` -> v2 token and succeeds with 200!
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "notion_oauth".to_string(),
            BlindSignProfileSpec::Bearer {
                secret_field: "access_token".to_string(),
                group: None,
                headers: BTreeMap::new(),
                query_params: BTreeMap::new(),
                relay_capable: false,
            },
        );
        let egress = PackEgressDecl {
            allow_hosts: vec!["api.notion.com".to_string()],
            profiles,
        };
        let blind_resp = execute_blind_signed_http(
            home,
            "notion",
            &egress,
            BlindHttpRequest {
                method: "GET".into(),
                url: format!("{mock_base}/v1/protected-resource"),
                egress_profile: Some("notion_oauth".into()),
                account_profile_id: None,
                headers: BTreeMap::new(),
                body: Vec::new(),
                sign_params: BTreeMap::new(),
                timeout_secs: Some(10),
            },
            None,
        )
        .await
        .expect("blind proxy with auto 401 OAuth refresh");
        assert_eq!(blind_resp.status, 200);
        assert_eq!(refresh_calls.load(Ordering::SeqCst), 1);
        let resp_json: Value = serde_json::from_slice(&blind_resp.body).unwrap();
        assert_eq!(resp_json["token_gen"].as_i64(), Some(2));

        // 4. Disconnect OAuth -> clears access_token and refresh metadata cleanly.
        let after_disconnect =
            disconnect_pack_oauth(home, "notion", &pack_dest, &json!({})).expect("disconnect");
        assert_eq!(after_disconnect["configured"].as_bool(), Some(false));
        assert_eq!(
            after_disconnect["oauth2"]["connected"].as_bool(),
            Some(false)
        );
    }
}

//! Host Blind-Signing Outbound HTTP Proxy (`HostBlindSigningProxy`).
//!
//! Enforces zero-trust network and credential isolation for sandboxed `.pack` WASM components:
//! 1. **Zero Plaintext Key Exposure**: WASM never receives raw BYOK secrets. WASM specifies an
//!    `egress_profile` name (and optional multi-account `profile_id`); the Rust host resolves the
//!    secret from `ExtensionSecrets` (or authorized `shared_provider` keyring / ephemeral preflight
//!    context), injects headers/query parameters or computes cryptographic signatures (`Bearer`,
//!    `Basic`, `HMAC-SHA256`, `AWS SigV4`, `Aliyun ACS3`, `Tencent TC3`) at the network boundary,
//!    and zeroizes key material immediately.
//! 2. **Strict Egress Allowlist & SSRF Protection**: Destinations must match the pack's declared
//!    `egress.allow_hosts` over `https://` and resolve exclusively to globally routable public IPs
//!    (blocking loopback, RFC1918, link-local `169.254.0.0/16` cloud metadata, CGNAT, and IPv6
//!    local ranges), except for exact `scheme://host:port` origins explicitly configured by the
//!    workspace operator in `<home>/.advance/pack-data/<pack>/endpoints.json`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use chrono::Utc;
use futures::StreamExt;
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, Secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::byok::{resolve_pack_profile_secret, resolve_pack_secret, DEFAULT_BYOK_PROFILE_ID};
use super::runtime_manifest::{BlindSignEncoding, BlindSignProfileSpec, PackEgressDecl};

type HmacSha256Mac = Hmac<Sha256>;

const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 25;
const MAX_HTTP_RESPONSE_BYTES: usize = 12 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlindHttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub egress_profile: Option<String>,
    /// Optional multi-account BYOK profile ID (`"default"` when omitted).
    #[serde(default)]
    pub account_profile_id: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
    /// Optional signing parameters (`region`, `service`, `action`, `version`) for cloud v3/v4 APIs.
    #[serde(default)]
    pub sign_params: BTreeMap<String, String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlindHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

struct ParsedUrlParts {
    scheme: String,
    host: String,
    port: Option<u16>,
    authority: String,
    path: String,
    query: String,
}

fn parse_url_parts(raw: &str) -> Result<ParsedUrlParts, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 || trimmed.chars().any(char::is_control) {
        return Err("invalid URL".into());
    }
    let (scheme_raw, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| "URL missing scheme".to_string())?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("unsupported URL scheme: {scheme}"));
    }
    let (authority_raw, tail) = match rest.find(['/', '?', '#']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority_raw.is_empty() || authority_raw.contains('@') {
        return Err("invalid or credential-bearing URL authority".into());
    }
    let (host, port) = if let Some(v6) = authority_raw.strip_prefix('[') {
        let (addr, after) = v6
            .split_once(']')
            .ok_or_else(|| "unterminated IPv6 literal".to_string())?;
        let p = if let Some(ps) = after.strip_prefix(':') {
            Some(ps.parse::<u16>().map_err(|_| "invalid port".to_string())?)
        } else {
            None
        };
        (addr.to_ascii_lowercase(), p)
    } else if let Some((h, ps)) = authority_raw.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| "invalid port".to_string())?;
        (h.to_ascii_lowercase(), Some(p))
    } else {
        (authority_raw.to_ascii_lowercase(), None)
    };
    if host.is_empty() {
        return Err("empty URL host".into());
    }

    let without_frag = tail.split('#').next().unwrap_or("");
    let (path_raw, query_raw) = match without_frag.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, q),
        None => (
            if without_frag.is_empty() {
                "/"
            } else {
                without_frag
            },
            "",
        ),
    };

    Ok(ParsedUrlParts {
        scheme,
        host,
        port,
        authority: authority_raw.to_string(),
        path: path_raw.to_string(),
        query: query_raw.to_string(),
    })
}

fn rebuild_url(parts: &ParsedUrlParts) -> String {
    if parts.query.is_empty() {
        format!("{}://{}{}", parts.scheme, parts.authority, parts.path)
    } else {
        format!(
            "{}://{}{}?{}",
            parts.scheme, parts.authority, parts.path, parts.query
        )
    }
}

pub fn is_globally_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 0b0100_0000) // 100.64.0.0/10 CGNAT
                || (o[0] == 169 && o[1] == 254) // Cloud IMDS metadata
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_globally_routable_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg0 == 0x2001 && v6.segments()[1] == 0x0db8)
            {
                return false;
            }
            true
        }
    }
}

fn load_operator_exempt_origins(home: &Path, pack_name: &str) -> HashSet<String> {
    let mut origins = HashSet::new();
    let pack_data = home.join(".advance").join("pack-data");
    for candidate in [
        pack_data.join(pack_name).join("endpoints.json"),
        pack_data.join("_endpoints.json"),
        pack_data.join("portfolio").join("endpoints.json"),
    ] {
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 64 * 1024 {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&candidate) {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
                collect_origins_from_json_map(&map, &mut origins);
            }
        }
    }
    origins
}

fn collect_origins_from_json_map(
    map: &serde_json::Map<String, Value>,
    origins: &mut HashSet<String>,
) {
    for val in map.values() {
        match val {
            Value::String(s) => {
                if let Ok(p) = parse_url_parts(s) {
                    origins.insert(format!(
                        "{}://{}",
                        p.scheme,
                        p.authority.to_ascii_lowercase()
                    ));
                }
            }
            Value::Object(sub) => collect_origins_from_json_map(sub, origins),
            _ => {}
        }
    }
}

fn host_matches_allowlist(host: &str, allow_hosts: &[String]) -> bool {
    for pat in allow_hosts {
        let p = pat.trim().to_ascii_lowercase();
        if p == "*" || p == host {
            return true;
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            if host == suffix || host.ends_with(&format!(".{suffix}")) {
                return true;
            }
        }
    }
    false
}

async fn validate_egress_destination(
    home: &Path,
    pack_name: &str,
    egress: &PackEgressDecl,
    parts: &ParsedUrlParts,
) -> Result<(), String> {
    let origin_key = format!(
        "{}://{}",
        parts.scheme,
        parts.authority.to_ascii_lowercase()
    );
    let exempt = load_operator_exempt_origins(home, pack_name);
    if exempt.contains(&origin_key) {
        return Ok(());
    }

    if parts.scheme != "https" {
        return Err(format!(
            "egress blocked: pack `{pack_name}` requires https:// (got {}://)",
            parts.scheme
        ));
    }
    if !host_matches_allowlist(&parts.host, &egress.allow_hosts) {
        return Err(format!(
            "egress blocked: host `{}` is not in pack `{pack_name}` allow_hosts",
            parts.host
        ));
    }

    let port = parts.port.unwrap_or(443);
    if let Ok(ip) = parts.host.parse::<IpAddr>() {
        if !is_globally_routable_ip(ip) {
            return Err(format!(
                "SSRF blocked: non-public IP literal `{ip}` refused"
            ));
        }
        return Ok(());
    }

    let addrs: Vec<_> = tokio::net::lookup_host((parts.host.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for `{}`: {e}", parts.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for `{}`", parts.host));
    }
    for sa in addrs {
        if !is_globally_routable_ip(sa.ip()) {
            return Err(format!(
                "SSRF blocked: `{}` resolved to non-public address `{}`",
                parts.host,
                sa.ip()
            ));
        }
    }
    Ok(())
}

fn resolve_secret_field(
    home: &Path,
    pack_name: &str,
    group_opt: Option<&str>,
    account_profile_id: Option<&str>,
    field_key: &str,
    ephemeral: Option<&BTreeMap<String, Secret<String>>>,
) -> Option<Zeroizing<String>> {
    if let Some(eph) = ephemeral {
        if let Some(sec) = eph.get(field_key) {
            let v = sec.expose_secret().trim().to_string();
            if !v.is_empty() {
                return Some(Zeroizing::new(v));
            }
        }
    }
    if let (Some(gid), Some(pid)) = (group_opt, account_profile_id) {
        if pid != DEFAULT_BYOK_PROFILE_ID && !pid.trim().is_empty() {
            if let Some(sec) = resolve_pack_profile_secret(home, pack_name, gid, pid, field_key) {
                let v = sec.expose_secret().trim().to_string();
                if !v.is_empty() {
                    return Some(Zeroizing::new(v));
                }
            }
        }
    }
    resolve_pack_secret(home, pack_name, field_key)
        .map(|s| Zeroizing::new(s.expose_secret().trim().to_string()))
        .filter(|s| !s.is_empty())
}

struct TemplateVars<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
    path_and_query: &'a str,
    body_utf8: &'a str,
    body_sha256: &'a str,
    ts_sec: &'a str,
    ts_ms: &'a str,
    ts_iso: &'a str,
    nonce: &'a str,
}

fn expand_template(
    tpl: &str,
    vars: &TemplateVars<'_>,
    mut resolve_secret: impl FnMut(&str) -> Result<Zeroizing<String>, String>,
) -> Result<Zeroizing<String>, String> {
    let mut out = tpl.to_string();
    out = out.replace("{method}", vars.method);
    out = out.replace("{path}", vars.path);
    out = out.replace("{query}", vars.query);
    out = out.replace("{path_and_query}", vars.path_and_query);
    out = out.replace("{body}", vars.body_utf8);
    out = out.replace("{body_sha256}", vars.body_sha256);
    out = out.replace("{ts_sec}", vars.ts_sec);
    out = out.replace("{ts_ms}", vars.ts_ms);
    out = out.replace("{ts_iso}", vars.ts_iso);
    out = out.replace("{nonce}", vars.nonce);

    // Replace `{secret:<field_key>}` placeholders safely without logging.
    while let Some(start) = out.find("{secret:") {
        let after = &out[start + 8..];
        let Some(end_rel) = after.find('}') else {
            return Err("unterminated {secret:...} placeholder".into());
        };
        let field_key = &after[..end_rel];
        let val = resolve_secret(field_key)?;
        out.replace_range(start..=(start + 8 + end_rel), val.as_str());
    }
    Ok(Zeroizing::new(out))
}

fn append_query_kv(query: &mut String, k: &str, v: &str) {
    let enc_v = uri_encode(v, true);
    if !query.is_empty() {
        query.push('&');
    }
    query.push_str(k);
    query.push('=');
    query.push_str(&enc_v);
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256Mac::new_from_slice(key).expect("HMAC key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    if query.is_empty() {
        return Vec::new();
    }
    query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| match kv.split_once('=') {
            Some((k, v)) => (percent_decode_lossy(k), percent_decode_lossy(v)),
            None => (percent_decode_lossy(kv), String::new()),
        })
        .collect()
}

fn percent_decode_lossy(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn canonical_query_string(params: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Execute one outbound HTTP request through the host's blind-signing & SSRF security gate.
pub async fn execute_blind_signed_http(
    home: &Path,
    pack_name: &str,
    egress: &PackEgressDecl,
    req: BlindHttpRequest,
    ephemeral_secrets: Option<&BTreeMap<String, Secret<String>>>,
) -> Result<BlindHttpResponse, String> {
    let method_upper = req.method.trim().to_ascii_uppercase();
    let mut url_parts = parse_url_parts(&req.url)?;
    validate_egress_destination(home, pack_name, egress, &url_parts).await?;

    let now = Utc::now();
    let ts_sec = now.timestamp().to_string();
    let ts_ms = now.timestamp_millis().to_string();
    let ts_iso = now.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let acs_iso = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let ymd_date = now.format("%Y-%m-%d").to_string();
    let nonce = Uuid::new_v4().simple().to_string();
    let body_sha256 = sha256_hex(&req.body);
    let body_utf8 = std::str::from_utf8(&req.body).unwrap_or("");

    let mut final_headers: BTreeMap<String, Zeroizing<String>> = req
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), Zeroizing::new(v.clone())))
        .collect();

    let acct_pid = req.account_profile_id.as_deref();
    let mut bearer_refresh_slot: Option<(Option<String>, String)> = None;

    if let Some(prof_name) = req.egress_profile.as_deref().filter(|s| !s.is_empty()) {
        let profile = egress
            .profiles
            .get(prof_name)
            .ok_or_else(|| format!("unknown egress_profile `{prof_name}` on pack `{pack_name}`"))?;

        match profile {
            BlindSignProfileSpec::None { headers, .. } => {
                for (hk, hv) in headers {
                    final_headers.insert(hk.clone(), Zeroizing::new(hv.clone()));
                }
            }
            BlindSignProfileSpec::Bearer {
                secret_field,
                group,
                headers,
                query_params,
                ..
            } => {
                if ephemeral_secrets.is_none() {
                    let _ = super::oauth::ensure_fresh_pack_secret_async(
                        home,
                        pack_name,
                        group.as_deref(),
                        acct_pid,
                        secret_field,
                        false,
                    )
                    .await;
                    bearer_refresh_slot = Some((group.clone(), secret_field.clone()));
                }
                let get_sec = |fk: &str| {
                    resolve_secret_field(
                        home,
                        pack_name,
                        group.as_deref(),
                        acct_pid,
                        fk,
                        ephemeral_secrets,
                    )
                    .ok_or_else(|| format!("missing BYOK credential `{fk}` for `{pack_name}`"))
                };
                let token = get_sec(secret_field)?;
                final_headers.insert(
                    "Authorization".into(),
                    Zeroizing::new(format!("Bearer {}", token.as_str())),
                );
                let orig_path = url_parts.path.clone();
                let orig_query = url_parts.query.clone();
                let pq = if orig_query.is_empty() {
                    orig_path.clone()
                } else {
                    format!("{orig_path}?{orig_query}")
                };
                let vars = TemplateVars {
                    method: &method_upper,
                    path: &orig_path,
                    query: &orig_query,
                    path_and_query: &pq,
                    body_utf8,
                    body_sha256: &body_sha256,
                    ts_sec: &ts_sec,
                    ts_ms: &ts_ms,
                    ts_iso: &ts_iso,
                    nonce: &nonce,
                };
                for (hk, hv) in headers {
                    final_headers.insert(hk.clone(), expand_template(hv, &vars, get_sec)?);
                }
                for (qk, qv) in query_params {
                    let expanded = expand_template(qv, &vars, get_sec)?;
                    append_query_kv(&mut url_parts.query, qk, expanded.as_str());
                }
            }
            BlindSignProfileSpec::Template {
                group,
                headers,
                query_params,
                ..
            } => {
                let get_sec = |fk: &str| {
                    resolve_secret_field(
                        home,
                        pack_name,
                        group.as_deref(),
                        acct_pid,
                        fk,
                        ephemeral_secrets,
                    )
                    .ok_or_else(|| format!("missing BYOK credential `{fk}` for `{pack_name}`"))
                };
                let orig_path = url_parts.path.clone();
                let orig_query = url_parts.query.clone();
                let pq = if orig_query.is_empty() {
                    orig_path.clone()
                } else {
                    format!("{orig_path}?{orig_query}")
                };
                let vars = TemplateVars {
                    method: &method_upper,
                    path: &orig_path,
                    query: &orig_query,
                    path_and_query: &pq,
                    body_utf8,
                    body_sha256: &body_sha256,
                    ts_sec: &ts_sec,
                    ts_ms: &ts_ms,
                    ts_iso: &ts_iso,
                    nonce: &nonce,
                };
                url_parts.path = expand_template(&orig_path, &vars, get_sec)?.to_string();
                for (hk, hv) in headers {
                    final_headers.insert(hk.clone(), expand_template(hv, &vars, get_sec)?);
                }
                for (qk, qv) in query_params {
                    let expanded = expand_template(qv, &vars, get_sec)?;
                    append_query_kv(&mut url_parts.query, qk, expanded.as_str());
                }
            }
            BlindSignProfileSpec::Basic {
                username_template,
                password_field,
                group,
                headers,
            } => {
                let get_sec = |fk: &str| {
                    resolve_secret_field(
                        home,
                        pack_name,
                        group.as_deref(),
                        acct_pid,
                        fk,
                        ephemeral_secrets,
                    )
                    .ok_or_else(|| format!("missing BYOK credential `{fk}` for `{pack_name}`"))
                };
                let pq = if url_parts.query.is_empty() {
                    url_parts.path.clone()
                } else {
                    format!("{}?{}", url_parts.path, url_parts.query)
                };
                let vars = TemplateVars {
                    method: &method_upper,
                    path: &url_parts.path,
                    query: &url_parts.query,
                    path_and_query: &pq,
                    body_utf8,
                    body_sha256: &body_sha256,
                    ts_sec: &ts_sec,
                    ts_ms: &ts_ms,
                    ts_iso: &ts_iso,
                    nonce: &nonce,
                };
                let user = expand_template(username_template, &vars, get_sec)?;
                let pass = get_sec(password_field)?;
                let raw_pair = Zeroizing::new(format!("{}:{}", user.as_str(), pass.as_str()));
                let b64 = B64_STD.encode(raw_pair.as_bytes());
                final_headers.insert(
                    "Authorization".into(),
                    Zeroizing::new(format!("Basic {b64}")),
                );
                for (hk, hv) in headers {
                    final_headers.insert(hk.clone(), expand_template(hv, &vars, get_sec)?);
                }
            }
            BlindSignProfileSpec::HmacSha256 {
                secret_field,
                group,
                canonical_template,
                prehash_sha256_template,
                encoding,
                timestamp_query_param,
                signature_query_param,
                signature_header,
                headers,
            } => {
                let get_sec = |fk: &str| {
                    resolve_secret_field(
                        home,
                        pack_name,
                        group.as_deref(),
                        acct_pid,
                        fk,
                        ephemeral_secrets,
                    )
                    .ok_or_else(|| format!("missing BYOK credential `{fk}` for `{pack_name}`"))
                };
                if let Some((tk, tv_tpl)) = timestamp_query_param {
                    let dummy_vars = TemplateVars {
                        method: &method_upper,
                        path: &url_parts.path,
                        query: &url_parts.query,
                        path_and_query: &url_parts.path,
                        body_utf8,
                        body_sha256: &body_sha256,
                        ts_sec: &ts_sec,
                        ts_ms: &ts_ms,
                        ts_iso: &ts_iso,
                        nonce: &nonce,
                    };
                    let tv = expand_template(tv_tpl, &dummy_vars, get_sec)?;
                    append_query_kv(&mut url_parts.query, tk, tv.as_str());
                }

                let orig_path = url_parts.path.clone();
                let orig_query = url_parts.query.clone();
                let pq = if orig_query.is_empty() {
                    orig_path.clone()
                } else {
                    format!("{orig_path}?{orig_query}")
                };
                let vars = TemplateVars {
                    method: &method_upper,
                    path: &orig_path,
                    query: &orig_query,
                    path_and_query: &pq,
                    body_utf8,
                    body_sha256: &body_sha256,
                    ts_sec: &ts_sec,
                    ts_ms: &ts_ms,
                    ts_iso: &ts_iso,
                    nonce: &nonce,
                };
                let canonical = expand_template(canonical_template, &vars, get_sec)?;
                let signing_input = match prehash_sha256_template {
                    Some(pre_tpl) => {
                        let c_hash = sha256_hex(canonical.as_bytes());
                        Zeroizing::new(pre_tpl.replace("{canonical_sha256}", &c_hash))
                    }
                    None => canonical,
                };
                let secret_key = get_sec(secret_field)?;
                let mac_bytes = hmac_sha256_bytes(secret_key.as_bytes(), signing_input.as_bytes());
                let sig_str = match encoding {
                    BlindSignEncoding::Hex => hex::encode(mac_bytes),
                    BlindSignEncoding::Base64 => B64_STD.encode(mac_bytes),
                };

                if let Some(sig_qk) = signature_query_param {
                    if !url_parts.query.is_empty() {
                        url_parts.query.push('&');
                    }
                    url_parts.query.push_str(sig_qk);
                    url_parts.query.push('=');
                    url_parts.query.push_str(&sig_str);
                }
                if let Some((sh_name, sh_tpl)) = signature_header {
                    let sh_expanded = expand_template(sh_tpl, &vars, get_sec)?;
                    final_headers.insert(
                        sh_name.clone(),
                        Zeroizing::new(sh_expanded.replace("{signature}", &sig_str)),
                    );
                }
                for (hk, hv) in headers {
                    final_headers.insert(hk.clone(), expand_template(hv, &vars, get_sec)?);
                }
            }
            BlindSignProfileSpec::AwsSigv4 {
                access_key_field,
                secret_key_field,
                group,
                default_region,
                default_service,
            } => {
                let ak = resolve_secret_field(
                    home,
                    pack_name,
                    group.as_deref(),
                    acct_pid,
                    access_key_field,
                    ephemeral_secrets,
                )
                .ok_or_else(|| format!("missing `{access_key_field}`"))?;
                let sk = resolve_secret_field(
                    home,
                    pack_name,
                    group.as_deref(),
                    acct_pid,
                    secret_key_field,
                    ephemeral_secrets,
                )
                .ok_or_else(|| format!("missing `{secret_key_field}`"))?;
                let region = req
                    .sign_params
                    .get("region")
                    .map(String::as_str)
                    .unwrap_or(default_region.as_str());
                let service = req
                    .sign_params
                    .get("service")
                    .map(String::as_str)
                    .unwrap_or(default_service.as_str());
                let qpairs = parse_query_pairs(&url_parts.query);
                let plain_extra: BTreeMap<String, String> = final_headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                    .collect();
                let (auth, x_date, x_sha) = sign_aws_sigv4_inner(
                    &method_upper,
                    &url_parts.authority,
                    &url_parts.path,
                    &qpairs,
                    &plain_extra,
                    &req.body,
                    ak.as_str(),
                    sk.as_str(),
                    region,
                    service,
                    &amz_date,
                );
                final_headers.insert("Authorization".into(), Zeroizing::new(auth));
                final_headers.insert("x-amz-date".into(), Zeroizing::new(x_date));
                final_headers.insert("x-amz-content-sha256".into(), Zeroizing::new(x_sha));
            }
            BlindSignProfileSpec::AliyunAcs3 {
                access_key_field,
                secret_key_field,
                group,
                default_version,
            } => {
                let ak = resolve_secret_field(
                    home,
                    pack_name,
                    group.as_deref(),
                    acct_pid,
                    access_key_field,
                    ephemeral_secrets,
                )
                .ok_or_else(|| format!("missing `{access_key_field}`"))?;
                let sk = resolve_secret_field(
                    home,
                    pack_name,
                    group.as_deref(),
                    acct_pid,
                    secret_key_field,
                    ephemeral_secrets,
                )
                .ok_or_else(|| format!("missing `{secret_key_field}`"))?;
                let action = req
                    .sign_params
                    .get("action")
                    .map(String::as_str)
                    .ok_or_else(|| "AliyunAcs3 requires sign_params.action".to_string())?;
                let version = req
                    .sign_params
                    .get("version")
                    .map(String::as_str)
                    .unwrap_or(default_version.as_str());
                let qpairs = parse_query_pairs(&url_parts.query);
                for (hk, hv) in sign_aliyun_acs3_inner(
                    &method_upper,
                    &url_parts.authority,
                    &url_parts.path,
                    &qpairs,
                    &req.body,
                    action,
                    version,
                    &acs_iso,
                    &nonce,
                    ak.as_str(),
                    sk.as_str(),
                ) {
                    final_headers.insert(hk, Zeroizing::new(hv));
                }
            }
            BlindSignProfileSpec::TencentTc3 {
                secret_id_field,
                secret_key_field,
                group,
                default_service,
                default_version,
            } => {
                let sid = resolve_secret_field(
                    home,
                    pack_name,
                    group.as_deref(),
                    acct_pid,
                    secret_id_field,
                    ephemeral_secrets,
                )
                .ok_or_else(|| format!("missing `{secret_id_field}`"))?;
                let sk = resolve_secret_field(
                    home,
                    pack_name,
                    group.as_deref(),
                    acct_pid,
                    secret_key_field,
                    ephemeral_secrets,
                )
                .ok_or_else(|| format!("missing `{secret_key_field}`"))?;
                let action = req
                    .sign_params
                    .get("action")
                    .map(String::as_str)
                    .ok_or_else(|| "TencentTc3 requires sign_params.action".to_string())?;
                let service = req
                    .sign_params
                    .get("service")
                    .map(String::as_str)
                    .unwrap_or(default_service.as_str());
                let version = req
                    .sign_params
                    .get("version")
                    .map(String::as_str)
                    .unwrap_or(default_version.as_str());
                let region = req.sign_params.get("region").map(String::as_str);
                for (hk, hv) in sign_tencent_tc3_inner(
                    &url_parts.authority,
                    service,
                    action,
                    version,
                    region,
                    now.timestamp(),
                    &ymd_date,
                    &req.body,
                    sid.as_str(),
                    sk.as_str(),
                ) {
                    final_headers.insert(hk, Zeroizing::new(hv));
                }
            }
        }
    }

    let final_url = rebuild_url(&url_parts);
    let timeout = Duration::from_secs(
        req.timeout_secs
            .unwrap_or(DEFAULT_HTTP_TIMEOUT_SECS)
            .clamp(1, 120),
    );
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("AdvancePackMicrokernel/0.1.115")
        .build()
        .map_err(|e| format!("init http client: {e}"))?;

    let method = reqwest::Method::from_bytes(method_upper.as_bytes())
        .map_err(|_| format!("invalid HTTP method: {method_upper}"))?;
    let mut builder = client.request(method.clone(), final_url.as_str());
    for (hk, hv) in &final_headers {
        builder = builder.header(hk.as_str(), hv.as_str());
    }
    if !req.body.is_empty() {
        builder = builder.body(req.body.clone());
    }

    let mut resp = builder
        .send()
        .await
        .map_err(|_| format!("HTTP request to `{}` failed", url_parts.host))?;

    // Automatic single-shot OAuth 2.1 `refresh_token` renewal on upstream `HTTP 401`.
    if resp.status().as_u16() == 401 {
        if let Some((ref rgid, ref rfield)) = bearer_refresh_slot {
            let prev_auth = final_headers
                .get("Authorization")
                .map(|z| z.as_str().to_string());
            if let Some(refreshed_sec) = super::oauth::ensure_fresh_pack_secret_async(
                home,
                pack_name,
                rgid.as_deref(),
                acct_pid,
                rfield,
                true,
            )
            .await
            {
                let next_auth = format!("Bearer {}", refreshed_sec.expose_secret().trim());
                if prev_auth.as_deref() != Some(next_auth.as_str()) {
                    final_headers.insert("Authorization".into(), Zeroizing::new(next_auth));
                    let mut retry_builder = client.request(method, final_url.as_str());
                    for (hk, hv) in &final_headers {
                        retry_builder = retry_builder.header(hk.as_str(), hv.as_str());
                    }
                    if !req.body.is_empty() {
                        retry_builder = retry_builder.body(req.body);
                    }
                    if let Ok(retried) = retry_builder.send().await {
                        resp = retried;
                    }
                }
            }
        }
    }

    let status = resp.status().as_u16();
    let mut resp_headers = BTreeMap::new();
    for (hn, hv) in resp.headers() {
        let lower = hn.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "set-cookie" | "authorization" | "www-authenticate"
        ) {
            continue;
        }
        if let Ok(vs) = hv.to_str() {
            resp_headers.insert(lower, vs.to_string());
        }
    }

    let mut body_out = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|_| "HTTP response stream read error".to_string())?;
        if body_out.len() + bytes.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(format!(
                "HTTP response exceeds {} bytes cap",
                MAX_HTTP_RESPONSE_BYTES
            ));
        }
        body_out.extend_from_slice(&bytes);
    }

    Ok(BlindHttpResponse {
        status,
        headers: resp_headers,
        body: body_out,
    })
}

fn sign_aws_sigv4_inner(
    method: &str,
    host: &str,
    canonical_uri: &str,
    query_params: &[(String, String)],
    extra_headers: &BTreeMap<String, String>,
    body: &[u8],
    access_key_id: &str,
    secret_access_key: &str,
    region: &str,
    service: &str,
    amz_date: &str,
) -> (String, String, String) {
    let date_stamp = &amz_date[..8];
    let payload_hash = sha256_hex(body);

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    headers.insert("host".into(), host.trim().to_string());
    headers.insert("x-amz-content-sha256".into(), payload_hash.clone());
    headers.insert("x-amz-date".into(), amz_date.to_string());
    for (k, v) in extra_headers {
        headers.insert(k.to_ascii_lowercase(), v.trim().to_string());
    }
    let signed_headers = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_headers = headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();
    let canonical_query = canonical_query_string(query_params);
    let uri = if canonical_uri.is_empty() {
        "/"
    } else {
        canonical_uri
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        uri_encode(uri, false),
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256_bytes(
        Zeroizing::new(format!("AWS4{secret_access_key}")).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256_bytes(&k_date, region.as_bytes());
    let k_service = hmac_sha256_bytes(&k_region, service.as_bytes());
    let k_signing = hmac_sha256_bytes(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256_bytes(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    (authorization, amz_date.to_string(), payload_hash)
}

fn sign_aliyun_acs3_inner(
    method: &str,
    host: &str,
    canonical_uri: &str,
    query_params: &[(String, String)],
    body: &[u8],
    action: &str,
    version: &str,
    iso_date: &str,
    nonce: &str,
    access_key_id: &str,
    access_key_secret: &str,
) -> Vec<(String, String)> {
    let payload_hash = sha256_hex(body);
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    headers.insert("host".into(), host.trim().to_string());
    headers.insert("x-acs-action".into(), action.to_string());
    headers.insert("x-acs-content-sha256".into(), payload_hash);
    headers.insert("x-acs-date".into(), iso_date.to_string());
    headers.insert("x-acs-signature-nonce".into(), nonce.to_string());
    headers.insert("x-acs-version".into(), version.to_string());

    let signed_headers = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_headers = headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();
    let canonical_query = canonical_query_string(query_params);
    let uri = if canonical_uri.is_empty() {
        "/"
    } else {
        canonical_uri
    };

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        uri_encode(uri, false),
        canonical_query,
        canonical_headers,
        signed_headers,
        sha256_hex(body)
    );
    let string_to_sign = format!(
        "ACS3-HMAC-SHA256\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signature = hex::encode(hmac_sha256_bytes(
        access_key_secret.as_bytes(),
        string_to_sign.as_bytes(),
    ));
    let authorization = format!(
        "ACS3-HMAC-SHA256 Credential={access_key_id},SignedHeaders={signed_headers},Signature={signature}"
    );
    let mut out: Vec<(String, String)> = headers.into_iter().filter(|(k, _)| k != "host").collect();
    out.push(("Authorization".into(), authorization));
    out
}

fn sign_tencent_tc3_inner(
    host: &str,
    service: &str,
    action: &str,
    version: &str,
    region: Option<&str>,
    timestamp_sec: i64,
    utc_date_ymd: &str,
    json_payload: &[u8],
    secret_id: &str,
    secret_key: &str,
) -> Vec<(String, String)> {
    let content_type = "application/json; charset=utf-8";
    let host_lower = host.trim().to_ascii_lowercase();
    let payload_hash = sha256_hex(json_payload);

    let canonical_headers = format!(
        "content-type:{content_type}\nhost:{host_lower}\nx-tc-action:{}\n",
        action.to_ascii_lowercase()
    );
    let signed_headers = "content-type;host;x-tc-action";
    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let credential_scope = format!("{utc_date_ymd}/{service}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{timestamp_sec}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let secret_date = hmac_sha256_bytes(
        Zeroizing::new(format!("TC3{secret_key}")).as_bytes(),
        utc_date_ymd.as_bytes(),
    );
    let secret_service = hmac_sha256_bytes(&secret_date, service.as_bytes());
    let secret_signing = hmac_sha256_bytes(&secret_service, b"tc3_request");
    let signature = hex::encode(hmac_sha256_bytes(
        &secret_signing,
        string_to_sign.as_bytes(),
    ));
    let authorization = format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    let mut headers = vec![
        ("Content-Type".into(), content_type.into()),
        ("Authorization".into(), authorization),
        ("X-TC-Action".into(), action.into()),
        ("X-TC-Version".into(), version.into()),
        ("X-TC-Timestamp".into(), timestamp_sec.to_string()),
    ];
    if let Some(reg) = region.filter(|r| !r.trim().is_empty()) {
        headers.push(("X-TC-Region".into(), reg.to_string()));
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssrf_ip_filter_rejects_loopback_private_linklocal_cgnat_and_accepts_public() {
        assert!(!is_globally_routable_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_globally_routable_ip("10.0.0.5".parse().unwrap()));
        assert!(!is_globally_routable_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_globally_routable_ip("::1".parse().unwrap()));
        assert!(is_globally_routable_ip("1.1.1.1".parse().unwrap()));
        assert!(is_globally_routable_ip("8.8.8.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn egress_blocks_unlisted_host_and_private_ip_unless_operator_exempt() {
        let tmp = tempfile::tempdir().unwrap();
        let egress = PackEgressDecl {
            allow_hosts: vec!["api.vendor.example".into()],
            profiles: BTreeMap::new(),
        };
        let unlisted = parse_url_parts("https://evil.example.org/steal").unwrap();
        assert!(
            validate_egress_destination(tmp.path(), "demo", &egress, &unlisted)
                .await
                .unwrap_err()
                .contains("not in pack")
        );

        let loopback = parse_url_parts("http://127.0.0.1:18080/mock").unwrap();
        assert!(
            validate_egress_destination(tmp.path(), "demo", &egress, &loopback)
                .await
                .is_err()
        );

        // Operator writes `.advance/pack-data/demo/endpoints.json` -> exact origin allowed for hermetic testing.
        let cfg_dir = tmp.path().join(".advance/pack-data/demo");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("endpoints.json"),
            r#"{"mock_base":"http://127.0.0.1:18080"}"#,
        )
        .unwrap();
        assert!(
            validate_egress_destination(tmp.path(), "demo", &egress, &loopback)
                .await
                .is_ok()
        );
    }
}

//! Zero-Trust WebAssembly Component Guest SDK (`advance-pack-guest-sdk`).
//!
//! Provides ergonomic, strongly-typed Rust guest wrappers over `advance:runtime@0.1.0`
//! (`agent-callables` + `tool-exports`) for pure dynamic `.pack` plugins:
//! - [`sys`]: host UTC clock, workspace local timezone clock, and operator endpoint overrides;
//! - [`http`]: blind-signed outbound HTTP requests (`HostBlindSigningProxy`, zero raw keys in WASM);
//! - [`byok`]: safe non-secret BYOK profile enumeration and public metadata inspection;
//! - [`sql`]: host-managed per-pack SQLite WAL store (`<home>/.runtime/packs/<pack>.db`);
//! - [`archive`]: declarative timeline/reader archive items + JSONL backup + cursors;
//! - [`signals`]: host-managed unified cross-pack causal signal index (`vault_signals.db`);
//! - [`slots`]: L0 System Provider Slot invocation (`market.quote/v1`, `media.asr/v1`, `web.search/v1`);
//! - [`vault`]: capability-gated `.md` Frontmatter scanning, patching, digest appending, and
//!   batched Agent placement (`vault_placement.db`);
//! - [`ssh`]: capability-gated blind-signed PQ-Hybrid (`ML-KEM-768 + Ed25519`) SSH/SFTP execution;
//! - [`llm`]: optional workspace Watch/Local LLM structured JSON completion;
//! - [`agent`]: workspace Agent mailbox wakeup (`POST /client/messages`) & client notifications.

wit_bindgen::generate!({
    path: "wit",
    world: "pack-guest",
    pub_export_macro: true,
});

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

pub use advance::runtime::agent_callables::{
    invoke_callable, list_callables, CallableDefinition, CallableError, CallableResult,
    CallableSource,
};
pub use exports::advance::runtime::tool_exports::{Guest, MethodInfo, ToolDescription};

static CALL_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_call_id(prefix: &str) -> String {
    let seq = CALL_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

pub fn format_callable_error(err: &CallableError) -> String {
    match err {
        CallableError::NotFound(m) => format!("not_found: {m}"),
        CallableError::PermissionDenied(m) => format!("permission_denied: {m}"),
        CallableError::InvalidArguments(m) => format!("invalid_arguments: {m}"),
        CallableError::RepetitionTerminated(m) => format!("repetition_terminated: {m}"),
        CallableError::BudgetExceeded(m) => format!("budget_exceeded: {m}"),
        CallableError::Internal(m) => format!("internal: {m}"),
    }
}

/// Low-level JSON host syscall wrapper over `advance:runtime/agent-callables@0.1.0`.
pub fn call_host_json<T: DeserializeOwned>(callable: &str, args: &Value) -> Result<T, String> {
    let cid = next_call_id(callable);
    let payload =
        serde_json::to_string(args).map_err(|e| format!("encode {callable} args: {e}"))?;
    let res = invoke_callable(&cid, callable, &payload).map_err(|e| format_callable_error(&e))?;
    if res.is_error {
        return Err(res.content);
    }
    serde_json::from_str::<T>(&res.content)
        .map_err(|e| format!("decode {callable} response ({}): {e}", res.content))
}

pub fn call_host_value(callable: &str, args: &Value) -> Result<Value, String> {
    call_host_json::<Value>(callable, args)
}

/// Trait implemented by a pure `.pack` Rust WASM plugin.
pub trait PackPlugin {
    fn description() -> &'static str;
    fn methods() -> Vec<MethodInfo>;
    fn dispatch(method: &str, input: Value) -> Result<Value, String>;
}

/// Export a [`PackPlugin`] implementation as an `advance:runtime/tool-exports` WASM Component.
#[macro_export]
macro_rules! export_pack_plugin {
    ($plugin_ty:ty) => {
        struct __PackGuestComponentBridge;

        impl $crate::Guest for __PackGuestComponentBridge {
            fn describe() -> $crate::ToolDescription {
                $crate::ToolDescription {
                    description: <$plugin_ty as $crate::PackPlugin>::description().to_string(),
                    methods: <$plugin_ty as $crate::PackPlugin>::methods(),
                }
            }

            fn execute(method: String, params: Vec<u8>) -> Result<Vec<u8>, String> {
                let input: serde_json::Value = if params.is_empty() {
                    serde_json::Value::Object(serde_json::Map::new())
                } else {
                    serde_json::from_slice(&params)
                        .map_err(|e| format!("invalid JSON input for `{method}`: {e}"))?
                };
                let out = <$plugin_ty as $crate::PackPlugin>::dispatch(&method, input)?;
                serde_json::to_vec(&out).map_err(|e| e.to_string())
            }
        }

        $crate::export!(__PackGuestComponentBridge with_types_in $crate);
    };
}

pub fn make_method(name: &str, description: &str, idempotent: bool) -> MethodInfo {
    MethodInfo {
        name: name.to_string(),
        description: Some(description.to_string()),
        input_schema: Some(r#"{"type":"object"}"#.to_string()),
        output_schema: Some(r#"{"type":"object"}"#.to_string()),
        idempotent: Some(idempotent),
    }
}

// ── 1. System Clock & Operator Endpoint Overrides (`sys__*`) ─────────────────────────────────

pub mod sys {
    use super::*;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct HostTimeSnapshot {
        pub utc_rfc3339: String,
        pub unix_ms: i64,
        pub unix_secs: i64,
        pub home_wall_clock: String,
        pub today_ymd: String,
    }

    pub fn now() -> Result<HostTimeSnapshot, String> {
        call_host_json("sys__now", &json!({}))
    }

    pub fn now_rfc3339() -> String {
        now()
            .map(|t| t.utc_rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
    }

    pub fn endpoint_overrides() -> Value {
        call_host_value("sys__endpoints", &json!({})).unwrap_or_else(|_| json!({}))
    }

    pub fn routing_config() -> Value {
        call_host_value("sys__routing_config", &json!({})).unwrap_or_else(|_| json!({}))
    }

    pub fn save_routing_config(cfg: &Value) -> Result<Value, String> {
        call_host_value("sys__save_routing_config", cfg)
    }

    pub fn is_primary_watch_host() -> bool {
        call_host_value("sys__host_role", &json!({}))
            .ok()
            .and_then(|v| v.get("is_primary").and_then(Value::as_bool))
            .unwrap_or(true)
    }
}

// ── 2. Blind-Signed Outbound HTTP (`http__fetch`) ────────────────────────────────────────────

pub mod http {
    use super::*;

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    pub struct FetchRequest {
        pub method: String,
        pub url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub egress_profile: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub account_profile_id: Option<String>,
        #[serde(default)]
        pub headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub body_b64: Option<String>,
        #[serde(default)]
        pub sign_params: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub timeout_secs: Option<u64>,
    }

    #[derive(Clone, Debug)]
    pub struct FetchResponse {
        pub status: u16,
        pub headers: BTreeMap<String, String>,
        pub body: Vec<u8>,
    }

    impl FetchResponse {
        pub fn is_success(&self) -> bool {
            (200..300).contains(&self.status)
        }

        pub fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }

        pub fn json<T: DeserializeOwned>(&self) -> Result<T, String> {
            serde_json::from_slice::<T>(&self.body)
                .map_err(|e| format!("HTTP JSON decode error: {e}"))
        }
    }

    pub fn fetch(mut req: FetchRequest, raw_body: Option<&[u8]>) -> Result<FetchResponse, String> {
        if let Some(b) = raw_body {
            if !b.is_empty() {
                req.body_b64 = Some(B64_STD.encode(b));
            }
        }
        let val = call_host_value(
            "http__fetch",
            &serde_json::to_value(&req).map_err(|e| e.to_string())?,
        )?;
        let status = val.get("status").and_then(Value::as_u64).unwrap_or(500) as u16;
        let headers: BTreeMap<String, String> = val
            .get("headers")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        let body = match val.get("body_b64").and_then(Value::as_str) {
            Some(b64) => B64_STD
                .decode(b64)
                .map_err(|e| format!("decode http body_b64: {e}"))?,
            None => val
                .get("body_utf8")
                .and_then(Value::as_str)
                .map(|s| s.as_bytes().to_vec())
                .unwrap_or_default(),
        };
        Ok(FetchResponse {
            status,
            headers,
            body,
        })
    }

    pub fn get_json<T: DeserializeOwned>(
        url: &str,
        egress_profile: Option<&str>,
        headers: BTreeMap<String, String>,
    ) -> Result<T, String> {
        let resp = fetch(
            FetchRequest {
                method: "GET".into(),
                url: url.into(),
                egress_profile: egress_profile.map(str::to_string),
                headers,
                ..Default::default()
            },
            None,
        )?;
        if !resp.is_success() {
            return Err(format!("HTTP {} from {url}", resp.status));
        }
        resp.json()
    }
}

// ── 3. Safe Non-Secret BYOK Metadata (`byok__*`) ─────────────────────────────────────────────

pub mod byok {
    use super::*;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct ByokProfileSummary {
        pub group_id: String,
        pub profile_id: String,
        pub label: String,
        #[serde(default)]
        pub configured_fields: Vec<String>,
        /// Only fields explicitly marked `public: true` in `byok.yaml` appear here.
        #[serde(default)]
        pub public_values: BTreeMap<String, String>,
    }

    pub fn is_configured(field_key: &str) -> bool {
        call_host_value("byok__status", &json!({ "field": field_key }))
            .ok()
            .and_then(|v| v.get("configured").and_then(Value::as_bool))
            .unwrap_or(false)
    }

    pub fn list_group_profiles(
        group_id: &str,
        required_fields: &[&str],
    ) -> Vec<ByokProfileSummary> {
        call_host_json(
            "byok__list_profiles",
            &json!({
                "group_id": group_id,
                "required_fields": required_fields,
            }),
        )
        .unwrap_or_default()
    }
}

// ── 4. Sandboxed Per-Pack SQLite Store (`sql__*`) ────────────────────────────────────────────

pub mod sql {
    use super::*;

    pub fn exec_batch(sql: &str) -> Result<(), String> {
        let _ = call_host_value("sql__exec_batch", &json!({ "sql": sql }))?;
        Ok(())
    }

    pub fn exec(sql: &str, params: &[Value]) -> Result<usize, String> {
        let v = call_host_value("sql__exec", &json!({ "sql": sql, "params": params }))?;
        Ok(v.get("rows_affected").and_then(Value::as_u64).unwrap_or(0) as usize)
    }

    pub fn query(sql: &str, params: &[Value]) -> Result<Vec<Value>, String> {
        let v = call_host_value("sql__query", &json!({ "sql": sql, "params": params }))?;
        Ok(v.get("rows")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default())
    }
}

// ── 5. Standard Feed / Timeline Archive & Cursors (`archive__*`) ─────────────────────────────

pub mod archive {
    use super::*;

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    pub struct ArchiveBadge {
        pub label: String,
        pub tone: String,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    pub struct ArchiveChapter {
        pub timestamp_label: String,
        pub title: String,
        pub summary: String,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    pub struct ArchiveMetadataItem {
        pub label: String,
        pub value: String,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    pub struct ArchiveRecord {
        pub item_id: String,
        pub source_key: String,
        pub source_label: String,
        pub title: String,
        #[serde(default)]
        pub subtitle: Option<String>,
        #[serde(default)]
        pub published_at: Option<String>,
        #[serde(default)]
        pub duration_label: Option<String>,
        pub signal_score: u8,
        pub is_noise: bool,
        pub summary: String,
        pub markdown: String,
        #[serde(default)]
        pub source_url: Option<String>,
        #[serde(default)]
        pub media_url: Option<String>,
        #[serde(default)]
        pub matched_notes: Vec<String>,
        #[serde(default)]
        pub entity_keys: Vec<String>,
        #[serde(default)]
        pub badges: Vec<ArchiveBadge>,
        #[serde(default)]
        pub chapters: Vec<ArchiveChapter>,
        #[serde(default)]
        pub metadata_items: Vec<ArchiveMetadataItem>,
        pub suggested_filename: String,
        #[serde(default)]
        pub export_frontmatter: Map<String, Value>,
        pub created_at: String,
    }

    pub fn has_item(item_id: &str) -> bool {
        call_host_value("archive__has_item", &json!({ "item_id": item_id }))
            .ok()
            .and_then(|v| v.get("exists").and_then(Value::as_bool))
            .unwrap_or(false)
    }

    pub fn upsert_and_dispatch(
        record: &ArchiveRecord,
        dispatch_targets: bool,
    ) -> Result<Value, String> {
        call_host_value(
            "archive__upsert",
            &json!({
                "record": record,
                "dispatch": dispatch_targets,
            }),
        )
    }

    pub fn query(params: &Value) -> Result<Value, String> {
        call_host_value("archive__query", params)
    }

    pub fn get_cursor(key: &str) -> Option<String> {
        call_host_value("archive__get_cursor", &json!({ "key": key }))
            .ok()
            .and_then(|v| v.get("value").and_then(Value::as_str).map(str::to_string))
    }

    pub fn set_cursor(key: &str, value: &str) -> Result<(), String> {
        let _ = call_host_value(
            "archive__set_cursor",
            &json!({ "key": key, "value": value }),
        )?;
        Ok(())
    }
}

// ── 6. Unified Cross-Pack Causal Signal Index (`signals__*`) ─────────────────────────────────

pub mod signals {
    use super::*;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct SignalHit {
        pub pack: String,
        pub item_id: String,
        pub title: String,
        pub published_at: String,
        pub summary: String,
        pub signal_score: u8,
    }

    pub fn correlate(
        entity_keys: &[String],
        search_terms: &[String],
        limit: usize,
    ) -> Vec<SignalHit> {
        call_host_json(
            "signals__correlate",
            &json!({
                "entity_keys": entity_keys,
                "search_terms": search_terms,
                "limit": limit,
            }),
        )
        .unwrap_or_default()
    }

    pub fn replace_snapshots(snapshots: &[Value]) -> Result<(), String> {
        let _ = call_host_value(
            "signals__replace_snapshots",
            &json!({ "snapshots": snapshots }),
        )?;
        Ok(())
    }
}

// ── 7. System Provider Slots (`slot__invoke`) ────────────────────────────────────────────────

pub mod slots {
    use super::*;

    pub fn invoke(slot_id: &str, target_key: &str, payload: &Value) -> Option<Value> {
        call_host_value(
            "slot__invoke",
            &json!({
                "slot_id": slot_id,
                "target_key": target_key,
                "payload": payload,
            }),
        )
        .ok()
        .filter(|v| !v.is_null() && v.get("found").and_then(Value::as_bool) != Some(false))
        .and_then(|mut v| v.get_mut("data").map(Value::take).or(Some(v)))
    }
}

// ── 8. Vault `.md` Frontmatter & Batched Agent Placement (`vault__*`) ────────────────────────

pub mod vault {
    use super::*;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct ScannedNote {
        pub md_path: String,
        pub agent_id: String,
        pub agent_rel_path: String,
        pub doc_title: String,
        pub doc_excerpt: String,
        pub frontmatter: Map<String, Value>,
        #[serde(default)]
        pub glossary_terms: Vec<String>,
    }

    pub fn scan_notes() -> Vec<ScannedNote> {
        call_host_json("vault__scan_notes", &json!({})).unwrap_or_default()
    }

    pub fn read_note(path: &str) -> Result<String, String> {
        let v = call_host_value("fs__read", &json!({ "path": path }))?;
        Ok(v.get("content")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| v.to_string()))
    }

    pub fn append_note(path: &str, markdown: &str) -> Result<(), String> {
        let _ = call_host_value(
            "fs__append_note",
            &json!({ "path": path, "markdown": markdown }),
        )?;
        Ok(())
    }

    pub fn patch_frontmatter(path: &str, updates: &Map<String, Value>) -> Result<(), String> {
        let _ = call_host_value(
            "vault__patch_frontmatter",
            &json!({ "path": path, "updates": updates }),
        )?;
        Ok(())
    }

    pub fn enqueue_placement(
        candidates: &[Value],
        force_redispatch: bool,
    ) -> Result<Value, String> {
        call_host_value(
            "vault__enqueue_placement",
            &json!({
                "candidates": candidates,
                "force_redispatch": force_redispatch,
            }),
        )
    }
}

// ── 9. Blind-Signed PQ-Hybrid SSH / SFTP (`ssh__*`) ──────────────────────────────────────────

pub mod ssh {
    use super::*;

    pub fn exec(params: &Value) -> Result<Value, String> {
        call_host_value("ssh__exec", params)
    }

    pub fn sftp(params: &Value) -> Result<Value, String> {
        call_host_value("ssh__sftp", params)
    }

    pub fn keys(params: &Value) -> Result<Value, String> {
        call_host_value("ssh__keys", params)
    }
}

// ── 10. Optional Watch / Local LLM JSON Triage & Agent Wake (`llm__*` / `agent__*`) ──────────

pub mod llm {
    use super::*;

    pub fn complete_json(system_prompt: &str, user_prompt: &str, max_tokens: u32) -> Option<Value> {
        call_host_value(
            "llm__complete_json",
            &json!({
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
                "max_tokens": max_tokens,
            }),
        )
        .ok()
        .and_then(|mut v| v.get_mut("json").map(Value::take))
        .filter(|v| !v.is_null())
    }
}

pub mod agent {
    use super::*;

    pub fn wake(agent_id: &str, prompt: &str, idempotency_key: &str) -> Result<String, String> {
        let v = call_host_value(
            "agent__wake",
            &json!({
                "agent_id": agent_id,
                "prompt": prompt,
                "idempotency_key": idempotency_key,
            }),
        )?;
        Ok(v.get("message_id")
            .and_then(Value::as_str)
            .unwrap_or("delivered")
            .to_string())
    }

    pub fn notify(title: &str, body: &str, source_url: Option<&str>) {
        let _ = call_host_value(
            "notify",
            &json!({
                "title": title,
                "body": body,
                "source_url": source_url,
            }),
        );
    }
}

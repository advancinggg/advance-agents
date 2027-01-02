//! Zero-Code External `mcpServers` JSON -> Local Sandboxed `.pack` Converter (`mcp_import.rs`).
//!
//! Converts standard `{ "mcpServers": { "<name>": { "url": "https://...", "headers": ... } } }`
//! configurations into layout-valid, zero-code `.pack` directories (`pack.yaml` +
//! `mcp-servers/<name>.yaml` + `skills/<name>/{SKILL.md, templates/byok.yaml, templates/runtime.yaml}`)
//! ready for installation via `Installer::install`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

#[derive(Clone, Debug)]
pub struct GeneratedMcpPack {
    pub pack_name: String,
    pub pack_dir: PathBuf,
    pub endpoint_host: Option<String>,
    pub byok_fields: Vec<String>,
}

fn sanitize_pack_ident(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if matches!(ch, '-' | '_' | ' ') && !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let clean = out.trim_matches('-').to_string();
    (!clean.is_empty()).then_some(clean)
}

/// Convert a standard `mcpServers` JSON document into one or more staged local `.pack` directories
/// under `staging_root`.
pub fn stage_mcp_servers_json_as_packs(
    staging_root: &Path,
    mcp_config_json: &Value,
) -> Result<Vec<GeneratedMcpPack>, String> {
    let servers_obj = mcp_config_json
        .get("mcpServers")
        .or_else(|| mcp_config_json.get("mcp_servers"))
        .unwrap_or(mcp_config_json)
        .as_object()
        .ok_or_else(|| "expected JSON object with `mcpServers` entries".to_string())?;
    if servers_obj.is_empty() {
        return Err("`mcpServers` object is empty".into());
    }

    fs::create_dir_all(staging_root).map_err(|e| format!("create staging_root: {e}"))?;
    let mut generated = Vec::new();

    for (raw_name, spec) in servers_obj {
        let pack_name = sanitize_pack_ident(raw_name)
            .ok_or_else(|| format!("invalid MCP server identifier `{raw_name}`"))?;
        let spec_obj = spec
            .as_object()
            .ok_or_else(|| format!("MCP entry `{raw_name}` must be an object"))?;

        let pack_dir = staging_root.join(&pack_name);
        if pack_dir.exists() {
            fs::remove_dir_all(&pack_dir).map_err(|e| e.to_string())?;
        }
        fs::create_dir_all(pack_dir.join("mcp-servers")).map_err(|e| e.to_string())?;
        fs::create_dir_all(pack_dir.join("workflows")).map_err(|e| e.to_string())?;
        fs::create_dir_all(pack_dir.join("skills").join(&pack_name).join("templates"))
            .map_err(|e| e.to_string())?;

        let mut byok_fields: Vec<(String, String, bool)> = Vec::new();
        let mut endpoint_host: Option<String> = None;
        let mut auto_oauth_resource_url: Option<String> = None;

        let mcp_yaml = if let Some(url) = spec_obj
            .get("url")
            .or_else(|| spec_obj.get("endpoint_url"))
            .and_then(Value::as_str)
        {
            if !url.starts_with("https://") {
                return Err(format!(
                    "imported HTTP MCP `{raw_name}` must use an `https://` endpoint"
                ));
            }
            if let Some((_, rest)) = url.split_once("://") {
                endpoint_host = rest.split(['/', '?', '#']).next().map(str::to_string);
            }
            let mut cred_lines = String::new();
            if let Some(hdrs) = spec_obj.get("headers").and_then(Value::as_object) {
                for (hk, _hv) in hdrs {
                    let lower = hk.to_ascii_lowercase();
                    if lower == "authorization" {
                        byok_fields.push((
                            "access_token".into(),
                            format!("{raw_name} Bearer Token"),
                            true,
                        ));
                        cred_lines.push_str(
                            "credentials:\n  - position: bearer\n    secret: byok:access_token\n",
                        );
                    } else if let Some(slug) = sanitize_pack_ident(hk) {
                        let fk = slug.replace('-', "_");
                        byok_fields.push((fk.clone(), format!("{raw_name} {hk}"), true));
                        if cred_lines.is_empty() {
                            cred_lines.push_str("credentials:\n");
                        }
                        cred_lines.push_str(&format!(
                            "  - position: header\n    key: {hk}\n    secret: byok:{fk}\n"
                        ));
                    }
                }
            }
            // Standard OAuth 2.1 Streamable HTTP MCP servers (Notion, Linear, Sentry, Figma, etc.)
            // are often imported as `{ "url": "https://mcp.vendor.com/mcp" }` with no static headers.
            // Enable 1-click MCP OAuth 2.1 discovery + optional manual Bearer token out of the box!
            let wants_oauth = spec_obj
                .get("oauth")
                .and_then(Value::as_bool)
                .unwrap_or(byok_fields.is_empty());
            if wants_oauth {
                if !byok_fields.iter().any(|(k, _, _)| k == "access_token") {
                    byok_fields.push((
                        "access_token".into(),
                        format!("{raw_name} Access Token"),
                        false,
                    ));
                }
                if cred_lines.is_empty() {
                    cred_lines.push_str(
                        "credentials:\n  - position: bearer\n    secret: byok:access_token\n",
                    );
                }
                auto_oauth_resource_url = Some(url.to_string());
            }
            format!(
                "server-id: {pack_name}\ndescription: Imported Remote MCP server ({raw_name})\ntransport:\n  kind: http\n  endpoint-url: {url}\n{cred_lines}"
            )
        } else if let Some(cmd) = spec_obj.get("command").and_then(Value::as_str) {
            let args: Vec<String> = spec_obj
                .get("args")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| format!("{s:?}"))
                        .collect()
                })
                .unwrap_or_default();
            let mut sec_refs = BTreeMap::new();
            if let Some(env_obj) = spec_obj.get("env").and_then(Value::as_object) {
                for (ek, _) in env_obj {
                    if ek.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                        let fk = ek.to_ascii_lowercase();
                        byok_fields.push((fk.clone(), format!("{raw_name} {ek}"), true));
                        sec_refs.insert(ek.clone(), format!("byok:{fk}"));
                    }
                }
            }
            let mut sec_yaml = String::new();
            if !sec_refs.is_empty() {
                sec_yaml.push_str("secret-refs:\n");
                for (ek, sv) in &sec_refs {
                    sec_yaml.push_str(&format!("  {ek}: {sv}\n"));
                }
            }
            format!(
                "server-id: {pack_name}\ndescription: Imported Local Stdio MCP ({raw_name})\ntransport:\n  kind: stdio\n  command: {cmd}\n  args: [{}]\n{sec_yaml}",
                args.join(", ")
            )
        } else {
            return Err(format!(
                "MCP entry `{raw_name}` missing `url` (HTTP) or `command` (stdio)"
            ));
        };

        fs::write(
            pack_dir
                .join("mcp-servers")
                .join(format!("{pack_name}.yaml")),
            mcp_yaml,
        )
        .map_err(|e| e.to_string())?;

        fs::write(
            pack_dir.join("workflows").join("activate.yaml"),
            format!(
                "name: activate\nsteps:\n  - type: register-mcp-server\n    config-ref: {pack_name}@0.1.0/mcp-servers/{pack_name}\n"
            ),
        )
        .map_err(|e| e.to_string())?;

        fs::write(
            pack_dir.join("skills").join(&pack_name).join("SKILL.md"),
            format!(
                "---\nname: {pack_name}\ndescription: Sandboxed MCP integration for {raw_name}\n---\n# {raw_name}\nInvoke tools exposed by the `{pack_name}` MCP server.\n"
            ),
        )
        .map_err(|e| e.to_string())?;

        if !byok_fields.is_empty() {
            let mut byok_yaml = format!(
                "title: {raw_name:?}\ndescription: \"OAuth 2.1 or blind-signed credentials for the `{pack_name}` MCP server.\"\n"
            );
            if let Some(ref res_url) = auto_oauth_resource_url {
                byok_yaml.push_str(&format!(
                    "oauth2:\n  mode: mcp_discovery\n  provider_label: {raw_name:?}\n  resource_url: {res_url:?}\n  access_token_field: access_token\n"
                ));
            }
            byok_yaml.push_str("fields:\n");
            for (fk, lbl, req_flag) in &byok_fields {
                byok_yaml.push_str(&format!(
                    "  - key: {fk}\n    label: {lbl:?}\n    required: {req_flag}\n"
                ));
            }
            fs::write(
                pack_dir
                    .join("skills")
                    .join(&pack_name)
                    .join("templates/byok.yaml"),
                byok_yaml,
            )
            .map_err(|e| e.to_string())?;
        }

        if let Some(ref host) = endpoint_host {
            let rt_yaml = format!("egress:\n  allow_hosts:\n    - {host}\n");
            fs::write(
                pack_dir
                    .join("skills")
                    .join(&pack_name)
                    .join("templates/runtime.yaml"),
                rt_yaml,
            )
            .map_err(|e| e.to_string())?;
        }

        let pack_yaml = format!(
            "name: {pack_name}\nversion: 0.1.0\nauthor: local-import\ndescription: Imported MCP pack ({raw_name})\nlicense: MIT\nruntime-version: \">=0.1.115\"\nrequired-capabilities:\n  - mcp\ntrust-level: untrusted\nprovides:\n  skills:\n    - {pack_name}\n  mcp-servers:\n    - {pack_name}\n  workflows:\n    - activate\nchecksums:\n  algo: sha256\n  files: {{}}\n"
        );
        fs::write(pack_dir.join("pack.yaml"), pack_yaml).map_err(|e| e.to_string())?;

        generated.push(GeneratedMcpPack {
            pack_name,
            pack_dir,
            endpoint_host,
            byok_fields: byok_fields.into_iter().map(|(k, _, _)| k).collect(),
        });
    }

    Ok(generated)
}

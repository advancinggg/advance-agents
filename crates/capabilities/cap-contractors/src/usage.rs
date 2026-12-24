//! Sandboxed contractor subscription plan & quota usage telemetry (`5h` window, `weekly` window,
//! subscription tier, monthly USD price, and renewal/expiry date).
//!
//! Security & privacy invariants:
//! - Local credential files inside `<contractor_root>/sign-ins/<vendor>/` are opened read-only
//!   with `O_NOFOLLOW` and bounded to 256 KiB; symlinks are refused.
//! - OAuth tokens, refresh tokens, account IDs, and email addresses are NEVER stored in
//!   [`ContractorUsageView`], cached on disk, logged, or placed in process `argv`.
//! - Every live probe (`agy usage --json` and `/usr/bin/curl --config -`) executes strictly inside
//!   [`SandboxKind::VendorSignIn`] so Along's Vault and the user's macOS Keychain remain closed.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use advance_shared_types::process_policy::ProcessPolicy;
use cap_sandbox::{
    generate_profile, kill_marked_tree, spawn_sandboxed, SandboxKind, SandboxMark, StdioMode,
};
use chrono::DateTime;
use serde_json::Value;

use crate::model::{
    escape_untrusted_display_text, ContractorRecipe, ContractorUsageView, ContractorVendor,
    VendorPlanOverride,
};
use crate::recipes::{
    build_contractor_env, resolve_recipe_binary, unlock_isolated_keychain, vendor_sign_in_dir,
};

const MAX_CREDENTIAL_FILE_BYTES: usize = 256 * 1024;
const MAX_PROBE_STDOUT_BYTES: usize = 256 * 1024;
pub const LIVE_USAGE_MIN_REFRESH_INTERVAL_MS: u64 = 15_000;

#[derive(Clone, Debug, Default)]
struct LocalPlanMetadata {
    plan_tier: Option<String>,
    monthly_price_usd: Option<f64>,
    expires_or_renews_at: Option<String>,
}

struct EphemeralBearer {
    access_token: String,
    account_id: Option<String>,
}

/// Sanitize an operator-supplied [`VendorPlanOverride`] before persisting to `settings.json`.
pub fn sanitize_vendor_plan_override(raw: &VendorPlanOverride) -> VendorPlanOverride {
    let plan_tier = raw
        .plan_tier
        .as_deref()
        .and_then(|s| sanitize_short_label(s, 64));
    let monthly_price_usd = raw.monthly_price_usd.and_then(|p| {
        if p.is_finite() && (0.0..=10_000.0).contains(&p) {
            Some((p * 100.0).round() / 100.0)
        } else {
            None
        }
    });
    let expires_or_renews_at = raw
        .expires_or_renews_at
        .as_deref()
        .and_then(|s| sanitize_short_label(s, 64));

    VendorPlanOverride {
        plan_tier,
        monthly_price_usd,
        expires_or_renews_at,
    }
}

fn sanitize_short_label(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clipped: String = trimmed.chars().take(max_chars).collect();
    let escaped = escape_untrusted_display_text(&clipped);
    if escaped.trim().is_empty() {
        None
    } else {
        Some(escaped)
    }
}

/// Fast (<1 ms, zero subprocess) composition of cached live quota, local sign-in plan metadata,
/// and operator-configured [`VendorPlanOverride`].
pub fn compose_vendor_usage(
    contractor_root: &Path,
    recipe: &ContractorRecipe,
    signed_in: bool,
    cached_live: Option<&ContractorUsageView>,
    manual_override: Option<&VendorPlanOverride>,
) -> Option<ContractorUsageView> {
    let mut out = ContractorUsageView::default();

    if signed_in {
        let local = inspect_local_plan_metadata(contractor_root, recipe.vendor);
        out.plan_tier = local.plan_tier;
        out.monthly_price_usd = local.monthly_price_usd;
        out.expires_or_renews_at = local.expires_or_renews_at;

        if let Some(live) = cached_live {
            out.five_hour_used_percent = live.five_hour_used_percent;
            out.five_hour_resets_at = live.five_hour_resets_at.clone();
            out.weekly_used_percent = live.weekly_used_percent;
            out.weekly_resets_at = live.weekly_resets_at.clone();
            out.secondary_group_note = live.secondary_group_note.clone();
            out.fetched_at_ms = live.fetched_at_ms;
            out.fetch_note = live.fetch_note.clone();
            if out.plan_tier.is_none() {
                out.plan_tier = live.plan_tier.clone();
            }
            if out.monthly_price_usd.is_none() {
                out.monthly_price_usd = live.monthly_price_usd;
            }
            if out.expires_or_renews_at.is_none() {
                out.expires_or_renews_at = live.expires_or_renews_at.clone();
            }
        }
    }

    let has_auto_plan = out.plan_tier.is_some()
        || out.monthly_price_usd.is_some()
        || out.expires_or_renews_at.is_some();
    let mut has_manual_plan = false;

    if let Some(ov) = manual_override {
        let clean = sanitize_vendor_plan_override(ov);
        if let Some(t) = clean.plan_tier {
            out.plan_tier = Some(t);
            has_manual_plan = true;
        }
        if let Some(p) = clean.monthly_price_usd {
            out.monthly_price_usd = Some(p);
            has_manual_plan = true;
        }
        if let Some(exp) = clean.expires_or_renews_at {
            out.expires_or_renews_at = Some(exp);
            has_manual_plan = true;
        }
    }

    out.plan_source = match (has_auto_plan, has_manual_plan) {
        (true, true) => Some("auto+manual".to_owned()),
        (true, false) => Some("auto".to_owned()),
        (false, true) => Some("manual".to_owned()),
        (false, false) => None,
    };

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Execute a sandboxed live quota fetch inside [`SandboxKind::VendorSignIn`] for a signed-in vendor.
pub fn fetch_live_vendor_usage_blocking(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    extra_toolchain_roots: &[PathBuf],
) -> Option<ContractorUsageView> {
    let fetched_at_ms = now_ms();
    match recipe.vendor {
        ContractorVendor::Antigravity => probe_antigravity_usage(
            policy,
            contractor_root,
            along_homes,
            real_user_home,
            recipe,
            extra_toolchain_roots,
            fetched_at_ms,
        ),
        ContractorVendor::Claude => probe_claude_usage(
            policy,
            contractor_root,
            along_homes,
            real_user_home,
            recipe,
            extra_toolchain_roots,
            fetched_at_ms,
        ),
        ContractorVendor::Codex => probe_codex_usage(
            policy,
            contractor_root,
            along_homes,
            real_user_home,
            recipe,
            extra_toolchain_roots,
            fetched_at_ms,
        ),
        ContractorVendor::Deepseek => probe_deepseek_usage(
            policy,
            contractor_root,
            along_homes,
            real_user_home,
            recipe,
            extra_toolchain_roots,
            fetched_at_ms,
        ),
        ContractorVendor::Grok
        | ContractorVendor::Kimi
        | ContractorVendor::Minimax
        | ContractorVendor::Qwen
        | ContractorVendor::Zcode
        | ContractorVendor::CustomAcp => None,
    }
}

fn probe_antigravity_usage(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    extra_toolchain_roots: &[PathBuf],
    fetched_at_ms: u64,
) -> Option<ContractorUsageView> {
    let binary = resolve_recipe_binary(recipe, real_user_home, extra_toolchain_roots)?;
    let sign_in_dir = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let work_dir = contractor_root
        .join("sign-in-work")
        .join(recipe.vendor.as_str());
    let _ = fs::create_dir_all(sign_in_dir.join("tmp"));
    let _ = fs::create_dir_all(&work_dir);

    let mut ro_roots = extra_toolchain_roots.to_vec();
    for br in crate::recipes::collect_binary_read_roots_with_extras(
        &binary,
        along_homes,
        real_user_home,
        extra_toolchain_roots,
    ) {
        if !ro_roots.contains(&br) {
            ro_roots.push(br);
        }
    }

    let mark = SandboxMark::new_random();
    let profile = generate_profile(
        &SandboxKind::VendorSignIn {
            sign_in_dir: sign_in_dir.clone(),
            work_dir: work_dir.clone(),
            read_only_roots: ro_roots,
            callback_port: None,
            proxy_port: None,
            isolated_keychain: recipe.uses_isolated_keychain,
        },
        along_homes,
        mark.clone(),
    )
    .ok()?;

    let mut env_map = build_contractor_env(recipe, &sign_in_dir, extra_toolchain_roots, None);
    {
        let mut prepend: Vec<String> = crate::recipes::collect_binary_path_dirs(
            &binary,
            real_user_home,
            extra_toolchain_roots,
        )
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
        if !prepend.is_empty() {
            if let Some(existing_path) = env_map.get("PATH").cloned() {
                prepend.push(existing_path);
                env_map.insert("PATH".into(), prepend.join(":"));
            }
        }
    }

    if recipe.uses_isolated_keychain {
        unlock_isolated_keychain(policy, &profile, &sign_in_dir, &env_map, &work_dir);
    }

    let log_path = work_dir.join("agy-usage.log");
    let args = vec![
        "--log-file".to_owned(),
        log_path.to_string_lossy().into_owned(),
        "usage".to_owned(),
        "--json".to_owned(),
    ];

    let stdout_str = run_sandboxed_command_with_timeout(
        policy,
        &profile,
        &mark,
        &binary,
        &args,
        &env_map,
        &work_dir,
        None,
        Duration::from_secs(8),
    )?;
    parse_antigravity_usage_json(&stdout_str, fetched_at_ms)
}

fn probe_claude_usage(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    extra_toolchain_roots: &[PathBuf],
    fetched_at_ms: u64,
) -> Option<ContractorUsageView> {
    let sign_in_dir = vendor_sign_in_dir(contractor_root, ContractorVendor::Claude);
    let bearer = extract_claude_bearer(&sign_in_dir)?;
    if !is_safe_curl_header_token(&bearer.access_token) {
        return None;
    }
    let curl_cfg = format!(
        "url = \"https://api.anthropic.com/api/oauth/usage\"\n\
         header = \"Authorization: Bearer {}\"\n\
         header = \"anthropic-beta: oauth-2025-04-20\"\n\
         header = \"Accept: application/json\"\n\
         header = \"User-Agent: claude-code/2.1.0\"\n",
        bearer.access_token
    );
    let body = run_sandboxed_curl(
        policy,
        contractor_root,
        along_homes,
        real_user_home,
        recipe,
        extra_toolchain_roots,
        &curl_cfg,
    )?;
    parse_claude_usage_json(&body, fetched_at_ms)
}

fn probe_codex_usage(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    extra_toolchain_roots: &[PathBuf],
    fetched_at_ms: u64,
) -> Option<ContractorUsageView> {
    let sign_in_dir = vendor_sign_in_dir(contractor_root, ContractorVendor::Codex);
    let bearer = extract_codex_bearer(&sign_in_dir)?;
    if !is_safe_curl_header_token(&bearer.access_token) {
        return None;
    }
    let mut curl_cfg = format!(
        "url = \"https://chatgpt.com/backend-api/wham/usage\"\n\
         header = \"Authorization: Bearer {}\"\n\
         header = \"Accept: application/json\"\n\
         header = \"User-Agent: codex-cli/0.1\"\n",
        bearer.access_token
    );
    if let Some(acct) = bearer.account_id.as_deref() {
        if is_safe_curl_header_token(acct) {
            curl_cfg.push_str(&format!("header = \"ChatGPT-Account-Id: {acct}\"\n"));
        }
    }
    let body = run_sandboxed_curl(
        policy,
        contractor_root,
        along_homes,
        real_user_home,
        recipe,
        extra_toolchain_roots,
        &curl_cfg,
    )?;
    parse_codex_usage_json(&body, fetched_at_ms)
}

fn run_sandboxed_curl(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    _real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    extra_toolchain_roots: &[PathBuf],
    curl_stdin_config: &str,
) -> Option<String> {
    let curl_bin = Path::new("/usr/bin/curl");
    if !curl_bin.is_file() {
        return None;
    }
    let sign_in_dir = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let work_dir = contractor_root
        .join("sign-in-work")
        .join(recipe.vendor.as_str());
    let _ = fs::create_dir_all(sign_in_dir.join("tmp"));
    let _ = fs::create_dir_all(&work_dir);

    let mark = SandboxMark::new_random();
    let profile = generate_profile(
        &SandboxKind::VendorSignIn {
            sign_in_dir: sign_in_dir.clone(),
            work_dir: work_dir.clone(),
            read_only_roots: extra_toolchain_roots.to_vec(),
            callback_port: None,
            proxy_port: None,
            isolated_keychain: false,
        },
        along_homes,
        mark.clone(),
    )
    .ok()?;

    let env_map = build_contractor_env(recipe, &sign_in_dir, extra_toolchain_roots, None);
    let args = vec![
        "-sS".to_owned(),
        "--max-time".to_owned(),
        "6".to_owned(),
        "--config".to_owned(),
        "-".to_owned(),
    ];

    run_sandboxed_command_with_timeout(
        policy,
        &profile,
        &mark,
        curl_bin,
        &args,
        &env_map,
        &work_dir,
        Some(curl_stdin_config.as_bytes()),
        Duration::from_secs(7),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_sandboxed_command_with_timeout(
    policy: ProcessPolicy,
    profile: &cap_sandbox::GeneratedProfile,
    mark: &SandboxMark,
    binary: &Path,
    args: &[String],
    env_map: &BTreeMap<String, String>,
    work_dir: &Path,
    stdin_payload: Option<&[u8]>,
    timeout: Duration,
) -> Option<String> {
    let stdin_mode = if stdin_payload.is_some() {
        StdioMode::Piped
    } else {
        StdioMode::Null
    };
    let mut child = spawn_sandboxed(
        policy,
        profile,
        binary,
        args,
        env_map,
        work_dir,
        stdin_mode,
        StdioMode::Piped,
        StdioMode::Null,
    )
    .ok()?;

    if let Some(bytes) = stdin_payload {
        if let Some(mut si) = child.pipes.stdin.take() {
            let _ = si.write_all(bytes);
            let _ = si.flush();
        }
    }

    let stdout_pipe = child.pipes.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(4096);
        let mut limited = stdout_pipe.take(MAX_PROBE_STDOUT_BYTES as u64);
        let _ = limited.read_to_end(&mut buf);
        let _ = child.wait_blocking();
        let _ = tx.send(buf);
    });

    let recv_res = rx.recv_timeout(timeout);
    let _ = kill_marked_tree(mark, Duration::from_millis(50));
    let out_bytes = recv_res.ok()?;
    let text = String::from_utf8(out_bytes).ok()?;
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

fn is_safe_curl_header_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16_384
        && s.bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b'"' && b != b'\\')
}

fn inspect_local_plan_metadata(
    contractor_root: &Path,
    vendor: ContractorVendor,
) -> LocalPlanMetadata {
    let dir = vendor_sign_in_dir(contractor_root, vendor);
    match vendor {
        ContractorVendor::Claude => inspect_claude_local_metadata(&dir),
        ContractorVendor::Codex => inspect_codex_local_metadata(&dir),
        ContractorVendor::Grok => inspect_grok_local_metadata(&dir),
        ContractorVendor::Kimi => inspect_kimi_local_metadata(&dir),
        ContractorVendor::Minimax => inspect_minimax_local_metadata(&dir),
        ContractorVendor::Deepseek => inspect_deepseek_local_metadata(&dir),
        ContractorVendor::Qwen => inspect_qwen_local_metadata(&dir),
        ContractorVendor::Zcode => inspect_zcode_local_metadata(&dir),
        ContractorVendor::Antigravity | ContractorVendor::CustomAcp => LocalPlanMetadata::default(),
    }
}

fn probe_deepseek_usage(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    extra_toolchain_roots: &[PathBuf],
    fetched_at_ms: u64,
) -> Option<ContractorUsageView> {
    let sign_in_dir = vendor_sign_in_dir(contractor_root, ContractorVendor::Deepseek);
    let key = extract_deepseek_api_key(&sign_in_dir)?;
    if !is_safe_curl_header_token(&key) {
        return None;
    }
    let curl_cfg = format!(
        "url = \"https://api.deepseek.com/user/balance\"\n\
         header = \"Authorization: Bearer {key}\"\n\
         header = \"Accept: application/json\"\n\
         header = \"User-Agent: deepseek-harness/0.3\"\n"
    );
    let body = run_sandboxed_curl(
        policy,
        contractor_root,
        along_homes,
        real_user_home,
        recipe,
        extra_toolchain_roots,
        &curl_cfg,
    )?;
    parse_deepseek_balance_json(&body, fetched_at_ms)
}

fn extract_deepseek_api_key(sign_in_dir: &Path) -> Option<String> {
    if let Some(val) = read_signin_json_safely(&sign_in_dir.join(".along-api-key.json")) {
        if let Some(k) = val
            .get("api_key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(k.to_owned());
        }
    }
    let cred_yaml = sign_in_dir.join(".dsh/.credentials.yaml");
    let text = read_signin_text_safely(&cred_yaml)?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("DEEPSEEK_API_KEY:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

pub fn parse_deepseek_balance_json(raw: &str, fetched_at_ms: u64) -> Option<ContractorUsageView> {
    let val: Value = serde_json::from_str(raw.trim()).ok()?;
    let infos = val.get("balance_infos").and_then(Value::as_array)?;
    if infos.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for info in infos {
        let currency = info
            .get("currency")
            .and_then(Value::as_str)
            .unwrap_or("USD")
            .trim();
        let total = info
            .get("total_balance")
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_f64().map(|f| format!("{f:.2}")))
            })
            .unwrap_or_default();
        let total_trimmed = total.trim();
        if total_trimmed.is_empty() {
            continue;
        }
        let formatted = match currency.to_ascii_uppercase().as_str() {
            "CNY" | "RMB" => format!("¥{total_trimmed}"),
            "USD" => format!("${total_trimmed}"),
            other => format!("{total_trimmed} {other}"),
        };
        if let Some(clean) = sanitize_short_label(&formatted, 32) {
            parts.push(clean);
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(ContractorUsageView {
        secondary_group_note: Some(format!("Balance: {}", parts.join(" · "))),
        fetched_at_ms: Some(fetched_at_ms),
        ..ContractorUsageView::default()
    })
}

fn inspect_kimi_local_metadata(sign_in_dir: &Path) -> LocalPlanMetadata {
    for rel in [
        ".kimi-code/credentials/kimi-code.json",
        ".kimi-code/kimi-code.json",
    ] {
        if let Some(val) = read_signin_json_safely(&sign_in_dir.join(rel)) {
            let raw_plan = val
                .get("plan")
                .or_else(|| val.get("membership_tier"))
                .or_else(|| val.get("tier"))
                .and_then(Value::as_str);
            let is_global = read_signin_text_safely(&sign_in_dir.join(".along-region"))
                .is_some_and(|r| r.trim() == "global")
                || read_signin_text_safely(&sign_in_dir.join(".kimi-code/region"))
                    .is_some_and(|r| r.trim() == "global");
            let (plan_tier, monthly_price_usd) = match (
                raw_plan.unwrap_or("").trim().to_ascii_lowercase().as_str(),
                is_global,
            ) {
                ("plus" | "andante", true) => (Some("Kimi Plus".to_owned()), Some(19.0)),
                ("plus" | "andante", false) => (Some("Kimi Plus (CN)".to_owned()), Some(14.0)),
                ("pro" | "moderato", true) => (Some("Kimi Pro".to_owned()), Some(39.0)),
                ("pro" | "moderato", false) => (Some("Kimi Pro (CN)".to_owned()), Some(28.0)),
                ("max" | "allegretto", true) => (Some("Kimi Max".to_owned()), Some(99.0)),
                ("max" | "allegretto", false) => (Some("Kimi Max (CN)".to_owned()), Some(98.0)),
                ("ultra" | "allegro", true) => (Some("Kimi Ultra".to_owned()), Some(199.0)),
                ("ultra" | "allegro", false) => (Some("Kimi Ultra (CN)".to_owned()), Some(196.0)),
                _ => (None, None),
            };
            let expires_or_renews_at = val
                .get("expires_at")
                .or_else(|| val.get("renews_at"))
                .and_then(Value::as_str)
                .and_then(|s| sanitize_short_label(s, 64));
            if plan_tier.is_some() || expires_or_renews_at.is_some() {
                return LocalPlanMetadata {
                    plan_tier,
                    monthly_price_usd,
                    expires_or_renews_at,
                };
            }
        }
    }
    LocalPlanMetadata::default()
}

fn inspect_minimax_local_metadata(sign_in_dir: &Path) -> LocalPlanMetadata {
    for rel in [
        ".minimax/auth/prod/cn/mcode-public/auth.json",
        ".minimax/auth/prod/global/mcode-public/auth.json",
        ".minimax/auth.json",
    ] {
        let Some(val) = read_signin_json_safely(&sign_in_dir.join(rel)) else {
            continue;
        };
        let raw_plan = val
            .get("plan")
            .or_else(|| val.get("plan_tier"))
            .or_else(|| val.get("tier"))
            .and_then(Value::as_str);
        let (plan_tier, monthly_price_usd) =
            match raw_plan.unwrap_or("").trim().to_ascii_lowercase().as_str() {
                "go" | "m_plan_go" => (Some("M Plan Go".to_owned()), Some(22.0)),
                "explore" | "m_plan_explore" => (Some("M Plan Explore".to_owned()), Some(55.0)),
                "build" | "m_plan_build" => (Some("M Plan Build".to_owned()), Some(132.0)),
                "scale" | "m_plan_scale" => (Some("M Plan Scale".to_owned()), Some(200.0)),
                _ => (None, None),
            };
        let expires_or_renews_at = val
            .get("expires_at")
            .or_else(|| val.get("renews_at"))
            .and_then(Value::as_str)
            .and_then(|s| sanitize_short_label(s, 64));
        if plan_tier.is_some() || expires_or_renews_at.is_some() {
            return LocalPlanMetadata {
                plan_tier,
                monthly_price_usd,
                expires_or_renews_at,
            };
        }
    }
    LocalPlanMetadata::default()
}

fn inspect_deepseek_local_metadata(sign_in_dir: &Path) -> LocalPlanMetadata {
    if extract_deepseek_api_key(sign_in_dir).is_some() {
        return LocalPlanMetadata {
            plan_tier: Some("DeepSeek API (Pay-as-you-go)".to_owned()),
            monthly_price_usd: None,
            expires_or_renews_at: None,
        };
    }
    LocalPlanMetadata::default()
}

fn inspect_qwen_local_metadata(sign_in_dir: &Path) -> LocalPlanMetadata {
    if let Some(val) = read_signin_json_safely(&sign_in_dir.join(".qwen/settings.json")) {
        let selected_auth = val
            .pointer("/security/auth/selectedType")
            .and_then(Value::as_str)
            .unwrap_or("");
        if selected_auth == "qwen-subscription" {
            return LocalPlanMetadata {
                plan_tier: Some("Qwen Subscription".to_owned()),
                monthly_price_usd: None,
                expires_or_renews_at: None,
            };
        }
        let base_url = val
            .pointer("/model/baseUrl")
            .and_then(Value::as_str)
            .unwrap_or("");
        if base_url.contains("coding.dashscope") || base_url.contains("coding-intl.dashscope") {
            let tier = if base_url.contains("coding-intl") {
                "Bailian Coding Plan (Global/SG)"
            } else {
                "Bailian Coding Plan (CN)"
            };
            return LocalPlanMetadata {
                plan_tier: Some(tier.to_owned()),
                monthly_price_usd: None,
                expires_or_renews_at: None,
            };
        }
        if base_url.contains("dashscope") {
            let tier = if base_url.contains("dashscope-us") {
                "DashScope API (US Virginia)"
            } else if base_url.contains("cn-hongkong") {
                "DashScope API (Hong Kong)"
            } else if base_url.contains("dashscope-intl") {
                "DashScope API (Singapore)"
            } else {
                "DashScope API (CN Beijing)"
            };
            return LocalPlanMetadata {
                plan_tier: Some(tier.to_owned()),
                monthly_price_usd: None,
                expires_or_renews_at: None,
            };
        }
    }
    if sign_in_dir
        .join(".qwen/subscription_credentials.json")
        .is_file()
    {
        return LocalPlanMetadata {
            plan_tier: Some("Qwen Subscription".to_owned()),
            monthly_price_usd: None,
            expires_or_renews_at: None,
        };
    }
    LocalPlanMetadata::default()
}

fn inspect_zcode_local_metadata(sign_in_dir: &Path) -> LocalPlanMetadata {
    if let Some(val) = read_signin_json_safely(&sign_in_dir.join(".zcode/v2/provider_config.json"))
    {
        if let Some(providers) = val
            .pointer("/config/personalProviders")
            .and_then(Value::as_array)
        {
            if let Some(first) = providers.first() {
                let base_url = first.get("baseUrl").and_then(Value::as_str).unwrap_or("");
                let tier = if base_url.contains("z.ai") {
                    "GLM Coding Plan (Z.ai)"
                } else {
                    "GLM Coding Plan (BigModel)"
                };
                return LocalPlanMetadata {
                    plan_tier: Some(tier.to_owned()),
                    monthly_price_usd: None,
                    expires_or_renews_at: None,
                };
            }
        }
    }
    LocalPlanMetadata::default()
}

fn read_signin_text_safely(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CREDENTIAL_FILE_BYTES as u64 {
        return None;
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = fs::File::open(path).ok()?;

    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_CREDENTIAL_FILE_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    String::from_utf8(buf).ok()
}

fn inspect_claude_local_metadata(sign_in_dir: &Path) -> LocalPlanMetadata {
    for rel in [
        ".claude/.credentials.json",
        ".credentials.json",
        ".claude.json",
    ] {
        let Some(val) = read_signin_json_safely(&sign_in_dir.join(rel)) else {
            continue;
        };
        let oauth = val
            .get("claudeAiOauth")
            .or_else(|| val.get("oauthAccount"))
            .unwrap_or(&val);
        let sub_type = oauth
            .get("subscriptionType")
            .or_else(|| oauth.get("billingType"))
            .and_then(Value::as_str);
        let rate_tier = oauth.get("rateLimitTier").and_then(Value::as_str);
        let (plan_tier, monthly_price_usd) = map_claude_plan(sub_type, rate_tier);
        let expires_or_renews_at = oauth
            .get("subscriptionActiveUntil")
            .or_else(|| oauth.get("renewsAt"))
            .and_then(Value::as_str)
            .and_then(|s| sanitize_short_label(s, 64));
        if plan_tier.is_some() || expires_or_renews_at.is_some() {
            return LocalPlanMetadata {
                plan_tier,
                monthly_price_usd,
                expires_or_renews_at,
            };
        }
    }
    LocalPlanMetadata::default()
}

fn extract_claude_bearer(sign_in_dir: &Path) -> Option<EphemeralBearer> {
    for rel in [".claude/.credentials.json", ".credentials.json"] {
        let Some(val) = read_signin_json_safely(&sign_in_dir.join(rel)) else {
            continue;
        };
        let oauth = val.get("claudeAiOauth").unwrap_or(&val);
        if let Some(tok) = oauth.get("accessToken").and_then(Value::as_str) {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Some(EphemeralBearer {
                    access_token: trimmed.to_owned(),
                    account_id: None,
                });
            }
        }
    }
    None
}

pub fn map_claude_plan(
    subscription_type: Option<&str>,
    rate_limit_tier: Option<&str>,
) -> (Option<String>, Option<f64>) {
    let tier_lc = rate_limit_tier.unwrap_or("").to_ascii_lowercase();
    if tier_lc.contains("max_20x") || tier_lc.contains("20x") {
        return (Some("Claude Max 20×".to_owned()), Some(200.0));
    }
    if tier_lc.contains("max_5x") || tier_lc.contains("5x") {
        return (Some("Claude Max 5×".to_owned()), Some(100.0));
    }
    if tier_lc.contains("claude_pro") {
        return (Some("Claude Pro".to_owned()), Some(20.0));
    }
    if tier_lc.contains("claude_team") {
        return (Some("Claude Team".to_owned()), Some(30.0));
    }
    match subscription_type
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "pro" => (Some("Claude Pro".to_owned()), Some(20.0)),
        "max" | "claude_max" => (Some("Claude Max 5×".to_owned()), Some(100.0)),
        "team" => (Some("Claude Team".to_owned()), Some(30.0)),
        "enterprise" => (Some("Claude Enterprise".to_owned()), None),
        "free" => (Some("Claude Free".to_owned()), Some(0.0)),
        _ => (None, None),
    }
}

fn inspect_codex_local_metadata(sign_in_dir: &Path) -> LocalPlanMetadata {
    for rel in [".codex/auth.json", "auth.json"] {
        let Some(val) = read_signin_json_safely(&sign_in_dir.join(rel)) else {
            continue;
        };
        let tokens = val.get("tokens").unwrap_or(&val);
        for jwt_key in ["id_token", "access_token"] {
            let Some(jwt) = tokens.get(jwt_key).and_then(Value::as_str) else {
                continue;
            };
            let Some(claims) = decode_jwt_payload_json(jwt) else {
                continue;
            };
            let auth_ns = claims.get("https://api.openai.com/auth").unwrap_or(&claims);
            let plan_raw = auth_ns.get("chatgpt_plan_type").and_then(Value::as_str);
            let (plan_tier, monthly_price_usd) = map_codex_plan(plan_raw);
            let expires_or_renews_at =
                auth_ns
                    .get("chatgpt_subscription_active_until")
                    .and_then(|v| {
                        v.as_str()
                            .and_then(|s| sanitize_short_label(s, 64))
                            .or_else(|| v.as_i64().and_then(epoch_secs_to_rfc3339))
                    });
            if plan_tier.is_some() || expires_or_renews_at.is_some() {
                return LocalPlanMetadata {
                    plan_tier,
                    monthly_price_usd,
                    expires_or_renews_at,
                };
            }
        }
    }
    LocalPlanMetadata::default()
}

fn extract_codex_bearer(sign_in_dir: &Path) -> Option<EphemeralBearer> {
    for rel in [".codex/auth.json", "auth.json"] {
        let Some(val) = read_signin_json_safely(&sign_in_dir.join(rel)) else {
            continue;
        };
        let tokens = val.get("tokens").unwrap_or(&val);
        let Some(access_tok) = tokens
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let mut account_id = tokens
            .get("account_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if account_id.is_none() {
            for jwt_key in ["id_token", "access_token"] {
                if let Some(jwt) = tokens.get(jwt_key).and_then(Value::as_str) {
                    if let Some(claims) = decode_jwt_payload_json(jwt) {
                        account_id = claims
                            .get("https://api.openai.com/auth")
                            .unwrap_or(&claims)
                            .get("chatgpt_account_id")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        if account_id.is_some() {
                            break;
                        }
                    }
                }
            }
        }
        return Some(EphemeralBearer {
            access_token: access_tok.to_owned(),
            account_id,
        });
    }
    None
}

pub fn map_codex_plan(plan_type: Option<&str>) -> (Option<String>, Option<f64>) {
    match plan_type.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "plus" => (Some("ChatGPT Plus".to_owned()), Some(20.0)),
        "pro" => (Some("ChatGPT Pro".to_owned()), Some(200.0)),
        "prolite" | "pro_lite" => (Some("ChatGPT Pro Lite".to_owned()), Some(100.0)),
        "team" => (Some("ChatGPT Team".to_owned()), Some(30.0)),
        "business" => (Some("ChatGPT Business".to_owned()), Some(30.0)),
        "enterprise" | "edu" => (Some("ChatGPT Enterprise".to_owned()), None),
        "free" => (Some("ChatGPT Free".to_owned()), Some(0.0)),
        _ => (None, None),
    }
}

fn inspect_grok_local_metadata(sign_in_dir: &Path) -> LocalPlanMetadata {
    for rel in [
        ".grok/auth.json",
        ".config/grok/auth.json",
        ".grok/config.json",
        ".config/grok/config.json",
        ".grok/credentials.json",
        ".config/grok/credentials.json",
    ] {
        let Some(val) = read_signin_json_safely(&sign_in_dir.join(rel)) else {
            continue;
        };
        let raw_plan = val
            .get("plan")
            .or_else(|| val.get("subscription_tier"))
            .or_else(|| val.get("tier"))
            .and_then(Value::as_str);
        let (plan_tier, monthly_price_usd) =
            match raw_plan.unwrap_or("").trim().to_ascii_lowercase().as_str() {
                "supergrok" | "super_grok" | "pro" => (Some("SuperGrok".to_owned()), Some(30.0)),
                "supergrok_heavy" | "heavy" => (Some("SuperGrok Heavy".to_owned()), Some(300.0)),
                "x_premium_plus" | "premium_plus" => (Some("X Premium+".to_owned()), Some(40.0)),
                "free" => (Some("Grok Free".to_owned()), Some(0.0)),
                _ => (None, None),
            };
        let expires_or_renews_at = val
            .get("expires_at")
            .or_else(|| val.get("renews_at"))
            .and_then(Value::as_str)
            .and_then(|s| sanitize_short_label(s, 64));
        if plan_tier.is_some() || expires_or_renews_at.is_some() {
            return LocalPlanMetadata {
                plan_tier,
                monthly_price_usd,
                expires_or_renews_at,
            };
        }
    }
    LocalPlanMetadata::default()
}

/// Parse `agy usage --json` output into a [`ContractorUsageView`].
pub fn parse_antigravity_usage_json(raw: &str, fetched_at_ms: u64) -> Option<ContractorUsageView> {
    let json_slice = extract_outer_json_object(raw)?;
    let val: Value = serde_json::from_str(json_slice).ok()?;
    let groups = val
        .pointer("/command/data/groups")
        .or_else(|| val.pointer("/data/groups"))
        .or_else(|| val.get("groups"))
        .and_then(Value::as_array)?;
    if groups.is_empty() {
        return None;
    }

    let primary_idx = groups
        .iter()
        .position(|g| {
            g.get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| n.to_ascii_lowercase().contains("gemini"))
        })
        .unwrap_or(0);

    let mut view = ContractorUsageView {
        fetched_at_ms: Some(fetched_at_ms),
        ..ContractorUsageView::default()
    };

    if let Some(buckets) = groups[primary_idx].get("buckets").and_then(Value::as_array) {
        for b in buckets {
            let win = b.get("window").and_then(Value::as_str).unwrap_or("");
            let bid = b.get("id").and_then(Value::as_str).unwrap_or("");
            let used = extract_bucket_used_percent(b);
            let reset = b
                .get("reset_time")
                .or_else(|| b.get("resets_at"))
                .and_then(Value::as_str)
                .and_then(|s| sanitize_short_label(s, 64));

            if win.eq_ignore_ascii_case("5h") || bid.ends_with("-5h") {
                if view.five_hour_used_percent.is_none() {
                    view.five_hour_used_percent = used;
                    view.five_hour_resets_at = reset;
                }
            } else if win.eq_ignore_ascii_case("weekly")
                || win.eq_ignore_ascii_case("7d")
                || bid.ends_with("-weekly")
            {
                if view.weekly_used_percent.is_none() {
                    view.weekly_used_percent = used;
                    view.weekly_resets_at = reset;
                }
            }
        }
    }

    // Summarize secondary model pool (e.g. "Claude and GPT models") if present.
    for (idx, grp) in groups.iter().enumerate() {
        if idx == primary_idx {
            continue;
        }
        let Some(buckets) = grp.get("buckets").and_then(Value::as_array) else {
            continue;
        };
        let mut s_5h: Option<f64> = None;
        let mut s_wk: Option<f64> = None;
        for b in buckets {
            let win = b.get("window").and_then(Value::as_str).unwrap_or("");
            let bid = b.get("id").and_then(Value::as_str).unwrap_or("");
            if win.eq_ignore_ascii_case("5h") || bid.ends_with("-5h") {
                s_5h = extract_bucket_used_percent(b);
            } else if win.eq_ignore_ascii_case("weekly") || bid.ends_with("-weekly") {
                s_wk = extract_bucket_used_percent(b);
            }
        }
        if s_5h.is_some() || s_wk.is_some() {
            let label = grp
                .get("name")
                .and_then(Value::as_str)
                .and_then(|s| sanitize_short_label(s, 36))
                .unwrap_or_else(|| "Other models".to_owned());
            let mut parts = Vec::new();
            if let Some(p) = s_5h {
                parts.push(format!("5h {:.0}%", p));
            }
            if let Some(p) = s_wk {
                parts.push(format!("7d {:.0}%", p));
            }
            view.secondary_group_note = Some(format!("{label}: {}", parts.join(" · ")));
            break;
        }
    }

    if view.five_hour_used_percent.is_none() && view.weekly_used_percent.is_none() {
        None
    } else {
        Some(view)
    }
}

fn extract_bucket_used_percent(bucket: &Value) -> Option<f64> {
    if let Some(rem) = bucket.get("remaining_fraction").and_then(Value::as_f64) {
        if rem.is_finite() {
            return Some(clamp_pct((1.0 - rem) * 100.0));
        }
    }
    if let Some(used) = bucket.get("used_percent").and_then(Value::as_f64) {
        if used.is_finite() {
            return Some(clamp_pct(used));
        }
    }
    None
}

/// Parse Anthropic `GET /api/oauth/usage` JSON into a [`ContractorUsageView`].
pub fn parse_claude_usage_json(raw: &str, fetched_at_ms: u64) -> Option<ContractorUsageView> {
    let val: Value = serde_json::from_str(raw.trim()).ok()?;
    let mut view = ContractorUsageView {
        fetched_at_ms: Some(fetched_at_ms),
        ..ContractorUsageView::default()
    };

    if let Some(fh) = val.get("five_hour") {
        view.five_hour_used_percent = fh
            .get("utilization")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .map(clamp_pct);
        view.five_hour_resets_at = fh
            .get("resets_at")
            .and_then(Value::as_str)
            .and_then(|s| sanitize_short_label(s, 64));
    }
    if let Some(sd) = val.get("seven_day") {
        view.weekly_used_percent = sd
            .get("utilization")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .map(clamp_pct);
        view.weekly_resets_at = sd
            .get("resets_at")
            .and_then(Value::as_str)
            .and_then(|s| sanitize_short_label(s, 64));
    }

    if view.five_hour_used_percent.is_none() && view.weekly_used_percent.is_none() {
        None
    } else {
        Some(view)
    }
}

/// Parse OpenAI Codex `GET /backend-api/wham/usage` JSON into a [`ContractorUsageView`].
pub fn parse_codex_usage_json(raw: &str, fetched_at_ms: u64) -> Option<ContractorUsageView> {
    let val: Value = serde_json::from_str(raw.trim()).ok()?;
    let (plan_tier, monthly_price_usd) =
        map_codex_plan(val.get("plan_type").and_then(Value::as_str));

    let mut view = ContractorUsageView {
        plan_tier,
        monthly_price_usd,
        fetched_at_ms: Some(fetched_at_ms),
        ..ContractorUsageView::default()
    };

    if let Some(rl) = val.get("rate_limit") {
        let windows = [
            (rl.get("primary_window"), true),
            (rl.get("secondary_window"), false),
        ];
        for (win_opt, is_primary) in windows {
            let Some(w) = win_opt.filter(|v| !v.is_null()) else {
                continue;
            };
            let used = w
                .get("used_percent")
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite())
                .map(clamp_pct);
            let reset = w.get("reset_at").and_then(|r| {
                r.as_i64()
                    .and_then(epoch_secs_to_rfc3339)
                    .or_else(|| r.as_str().and_then(|s| sanitize_short_label(s, 64)))
            });
            let secs = w.get("limit_window_seconds").and_then(Value::as_u64);
            let is_five_hour = match secs {
                Some(s) => s <= 21_600,
                None => is_primary,
            };
            if is_five_hour {
                if view.five_hour_used_percent.is_none() {
                    view.five_hour_used_percent = used;
                    view.five_hour_resets_at = reset;
                }
            } else if view.weekly_used_percent.is_none() {
                view.weekly_used_percent = used;
                view.weekly_resets_at = reset;
            }
        }
    }

    if view.five_hour_used_percent.is_none()
        && view.weekly_used_percent.is_none()
        && view.plan_tier.is_none()
    {
        None
    } else {
        Some(view)
    }
}

fn clamp_pct(v: f64) -> f64 {
    ((v.clamp(0.0, 100.0)) * 10.0).round() / 10.0
}

fn epoch_secs_to_rfc3339(secs: i64) -> Option<String> {
    DateTime::from_timestamp(secs, 0).map(|dt| dt.to_rfc3339())
}

fn extract_outer_json_object(raw: &str) -> Option<&str> {
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    if end >= start {
        Some(&raw[start..=end])
    } else {
        None
    }
}

/// Read and parse a JSON file inside `<contractor_root>/sign-ins/<vendor>/` with `O_NOFOLLOW`
/// and a hard 256 KiB ceiling so symlinks or oversized files are rejected cleanly.
fn read_signin_json_safely(path: &Path) -> Option<Value> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_CREDENTIAL_FILE_BYTES as u64 {
        return None;
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = fs::File::open(path).ok()?;

    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_CREDENTIAL_FILE_BYTES as u64)
        .read_to_end(&mut buf)
        .ok()?;
    serde_json::from_slice(&buf).ok()
}

/// Decode the second segment (payload) of a JWT without copying or logging the token.
pub fn decode_jwt_payload_json(jwt: &str) -> Option<Value> {
    let mut parts = jwt.trim().split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let bytes = decode_base64url(payload_b64)?;
    serde_json::from_slice(&bytes).ok()
}

pub fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let clean = input.trim().trim_end_matches('=');
    if clean.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in clean.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipes::builtin_recipes;
    use tempfile::tempdir;

    fn encode_base64url(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i < bytes.len() {
            let b0 = bytes[i] as u32;
            let b1 = if i + 1 < bytes.len() {
                bytes[i + 1] as u32
            } else {
                0
            };
            let b2 = if i + 2 < bytes.len() {
                bytes[i + 2] as u32
            } else {
                0
            };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(ALPHABET[((triple >> 18) & 0x3F) as usize] as char);
            out.push(ALPHABET[((triple >> 12) & 0x3F) as usize] as char);
            if i + 1 < bytes.len() {
                out.push(ALPHABET[((triple >> 6) & 0x3F) as usize] as char);
            }
            if i + 2 < bytes.len() {
                out.push(ALPHABET[(triple & 0x3F) as usize] as char);
            }
            i += 3;
        }
        out
    }

    #[test]
    fn parses_antigravity_usage_json_buckets_and_secondary_pool() {
        let sample = r#"{
          "status": "ok",
          "command": {
            "name": "usage",
            "data": {
              "groups": [
                {
                  "name": "Gemini Models",
                  "buckets": [
                    {
                      "id": "gemini-5h",
                      "window": "5h",
                      "remaining_fraction": 0.725,
                      "reset_time": "2026-12-12T15:30:00Z"
                    },
                    {
                      "id": "gemini-weekly",
                      "window": "weekly",
                      "remaining_fraction": 0.88,
                      "reset_time": "2026-12-17T00:00:00Z"
                    }
                  ]
                },
                {
                  "name": "Claude and GPT models",
                  "buckets": [
                    {
                      "id": "3p-5h",
                      "window": "5h",
                      "remaining_fraction": 0.60,
                      "reset_time": "2026-12-12T15:30:00Z"
                    },
                    {
                      "id": "3p-weekly",
                      "window": "weekly",
                      "remaining_fraction": 0.90,
                      "reset_time": "2026-12-17T00:00:00Z"
                    }
                  ]
                }
              ]
            }
          }
        }"#;

        let u = parse_antigravity_usage_json(sample, 1_700_000_000_000).expect("parsed usage");
        assert_eq!(u.five_hour_used_percent, Some(27.5));
        assert_eq!(
            u.five_hour_resets_at.as_deref(),
            Some("2026-12-12T15:30:00Z")
        );
        assert_eq!(u.weekly_used_percent, Some(12.0));
        assert_eq!(u.weekly_resets_at.as_deref(), Some("2026-12-17T00:00:00Z"));
        assert_eq!(
            u.secondary_group_note.as_deref(),
            Some("Claude and GPT models: 5h 40% · 7d 10%")
        );
    }

    #[test]
    fn parses_claude_and_codex_live_usage_payloads() {
        let claude_raw = r#"{
          "five_hour": { "utilization": 37.4, "resets_at": "2026-12-12T14:00:00+00:00" },
          "seven_day": { "utilization": 26.0, "resets_at": "2026-12-16T00:00:00+00:00" }
        }"#;
        let cu = parse_claude_usage_json(claude_raw, 123).expect("claude usage");
        assert_eq!(cu.five_hour_used_percent, Some(37.4));
        assert_eq!(cu.weekly_used_percent, Some(26.0));

        let codex_raw = r#"{
          "plan_type": "pro",
          "rate_limit": {
            "primary_window": {
              "used_percent": 18.5,
              "limit_window_seconds": 18000,
              "reset_at": 1765555200
            },
            "secondary_window": {
              "used_percent": 41.0,
              "limit_window_seconds": 604800,
              "reset_at": 1766016000
            }
          }
        }"#;
        let xu = parse_codex_usage_json(codex_raw, 456).expect("codex usage");
        assert_eq!(xu.plan_tier.as_deref(), Some("ChatGPT Pro"));
        assert_eq!(xu.monthly_price_usd, Some(200.0));
        assert_eq!(xu.five_hour_used_percent, Some(18.5));
        assert_eq!(xu.weekly_used_percent, Some(41.0));
        assert!(xu.five_hour_resets_at.is_some());
        assert!(xu.weekly_resets_at.is_some());
    }

    #[test]
    fn extracts_local_plan_metadata_and_merges_manual_override_without_leaking_tokens() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        // 1. Claude Max 5x local credentials
        let claude_dir = root.join("sign-ins/claude/.claude");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(
            claude_dir.join(".credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"sk-ant-oat01-DO-NOT-LEAK","subscriptionType":"max","rateLimitTier":"default_claude_max_5x"}}"#,
        )
        .unwrap();

        let claude_recipe = builtin_recipes()
            .into_iter()
            .find(|r| r.id == "claude")
            .unwrap();
        let composed = compose_vendor_usage(
            root,
            &claude_recipe,
            true,
            None,
            Some(&VendorPlanOverride {
                plan_tier: None,
                monthly_price_usd: None,
                expires_or_renews_at: Some("2027-01-15".into()),
            }),
        )
        .expect("composed claude usage");
        assert_eq!(composed.plan_tier.as_deref(), Some("Claude Max 5×"));
        assert_eq!(composed.monthly_price_usd, Some(100.0));
        assert_eq!(composed.expires_or_renews_at.as_deref(), Some("2027-01-15"));
        assert_eq!(composed.plan_source.as_deref(), Some("auto+manual"));
        let serialized = serde_json::to_string(&composed).unwrap();
        assert!(!serialized.contains("DO-NOT-LEAK"));

        // 2. Codex JWT local metadata
        let header = encode_base64url(br#"{"alg":"RS256"}"#);
        let payload = encode_base64url(
            br#"{"https://api.openai.com/auth":{"chatgpt_plan_type":"plus","chatgpt_subscription_active_until":"2027-01-08T00:00:00Z","chatgpt_account_id":"acct_secret"}}"#,
        );
        let fake_jwt = format!("{header}.{payload}.sig");
        let codex_dir = root.join("sign-ins/codex/.codex");
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(
            codex_dir.join("auth.json"),
            format!(r#"{{"tokens":{{"id_token":"{fake_jwt}","access_token":"tok_secret"}}}}"#),
        )
        .unwrap();

        let codex_recipe = builtin_recipes()
            .into_iter()
            .find(|r| r.id == "codex")
            .unwrap();
        let codex_composed =
            compose_vendor_usage(root, &codex_recipe, true, None, None).expect("codex usage");
        assert_eq!(codex_composed.plan_tier.as_deref(), Some("ChatGPT Plus"));
        assert_eq!(codex_composed.monthly_price_usd, Some(20.0));
        assert_eq!(
            codex_composed.expires_or_renews_at.as_deref(),
            Some("2027-01-08T00:00:00Z")
        );
        assert_eq!(codex_composed.plan_source.as_deref(), Some("auto"));
        let codex_json = serde_json::to_string(&codex_composed).unwrap();
        assert!(!codex_json.contains("tok_secret"));
        assert!(!codex_json.contains("acct_secret"));

        // 3. DeepSeek live balance JSON parser & local metadata privacy
        let ds_raw = r#"{
          "is_available": true,
          "balance_infos": [
            { "currency": "CNY", "total_balance": "128.50" },
            { "currency": "USD", "total_balance": "15.00" }
          ]
        }"#;
        let ds_usage = parse_deepseek_balance_json(ds_raw, 789).expect("deepseek balance");
        assert_eq!(
            ds_usage.secondary_group_note.as_deref(),
            Some("Balance: ¥128.50 · $15.00")
        );
    }
}

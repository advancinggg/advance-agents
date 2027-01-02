//! CONTRACT-253 / CONTRACT-254 / CONTRACT-255 — Data models, untrusted-output delimiters, and
//! hostile-byte plain-text escaping (`D3`, `D8`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const CONTRACTORS_CAPABILITY: &str = "contractors";
pub const CONTRACTORS_NS: &str = "contractors";

pub const CONTRACTOR_OUTPUT_BEGIN: &str = "<contractor_output";
pub const CONTRACTOR_OUTPUT_END: &str = "</contractor_output>";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractorVendor {
    Claude,
    Codex,
    Grok,
    Antigravity,
    Kimi,
    Minimax,
    Deepseek,
    Qwen,
    Zcode,
    CustomAcp,
}

impl ContractorVendor {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Grok => "grok",
            Self::Antigravity => "antigravity",
            Self::Kimi => "kimi",
            Self::Minimax => "minimax",
            Self::Deepseek => "deepseek",
            Self::Qwen => "qwen",
            Self::Zcode => "zcode",
            Self::CustomAcp => "custom-acp",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Some(Self::Claude),
            "codex" | "openai-codex" | "chatgpt" | "codex-chatgpt" => Some(Self::Codex),
            "grok" => Some(Self::Grok),
            "antigravity" | "agy" | "gemini" | "gemini-antigravity" => Some(Self::Antigravity),
            "kimi" | "kimi-code" | "moonshot" => Some(Self::Kimi),
            "minimax" | "minimax-code" | "mcode" => Some(Self::Minimax),
            "deepseek" | "dsh" | "deepseek-harness" => Some(Self::Deepseek),
            "qwen" | "qwen-code" | "tongyi" => Some(Self::Qwen),
            "zcode" | "glm" | "zhipu" | "zai" | "glm-zcode" => Some(Self::Zcode),
            "custom-acp" => Some(Self::CustomAcp),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChannelKind {
    AcpStdio,
    CodexAppServer,
    ClaudeStreamJson,
    HeadlessOneShot,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractorNetworkMode {
    Direct,
    #[default]
    Proxied,
    Pinned,
}

impl ContractorNetworkMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Proxied => "proxied",
            Self::Pinned => "pinned",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "direct" => Some(Self::Direct),
            "proxied" => Some(Self::Proxied),
            "pinned" => Some(Self::Pinned),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorRecipe {
    pub id: String,
    pub display_name: String,
    pub vendor: ContractorVendor,
    pub channel: ChannelKind,
    /// Candidate binary paths or basename resolved across standard toolchain dirs.
    pub binary_candidates: Vec<String>,
    /// Fixed launch arguments for a job run.
    pub job_args: Vec<String>,
    /// Fixed launch arguments for an interactive browser sign-in inside `VendorSignIn` wall.
    pub sign_in_args: Vec<String>,
    /// Relative paths inside `<contractor_root>/sign-ins/<vendor>/` containing credential data
    /// to symlink read-only into each job home.
    pub sign_in_files: Vec<String>,
    /// Allowed HTTPS hostnames for the vendor's browser OAuth/login URL (`D6`).
    pub sign_in_hosts: Vec<String>,
    /// Default outbound hostnames permitted under `pinned` (`D7`).
    pub allowed_hosts: Vec<String>,
    pub default_network: ContractorNetworkMode,
    /// When true (`O13`, e.g. Antigravity `agy acp`), provisions an isolated per-vendor keychain
    /// file `<sign_in_dir>/Library/Keychains/login.keychain-db` while keeping host/iCloud keychains closed.
    #[serde(default)]
    pub uses_isolated_keychain: bool,
    /// Optional ACP JSON-RPC `authenticate` method ID (e.g. `"oauth-personal"`) when vendor login
    /// runs over the recipe's ACP stdio server instead of a standalone CLI login subcommand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acp_auth_method: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VendorPlanOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_price_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_or_renews_at: Option<String>,
}

impl VendorPlanOverride {
    pub fn is_empty(&self) -> bool {
        self.plan_tier
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && self.monthly_price_usd.is_none()
            && self
                .expires_or_renews_at
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ContractorUsageView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub five_hour_used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub five_hour_resets_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekly_used_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekly_resets_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_group_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_price_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_or_renews_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetched_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fetch_note: Option<String>,
}

impl ContractorUsageView {
    pub fn is_empty(&self) -> bool {
        self.five_hour_used_percent.is_none()
            && self.five_hour_resets_at.is_none()
            && self.weekly_used_percent.is_none()
            && self.weekly_resets_at.is_none()
            && self.secondary_group_note.is_none()
            && self.plan_tier.is_none()
            && self.monthly_price_usd.is_none()
            && self.expires_or_renews_at.is_none()
            && self.fetched_at_ms.is_none()
            && self.fetch_note.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorRegionOption {
    pub id: String,
    pub label: String,
    pub endpoint_note: String,
    #[serde(default)]
    pub supports_oauth: bool,
    #[serde(default)]
    pub supports_api_key: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorSignInOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorModelOption {
    pub id: String,
    pub label: String,
    /// Verified reasoning-effort levels supported by this specific model (empty when the model
    /// does not accept a reasoning-effort parameter, e.g. Antigravity `Orchestrator` or DeepSeek).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning_efforts: Vec<String>,
    /// Default reasoning effort used by this model when none is explicitly requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_reasoning_effort: Option<String>,
    /// Verified speed / service-tier modes supported by this specific model (e.g. `["standard", "fast"]`).
    /// Empty when the model has no configurable speed tier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub speed_modes: Vec<String>,
    /// Optional per-model execution modes when different from vendor-wide `execution_modes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub execution_modes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorParameterCatalogView {
    #[serde(default)]
    pub models: Vec<ContractorModelOption>,
    /// Active default model ID reported by the harness (used to scope capabilities when
    /// `model` is left at `"Vendor default"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model_id: Option<String>,
    /// Vendor-universal reasoning efforts (non-empty only when every model — including arbitrary
    /// custom model IDs — accepts them; otherwise per-model `ContractorModelOption::reasoning_efforts`
    /// is authoritative under Scheme A).
    #[serde(default)]
    pub reasoning_efforts: Vec<String>,
    /// Vendor-universal speed modes (empty unless every model on this vendor supports them).
    #[serde(default)]
    pub speed_modes: Vec<String>,
    /// Vendor-wide execution / permission modes (e.g. `["default", "accept-edits", "auto", "plan"]`).
    #[serde(default)]
    pub execution_modes: Vec<String>,
    #[serde(default)]
    pub supports_fallback_model: bool,
    #[serde(default)]
    pub supports_max_turns: bool,
    #[serde(default)]
    pub supports_max_budget_usd: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_config_keys: Vec<String>,
    /// True when this catalog was populated from a live sandboxed protocol/cache probe of the
    /// installed vendor binary.
    #[serde(default)]
    pub live_probed: bool,
}

fn effort_rank(eff: &str) -> Option<u8> {
    match eff.trim().to_ascii_lowercase().as_str() {
        "low" | "minimal" => Some(1),
        "medium" | "standard" | "normal" => Some(2),
        "high" => Some(3),
        "xhigh" | "extra-high" | "extra_high" => Some(4),
        "max" => Some(5),
        "ultra" => Some(6),
        "persistent" => Some(7),
        _ => None,
    }
}

/// Clamp a requested reasoning-effort token to `allowed` choices for the selected model.
/// Returns `None` when `allowed` is empty (model has no reasoning-effort knob).
pub fn clamp_reasoning_effort_to_allowed(requested: &str, allowed: &[String]) -> Option<String> {
    if allowed.is_empty() {
        return None;
    }
    let req_trim = requested.trim();
    if let Some(exact) = allowed.iter().find(|a| a.eq_ignore_ascii_case(req_trim)) {
        return Some(exact.clone());
    }
    if let Some(req_rank) = effort_rank(req_trim) {
        let mut best_le: Option<(u8, &String)> = None;
        let mut lowest: Option<(u8, &String)> = None;
        for cand in allowed {
            if let Some(r) = effort_rank(cand) {
                if r <= req_rank && best_le.as_ref().is_none_or(|(br, _)| r > *br) {
                    best_le = Some((r, cand));
                }
                if lowest.as_ref().is_none_or(|(lr, _)| r < *lr) {
                    lowest = Some((r, cand));
                }
            }
        }
        if let Some((_, chosen)) = best_le.or(lowest) {
            return Some(chosen.clone());
        }
    }
    None
}

impl VendorParameterCatalogView {
    pub fn find_model(&self, model_id_or_label: &str) -> Option<&ContractorModelOption> {
        let needle = model_id_or_label.trim();
        if needle.is_empty() {
            return None;
        }
        self.models
            .iter()
            .find(|m| m.id.eq_ignore_ascii_case(needle) || m.label.eq_ignore_ascii_case(needle))
    }

    pub fn default_model(&self) -> Option<&ContractorModelOption> {
        if let Some(ref def_id) = self.default_model_id {
            if let Some(hit) = self.find_model(def_id) {
                return Some(hit);
            }
        }
        self.models.first()
    }

    /// Filter and clamp `params` strictly to options genuinely supported by this vendor and the
    /// selected model (**Scheme A — zero unconfigurable / fake parameters**).
    pub fn clamp_params(&self, params: &ContractorRunParams) -> ContractorRunParams {
        let mut out = params.clone();

        let matched_model: Option<&ContractorModelOption> = match out.model.as_deref() {
            Some(req_m) => self.find_model(req_m),
            None => self.default_model(),
        };
        let is_unknown_custom_model =
            out.model.is_some() && matched_model.is_none() && !self.models.is_empty();

        // 1. Reasoning effort
        if let Some(ref eff) = out.reasoning_effort.clone() {
            if is_unknown_custom_model {
                // Scheme A: unknown custom model ID drops model-dependent effort unless vendor-universal.
                out.reasoning_effort =
                    clamp_reasoning_effort_to_allowed(eff, &self.reasoning_efforts);
            } else if let Some(m_opt) = matched_model {
                out.reasoning_effort =
                    clamp_reasoning_effort_to_allowed(eff, &m_opt.reasoning_efforts);
            } else {
                out.reasoning_effort =
                    clamp_reasoning_effort_to_allowed(eff, &self.reasoning_efforts);
            }
        }

        // 2. Speed mode
        if let Some(ref spd) = out.speed_mode.clone() {
            let allowed_speeds: &[String] = if is_unknown_custom_model {
                &self.speed_modes
            } else if let Some(m_opt) = matched_model {
                &m_opt.speed_modes
            } else {
                &self.speed_modes
            };
            let supported = allowed_speeds
                .iter()
                .any(|s| s.eq_ignore_ascii_case(spd) && !s.eq_ignore_ascii_case("standard"));
            if !supported {
                out.speed_mode = None;
            }
        }

        // 3. Execution mode
        if let Some(ref mode) = out.execution_mode.clone() {
            let allowed_modes: &[String] = matched_model
                .filter(|m| !m.execution_modes.is_empty())
                .map(|m| m.execution_modes.as_slice())
                .unwrap_or(self.execution_modes.as_slice());
            if let Some(exact) = allowed_modes.iter().find(|m| m.eq_ignore_ascii_case(mode)) {
                out.execution_mode = Some(exact.clone());
            } else {
                out.execution_mode = None;
            }
        }

        // 4. Vendor-level execution guardrails & extra_config keys
        if !self.supports_fallback_model {
            out.fallback_model = None;
        }
        if !self.supports_max_turns {
            out.max_turns = None;
        }
        if !self.supports_max_budget_usd {
            out.max_budget_usd = None;
        }
        if self.extra_config_keys.is_empty() {
            out.extra_config.clear();
        } else {
            out.extra_config.retain(|k, _| {
                self.extra_config_keys
                    .iter()
                    .any(|ak| ak.eq_ignore_ascii_case(k))
            });
        }

        out
    }
}

/// Unified model, reasoning intensity, speed/tier, and turn-budget parameters across all
/// contractor agents (`Claude Code`, `Codex/ChatGPT`, `Antigravity/Gemini`, `Grok`, `Kimi`,
/// `MiniMax`, `DeepSeek`, `Qwen`, `ZCode/GLM`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ContractorRunParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_budget_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_config: BTreeMap<String, String>,
}

fn is_safe_model_or_mode_token(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && !s.starts_with('-')
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '/' | ' ' | '(' | ')')
        })
}

fn is_forbidden_extra_config_key(key_lower: &str) -> bool {
    const FORBIDDEN_SUBSTRINGS: &[&str] = &[
        "sandbox",
        "approval",
        "permission",
        "allow",
        "deny",
        "mcp",
        "hook",
        "plugin",
        "skill",
        "exec",
        "shell",
        "command",
        "env",
        "path",
        "cwd",
        "dir",
        "root",
        "auth",
        "token",
        "secret",
        "key",
        "cred",
        "proxy",
        "network",
        "url",
        "endpoint",
        "host",
        "socket",
        "leader",
        "bypass",
        "yolo",
        "danger",
    ];
    FORBIDDEN_SUBSTRINGS
        .iter()
        .any(|bad| key_lower.contains(bad))
}

impl ContractorRunParams {
    pub fn is_empty(&self) -> bool {
        self.model
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && self
                .reasoning_effort
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            && self
                .speed_mode
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            && self
                .execution_mode
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            && self
                .fallback_model
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            && self.max_turns.is_none()
            && self.max_budget_usd.is_none()
            && self.extra_config.is_empty()
    }

    /// Validate and normalize user- or agent-supplied run parameters, rejecting option-injection
    /// tokens (`-flag`) and security-sensitive `extra_config` keys.
    pub fn sanitize(&self) -> Result<Self, String> {
        let clean_opt = |raw: &Option<String>,
                         field: &str,
                         max_len: usize,
                         lower: bool|
         -> Result<Option<String>, String> {
            let Some(val) = raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return Ok(None);
            };
            if !is_safe_model_or_mode_token(val, max_len) {
                return Err(format!(
                    "invalid_run_param: invalid `{field}` value {val:?}"
                ));
            }
            Ok(Some(if lower {
                val.to_ascii_lowercase()
            } else {
                val.to_owned()
            }))
        };

        let model = clean_opt(&self.model, "model", 96, false)?;
        let fallback_model = clean_opt(&self.fallback_model, "fallback_model", 96, false)?;
        let reasoning_effort =
            match clean_opt(&self.reasoning_effort, "reasoning_effort", 32, true)? {
                Some(e) => {
                    let norm = match e.as_str() {
                        "extra" | "extra-high" | "extra_high" => "xhigh".to_owned(),
                        "minimal" => "low".to_owned(),
                        "standard" | "normal" | "balanced" => "medium".to_owned(),
                        other => other.to_owned(),
                    };
                    if !norm
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                    {
                        return Err(format!(
                            "invalid_run_param: invalid `reasoning_effort` {norm:?}"
                        ));
                    }
                    Some(norm)
                }
                None => None,
            };
        let speed_mode = match clean_opt(&self.speed_mode, "speed_mode", 24, true)? {
            Some(s) => {
                let norm = match s.as_str() {
                    "default" | "normal" | "regular" => {
                        return Ok_speed_none_sentinel(
                            model,
                            reasoning_effort,
                            &self.execution_mode,
                            fallback_model,
                            self.max_turns,
                            self.max_budget_usd,
                            &self.extra_config,
                            &clean_opt,
                        )
                    }
                    "turbo" | "priority" | "2x" | "highspeed" => "fast".to_owned(),
                    "economy" | "batch" | "low-cost" => "flex".to_owned(),
                    "standard" | "fast" | "flex" => s,
                    other => {
                        return Err(format!(
                            "invalid_run_param: unsupported `speed_mode` {other:?} (expected `standard`, `fast`, or `flex`)"
                        ));
                    }
                };
                if norm == "standard" {
                    None
                } else {
                    Some(norm)
                }
            }
            None => None,
        };

        finish_sanitize_run_params(
            model,
            reasoning_effort,
            speed_mode,
            &self.execution_mode,
            fallback_model,
            self.max_turns,
            self.max_budget_usd,
            &self.extra_config,
            &clean_opt,
        )
    }

    /// Merge explicit per-job parameters (`self`) over configured per-vendor `defaults`.
    pub fn merged_over(&self, defaults: &Self) -> Self {
        let mut extra = defaults.extra_config.clone();
        for (k, v) in &self.extra_config {
            if v.trim().is_empty() {
                extra.remove(k);
            } else {
                extra.insert(k.clone(), v.clone());
            }
        }
        Self {
            model: self.model.clone().or_else(|| defaults.model.clone()),
            reasoning_effort: self
                .reasoning_effort
                .clone()
                .or_else(|| defaults.reasoning_effort.clone()),
            speed_mode: self
                .speed_mode
                .clone()
                .or_else(|| defaults.speed_mode.clone()),
            execution_mode: self
                .execution_mode
                .clone()
                .or_else(|| defaults.execution_mode.clone()),
            fallback_model: self
                .fallback_model
                .clone()
                .or_else(|| defaults.fallback_model.clone()),
            max_turns: self.max_turns.or(defaults.max_turns),
            max_budget_usd: self.max_budget_usd.or(defaults.max_budget_usd),
            extra_config: extra,
        }
    }

    pub fn summary_badge_text(&self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        if let Some(ref m) = self.model {
            parts.push(format!("model={m}"));
        }
        if let Some(ref e) = self.reasoning_effort {
            parts.push(format!("effort={e}"));
        }
        if let Some(ref sp) = self.speed_mode {
            parts.push(format!("speed={sp}"));
        }
        if let Some(ref em) = self.execution_mode {
            parts.push(format!("mode={em}"));
        }
        if let Some(mt) = self.max_turns {
            parts.push(format!("max_turns={mt}"));
        }
        if let Some(b) = self.max_budget_usd {
            parts.push(format!("budget=${b:.2}"));
        }
        (!parts.is_empty()).then(|| parts.join(" · "))
    }
}

#[allow(clippy::too_many_arguments, non_snake_case)]
fn Ok_speed_none_sentinel<F>(
    model: Option<String>,
    reasoning_effort: Option<String>,
    execution_mode_raw: &Option<String>,
    fallback_model: Option<String>,
    max_turns: Option<u32>,
    max_budget_usd: Option<f64>,
    extra_config: &BTreeMap<String, String>,
    clean_opt: &F,
) -> Result<ContractorRunParams, String>
where
    F: Fn(&Option<String>, &str, usize, bool) -> Result<Option<String>, String>,
{
    finish_sanitize_run_params(
        model,
        reasoning_effort,
        None,
        execution_mode_raw,
        fallback_model,
        max_turns,
        max_budget_usd,
        extra_config,
        clean_opt,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_sanitize_run_params<F>(
    model: Option<String>,
    reasoning_effort: Option<String>,
    speed_mode: Option<String>,
    execution_mode_raw: &Option<String>,
    fallback_model: Option<String>,
    max_turns_raw: Option<u32>,
    max_budget_raw: Option<f64>,
    extra_raw: &BTreeMap<String, String>,
    clean_opt: &F,
) -> Result<ContractorRunParams, String>
where
    F: Fn(&Option<String>, &str, usize, bool) -> Result<Option<String>, String>,
{
    let execution_mode = match clean_opt(execution_mode_raw, "execution_mode", 32, true)? {
        Some(m) if m == "default" => None,
        Some(m) => {
            if !m
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            {
                return Err(format!("invalid_run_param: invalid `execution_mode` {m:?}"));
            }
            Some(m)
        }
        None => None,
    };
    let max_turns = match max_turns_raw {
        Some(0) => None,
        Some(n) if n <= 500 => Some(n),
        Some(n) => {
            return Err(format!(
                "invalid_run_param: `max_turns` {n} exceeds maximum 500"
            ))
        }
        None => None,
    };
    let max_budget_usd = match max_budget_raw {
        Some(v) if v.is_finite() && (0.01..=10_000.0).contains(&v) => {
            Some((v * 100.0).round() / 100.0)
        }
        Some(0.0) => None,
        Some(v) => {
            return Err(format!(
                "invalid_run_param: `max_budget_usd` {v:?} must be between 0.01 and 10000.0"
            ))
        }
        None => None,
    };
    if extra_raw.len() > 16 {
        return Err("invalid_run_param: `extra_config` supports at most 16 entries".into());
    }
    let mut extra_config = BTreeMap::new();
    for (raw_k, raw_v) in extra_raw {
        let k = raw_k.trim();
        let v = raw_v.trim();
        if k.is_empty() || v.is_empty() {
            continue;
        }
        if k.len() > 64
            || k.starts_with('-')
            || !k
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!(
                "invalid_run_param: invalid `extra_config` key {k:?}"
            ));
        }
        if is_forbidden_extra_config_key(&k.to_ascii_lowercase()) {
            return Err(format!(
                "invalid_run_param: security-restricted `extra_config` key {k:?} is not permitted"
            ));
        }
        if v.len() > 128 || v.chars().any(|c| c.is_control()) {
            return Err(format!(
                "invalid_run_param: invalid `extra_config` value for key {k:?}"
            ));
        }
        extra_config.insert(k.to_owned(), v.to_owned());
    }

    Ok(ContractorRunParams {
        model,
        reasoning_effort,
        speed_mode,
        execution_mode,
        fallback_model,
        max_turns,
        max_budget_usd,
        extra_config,
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorRecipeView {
    pub id: String,
    pub display_name: String,
    pub vendor: ContractorVendor,
    pub channel: ChannelKind,
    pub resolved_binary: Option<String>,
    pub signed_in: bool,
    pub default_network: ContractorNetworkMode,
    pub allowed_hosts: Vec<String>,
    pub jobs_today: u32,
    pub daily_limit: u32,
    #[serde(default)]
    pub uses_isolated_keychain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ContractorUsageView>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub available_regions: Vec<ContractorRegionOption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_region: Option<String>,
    #[serde(default)]
    pub parameter_catalog: VendorParameterCatalogView,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_params: Option<ContractorRunParams>,
}

fn default_sync_session_history() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncedSessionHistoryView {
    /// Escaped plain-text vendor session / conversation / thread identifier.
    pub session_id: String,
    /// Human-readable destination label (e.g. `Antigravity.app & agy CLI`, `Claude Code TUI`).
    pub target_label: String,
    /// Ready-to-copy terminal command to review the archived session in its native TUI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_command: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorSettings {
    pub enabled: bool,
    pub consent_accepted: bool,
    pub contractor_root: PathBuf,
    pub approved_toolchain_roots: Vec<PathBuf>,
    pub approved_input_roots: Vec<PathBuf>,
    pub default_network: ContractorNetworkMode,
    pub daily_limit_per_vendor: u32,
    pub job_deadline_secs: u64,
    pub custom_recipes: Vec<ContractorRecipe>,
    #[serde(default)]
    pub vendor_plans: BTreeMap<String, VendorPlanOverride>,
    #[serde(default)]
    pub vendor_defaults: BTreeMap<String, ContractorRunParams>,
    #[serde(default = "default_sync_session_history")]
    pub sync_session_history: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ContractorSettingsPatch {
    pub enabled: Option<bool>,
    pub consent_accepted: Option<bool>,
    pub contractor_root: Option<PathBuf>,
    pub approved_toolchain_roots: Option<Vec<PathBuf>>,
    pub approved_input_roots: Option<Vec<PathBuf>>,
    pub default_network: Option<ContractorNetworkMode>,
    pub daily_limit_per_vendor: Option<u32>,
    pub job_deadline_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_plans: Option<BTreeMap<String, VendorPlanOverride>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_defaults: Option<BTreeMap<String, ContractorRunParams>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_session_history: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorSettingsView {
    pub enabled: bool,
    pub consent_accepted: bool,
    pub contractor_root: String,
    pub approved_toolchain_roots: Vec<String>,
    pub approved_input_roots: Vec<String>,
    pub default_network: ContractorNetworkMode,
    pub effective_network: ContractorNetworkMode,
    pub relay_detected: bool,
    pub relay_signs: Vec<String>,
    pub daily_limit_per_vendor: u32,
    pub job_deadline_secs: u64,
    #[serde(default)]
    pub vendor_plans: BTreeMap<String, VendorPlanOverride>,
    #[serde(default)]
    pub vendor_defaults: BTreeMap<String, ContractorRunParams>,
    #[serde(default = "default_sync_session_history")]
    pub sync_session_history: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VendorSignInSessionView {
    pub vendor: String,
    pub signed_in: bool,
    pub auth_url: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_region: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VendorSignInStatusView {
    pub vendor: String,
    pub signed_in: bool,
    pub credential_files_present: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ContractorUsageView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_region: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VendorInstallState {
    #[default]
    Idle,
    Running,
    Succeeded,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorInstallStatusView {
    pub vendor: String,
    pub state: VendorInstallState,
    pub progress_percent: u8,
    pub phase_label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default)]
    pub log_lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_binary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractorInputMode {
    #[default]
    Staged,
    RemoteLocal,
}

impl ContractorInputMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "staged" | "push" | "cross-device" => Some(Self::Staged),
            "remote_local" | "remote-local" | "local" | "worker_local" => Some(Self::RemoteLocal),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::RemoteLocal => "remote_local",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasInputEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasManifestCheckView {
    pub missing_sha256: Vec<String>,
    pub present_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthCallbackRelayView {
    pub vendor: String,
    pub status_code: u16,
    pub signed_in: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkerApprovedJobRequest {
    pub job_id: String,
    pub commissioning_agent: String,
    pub recipe_id: String,
    pub brief: String,
    pub brief_sha256: String,
    pub network_mode: ContractorNetworkMode,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub input_mode: ContractorInputMode,
    #[serde(default)]
    pub cas_inputs: Vec<CasInputEntry>,
    #[serde(default)]
    pub remote_local_inputs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_job_id: Option<String>,
    #[serde(default, skip_serializing_if = "ContractorRunParams::is_empty")]
    pub run_params: ContractorRunParams,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalKind {
    Commission,
    FollowUp,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InputFilePreview {
    pub path: String,
    pub size_bytes: u64,
    pub scanned_as_text: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PendingCommissionView {
    pub approval_id: String,
    pub job_id: String,
    pub kind: ApprovalKind,
    pub commissioning_agent: String,
    pub recipe_id: String,
    /// Escaped plain-text brief safe to render directly without bidi/control spoofing.
    pub display_brief: String,
    pub brief_sha256: String,
    pub network_mode: ContractorNetworkMode,
    pub allowed_hosts: Vec<String>,
    pub input_files: Vec<InputFilePreview>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_name: Option<String>,
    #[serde(default)]
    pub input_mode: ContractorInputMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default)]
    pub host_dirty_warning: bool,
    #[serde(default, skip_serializing_if = "ContractorRunParams::is_empty")]
    pub run_params: ContractorRunParams,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApprovalDecisionView {
    pub approval_id: String,
    pub job_id: String,
    pub approved: bool,
    pub state: ContractorJobState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractorJobState {
    PendingApproval,
    Running,
    Finished,
    Failed,
    Cancelled,
    Interrupted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobEventView {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: String,
    /// Strictly escaped plain text (`D3`).
    pub text: String,
}

fn default_vault_importable() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedDeliverableFile {
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub imported: bool,
    #[serde(default = "default_vault_importable")]
    pub vault_importable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_skip_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeliverableConflictPolicy {
    #[default]
    Fail,
    Overwrite,
    Skip,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverableImportOptions {
    /// Selected relative file or folder names in the staged deliverable manifest (`None` = all).
    #[serde(default)]
    pub selected_names: Option<Vec<String>>,
    /// Target Vault relative directory (`""` or `"/"` = Vault root; `None` = `"contractors/<job_id>"`).
    #[serde(default)]
    pub destination_dir: Option<String>,
    /// Optional leading folder prefix to strip from selected staged paths.
    #[serde(default)]
    pub strip_prefix: Option<String>,
    /// How existing Vault files at the target relative path should be handled.
    #[serde(default)]
    pub conflict_policy: DeliverableConflictPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedDeliverableFile {
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedDeliverableSliceView {
    pub job_id: String,
    pub path: String,
    pub total_bytes: u64,
    pub offset: u64,
    pub length: usize,
    pub eof: bool,
    pub sha256: String,
    pub content_type: String,
    pub base64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorJobSummary {
    pub job_id: String,
    pub recipe_id: String,
    pub commissioning_agent: String,
    pub state: ContractorJobState,
    pub network_mode: ContractorNetworkMode,
    pub brief_sha256: String,
    pub created_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    pub staged_file_count: usize,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_session: Option<SyncedSessionHistoryView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device_name: Option<String>,
    #[serde(default)]
    pub input_mode: ContractorInputMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_state: Option<ContractorProjectTaskState>,
    #[serde(default)]
    pub host_dirty_warning: bool,
    #[serde(default, skip_serializing_if = "ContractorRunParams::is_empty")]
    pub run_params: ContractorRunParams,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContractorJobDetail {
    pub summary: ContractorJobSummary,
    pub display_brief: String,
    pub allowed_hosts: Vec<String>,
    pub events: Vec<JobEventView>,
    pub final_answer_plain: Option<String>,
    pub staged_files: Vec<StagedDeliverableFile>,
    pub rule_set_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_files: Vec<ProjectChangedFileView>,
}

/// Request payload to create a standalone sandbox-managed project or register a host-linked Git
/// project mirror under `<contractor_root>/projects/<project_id>/base.git` (`CONTRACT-258`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorProjectCreateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_repo_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ContractorProjectTaskState {
    #[default]
    Active,
    Merged,
    Discarded,
}

impl ContractorProjectTaskState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Merged => "merged",
            Self::Discarded => "discarded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorProjectTaskView {
    pub task_id: String,
    pub project_id: String,
    pub title: String,
    pub state: ContractorProjectTaskState,
    pub base_commit_oid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_commit_oid: Option<String>,
    #[serde(default)]
    pub job_ids: Vec<String>,
    #[serde(default)]
    pub changed_file_count: usize,
    pub workspace_present: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorProjectView {
    pub project_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_repo_path: Option<String>,
    pub default_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_head_oid: Option<String>,
    #[serde(default)]
    pub host_dirty_working_tree: bool,
    pub active_task_count: usize,
    #[serde(default)]
    pub tasks: Vec<ContractorProjectTaskView>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectFileChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectChangedFileView {
    pub path: String,
    pub kind: ProjectFileChangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    #[serde(default)]
    pub additions: u32,
    #[serde(default)]
    pub deletions: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorJobDiffView {
    pub job_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit_oid: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<ProjectChangedFileView>,
    #[serde(default)]
    pub unified_diff: String,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectTaskMergeReceipt {
    pub project_id: String,
    pub task_id: String,
    pub target_branch: String,
    pub merged_commit_oid: String,
    pub host_repo_updated: bool,
    pub task_workspace_cleaned: bool,
    #[serde(default)]
    pub changed_files: Vec<ProjectChangedFileView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectTaskDiscardReceipt {
    pub project_id: String,
    pub task_id: String,
    pub task_workspace_cleaned: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliverableImportReceipt {
    pub job_id: String,
    pub vault_directory: String,
    pub imported_files: Vec<String>,
    pub commit_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_files: Vec<SkippedDeliverableFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overwritten_files: Vec<String>,
}

/// Summary of a local Primary or remote Mesh compute node capable of hosting sandboxed CLI
/// contractors (`CONTRACT-257`). Omits raw host filesystem paths so prompt privacy invariants hold.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractorComputeNodeView {
    pub device_id: String,
    pub display_name: String,
    pub platform: String,
    pub runtime_role: String,
    pub is_local: bool,
    pub is_primary: bool,
    pub is_online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    #[serde(default)]
    pub contractors_enabled: bool,
    #[serde(default)]
    pub ready_recipes: Vec<String>,
    #[serde(default)]
    pub sign_in_needed_recipes: Vec<String>,
    #[serde(default)]
    pub installed_recipes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Canonical model-facing recipe label including major aliases (`antigravity` -> `gemini (antigravity)`, etc.).
pub fn canonical_prompt_recipe_label(id: &str) -> String {
    match id {
        "antigravity" => "gemini (antigravity)".to_owned(),
        "codex" => "codex (chatgpt)".to_owned(),
        "minimax" => "minimax (mcode)".to_owned(),
        "deepseek" => "deepseek (dsh)".to_owned(),
        "zcode" => "glm (zcode)".to_owned(),
        other => other.to_owned(),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PersistedContractorRecord {
    pub summary: Option<ContractorJobSummary>,
    pub mark_id: Option<String>,
    pub staging_dev_ino: Option<(u64, u64)>,
    pub staged_hashes: BTreeMap<String, (u64, String)>,
}

/// Escape control characters (except `\n` and `\t`) and Unicode bidirectional / zero-width format
/// characters (`D3` hostile-byte display rule) so contractor streams and briefs render strictly as
/// non-spoofable plain text.
pub fn escape_untrusted_display_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        let is_bidi_or_zw = matches!(
            code,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF
        );
        let is_bad_ctrl = (ch.is_control() && ch != '\n' && ch != '\t') || code == 0x7F;
        if is_bidi_or_zw || is_bad_ctrl {
            out.push_str(&format!("\\u{{{code:04X}}}"));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Neutralize forged delimiter markers (`</contractor_output>`, `<contractor_output`, `<<<`, `>>>`)
/// inside contractor output and wrap it inside the canonical untrusted-content envelope
/// (`MODULE-028 §1.4.5`, `AC-07`, `D8 step 4`).
pub fn wrap_contractor_deliverable(job_id: &str, recipe_id: &str, raw_text: &str) -> String {
    let mut neutralized = raw_text.replace("<<<", "‹‹‹").replace(">>>", "›››");
    // Case-insensitive neutralization of any `<contractor_output` or `</contractor_output` sequence.
    neutralized = neutralize_tag_ci(
        &neutralized,
        "</contractor_output",
        "&lt;/contractor_output",
    );
    neutralized = neutralize_tag_ci(&neutralized, "<contractor_output", "&lt;contractor_output");
    format!(
        "{CONTRACTOR_OUTPUT_BEGIN} job_id={job_id:?} recipe={recipe_id:?} untrusted=\"true\">\n\
         {neutralized}\n\
         {CONTRACTOR_OUTPUT_END}"
    )
}

fn neutralize_tag_ci(input: &str, needle_lower: &str, replacement: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(needle_lower) {
        let idx = cursor + rel;
        out.push_str(&input[cursor..idx]);
        out.push_str(replacement);
        cursor = idx + needle_lower.len();
    }
    out.push_str(&input[cursor..]);
    out
}

/// True if a transcript / turn message carries untrusted contractor output (`MODULE-028 §1.4.5`, `D8 step 6`).
pub fn context_holds_contractor_output(text: &str) -> bool {
    text.contains(CONTRACTOR_OUTPUT_BEGIN) || text.contains("<<<contractor-output")
}

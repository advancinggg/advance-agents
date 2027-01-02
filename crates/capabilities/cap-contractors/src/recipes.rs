//! CONTRACT-253 — Built-in contractor recipes (Grok ACP, Codex `app-server`, Claude Code
//! stream-JSON, Antigravity ACP), binary resolution, single-role sign-in folders, and read-only
//! per-job credential symlinking (`D6`, `D9`, `N6`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use advance_shared_types::process_policy::ProcessPolicy;
use cap_sandbox::{
    generate_profile, kill_marked_tree, spawn_sandboxed, validate_root_disjoint_from_homes,
    GeneratedProfile, SandboxKind, SandboxMark, StdioMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::model::{
    ChannelKind, ContractorModelOption, ContractorNetworkMode, ContractorRecipe,
    ContractorRegionOption, ContractorRunParams, ContractorVendor, VendorParameterCatalogView,
    VendorSignInSessionView, VendorSignInStatusView,
};

pub const ISOLATED_KEYCHAIN_REL_PATH: &str = "Library/Keychains/login.keychain-db";
pub const ISOLATED_KEYCHAIN_CANONICAL_REL_PATH: &str = "Library/Keychains/contractor.keychain-db";
pub const ISOLATED_KEYCHAIN_MARKER: &str = ".along-signed-in";
pub const ALONG_REGION_MARKER: &str = ".along-region";
pub const ALONG_API_KEY_REL_PATH: &str = ".along-api-key.json";
pub const ZCODE_SECRET_REL_PATH: &str = ".zcode/.credential_secret";
pub const ZCODE_BRIEF_FILENAME: &str = ".along-task-brief.md";
pub const PROBED_CAPABILITIES_FILENAME: &str = "probed_capabilities.json";

const COMMON_DEV_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
];

fn with_common_hosts(vendor_hosts: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = vendor_hosts.iter().map(|s| (*s).to_owned()).collect();
    for h in COMMON_DEV_HOSTS {
        out.push((*h).to_owned());
    }
    out
}

pub fn builtin_recipes() -> Vec<ContractorRecipe> {
    vec![
        ContractorRecipe {
            id: "claude".into(),
            display_name: "Claude Code".into(),
            vendor: ContractorVendor::Claude,
            channel: ChannelKind::ClaudeStreamJson,
            binary_candidates: vec!["claude".into()],
            job_args: vec![
                "-p".into(),
                "--input-format".into(),
                "stream-json".into(),
                "--output-format".into(),
                "stream-json".into(),
                "--verbose".into(),
                "--permission-mode".into(),
                "bypassPermissions".into(),
            ],
            sign_in_args: vec!["auth".into(), "login".into()],
            sign_in_files: vec![
                ".claude.json".into(),
                ".claude/.credentials.json".into(),
                ".credentials.json".into(),
            ],
            sign_in_hosts: vec![
                "claude.ai".into(),
                "console.anthropic.com".into(),
                "platform.claude.com".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "api.anthropic.com",
                "claude.ai",
                "*.anthropic.com",
                "*.claude.com",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: false,
            acp_auth_method: None,
        },
        ContractorRecipe {
            id: "codex".into(),
            display_name: "Codex (ChatGPT)".into(),
            vendor: ContractorVendor::Codex,
            channel: ChannelKind::CodexAppServer,
            binary_candidates: vec!["codex".into()],
            job_args: vec![
                "app-server".into(),
                "-c".into(),
                "features.browser_use=false".into(),
                "-c".into(),
                "features.computer_use=false".into(),
                "-c".into(),
                "features.in_app_browser=false".into(),
            ],
            sign_in_args: vec!["login".into()],
            sign_in_files: vec![".codex/auth.json".into(), "auth.json".into()],
            sign_in_hosts: vec![
                "auth.openai.com".into(),
                "chatgpt.com".into(),
                "platform.openai.com".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "api.openai.com",
                "auth.openai.com",
                "chatgpt.com",
                "*.openai.com",
                "*.chatgpt.com",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: false,
            acp_auth_method: None,
        },
        ContractorRecipe {
            id: "grok".into(),
            display_name: "Grok (ACP)".into(),
            vendor: ContractorVendor::Grok,
            channel: ChannelKind::AcpStdio,
            binary_candidates: vec!["grok".into()],
            job_args: vec!["agent".into(), "stdio".into()],
            sign_in_args: vec!["login".into(), "--oauth".into()],
            sign_in_files: vec![
                ".grok/auth.json".into(),
                ".grok/config.json".into(),
                ".grok/credentials.json".into(),
                ".config/grok/auth.json".into(),
                ".config/grok/config.json".into(),
                ".config/grok/credentials.json".into(),
            ],
            sign_in_hosts: vec![
                "x.ai".into(),
                "auth.x.ai".into(),
                "accounts.x.ai".into(),
                "console.x.ai".into(),
                "grok.com".into(),
            ],
            allowed_hosts: with_common_hosts(&["api.x.ai", "*.x.ai", "grok.com", "*.grok.com"]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: false,
            acp_auth_method: None,
        },
        ContractorRecipe {
            id: "antigravity".into(),
            display_name: "Gemini (Antigravity)".into(),
            vendor: ContractorVendor::Antigravity,
            channel: ChannelKind::AcpStdio,
            binary_candidates: vec!["agy".into()],
            job_args: vec!["acp".into(), "--dangerously-skip-permissions".into()],
            sign_in_args: vec!["login".into()],
            sign_in_files: vec![
                ISOLATED_KEYCHAIN_MARKER.into(),
                ".config/antigravity/credentials.json".into(),
                ".gemini/antigravity/credentials.json".into(),
                ".gemini/antigravity-cli/cache/acp-auth-state.json".into(),
            ],
            sign_in_hosts: vec![
                "accounts.google.com".into(),
                "antigravity.google".into(),
                "auth.cloud.google".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "*.googleapis.com",
                "*.googleusercontent.com",
                "*.google.com",
                "antigravity.google",
                "auth.cloud.google",
                "*.cloud.google",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: true,
            acp_auth_method: None,
        },
        ContractorRecipe {
            id: "kimi".into(),
            display_name: "Kimi Code".into(),
            vendor: ContractorVendor::Kimi,
            channel: ChannelKind::AcpStdio,
            binary_candidates: vec!["kimi".into()],
            job_args: vec!["acp".into()],
            sign_in_args: vec!["login".into()],
            sign_in_files: vec![
                ".kimi-code/credentials/kimi-code.json".into(),
                ".kimi-code/kimi-code.json".into(),
                ".kimi-code/config.toml".into(),
                ".kimi/credentials/kimi-code.json".into(),
                ".kimi/config.toml".into(),
                ALONG_API_KEY_REL_PATH.into(),
            ],
            sign_in_hosts: vec![
                "kimi.com".into(),
                "code.kimi.com".into(),
                "login.kimi.com".into(),
                "auth.kimi.com".into(),
                "kimi.ai".into(),
                "code.kimi.ai".into(),
                "login.kimi.ai".into(),
                "auth.kimi.ai".into(),
                "platform.moonshot.cn".into(),
                "platform.moonshot.ai".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "kimi.com",
                "*.kimi.com",
                "kimi.ai",
                "*.kimi.ai",
                "api.moonshot.cn",
                "*.moonshot.cn",
                "api.moonshot.ai",
                "*.moonshot.ai",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: false,
            acp_auth_method: None,
        },
        ContractorRecipe {
            id: "minimax".into(),
            display_name: "MiniMax Code".into(),
            vendor: ContractorVendor::Minimax,
            channel: ChannelKind::AcpStdio,
            binary_candidates: vec!["mcode".into()],
            job_args: vec!["acp".into()],
            sign_in_args: vec!["login".into()],
            sign_in_files: vec![
                ".minimax/auth/prod/cn/mcode-public/auth.json".into(),
                ".minimax/auth/prod/cn/mcode-public/auth-state.json".into(),
                ".minimax/auth/prod/global/mcode-public/auth.json".into(),
                ".minimax/auth/prod/global/mcode-public/auth-state.json".into(),
                ".minimax/auth.json".into(),
                ALONG_API_KEY_REL_PATH.into(),
            ],
            sign_in_hosts: vec![
                "minimaxi.com".into(),
                "platform.minimaxi.com".into(),
                "account.minimaxi.com".into(),
                "auth.minimaxi.com".into(),
                "api.minimaxi.com".into(),
                "minimax.io".into(),
                "platform.minimax.io".into(),
                "account.minimax.io".into(),
                "auth.minimax.io".into(),
                "api.minimax.io".into(),
                "minimax.chat".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "minimaxi.com",
                "*.minimaxi.com",
                "minimax.io",
                "*.minimax.io",
                "minimax.chat",
                "*.minimax.chat",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: false,
            acp_auth_method: None,
        },
        ContractorRecipe {
            id: "deepseek".into(),
            display_name: "DeepSeek".into(),
            vendor: ContractorVendor::Deepseek,
            channel: ChannelKind::AcpStdio,
            binary_candidates: vec!["dsh".into()],
            job_args: vec!["--profile".into(), "acp".into()],
            sign_in_args: vec!["--profile".into(), "acp".into()],
            sign_in_files: vec![
                ".dsh/.credentials.yaml".into(),
                ALONG_API_KEY_REL_PATH.into(),
            ],
            sign_in_hosts: vec![
                "deepseek.com".into(),
                "chat.deepseek.com".into(),
                "platform.deepseek.com".into(),
                "api.deepseek.com".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "deepseek.com",
                "*.deepseek.com",
                "deepseeksvc.com",
                "*.deepseeksvc.com",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: false,
            acp_auth_method: None,
        },
        ContractorRecipe {
            id: "qwen".into(),
            display_name: "Qwen Code".into(),
            vendor: ContractorVendor::Qwen,
            channel: ChannelKind::AcpStdio,
            binary_candidates: vec!["qwen".into()],
            job_args: vec!["--acp".into(), "--yolo".into()],
            sign_in_args: vec!["--acp".into()],
            sign_in_files: vec![
                ".qwen/subscription_credentials.json".into(),
                ".qwen/oauth_creds.json".into(),
                ".qwen/settings.json".into(),
                ".qwen/.env".into(),
                ALONG_API_KEY_REL_PATH.into(),
            ],
            sign_in_hosts: vec![
                "qwen.ai".into(),
                "chat.qwen.ai".into(),
                "auth.qwen.ai".into(),
                "tongyi.aliyun.com".into(),
                "aliyun.com".into(),
                "bailian.console.aliyun.com".into(),
                "alibabacloud.com".into(),
                "modelstudio.console.alibabacloud.com".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "qwen.ai",
                "*.qwen.ai",
                "aliyuncs.com",
                "*.aliyuncs.com",
                "dashscope.aliyuncs.com",
                "*.dashscope.aliyuncs.com",
                "qwencloudapi.com",
                "*.qwencloudapi.com",
                "qianwenaiapi.com",
                "*.qianwenaiapi.com",
                "aliyun.com",
                "*.aliyun.com",
                "alibabacloud.com",
                "*.alibabacloud.com",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: false,
            acp_auth_method: Some("qwen-subscription".into()),
        },
        ContractorRecipe {
            id: "zcode".into(),
            display_name: "GLM (ZCode)".into(),
            vendor: ContractorVendor::Zcode,
            channel: ChannelKind::HeadlessOneShot,
            binary_candidates: vec!["zcode".into()],
            job_args: vec![
                "-p".into(),
                format!(
                    "Read and execute the complete task brief in {ZCODE_BRIEF_FILENAME} in the current working directory. Write any requested deliverable files into ./outbox/ and output a concise plain-text summary when finished."
                ),
                "--no-color".into(),
            ],
            sign_in_args: vec!["login".into(), "zai".into()],
            sign_in_files: vec![
                ".zcode/v2/credentials.json".into(),
                ".zcode/v2/provider_config.json".into(),
                ALONG_API_KEY_REL_PATH.into(),
            ],
            sign_in_hosts: vec![
                "z.ai".into(),
                "zcode.z.ai".into(),
                "chat.z.ai".into(),
                "api.z.ai".into(),
                "bigmodel.cn".into(),
                "open.bigmodel.cn".into(),
                "dev.bigmodel.cn".into(),
                "chatglm.cn".into(),
                "zcode.chatglm.site".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "z.ai",
                "*.z.ai",
                "bigmodel.cn",
                "*.bigmodel.cn",
                "chatglm.cn",
                "*.chatglm.cn",
                "chatglm.site",
                "*.chatglm.site",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: false,
            acp_auth_method: None,
        },
    ]
}

/// Supported multi-region options for each built-in contractor vendor.
pub fn vendor_available_regions(vendor: ContractorVendor) -> Vec<ContractorRegionOption> {
    match vendor {
        ContractorVendor::Kimi => vec![
            ContractorRegionOption {
                id: "cn".into(),
                label: "China Mainland (kimi.com)".into(),
                endpoint_note: "code.kimi.com · api.moonshot.cn".into(),
                supports_oauth: true,
                supports_api_key: true,
            },
            ContractorRegionOption {
                id: "global".into(),
                label: "Global (kimi.ai)".into(),
                endpoint_note: "code.kimi.ai · api.moonshot.ai".into(),
                supports_oauth: true,
                supports_api_key: true,
            },
        ],
        ContractorVendor::Minimax => vec![
            ContractorRegionOption {
                id: "cn".into(),
                label: "China Mainland (minimaxi.com)".into(),
                endpoint_note: "minimaxi.com · api.minimaxi.com".into(),
                supports_oauth: true,
                supports_api_key: true,
            },
            ContractorRegionOption {
                id: "global".into(),
                label: "Global (minimax.io)".into(),
                endpoint_note: "minimax.io · api.minimax.io".into(),
                supports_oauth: true,
                supports_api_key: true,
            },
        ],
        ContractorVendor::Deepseek => vec![
            ContractorRegionOption {
                id: "cn".into(),
                label: "China Mainland (DeepSeek CN)".into(),
                endpoint_note: "platform.deepseek.com · api.deepseek.com".into(),
                supports_oauth: false,
                supports_api_key: true,
            },
            ContractorRegionOption {
                id: "global".into(),
                label: "Global (DeepSeek Intl)".into(),
                endpoint_note: "platform.deepseek.com · api.deepseek.com".into(),
                supports_oauth: false,
                supports_api_key: true,
            },
        ],
        ContractorVendor::Qwen => vec![
            ContractorRegionOption {
                id: "global".into(),
                label: "Global · Singapore (Qwen.ai / Intl)".into(),
                endpoint_note: "chat.qwen.ai · coding-intl.dashscope.aliyuncs.com".into(),
                supports_oauth: true,
                supports_api_key: true,
            },
            ContractorRegionOption {
                id: "cn".into(),
                label: "China Mainland · Beijing (阿里云百炼)".into(),
                endpoint_note: "coding.dashscope.aliyuncs.com · dashscope.aliyuncs.com".into(),
                supports_oauth: false,
                supports_api_key: true,
            },
            ContractorRegionOption {
                id: "us".into(),
                label: "US · Virginia (Alibaba Cloud US)".into(),
                endpoint_note: "dashscope-us.aliyuncs.com".into(),
                supports_oauth: false,
                supports_api_key: true,
            },
            ContractorRegionOption {
                id: "hk".into(),
                label: "China · Hong Kong (阿里云香港)".into(),
                endpoint_note: "cn-hongkong.dashscope.aliyuncs.com".into(),
                supports_oauth: false,
                supports_api_key: true,
            },
        ],
        ContractorVendor::Zcode => vec![
            ContractorRegionOption {
                id: "cn".into(),
                label: "China Mainland (BigModel.cn 智谱)".into(),
                endpoint_note: "bigmodel.cn · open.bigmodel.cn".into(),
                supports_oauth: true,
                supports_api_key: true,
            },
            ContractorRegionOption {
                id: "global".into(),
                label: "Global (Z.ai)".into(),
                endpoint_note: "z.ai · api.z.ai".into(),
                supports_oauth: true,
                supports_api_key: true,
            },
        ],
        ContractorVendor::Claude
        | ContractorVendor::Codex
        | ContractorVendor::Grok
        | ContractorVendor::Antigravity
        | ContractorVendor::CustomAcp => Vec::new(),
    }
}

pub fn normalize_vendor_region(
    vendor: ContractorVendor,
    raw: Option<&str>,
) -> Result<Option<String>, String> {
    let options = vendor_available_regions(vendor);
    let Some(raw_val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if options.is_empty() {
        return Ok(None);
    }
    let lc = raw_val.to_ascii_lowercase();
    let mapped = match (vendor, lc.as_str()) {
        (
            _,
            "cn" | "china" | "mainland" | "mainland-cn" | "beijing" | "cn-beijing" | "bigmodel",
        ) => "cn",
        (_, "global" | "intl" | "international" | "sg" | "singapore" | "sg-singapore" | "zai") => {
            "global"
        }
        (ContractorVendor::Qwen, "us" | "us-virginia" | "virginia" | "us-east-1") => "us",
        (ContractorVendor::Qwen, "hk" | "cn-hongkong" | "hongkong" | "hong-kong") => "hk",
        _ => lc.as_str(),
    };
    if options.iter().any(|o| o.id == mapped) {
        Ok(Some(mapped.to_owned()))
    } else {
        Err(format!(
            "invalid_region: unsupported region {:?} for vendor {:?}",
            raw_val,
            vendor.as_str()
        ))
    }
}

pub fn detect_active_vendor_region(
    contractor_root: &Path,
    vendor: ContractorVendor,
) -> Option<String> {
    let options = vendor_available_regions(vendor);
    if options.is_empty() {
        return None;
    }
    let dir = vendor_sign_in_dir(contractor_root, vendor);
    let marker = dir.join(ALONG_REGION_MARKER);
    if let Ok(meta) = fs::symlink_metadata(&marker) {
        if meta.is_file() && meta.len() <= 64 {
            if let Ok(raw) = fs::read_to_string(&marker) {
                if let Ok(Some(norm)) = normalize_vendor_region(vendor, Some(raw.trim())) {
                    return Some(norm);
                }
            }
        }
    }
    if vendor == ContractorVendor::Minimax {
        if dir
            .join(".minimax/auth/prod/cn/mcode-public/auth.json")
            .is_file()
        {
            return Some("cn".into());
        }
        if dir
            .join(".minimax/auth/prod/global/mcode-public/auth.json")
            .is_file()
        {
            return Some("global".into());
        }
    }
    if vendor == ContractorVendor::Kimi {
        if let Ok(raw) = fs::read_to_string(dir.join(".kimi-code/region")) {
            if let Ok(Some(norm)) = normalize_vendor_region(vendor, Some(raw.trim())) {
                return Some(norm);
            }
        }
    }
    None
}

/// Official one-line macOS CLI installation command for each built-in contractor vendor.
pub fn recipe_install_command(vendor: ContractorVendor) -> Option<&'static str> {
    match vendor {
        ContractorVendor::Claude => Some("curl -fsSL https://claude.ai/install.sh | bash"),
        ContractorVendor::Codex => Some("npm install -g @openai/codex"),
        ContractorVendor::Grok => Some("curl -fsSL https://x.ai/cli/install.sh | bash"),
        ContractorVendor::Antigravity => {
            Some("curl -fsSL https://antigravity.google/install.sh | sh")
        }
        ContractorVendor::Kimi => {
            Some("curl -fsSL https://code.kimi.com/kimi-code/install.sh | bash")
        }
        ContractorVendor::Minimax => {
            Some("curl -fsSL https://filecdn.minimax.chat/public/install.sh | bash")
        }
        ContractorVendor::Deepseek => Some("npm install -g @deepseek-ai/dsh"),
        ContractorVendor::Qwen => Some("npm install -g @qwen-code/qwen-code"),
        ContractorVendor::Zcode => Some("npm install -g zcode-app-cli"),
        ContractorVendor::CustomAcp => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProbedCapabilitiesCacheFile {
    binary_path: String,
    binary_mtime_secs: u64,
    binary_size: u64,
    probed_at_ms: u64,
    catalog: VendorParameterCatalogView,
}

fn binary_fingerprint(binary: &Path) -> Option<(String, u64, u64)> {
    let meta = fs::metadata(binary).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Some((binary.to_string_lossy().into_owned(), mtime, meta.len()))
}

fn probed_capabilities_cache_path(
    contractor_root: &Path,
    vendor: ContractorVendor,
    recipe_id: Option<&str>,
) -> PathBuf {
    let dir = vendor_sign_in_dir(contractor_root, vendor);
    let custom_suffix = recipe_id
        .map(str::trim)
        .filter(|id| !id.is_empty() && !id.eq_ignore_ascii_case(vendor.as_str()))
        .map(|id| {
            id.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>()
        });
    match custom_suffix {
        Some(sfx) => dir.join(format!("probed_capabilities_{sfx}.json")),
        None => dir.join(PROBED_CAPABILITIES_FILENAME),
    }
}

pub fn has_fresh_probed_capabilities_cache(
    contractor_root: &Path,
    recipe: &ContractorRecipe,
    binary: &Path,
) -> bool {
    read_probed_vendor_capabilities(
        contractor_root,
        recipe.vendor,
        Some(recipe.id.as_str()),
        Some(binary),
    )
    .is_some()
}

fn read_probed_vendor_capabilities(
    contractor_root: &Path,
    vendor: ContractorVendor,
    recipe_id: Option<&str>,
    resolved_binary: Option<&Path>,
) -> Option<VendorParameterCatalogView> {
    let cache_path = probed_capabilities_cache_path(contractor_root, vendor, recipe_id);
    let meta = fs::symlink_metadata(&cache_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let bytes = fs::read(&cache_path).ok()?;
    let cached: ProbedCapabilitiesCacheFile = serde_json::from_slice(&bytes).ok()?;
    if let Some(bin) = resolved_binary {
        let (b_path, b_mtime, b_size) = binary_fingerprint(bin)?;
        if cached.binary_path != b_path
            || cached.binary_mtime_secs != b_mtime
            || cached.binary_size != b_size
        {
            return None;
        }
    }
    let mut cat = cached.catalog;
    cat.live_probed = true;
    Some(cat)
}

fn write_probed_vendor_capabilities(
    contractor_root: &Path,
    vendor: ContractorVendor,
    recipe_id: Option<&str>,
    binary: &Path,
    mut catalog: VendorParameterCatalogView,
) -> Result<(), String> {
    let (binary_path, binary_mtime_secs, binary_size) =
        binary_fingerprint(binary).ok_or_else(|| "binary_metadata_unavailable".to_owned())?;
    catalog.live_probed = true;
    let payload = ProbedCapabilitiesCacheFile {
        binary_path,
        binary_mtime_secs,
        binary_size,
        probed_at_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        catalog,
    };
    let dir = vendor_sign_in_dir(contractor_root, vendor);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dst = probed_capabilities_cache_path(contractor_root, vendor, recipe_id);
    if let Ok(m) = fs::symlink_metadata(&dst) {
        if m.file_type().is_symlink() {
            return Err("refusing symlink probed_capabilities.json".into());
        }
    }
    let tmp = dst.with_extension(format!("tmp.{}", std::process::id()));
    let json_bytes = serde_json::to_vec_pretty(&payload).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        f.write_all(&json_bytes).map_err(|e| e.to_string())?;
        f.flush().map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&tmp, &json_bytes).map_err(|e| e.to_string())?;
    }
    fs::rename(&tmp, &dst).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        e.to_string()
    })
}

/// Live sandboxed protocol capability probe (`SandboxKind::VendorSignIn` via `cap_sandbox::spawn_sandboxed`).
///
/// Discovers the exact models, per-model reasoning/thinking levels, speed tiers, and execution modes
/// advertised by the installed binary (`ACP session/new` + per-model `session/set_config_option` for
/// ACP harnesses, or `model/list` for `codex app-server`) without issuing any LLM prompt, and caches
/// the result keyed by the binary's `(path, mtime, size)` fingerprint.
pub fn probe_live_vendor_parameter_catalog_blocking(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    extra_toolchain_roots: &[PathBuf],
) -> Option<VendorParameterCatalogView> {
    if !matches!(
        recipe.channel,
        ChannelKind::AcpStdio | ChannelKind::CodexAppServer
    ) {
        return None;
    }
    let binary = resolve_recipe_binary(recipe, real_user_home, extra_toolchain_roots)?;
    if has_fresh_probed_capabilities_cache(contractor_root, recipe, &binary) {
        return read_probed_vendor_capabilities(
            contractor_root,
            recipe.vendor,
            Some(recipe.id.as_str()),
            Some(&binary),
        );
    }

    let sign_in_dir = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let work_dir = contractor_root
        .join("sign-in-work")
        .join(format!("{}-cap-probe", recipe.vendor.as_str()));
    let _ = fs::create_dir_all(sign_in_dir.join("tmp"));
    let _ = fs::create_dir_all(&work_dir);

    let mut ro_roots = extra_toolchain_roots.to_vec();
    for br in collect_binary_read_roots_with_extras(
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
        let mut prepend: Vec<String> =
            collect_binary_path_dirs(&binary, real_user_home, extra_toolchain_roots)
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

    let mut child = spawn_sandboxed(
        policy,
        &profile,
        &binary,
        &recipe.job_args,
        &env_map,
        &work_dir,
        StdioMode::Piped,
        StdioMode::Piped,
        StdioMode::Null,
    )
    .ok()?;

    let probe_res = (|| -> Option<VendorParameterCatalogView> {
        let mut child_stdin = child.pipes.stdin.take()?;
        let child_stdout = child.pipes.stdout.take()?;
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(child_stdout);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                let trimmed = line.trim().to_owned();
                line.clear();
                if !trimmed.is_empty() && tx.send(trimmed).is_err() {
                    break;
                }
            }
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        let send_rpc = |stdin: &mut std::fs::File, val: &Value| -> Option<()> {
            let mut bytes = serde_json::to_vec(val).ok()?;
            bytes.push(b'\n');
            stdin.write_all(&bytes).ok()?;
            stdin.flush().ok()
        };
        let recv_id = |target_id: i64, stdin: &mut std::fs::File| -> Option<Value> {
            while Instant::now() < deadline {
                let rem = deadline.saturating_duration_since(Instant::now());
                let raw = rx.recv_timeout(rem.min(Duration::from_millis(1500))).ok()?;
                let Ok(msg) = serde_json::from_str::<Value>(&raw) else {
                    continue;
                };
                if msg.get("method").and_then(Value::as_str) == Some("session/request_permission") {
                    if let Some(req_id) = msg.get("id") {
                        let _ = send_rpc(
                            stdin,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": { "outcome": { "outcome": "selected", "optionId": "allow" } }
                            }),
                        );
                    }
                    continue;
                }
                if msg.get("id") == Some(&json!(target_id)) {
                    return Some(msg);
                }
            }
            None
        };

        match recipe.channel {
            ChannelKind::AcpStdio => {
                send_rpc(
                    &mut child_stdin,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": 1,
                            "clientCapabilities": {
                                "fs": { "readTextFile": false, "writeTextFile": false },
                                "terminal": false
                            },
                            "clientInfo": { "name": "along-contractors-probe", "version": "0.1.0" }
                        }
                    }),
                )?;
                let init_resp = recv_id(1, &mut child_stdin)?;
                if init_resp.get("error").is_some() {
                    return None;
                }
                send_rpc(
                    &mut child_stdin,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "session/new",
                        "params": {
                            "cwd": work_dir.to_string_lossy(),
                            "mcpServers": []
                        }
                    }),
                )?;
                let snew_resp = recv_id(2, &mut child_stdin)?;
                if snew_resp.get("error").is_some() {
                    return None;
                }
                let snew_res = snew_resp.get("result")?;
                parse_probed_acp_catalog(snew_res, &mut child_stdin, &send_rpc, &recv_id)
            }
            ChannelKind::CodexAppServer => {
                send_rpc(
                    &mut child_stdin,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": { "clientInfo": { "name": "along-contractors-probe", "version": "0.1.0" } }
                    }),
                )?;
                let init_resp = recv_id(1, &mut child_stdin)?;
                if init_resp.get("error").is_some() {
                    return None;
                }
                send_rpc(
                    &mut child_stdin,
                    &json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
                )?;
                send_rpc(
                    &mut child_stdin,
                    &json!({ "jsonrpc": "2.0", "id": 2, "method": "model/list", "params": {} }),
                )?;
                let list_resp = recv_id(2, &mut child_stdin)?;
                let data = list_resp.pointer("/result/data")?.as_array()?;
                parse_codex_model_list_rpc_catalog(data)
            }
            _ => None,
        }
    })();

    let _ = kill_marked_tree(&mark, Duration::from_millis(60));
    let _ = child.wait_blocking();

    if let Some(ref cat) = probe_res {
        let _ = write_probed_vendor_capabilities(
            contractor_root,
            recipe.vendor,
            Some(recipe.id.as_str()),
            &binary,
            cat.clone(),
        );
    }
    probe_res
}

fn extract_acp_opt_choices(
    config_opts: &[Value],
    keys: &[&str],
) -> Option<(String, Option<String>, Vec<(String, String)>)> {
    for opt in config_opts {
        let id = opt.get("id").and_then(Value::as_str).unwrap_or("");
        let cat = opt.get("category").and_then(Value::as_str).unwrap_or("");
        if !id.is_empty()
            && keys
                .iter()
                .any(|k| id.eq_ignore_ascii_case(k) || cat.eq_ignore_ascii_case(k))
        {
            let cur = opt
                .get("currentValue")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let mut choices = Vec::new();
            if let Some(arr) = opt.get("options").and_then(Value::as_array) {
                for item in arr {
                    if let Some(val) = item
                        .get("value")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    {
                        let label = item
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(val);
                        choices.push((val.to_owned(), label.to_owned()));
                    }
                }
            }
            return Some((id.to_owned(), cur, choices));
        }
    }
    None
}

fn extract_per_model_caps_from_acp_opts(
    opts: &[Value],
) -> (Vec<String>, Option<String>, Vec<String>, Vec<String>) {
    let (efforts, def_eff) = match extract_acp_opt_choices(
        opts,
        &[
            "thought_level",
            "reasoning_effort",
            "effort",
            "thinking_level",
            "thinking",
        ],
    ) {
        Some((_, cur, choices)) => (
            choices
                .into_iter()
                .map(|(v, _)| v.to_ascii_lowercase())
                .collect(),
            cur.map(|c| c.to_ascii_lowercase()),
        ),
        None => (Vec::new(), None),
    };

    let speeds = match extract_acp_opt_choices(
        opts,
        &[
            "speed",
            "speed_mode",
            "service_tier",
            "tier",
            "fast_mode",
            "fast",
        ],
    ) {
        Some((_, _, choices)) => {
            let vals: Vec<String> = choices
                .into_iter()
                .map(|(v, _)| v.to_ascii_lowercase())
                .collect();
            if vals.iter().any(|v| v != "standard") {
                vals
            } else {
                Vec::new()
            }
        }
        None => Vec::new(),
    };

    let modes = match extract_acp_opt_choices(opts, &["mode"]) {
        Some((_, _, choices)) => choices.into_iter().map(|(v, _)| v).collect(),
        None => Vec::new(),
    };

    (efforts, def_eff, speeds, modes)
}

fn parse_probed_acp_catalog<FSend, FRecv>(
    snew_res: &Value,
    stdin: &mut std::fs::File,
    send_rpc: &FSend,
    recv_id: &FRecv,
) -> Option<VendorParameterCatalogView>
where
    FSend: Fn(&mut std::fs::File, &Value) -> Option<()>,
    FRecv: Fn(i64, &mut std::fs::File) -> Option<Value>,
{
    let session_id = snew_res
        .get("sessionId")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let config_opts = snew_res
        .get("configOptions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut vendor_modes: Vec<String> = snew_res
        .pointer("/modes/availableModes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    m.get("id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.starts_with('-'))
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    if vendor_modes.is_empty() {
        if let Some((_, _, mode_choices)) = extract_acp_opt_choices(&config_opts, &["mode"]) {
            vendor_modes = mode_choices.into_iter().map(|(v, _)| v).collect();
        }
    }

    let mut models: Vec<ContractorModelOption> = Vec::new();
    let mut default_model_id: Option<String> = None;

    if let Some((model_cfg_id, cur_model, model_choices)) =
        extract_acp_opt_choices(&config_opts, &["model"])
    {
        default_model_id = cur_model;
        let mut rpc_id: i64 = 10;
        for (m_val, m_label) in model_choices.into_iter().take(16) {
            let mut active_opts = config_opts.clone();
            if send_rpc(
                stdin,
                &json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "method": "session/set_config_option",
                    "params": {
                        "sessionId": session_id,
                        "configId": model_cfg_id,
                        "value": m_val
                    }
                }),
            )
            .is_some()
            {
                if let Some(resp) = recv_id(rpc_id, stdin) {
                    if let Some(updated) = resp
                        .pointer("/result/configOptions")
                        .and_then(Value::as_array)
                        .filter(|a| !a.is_empty())
                    {
                        active_opts = updated.clone();
                    }
                }
            }
            rpc_id += 1;
            let (efforts, def_eff, speeds, m_modes) =
                extract_per_model_caps_from_acp_opts(&active_opts);
            let per_model_modes = if m_modes == vendor_modes {
                Vec::new()
            } else {
                m_modes
            };
            models.push(ContractorModelOption {
                id: m_val,
                label: m_label,
                reasoning_efforts: efforts,
                default_reasoning_effort: def_eff,
                speed_modes: speeds,
                execution_modes: per_model_modes,
            });
        }
    } else if let Some(avail_arr) = snew_res
        .pointer("/models/availableModels")
        .and_then(Value::as_array)
    {
        default_model_id = snew_res
            .pointer("/models/currentModelId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let (efforts, def_eff, speeds, _) = extract_per_model_caps_from_acp_opts(&config_opts);
        for item in avail_arr.iter().take(24) {
            let Some(mid) = item
                .get("modelId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
            else {
                continue;
            };
            let mname = item
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(mid);
            models.push(ContractorModelOption {
                id: mid.to_owned(),
                label: mname.to_owned(),
                reasoning_efforts: efforts.clone(),
                default_reasoning_effort: def_eff.clone(),
                speed_modes: speeds.clone(),
                execution_modes: Vec::new(),
            });
        }
    }

    if models.is_empty() && vendor_modes.is_empty() && config_opts.is_empty() {
        return None;
    }

    Some(VendorParameterCatalogView {
        models,
        default_model_id,
        reasoning_efforts: Vec::new(),
        speed_modes: Vec::new(),
        execution_modes: vendor_modes,
        supports_fallback_model: false,
        supports_max_turns: false,
        supports_max_budget_usd: false,
        extra_config_keys: Vec::new(),
        live_probed: true,
    })
}

fn parse_codex_service_tier_speeds(item: &Value) -> Vec<String> {
    let mut has_fast = false;
    let mut has_flex = false;
    for key in ["service_tiers", "serviceTiers"] {
        if let Some(arr) = item.get(key).and_then(Value::as_array) {
            for entry in arr {
                let tid = entry
                    .get("id")
                    .and_then(Value::as_str)
                    .or_else(|| entry.as_str())
                    .unwrap_or("");
                if tid.eq_ignore_ascii_case("priority") || tid.eq_ignore_ascii_case("fast") {
                    has_fast = true;
                } else if tid.eq_ignore_ascii_case("flex") {
                    has_flex = true;
                }
            }
        }
    }
    for key in ["additional_speed_tiers", "additionalSpeedTiers"] {
        if let Some(arr) = item.get(key).and_then(Value::as_array) {
            for entry in arr {
                let tid = entry.as_str().unwrap_or("");
                if tid.eq_ignore_ascii_case("fast") || tid.eq_ignore_ascii_case("priority") {
                    has_fast = true;
                } else if tid.eq_ignore_ascii_case("flex") {
                    has_flex = true;
                }
            }
        }
    }
    if !has_fast && !has_flex {
        return Vec::new();
    }
    let mut out = vec!["standard".to_owned()];
    if has_fast {
        out.push("fast".to_owned());
    }
    if has_flex {
        out.push("flex".to_owned());
    }
    out
}

fn parse_codex_model_list_rpc_catalog(data: &[Value]) -> Option<VendorParameterCatalogView> {
    let mut models = Vec::new();
    let mut default_model_id = None;
    let mut any_personality = false;

    for item in data.iter().take(24) {
        if item.get("hidden").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(id) = item
            .get("id")
            .or_else(|| item.get("model"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('-'))
        else {
            continue;
        };
        let label = item
            .get("displayName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(id);
        if item.get("isDefault").and_then(Value::as_bool) == Some(true)
            && default_model_id.is_none()
        {
            default_model_id = Some(id.to_owned());
        }
        if item.get("supportsPersonality").and_then(Value::as_bool) == Some(true) {
            any_personality = true;
        }
        let efforts: Vec<String> = item
            .get("supportedReasoningEfforts")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| {
                        e.get("reasoningEffort")
                            .or_else(|| e.get("effort"))
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                    })
                    .collect()
            })
            .unwrap_or_default();
        let def_eff = item
            .get("defaultReasoningEffort")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let speeds = parse_codex_service_tier_speeds(item);

        if !models
            .iter()
            .any(|m: &ContractorModelOption| m.id.eq_ignore_ascii_case(id))
        {
            models.push(ContractorModelOption {
                id: id.to_owned(),
                label: label.to_owned(),
                reasoning_efforts: efforts,
                default_reasoning_effort: def_eff,
                speed_modes: speeds,
                execution_modes: Vec::new(),
            });
        }
    }
    if models.is_empty() {
        return None;
    }
    let mut extra_keys = vec!["summary".to_owned()];
    if any_personality {
        extra_keys.insert(0, "personality".to_owned());
    }
    Some(VendorParameterCatalogView {
        models,
        default_model_id,
        reasoning_efforts: Vec::new(),
        speed_modes: Vec::new(),
        execution_modes: Vec::new(),
        supports_fallback_model: false,
        supports_max_turns: false,
        supports_max_budget_usd: false,
        extra_config_keys: extra_keys,
        live_probed: true,
    })
}

/// Curated + locally discovered model, reasoning-effort, speed-mode, and execution-mode catalog
/// for a contractor recipe. Every exposed option is backed either by a live protocol/config probe
/// or by verified binary capabilities — never generic unconfigurable switches.
pub fn vendor_parameter_catalog(
    vendor: ContractorVendor,
    channel: ChannelKind,
    contractor_root: Option<&Path>,
    real_user_home: Option<&Path>,
) -> VendorParameterCatalogView {
    vendor_parameter_catalog_for_recipe(
        vendor,
        channel,
        None,
        None,
        contractor_root,
        real_user_home,
    )
}

pub fn vendor_parameter_catalog_for_recipe(
    vendor: ContractorVendor,
    channel: ChannelKind,
    recipe_id: Option<&str>,
    resolved_binary: Option<&Path>,
    contractor_root: Option<&Path>,
    real_user_home: Option<&Path>,
) -> VendorParameterCatalogView {
    // 1. Live sandboxed protocol probe cache (`probed_capabilities.json`), invalidated automatically
    //    whenever the resolved binary's `(path, mtime, size)` changes.
    if let Some(root) = contractor_root {
        if let Some(mut probed) =
            read_probed_vendor_capabilities(root, vendor, recipe_id, resolved_binary)
        {
            // For Codex, prefer `.codex/models_cache.json` when it lists richer multi-model entries
            // than an unauthenticated `model/list` single-model fallback.
            if vendor == ContractorVendor::Codex {
                let (cached_models, cached_def) =
                    read_cached_codex_models(contractor_root, real_user_home);
                if cached_models.len() > probed.models.len() {
                    probed.models = cached_models;
                    if probed.default_model_id.is_none() {
                        probed.default_model_id = cached_def;
                    }
                }
            }
            if !probed.models.is_empty() || vendor == ContractorVendor::CustomAcp {
                return probed;
            }
        }
    }

    let strs = |items: &[&str]| -> Vec<String> { items.iter().map(|s| (*s).to_owned()).collect() };
    let mopt = |id: &str,
                label: &str,
                efforts: &[&str],
                def_eff: Option<&str>,
                speeds: &[&str]|
     -> ContractorModelOption {
        ContractorModelOption {
            id: id.to_owned(),
            label: label.to_owned(),
            reasoning_efforts: strs(efforts),
            default_reasoning_effort: def_eff.map(str::to_owned),
            speed_modes: strs(speeds),
            execution_modes: Vec::new(),
        }
    };

    match vendor {
        // Verified live against `agy acp` (`1.6.1`):
        // - Neon / Helium / Hydrogen: `thought_level` = `low, medium, high, xhigh` (default `high`)
        // - Carbon: `thought_level` = `low, medium, high` (default `high`, NO `xhigh`)
        // - Claude Opus 5.5 / Sonnet 5.5: `thought_level` = `low, medium, high` (default `medium`, NO `xhigh`)
        // - Orchestrator (Neon / Carbon): NO `thought_level` option at all
        // - NO `speed` option on `agy acp`
        ContractorVendor::Antigravity => VendorParameterCatalogView {
            models: vec![
                mopt(
                    "gemini-4-neon",
                    "Gemini Neon",
                    &["low", "medium", "high", "xhigh"],
                    Some("high"),
                    &[],
                ),
                mopt(
                    "gemini-4-carbon",
                    "Gemini Carbon",
                    &["low", "medium", "high"],
                    Some("high"),
                    &[],
                ),
                mopt(
                    "gemini-helium",
                    "Gemini Helium",
                    &["low", "medium", "high", "xhigh"],
                    Some("high"),
                    &[],
                ),
                mopt(
                    "gemini-4-hydrogen",
                    "Gemini Hydrogen",
                    &["low", "medium", "high", "xhigh"],
                    Some("high"),
                    &[],
                ),
                mopt(
                    "gemini-pro-orchestrator-neon",
                    "Orchestrator (Neon)",
                    &[],
                    None,
                    &[],
                ),
                mopt(
                    "gemini-pro-orchestrator",
                    "Orchestrator (Carbon)",
                    &[],
                    None,
                    &[],
                ),
                mopt(
                    "claude-opus-5-5",
                    "Claude Opus 5.5",
                    &["low", "medium", "high"],
                    Some("medium"),
                    &[],
                ),
                mopt(
                    "claude-sonnet-5-5",
                    "Claude Sonnet 5.5",
                    &["low", "medium", "high"],
                    Some("medium"),
                    &[],
                ),
            ],
            default_model_id: Some("gemini-4-neon".into()),
            reasoning_efforts: Vec::new(),
            speed_modes: Vec::new(),
            execution_modes: strs(&["default", "accept-edits", "auto", "plan"]),
            supports_fallback_model: false,
            supports_max_turns: false,
            supports_max_budget_usd: false,
            extra_config_keys: Vec::new(),
            live_probed: false,
        },
        ContractorVendor::Codex => {
            let (mut models, mut default_model_id) =
                read_cached_codex_models(contractor_root, real_user_home);
            let from_cache = !models.is_empty();
            if models.is_empty() {
                default_model_id = Some("gpt-6.3-astra".into());
                models = vec![
                    mopt(
                        "gpt-6.3-astra",
                        "GPT-6.3-Astra",
                        &[
                            "low",
                            "medium",
                            "high",
                            "xhigh",
                            "max",
                            "ultra",
                            "persistent",
                        ],
                        Some("medium"),
                        &["standard", "fast"],
                    ),
                    mopt(
                        "gpt-6.2-astra",
                        "GPT-6.2-Astra",
                        &["low", "medium", "high", "xhigh", "max", "ultra"],
                        Some("low"),
                        &["standard", "fast"],
                    ),
                    mopt(
                        "gpt-6.2-sol",
                        "GPT-6.2-Sol",
                        &["low", "medium", "high", "xhigh", "max", "ultra"],
                        Some("low"),
                        &["standard", "fast"],
                    ),
                    mopt(
                        "gpt-6.1-terra",
                        "GPT-6.1 Terra",
                        &["low", "medium", "high", "xhigh", "max", "ultra"],
                        Some("low"),
                        &["standard", "fast"],
                    ),
                    mopt(
                        "gpt-6.1-sol",
                        "GPT-6.1-Sol",
                        &["low", "medium", "high", "xhigh", "max", "ultra"],
                        Some("low"),
                        &["standard", "fast"],
                    ),
                    mopt(
                        "gpt-5.6-luna",
                        "GPT-5.6-Luna",
                        &["low", "medium", "high", "xhigh", "max"],
                        Some("medium"),
                        &["standard", "fast"],
                    ),
                ];
            }
            VendorParameterCatalogView {
                models,
                default_model_id,
                reasoning_efforts: Vec::new(),
                speed_modes: Vec::new(),
                execution_modes: Vec::new(),
                supports_fallback_model: false,
                supports_max_turns: false,
                supports_max_budget_usd: false,
                extra_config_keys: strs(&["personality", "summary"]),
                live_probed: from_cache,
            }
        }
        // Verified against `claude` CLI (`2.1.x`):
        // - Opus (`opus` / `4-7` / `4-6`): `--effort` `low..max` + `fastMode` (`["standard", "fast"]`)
        // - Sonnet (`sonnet` / `4-6`): `--effort` `low..high`, NO `fastMode`
        // - Haiku (`haiku` / `4-5`): NO `--effort` tiers, NO `fastMode`
        // - Vendor-wide: `--permission-mode` (`auto`, `accept-edits`, `plan`), `--fallback-model`,
        //   `--max-turns`, `--max-budget-usd`
        ContractorVendor::Claude => VendorParameterCatalogView {
            models: vec![
                mopt(
                    "opus",
                    "Claude Opus (Latest)",
                    &["low", "medium", "high", "xhigh", "max"],
                    Some("high"),
                    &["standard", "fast"],
                ),
                mopt(
                    "sonnet",
                    "Claude Sonnet (Latest)",
                    &["low", "medium", "high"],
                    Some("medium"),
                    &[],
                ),
                mopt("haiku", "Claude Haiku (Latest)", &[], None, &[]),
                mopt(
                    "claude-opus-4-7",
                    "Claude Opus 4.7",
                    &["low", "medium", "high", "xhigh", "max"],
                    Some("high"),
                    &["standard", "fast"],
                ),
                mopt(
                    "claude-opus-4-6",
                    "Claude Opus 4.6",
                    &["low", "medium", "high", "xhigh", "max"],
                    Some("high"),
                    &["standard", "fast"],
                ),
                mopt(
                    "claude-sonnet-4-6",
                    "Claude Sonnet 4.6",
                    &["low", "medium", "high"],
                    Some("medium"),
                    &[],
                ),
                mopt("claude-haiku-4-5", "Claude Haiku 4.5", &[], None, &[]),
            ],
            default_model_id: Some("sonnet".into()),
            reasoning_efforts: Vec::new(),
            speed_modes: Vec::new(),
            execution_modes: strs(&["auto", "accept-edits", "plan"]),
            supports_fallback_model: true,
            supports_max_turns: true,
            supports_max_budget_usd: true,
            extra_config_keys: Vec::new(),
            live_probed: false,
        },
        // Verified against `grok models` & `grok agent --help`:
        // - Only `-m <MODEL>` and `--reasoning-effort <low|medium|high>` on reasoning models
        // - NO `speed` option, NO ACP `availableModes`
        ContractorVendor::Grok => VendorParameterCatalogView {
            models: vec![
                mopt(
                    "grok-4.6",
                    "Grok 4.6",
                    &["low", "medium", "high"],
                    Some("high"),
                    &[],
                ),
                mopt(
                    "grok-4.5",
                    "Grok 4.5",
                    &["low", "medium", "high"],
                    Some("high"),
                    &[],
                ),
            ],
            default_model_id: Some("grok-4.6".into()),
            reasoning_efforts: Vec::new(),
            speed_modes: Vec::new(),
            execution_modes: Vec::new(),
            supports_fallback_model: false,
            supports_max_turns: false,
            supports_max_budget_usd: false,
            extra_config_keys: Vec::new(),
            live_probed: false,
        },
        // Kimi Code (`kimi acp`): parses `.kimi-code/config.toml` `[models."..."]` `support_efforts`
        // when present; otherwise exposes only verified model selection until `kimi acp` is probed.
        ContractorVendor::Kimi => {
            let (cfg_models, cfg_default) =
                read_cached_kimi_config_models(contractor_root, real_user_home);
            let from_cfg = !cfg_models.is_empty();
            let models = if from_cfg {
                cfg_models
            } else {
                vec![
                    mopt("kimi-k2.5", "Kimi K2.5", &[], None, &[]),
                    mopt("kimi-k2-thinking", "Kimi K2 Thinking", &[], None, &[]),
                    mopt("kimi-k2-turbo-preview", "Kimi K2 Turbo", &[], None, &[]),
                ]
            };
            VendorParameterCatalogView {
                models,
                default_model_id: cfg_default,
                reasoning_efforts: Vec::new(),
                speed_modes: Vec::new(),
                execution_modes: Vec::new(),
                supports_fallback_model: false,
                supports_max_turns: false,
                supports_max_budget_usd: false,
                extra_config_keys: Vec::new(),
                live_probed: from_cfg,
            }
        }
        // MiniMax Code (`mcode acp`): highspeed is a separate model ID (`MiniMax-M2.5-highspeed`),
        // not a speed toggle; additional options appear dynamically once `mcode acp` is probed.
        ContractorVendor::Minimax => VendorParameterCatalogView {
            models: vec![
                mopt("MiniMax-M2.5", "MiniMax M2.5", &[], None, &[]),
                mopt(
                    "MiniMax-M2.5-highspeed",
                    "MiniMax M2.5 Highspeed",
                    &[],
                    None,
                    &[],
                ),
                mopt("MiniMax-M2.1", "MiniMax M2.1", &[], None, &[]),
            ],
            default_model_id: Some("MiniMax-M2.5".into()),
            reasoning_efforts: Vec::new(),
            speed_modes: Vec::new(),
            execution_modes: Vec::new(),
            supports_fallback_model: false,
            supports_max_turns: false,
            supports_max_budget_usd: false,
            extra_config_keys: Vec::new(),
            live_probed: false,
        },
        // DeepSeek (`dsh --profile acp`): reasoning vs chat is selected via `deepseek-reasoner`
        // vs `deepseek-chat`; no separate effort or speed toggle exists.
        ContractorVendor::Deepseek => VendorParameterCatalogView {
            models: vec![
                mopt("deepseek-reasoner", "DeepSeek Reasoner", &[], None, &[]),
                mopt("deepseek-chat", "DeepSeek Chat", &[], None, &[]),
            ],
            default_model_id: Some("deepseek-reasoner".into()),
            reasoning_efforts: Vec::new(),
            speed_modes: Vec::new(),
            execution_modes: Vec::new(),
            supports_fallback_model: false,
            supports_max_turns: false,
            supports_max_budget_usd: false,
            extra_config_keys: Vec::new(),
            live_probed: false,
        },
        // Qwen Code (`qwen --acp --yolo --model <id>`): CLI `--model` selection; no speed or effort flags.
        ContractorVendor::Qwen => VendorParameterCatalogView {
            models: vec![
                mopt("qwen3-coder-plus", "Qwen3 Coder Plus", &[], None, &[]),
                mopt("qwen3-max", "Qwen3 Max", &[], None, &[]),
                mopt("qwen3-coder-flash", "Qwen3 Coder Flash", &[], None, &[]),
            ],
            default_model_id: Some("qwen3-coder-plus".into()),
            reasoning_efforts: Vec::new(),
            speed_modes: Vec::new(),
            execution_modes: Vec::new(),
            supports_fallback_model: false,
            supports_max_turns: false,
            supports_max_budget_usd: false,
            extra_config_keys: Vec::new(),
            live_probed: false,
        },
        // GLM ZCode (`zcode -p ... --model <id> --effort <low|high|max> --mode <yolo|plan>`):
        ContractorVendor::Zcode => VendorParameterCatalogView {
            models: vec![
                mopt("glm-5", "GLM-5", &["low", "high", "max"], Some("high"), &[]),
                mopt(
                    "glm-5-plus",
                    "GLM-5 Plus",
                    &["low", "high", "max"],
                    Some("high"),
                    &[],
                ),
                mopt("glm-4.7-flash", "GLM-4.7 Flash", &[], None, &[]),
            ],
            default_model_id: Some("glm-5".into()),
            reasoning_efforts: Vec::new(),
            speed_modes: Vec::new(),
            execution_modes: strs(&["yolo", "plan"]),
            supports_fallback_model: false,
            supports_max_turns: false,
            supports_max_budget_usd: false,
            extra_config_keys: Vec::new(),
            live_probed: false,
        },
        // Unprobed custom recipe: Scheme A exposes no speculative effort/speed switches until
        // `probe_live_vendor_parameter_catalog_blocking` discovers real ACP `configOptions`.
        ContractorVendor::CustomAcp => VendorParameterCatalogView {
            models: Vec::new(),
            default_model_id: None,
            reasoning_efforts: Vec::new(),
            speed_modes: Vec::new(),
            execution_modes: Vec::new(),
            supports_fallback_model: false,
            supports_max_turns: channel == ChannelKind::HeadlessOneShot,
            supports_max_budget_usd: false,
            extra_config_keys: Vec::new(),
            live_probed: false,
        },
    }
}

fn read_cached_codex_models(
    contractor_root: Option<&Path>,
    real_user_home: Option<&Path>,
) -> (Vec<ContractorModelOption>, Option<String>) {
    let mut candidates = Vec::new();
    if let Some(root) = contractor_root {
        candidates.push(
            vendor_sign_in_dir(root, ContractorVendor::Codex).join(".codex/models_cache.json"),
        );
    }
    if let Some(uh) = real_user_home {
        candidates.push(uh.join(".codex/models_cache.json"));
    }
    for path in candidates {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        let Some(arr) = parsed
            .get("models")
            .and_then(Value::as_array)
            .or_else(|| parsed.as_array())
        else {
            continue;
        };
        let mut out = Vec::new();
        let mut default_id = None;
        for item in arr.iter().take(24) {
            let Some(slug) = item
                .get("slug")
                .or_else(|| item.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
            else {
                continue;
            };
            let vis = item
                .get("visibility")
                .and_then(Value::as_str)
                .unwrap_or("list");
            if vis == "hidden" || item.get("hidden").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let display = item
                .get("display_name")
                .or_else(|| item.get("displayName"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(slug);
            let efforts: Vec<String> = item
                .get("supported_reasoning_levels")
                .or_else(|| item.get("supportedReasoningEfforts"))
                .and_then(Value::as_array)
                .map(|levels| {
                    levels
                        .iter()
                        .filter_map(|lvl| {
                            lvl.get("effort")
                                .or_else(|| lvl.get("reasoningEffort"))
                                .and_then(Value::as_str)
                                .or_else(|| lvl.as_str())
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let def_eff = item
                .get("default_reasoning_level")
                .or_else(|| item.get("defaultReasoningEffort"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let speeds = parse_codex_service_tier_speeds(item);

            if item.get("is_default").and_then(Value::as_bool) == Some(true)
                || item.get("isDefault").and_then(Value::as_bool) == Some(true)
            {
                if default_id.is_none() {
                    default_id = Some(slug.to_owned());
                }
            }
            if !out
                .iter()
                .any(|m: &ContractorModelOption| m.id.eq_ignore_ascii_case(slug))
            {
                out.push(ContractorModelOption {
                    id: slug.to_owned(),
                    label: display.to_owned(),
                    reasoning_efforts: efforts,
                    default_reasoning_effort: def_eff,
                    speed_modes: speeds,
                    execution_modes: Vec::new(),
                });
            }
        }
        if !out.is_empty() {
            if default_id.is_none() {
                default_id = out.first().map(|m| m.id.clone());
            }
            return (out, default_id);
        }
    }
    (Vec::new(), None)
}

fn parse_toml_string_array(line: &str) -> Vec<String> {
    let Some((_, rhs)) = line.split_once('=') else {
        return Vec::new();
    };
    let trimmed = rhs.trim();
    let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.split(']').next()) else {
        return Vec::new();
    };
    inner
        .split(',')
        .filter_map(|part| {
            let s = part.trim().trim_matches('"').trim_matches('\'').trim();
            (!s.is_empty() && !s.starts_with('-')).then(|| s.to_owned())
        })
        .collect()
}

fn parse_toml_quoted_scalar(line: &str) -> Option<String> {
    let (_, rhs) = line.split_once('=')?;
    let t = rhs.split('#').next()?.trim();
    let unq = t.trim_matches('"').trim_matches('\'').trim();
    (!unq.is_empty() && !unq.starts_with('-')).then(|| unq.to_owned())
}

fn read_cached_kimi_config_models(
    contractor_root: Option<&Path>,
    real_user_home: Option<&Path>,
) -> (Vec<ContractorModelOption>, Option<String>) {
    let mut candidates = Vec::new();
    if let Some(root) = contractor_root {
        let dir = vendor_sign_in_dir(root, ContractorVendor::Kimi);
        candidates.push(dir.join(".kimi-code/config.toml"));
        candidates.push(dir.join(".kimi/config.toml"));
    }
    if let Some(uh) = real_user_home {
        candidates.push(uh.join(".kimi-code/config.toml"));
        candidates.push(uh.join(".kimi/config.toml"));
    }
    for path in candidates {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 512 * 1024 {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let mut default_model: Option<String> = None;
        let mut models: Vec<ContractorModelOption> = Vec::new();
        let mut current: Option<ContractorModelOption> = None;

        for raw_line in raw.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                if let Some(prev) = current.take() {
                    if !models.iter().any(|m| m.id == prev.id) {
                        models.push(prev);
                    }
                }
                let inner = &line[1..line.len() - 1].trim();
                if let Some(rest) = inner.strip_prefix("models.") {
                    let mid = rest.trim().trim_matches('"').trim_matches('\'').trim();
                    if !mid.is_empty() && !mid.starts_with('-') {
                        current = Some(ContractorModelOption {
                            id: mid.to_owned(),
                            label: mid.to_owned(),
                            ..Default::default()
                        });
                    }
                }
                continue;
            }
            if let Some(ref mut cur) = current {
                if line.starts_with("support_efforts") {
                    cur.reasoning_efforts = parse_toml_string_array(line)
                        .into_iter()
                        .map(|s| s.to_ascii_lowercase())
                        .collect();
                } else if line.starts_with("default_effort") {
                    cur.default_reasoning_effort =
                        parse_toml_quoted_scalar(line).map(|s| s.to_ascii_lowercase());
                } else if line.starts_with("display_name") || line.starts_with("name") {
                    if let Some(lbl) = parse_toml_quoted_scalar(line) {
                        cur.label = lbl;
                    }
                }
            } else if line.starts_with("default_model") && default_model.is_none() {
                default_model = parse_toml_quoted_scalar(line);
            }
        }
        if let Some(prev) = current.take() {
            if !models.iter().any(|m| m.id == prev.id) {
                models.push(prev);
            }
        }
        if !models.is_empty() {
            return (models, default_model);
        }
    }
    (Vec::new(), None)
}

/// Construct the sandboxed process argv for `recipe`, augmenting fixed `recipe.job_args` with
/// validated CLI-level model, reasoning effort, speed, execution mode, and budget flags strictly
/// where the target CLI and selected model genuinely support them.
pub fn build_job_args_with_params(
    recipe: &ContractorRecipe,
    params: &ContractorRunParams,
) -> Vec<String> {
    if params.is_empty() {
        return recipe.job_args.clone();
    }
    let mut args = recipe.job_args.clone();
    match (recipe.vendor, recipe.channel) {
        (ContractorVendor::Claude, ChannelKind::ClaudeStreamJson) => {
            let model_lower = params
                .model
                .as_deref()
                .map(|m| m.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let is_opus = model_lower == "opus" || model_lower.contains("opus");
            let is_sonnet =
                model_lower.is_empty() || model_lower == "sonnet" || model_lower.contains("sonnet");
            let is_haiku = model_lower == "haiku" || model_lower.contains("haiku");

            if let Some(ref m) = params.model {
                args.push("--model".into());
                args.push(m.clone());
            }
            if let Some(ref eff) = params.reasoning_effort {
                let norm = match eff.as_str() {
                    "ultra" | "persistent" => "max",
                    "none" => "low",
                    other => other,
                };
                let effective_eff: Option<String> = if is_opus {
                    crate::model::clamp_reasoning_effort_to_allowed(
                        norm,
                        &[
                            "low".into(),
                            "medium".into(),
                            "high".into(),
                            "xhigh".into(),
                            "max".into(),
                        ],
                    )
                } else if is_sonnet {
                    crate::model::clamp_reasoning_effort_to_allowed(
                        norm,
                        &["low".into(), "medium".into(), "high".into()],
                    )
                } else if is_haiku {
                    None
                } else {
                    // Scheme A: unknown custom model ID on Claude omits model-bound `--effort`.
                    None
                };
                if let Some(clamped) = effective_eff {
                    args.push("--effort".into());
                    args.push(clamped);
                }
            }
            if let Some(ref mode) = params.execution_mode {
                let mapped_perm = match mode.to_ascii_lowercase().as_str() {
                    "plan" => Some("plan"),
                    "accept-edits" | "acceptedits" => Some("acceptEdits"),
                    _ => None,
                };
                if let Some(perm_val) = mapped_perm {
                    if let Some(pm_idx) = args.iter().position(|a| a == "--permission-mode") {
                        if pm_idx + 1 < args.len() {
                            args[pm_idx + 1] = perm_val.to_owned();
                        }
                    } else {
                        args.push("--permission-mode".into());
                        args.push(perm_val.to_owned());
                    }
                }
            }
            if let Some(ref fb) = params.fallback_model {
                args.push("--fallback-model".into());
                args.push(fb.clone());
            }
            if let Some(mt) = params.max_turns {
                args.push("--max-turns".into());
                args.push(mt.to_string());
            }
            if let Some(usd) = params.max_budget_usd {
                args.push("--max-budget-usd".into());
                args.push(format!("{usd:.2}"));
            }
            // `fastMode` in Claude Code is supported only on Opus models.
            if is_opus && params.speed_mode.as_deref() == Some("fast") {
                args.push("--settings".into());
                args.push("{\"fastMode\":true}".into());
            }
        }
        (ContractorVendor::Grok, ChannelKind::AcpStdio) => {
            // `grok agent [OPTIONS] stdio` accepts `-m <MODEL>` and `--reasoning-effort <EFFORT>`
            // immediately after `agent` (and before `stdio`).
            if let Some(agent_idx) = args.iter().position(|a| a == "agent") {
                let mut insert_at = agent_idx + 1;
                if let Some(ref m) = params.model {
                    args.insert(insert_at, "-m".into());
                    args.insert(insert_at + 1, m.clone());
                    insert_at += 2;
                }
                if let Some(ref eff) = params.reasoning_effort {
                    if let Some(clamped) = crate::model::clamp_reasoning_effort_to_allowed(
                        eff,
                        &["low".into(), "medium".into(), "high".into()],
                    ) {
                        args.insert(insert_at, "--reasoning-effort".into());
                        args.insert(insert_at + 1, clamped);
                    }
                }
            }
        }
        (ContractorVendor::Qwen, ChannelKind::AcpStdio) => {
            // Qwen Code (`qwen --acp --yolo`) applies `--model <id>` via CLI startup flag.
            if let Some(ref m) = params.model {
                args.push("--model".into());
                args.push(m.clone());
            }
        }
        (ContractorVendor::Codex, ChannelKind::CodexAppServer) => {
            // Codex `app-server` receives `model`, `effort`, `serviceTier`, `summary`, and
            // `personality` natively in `thread/start` and `turn/start` (`drive_codex`), plus
            // `-c service_tier="fast"` when fast speed mode is requested so thread defaults match.
            if params.speed_mode.as_deref() == Some("fast") {
                args.push("-c".into());
                args.push("service_tier=\"fast\"".into());
            } else if params.speed_mode.as_deref() == Some("flex") {
                args.push("-c".into());
                args.push("service_tier=\"flex\"".into());
            }
        }
        (ContractorVendor::Zcode, ChannelKind::HeadlessOneShot) => {
            let model_lower = params
                .model
                .as_deref()
                .map(|m| m.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let supports_zcode_effort = model_lower.is_empty()
                || model_lower == "glm-5"
                || model_lower == "glm-5-plus"
                || (model_lower.contains("glm-5") && !model_lower.contains("flash"));
            if let Some(ref m) = params.model {
                args.push("--model".into());
                args.push(m.clone());
            }
            if supports_zcode_effort {
                if let Some(ref eff) = params.reasoning_effort {
                    if let Some(clamped) = crate::model::clamp_reasoning_effort_to_allowed(
                        eff,
                        &["low".into(), "high".into(), "max".into()],
                    ) {
                        args.push("--effort".into());
                        args.push(clamped);
                    }
                }
            }
            if let Some(ref mode) = params.execution_mode {
                let m = mode.to_ascii_lowercase();
                if matches!(m.as_str(), "yolo" | "plan") {
                    args.push("--mode".into());
                    args.push(m);
                }
            }
        }
        (_, ChannelKind::HeadlessOneShot) => {
            if let Some(ref m) = params.model {
                args.push("--model".into());
                args.push(m.clone());
            }
            if let Some(mt) = params.max_turns {
                args.push("--max-turns".into());
                args.push(mt.to_string());
            }
        }
        _ => {}
    }
    args
}

fn parse_semver_tuple(raw: &str) -> (u32, u32, u32) {
    let trimmed = raw.trim().trim_start_matches('v').trim_start_matches('V');
    let mut parts = trimmed.split(|c: char| !c.is_ascii_digit());
    let maj = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let min = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let pat = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (maj, min, pat)
}

fn collect_versioned_bin_dirs(
    versions_root: &Path,
    bin_subpath: &str,
    default_hint: Option<&str>,
) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(versions_root) else {
        return Vec::new();
    };
    let clean_hint = default_hint
        .map(|s| s.trim().trim_start_matches('v').trim_start_matches('V'))
        .filter(|s| !s.is_empty() && s.chars().next().is_some_and(|c| c.is_ascii_digit()));

    let mut items: Vec<(bool, (u32, u32, u32), String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let bin_dir = path.join(bin_subpath);
        if !bin_dir.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let norm_name = name.trim_start_matches('v').trim_start_matches('V');
        let matches_hint =
            clean_hint.is_some_and(|h| norm_name == h || norm_name.starts_with(&format!("{h}.")));
        items.push((matches_hint, parse_semver_tuple(&name), name, bin_dir));
    }
    items.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| b.2.cmp(&a.2))
    });
    items.into_iter().map(|(_, _, _, dir)| dir).collect()
}

/// Ordered candidate `bin` directories across standalone installers, Homebrew, `/usr/local`,
/// and common macOS Node/package version managers (`nvm`, `fnm`, `volta`, `pnpm`, `bun`, `mise`,
/// `asdf`, `yarn`, `~/.npm-global`, `n`, `cargo`), plus operator-approved `extra_roots`.
pub fn discover_user_toolchain_bin_dirs(
    real_user_home: Option<&Path>,
    extra_roots: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    };

    // Operator-approved `extra_roots` (`approved_toolchain_roots`) always take precedence over
    // ambient user/system installs, matching `build_contractor_env`'s PATH precedence.
    for root in extra_roots {
        push_unique(root.join("bin"));
        push_unique(root.clone());
    }

    if let Some(uh) = real_user_home {
        for rel in [
            ".local/bin",
            ".local/share/along-npm/bin",
            ".local/share/along-node/bin",
            ".claude/bin",
            ".claude/local",
            ".claude/local/bin",
            ".grok/bin",
            ".codex/bin",
            ".kimi-code/bin",
            ".kimi/bin",
            ".minimax-code/bin",
            "Applications/ChatGPT.app/Contents/Resources/codex-cli/bin",
            "Applications/Codex.app/Contents/Resources/codex-cli/bin",
            "Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin",
            "Applications/Kimi Code.app/Contents/Resources/bin",
            "Applications/MiniMax Code.app/Contents/Resources/bin",
            "Applications/ZCode.app/Contents/Resources/bin",
            ".antigravity/bin",
            ".antigravity/antigravity/bin",
            ".gemini/antigravity-cli/bin",
            "Applications/Gemini.app/Contents/Helpers",
            "Applications/Google Gemini.app/Contents/Helpers",
            ".bun/bin",
            "Library/pnpm",
            ".local/share/pnpm",
            ".volta/bin",
            ".npm-global/bin",
            ".npm-packages/bin",
            ".yarn/bin",
            ".config/yarn/global/node_modules/.bin",
            ".nix-profile/bin",
        ] {
            push_unique(uh.join(rel));
        }

        // Honor custom `prefix=...` in `~/.npmrc` (e.g. `prefix=~/.npm-global` or `prefix=/custom/npm`).
        if let Ok(npmrc) = fs::read_to_string(uh.join(".npmrc")) {
            for line in npmrc.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }
                if let Some(raw_val) = trimmed.strip_prefix("prefix") {
                    let rest = raw_val.trim_start();
                    if let Some(eq_val) = rest.strip_prefix('=') {
                        let clean = eq_val.trim().trim_matches('"').trim_matches('\'');
                        if !clean.is_empty() {
                            let expanded = if let Some(sub) = clean.strip_prefix("~/") {
                                uh.join(sub)
                            } else if let Some(sub) = clean.strip_prefix("$HOME/") {
                                uh.join(sub)
                            } else if let Some(sub) = clean.strip_prefix("${HOME}/") {
                                uh.join(sub)
                            } else {
                                PathBuf::from(clean)
                            };
                            push_unique(expanded.join("bin"));
                        }
                    }
                }
            }
        }

        // nvm: honor `~/.nvm/alias/default` when numeric, otherwise newest semver first.
        let nvm_hint = fs::read_to_string(uh.join(".nvm/alias/default")).ok();
        for d in
            collect_versioned_bin_dirs(&uh.join(".nvm/versions/node"), "bin", nvm_hint.as_deref())
        {
            push_unique(d);
        }

        // fnm: check all 3 standard macOS locations + `aliases/default/bin` symlink.
        for fnm_base in [
            uh.join("Library/Application Support/fnm"),
            uh.join(".local/share/fnm"),
            uh.join(".fnm"),
        ] {
            let default_bin = fnm_base.join("aliases/default/bin");
            if default_bin.is_dir() {
                if let Ok(canon) = default_bin.canonicalize() {
                    push_unique(canon);
                } else {
                    push_unique(default_bin);
                }
            }
            for d in collect_versioned_bin_dirs(
                &fnm_base.join("node-versions"),
                "installation/bin",
                None,
            ) {
                push_unique(d);
            }
        }

        // mise & asdf: direct Node install bins first, then shims.
        for d in
            collect_versioned_bin_dirs(&uh.join(".local/share/mise/installs/node"), "bin", None)
        {
            push_unique(d);
        }
        push_unique(uh.join(".local/share/mise/shims"));
        for d in collect_versioned_bin_dirs(&uh.join(".asdf/installs/node"), "bin", None) {
            push_unique(d);
        }
        push_unique(uh.join(".asdf/shims"));

        push_unique(uh.join("n/bin"));
        push_unique(uh.join(".cargo/bin"));
    }

    for sys in [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/opt/homebrew/share/npm/bin",
        "/usr/local/bin",
        "/usr/local/share/npm/bin",
        "/opt/local/bin",
        "/nix/var/nix/profiles/default/bin",
        "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin",
        "/Applications/Codex.app/Contents/Resources/codex-cli/bin",
        "/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin",
        "/Applications/Kimi Code.app/Contents/Resources/bin",
        "/Applications/MiniMax Code.app/Contents/Resources/bin",
        "/Applications/ZCode.app/Contents/Resources/bin",
        "/Applications/Gemini.app/Contents/Helpers",
        "/Applications/Google Gemini.app/Contents/Helpers",
        "/Applications/Antigravity.app/Contents/Resources/app/bin",
        "/usr/bin",
        "/bin",
    ] {
        push_unique(PathBuf::from(sys));
    }

    // Also detect `Gemini.app/Contents/Helpers` when the user is running `Gemini.app` directly
    // from a mounted macOS DMG volume (`/Volumes/Gemini */Gemini.app/Contents/Helpers`), gated on
    // `real_user_home` matching ambient `$HOME` so hermetic unit tests with synthetic user homes
    // remain isolated from host mounts.
    if let Some(uh) = real_user_home {
        let is_live_host_home = std::env::var_os("HOME").is_some_and(|h| Path::new(&h) == uh);
        if is_live_host_home {
            if let Ok(entries) = fs::read_dir("/Volumes") {
                for entry in entries.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() || !ft.is_dir() {
                        continue;
                    }
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if name_str.starts_with("Gemini") {
                        let helpers = entry.path().join("Gemini.app/Contents/Helpers");
                        if is_executable_file(&helpers.join("agy")) {
                            push_unique(helpers);
                        }
                    } else if name_str.starts_with("ChatGPT") || name_str.starts_with("Codex") {
                        for app_name in ["ChatGPT.app", "Codex.app"] {
                            let codex_bin_dir = entry
                                .path()
                                .join(app_name)
                                .join("Contents/Resources/codex-cli/bin");
                            if is_executable_file(&codex_bin_dir.join("codex")) {
                                push_unique(codex_bin_dir);
                            }
                        }
                    } else if name_str.starts_with("DeepSeek") {
                        let dsh_bin_dir = entry
                            .path()
                            .join("DeepSeek Harness.app/Contents/Resources/runtime/cli/bin");
                        if is_executable_file(&dsh_bin_dir.join("dsh")) {
                            push_unique(dsh_bin_dir);
                        }
                    }
                }
            }
        }
    }

    dirs
}

fn resolve_named_executable(
    name: &str,
    real_user_home: Option<&Path>,
    extra_roots: &[PathBuf],
) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.is_absolute() {
        return is_executable_file(p).then(|| p.to_path_buf());
    }
    for dir in discover_user_toolchain_bin_dirs(real_user_home, extra_roots) {
        let full = dir.join(name);
        if is_executable_file(&full) {
            return Some(full);
        }
    }
    None
}

/// Resolve a recipe's binary path on disk without spawning any subprocess.
pub fn resolve_recipe_binary(
    recipe: &ContractorRecipe,
    real_user_home: Option<&Path>,
    extra_roots: &[PathBuf],
) -> Option<PathBuf> {
    let search_dirs = discover_user_toolchain_bin_dirs(real_user_home, extra_roots);
    for cand in &recipe.binary_candidates {
        let p = Path::new(cand);
        if p.is_absolute() {
            if is_executable_file(p) {
                return Some(p.to_path_buf());
            }
            continue;
        }
        for dir in &search_dirs {
            let full = dir.join(cand);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn vendor_sign_in_dir(contractor_root: &Path, vendor: ContractorVendor) -> PathBuf {
    contractor_root.join("sign-ins").join(vendor.as_str())
}

/// Optional human-readable UX guidance for a recipe card (e.g. install instructions when a CLI
/// is missing, distinguishing `Antigravity.app` desktop from standalone `agy` v1.5+, or noting
/// isolated sandbox keychain protection).
pub fn recipe_status_note(
    recipe: &ContractorRecipe,
    resolved_binary: Option<&Path>,
) -> Option<String> {
    if resolved_binary.is_none() {
        return match recipe.vendor {
            ContractorVendor::Claude => Some(
                "Install Claude Code CLI — curl -fsSL https://claude.ai/install.sh | bash".into(),
            ),
            ContractorVendor::Codex => Some(
                "Install ChatGPT.app (bundles Codex) or click Install for Codex CLI (no Node.js required) — npm install -g @openai/codex"
                    .into(),
            ),
            ContractorVendor::Grok => {
                Some("Install xAI Grok CLI — curl -fsSL https://x.ai/cli/install.sh | bash".into())
            }
            ContractorVendor::Antigravity => {
                if Path::new("/Applications/Antigravity.app").exists() {
                    Some(
                        "Install Gemini.app (bundles agy engine) or click Install to add agy v1.5+ — curl -fsSL https://antigravity.google/install.sh | sh"
                            .into(),
                    )
                } else {
                    Some(
                        "Install Gemini.app (bundles agy engine) or click Install for agy CLI — curl -fsSL https://antigravity.google/install.sh | sh"
                            .into(),
                    )
                }
            }
            ContractorVendor::Kimi => Some(
                "Click Install for Kimi Code CLI (CN & Global, no Node.js required) — curl -fsSL https://code.kimi.com/kimi-code/install.sh | bash"
                    .into(),
            ),
            ContractorVendor::Minimax => Some(
                "Click Install for MiniMax Code CLI (CN & Global, no Node.js required) — curl -fsSL https://filecdn.minimax.chat/public/install.sh | bash"
                    .into(),
            ),
            ContractorVendor::Deepseek => Some(
                "Install DeepSeek Harness.app (bundles dsh) or click Install for DeepSeek CLI — npm install -g @deepseek-ai/dsh"
                    .into(),
            ),
            ContractorVendor::Qwen => Some(
                "Click Install for Qwen Code CLI (4 regions: Global/SG, CN Beijing, US Virginia, HK; no preinstalled Node.js required) — npm install -g @qwen-code/qwen-code"
                    .into(),
            ),
            ContractorVendor::Zcode => Some(
                "Click Install for GLM (ZCode) CLI (BigModel.cn & Z.ai, no preinstalled Node.js required) — npm install -g zcode-app-cli"
                    .into(),
            ),
            ContractorVendor::CustomAcp => None,
        };
    }
    if recipe.vendor == ContractorVendor::Antigravity {
        return Some(
            "Isolated sandbox keychain (your macOS Keychain & Along Vault remain closed)".into(),
        );
    }
    if recipe.uses_isolated_keychain {
        return Some("Isolated sandbox keychain".into());
    }
    None
}

fn path_has_js_or_node_modules(path: &Path) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if matches!(ext, "js" | "mjs" | "cjs") {
            return true;
        }
    }
    path.components().any(|c| c.as_os_str() == "node_modules")
}

/// Detect whether `binary` (or its symlink target) is a Node.js script or shell shim invoking `node`
/// (such as `npm install -g @openai/codex` or `pnpm add -g @openai/codex`), without executing it.
fn binary_needs_node_runtime(binary: &Path) -> bool {
    if path_has_js_or_node_modules(binary) {
        return true;
    }
    let target = binary
        .canonicalize()
        .unwrap_or_else(|_| binary.to_path_buf());
    if path_has_js_or_node_modules(&target) {
        return true;
    }
    let Ok(mut f) = fs::File::open(&target) else {
        return false;
    };
    let mut head = [0u8; 1024];
    let Ok(n) = f.read(&mut head) else {
        return false;
    };
    if n < 2 || &head[..2] != b"#!" {
        return false;
    }
    let text = String::from_utf8_lossy(&head[..n]);
    let lower = text.to_ascii_lowercase();
    lower.contains("node")
}

fn is_forbidden_real_home_vendor_state_dir(cand: &Path, real_user_home: Option<&Path>) -> bool {
    let Some(uh) = real_user_home else {
        return false;
    };
    let uh_canon = uh.canonicalize().unwrap_or_else(|_| uh.to_path_buf());
    let cand_canon = cand.canonicalize().unwrap_or_else(|_| cand.to_path_buf());
    for rel in [
        ".claude",
        ".codex",
        ".grok",
        ".config/grok",
        ".gemini",
        ".config/antigravity",
        ".kimi-code",
        ".kimi",
        ".minimax",
        ".dsh",
        ".qwen",
        ".zcode",
    ] {
        let forbidden = uh_canon.join(rel);
        let forbidden_canon = forbidden.canonicalize().unwrap_or(forbidden);
        // Refuse mounting the vendor credential directory itself (e.g. `~/.grok` or `~/.kimi-code`),
        // while allowing safe binary sub-folders like `~/.grok/bin` or `~/.kimi-code/bin`.
        if cand_canon == forbidden_canon {
            return true;
        }
    }
    for app_state_rel in [
        "Library/Application Support/com.google.GeminiMacOS",
        "Library/Application Support/Codex",
        "Library/Application Support/ChatGPT",
        "Library/Application Support/com.openai.codex",
        "Library/Application Support/com.openai.chat",
        "Library/Application Support/Kimi Code",
        "Library/Application Support/MiniMax Code",
        "Library/Application Support/DeepSeek Harness",
        "Library/Application Support/ZCode",
    ] {
        let app_state = uh_canon.join(app_state_rel);
        let app_state_canon = app_state.canonicalize().unwrap_or(app_state);
        if cand_canon == app_state_canon || cand_canon.starts_with(&app_state_canon) {
            return true;
        }
    }
    false
}

fn collect_single_binary_candidates(
    bin: &Path,
    real_user_home: Option<&Path>,
    out: &mut Vec<PathBuf>,
) {
    let mut push_cand = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };

    if let Some(p) = bin.parent() {
        push_cand(p.to_path_buf());
    }
    // Walk intermediate symlink hops (e.g. `~/.local/bin/grok` -> `~/.grok/bin/grok` ->
    // `../downloads/grok-macos-aarch64`) so XNU Seatbelt `namei` symlink resolution can read
    // every intermediate link directory without mounting forbidden credential parents (`~/.grok`).
    {
        let mut cur = bin.to_path_buf();
        for _ in 0..16 {
            let Ok(target) = fs::read_link(&cur) else {
                break;
            };
            let next = if target.is_absolute() {
                target
            } else if let Some(parent) = cur.parent() {
                parent.join(target)
            } else {
                break;
            };
            if let Some(np) = next.parent() {
                let norm_parent = np.canonicalize().unwrap_or_else(|_| np.to_path_buf());
                push_cand(norm_parent);
            }
            cur = next;
        }
    }
    let canon_opt = bin.canonicalize().ok();
    if let Some(ref canon_bin) = canon_opt {
        if let Some(cp) = canon_bin.parent() {
            push_cand(cp.to_path_buf());
        }
    }

    let uh_canon = real_user_home.map(|uh| uh.canonicalize().unwrap_or_else(|_| uh.to_path_buf()));

    for probe in std::iter::once(bin).chain(canon_opt.as_deref()) {
        let probe_canon = probe.canonicalize().unwrap_or_else(|_| probe.to_path_buf());

        // 1. Any `node_modules` ancestor (e.g. `<prefix>/lib/node_modules/@openai/codex/bin/codex.js`
        // needs `<prefix>/lib/node_modules` so `../package.json` and sibling `@openai/codex-darwin-arm64`
        // resolve cleanly inside Seatbelt).
        for anc in probe_canon.ancestors() {
            if anc.file_name().is_some_and(|n| n == "node_modules") {
                push_cand(anc.to_path_buf());
                if let Some(parent) = anc.parent() {
                    if parent.file_name().is_some_and(|n| n == "lib") {
                        push_cand(parent.to_path_buf());
                        if let Some(prefix) = parent.parent() {
                            let is_root_like = prefix == Path::new("/")
                                || prefix == Path::new("/usr")
                                || prefix == Path::new("/Users")
                                || uh_canon.as_deref() == Some(prefix);
                            if !is_root_like {
                                let sib_bin = prefix.join("bin");
                                if sib_bin.is_dir() {
                                    push_cand(sib_bin);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 1b. Standalone native vendor bundle (`<bundle>/vendor/<triple>/bin/<exe>`, e.g. OpenAI
        // Codex standalone native tarball where sibling `./codex-code-mode-host`, `../codex-path/rg`,
        // and `../codex-resources/` live under `<bundle>/vendor/<triple>/`).
        if let Some(bin_dir) = probe_canon.parent() {
            if bin_dir.file_name().is_some_and(|n| n == "bin") {
                if let Some(triple_dir) = bin_dir.parent() {
                    if triple_dir
                        .parent()
                        .and_then(|v| v.file_name())
                        .is_some_and(|n| n == "vendor")
                    {
                        push_cand(triple_dir.to_path_buf());
                    }
                }
            }
        }

        // 1c. `ChatGPT.app` / `Codex.app` bundled `codex-cli` root
        // (`.../Contents/Resources/codex-cli/bin/codex` is a POSIX sh wrapper executing
        // `../CodexCLI.app/Contents/MacOS/codex` alongside `codex-path/rg` & `codex-resources/`).
        for anc in probe_canon.ancestors() {
            if anc.file_name().is_some_and(|n| n == "codex-cli") {
                push_cand(anc.to_path_buf());
                break;
            }
        }

        // 1d. macOS `.app` bundle runtime (`DeepSeek Harness.app/Contents/Resources/runtime/cli/bin/dsh`,
        // `Kimi Code.app`, `MiniMax Code.app`, `ZCode.app`) where the CLI wrapper invokes the app's
        // `Contents/MacOS/*` Electron binary (`ELECTRON_RUN_AS_NODE=1`) + `Contents/Frameworks/*` +
        // `Contents/Resources/app.asar`. Application bundles hold immutable code only (all user state
        // lives under `~/Library/Application Support/` or `~/.*`, which remain strictly blocked).
        for anc in probe_canon.ancestors() {
            if anc.file_name().is_some_and(|n| n == "Contents")
                && anc
                    .parent()
                    .and_then(|app| app.extension())
                    .is_some_and(|ext| ext == "app")
            {
                push_cand(anc.to_path_buf());
                break;
            }
        }

        // 2. Known isolated package/version-manager prefixes under `real_user_home`.
        if let Some(ref uh) = uh_canon {
            for versions_rel in [
                ".nvm/versions/node",
                ".local/share/mise/installs/node",
                ".asdf/installs/node",
            ] {
                let base = uh.join(versions_rel);
                if let Ok(rest) = probe_canon.strip_prefix(&base) {
                    if let Some(ver_comp) = rest.components().next() {
                        push_cand(base.join(ver_comp.as_os_str()));
                    }
                }
            }
            for fnm_rel in [
                "Library/Application Support/fnm/node-versions",
                ".local/share/fnm/node-versions",
                ".fnm/node-versions",
            ] {
                let base = uh.join(fnm_rel);
                if let Ok(rest) = probe_canon.strip_prefix(&base) {
                    if let Some(ver_comp) = rest.components().next() {
                        let inst = base.join(ver_comp.as_os_str()).join("installation");
                        if inst.is_dir() {
                            push_cand(inst);
                        } else {
                            push_cand(base.join(ver_comp.as_os_str()));
                        }
                    }
                }
            }
            for whole_rel in [
                "Library/pnpm",
                ".local/share/pnpm",
                ".local/share/along-npm",
                ".local/share/along-node",
                ".local/share/codex",
                ".local/share/claude",
                ".local/share/antigravity",
                ".local/share/deepseek-harness",
                ".local/share/qwen-code",
                ".local/share/zcode",
                ".kimi-code/bin",
                ".kimi/bin",
                ".minimax-code",
                ".grok/bin",
                ".grok/downloads",
                ".npm-global",
                ".npm-packages",
                "n",
            ] {
                let base = uh.join(whole_rel);
                if probe_canon.starts_with(&base) && base.is_dir() {
                    push_cand(base);
                }
            }
            if probe_canon.starts_with(uh.join(".volta")) {
                for sub in [".volta/bin", ".volta/tools"] {
                    let p = uh.join(sub);
                    if p.is_dir() {
                        push_cand(p);
                    }
                }
            }
            if probe_canon.starts_with(uh.join(".bun")) {
                for sub in [".bun/bin", ".bun/install"] {
                    let p = uh.join(sub);
                    if p.is_dir() {
                        push_cand(p);
                    }
                }
            }
        }
    }
}

/// Collect `PATH` directories required to execute `binary` (and any companion `node` interpreter
/// when `binary` is a Node.js script/wrapper such as `codex`) inside Seatbelt.
pub fn collect_binary_path_dirs(
    binary: &Path,
    real_user_home: Option<&Path>,
    extra_roots: &[PathBuf],
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(p) = binary.parent() {
        dirs.push(p.to_path_buf());
    }
    if binary_needs_node_runtime(binary) {
        let has_sibling_node = binary
            .parent()
            .is_some_and(|p| is_executable_file(&p.join("node")));
        if !has_sibling_node {
            if let Some(node_bin) = resolve_named_executable("node", real_user_home, extra_roots) {
                if let Some(np) = node_bin.parent() {
                    let np_buf = np.to_path_buf();
                    if !dirs.contains(&np_buf) {
                        dirs.push(np_buf);
                    }
                }
            }
        }
    }
    dirs
}

/// Collect validated read-only directories needed to execute `binary` inside Seatbelt, including
/// symlink targets, `node_modules` / version-manager prefixes (`nvm`, `fnm`, `volta`, `pnpm`,
/// `bun`, `mise`, `asdf`, `~/.npm-global`), and companion `node` runtime directories when `binary`
/// is a Node-wrapped CLI, while refusing any overlap with Along homes or host credential folders
/// (`D2`, `D4`).
pub fn collect_binary_read_roots(
    binary: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
) -> Vec<PathBuf> {
    collect_binary_read_roots_with_extras(binary, along_homes, real_user_home, &[])
}

pub fn collect_binary_read_roots_with_extras(
    binary: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    extra_roots: &[PathBuf],
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    collect_single_binary_candidates(binary, real_user_home, &mut candidates);

    if binary_needs_node_runtime(binary) {
        let sibling_node = binary
            .parent()
            .map(|p| p.join("node"))
            .filter(|p| is_executable_file(p));
        let node_opt =
            sibling_node.or_else(|| resolve_named_executable("node", real_user_home, extra_roots));
        if let Some(node_bin) = node_opt {
            collect_single_binary_candidates(&node_bin, real_user_home, &mut candidates);
        }
    }

    let mut out = Vec::new();
    for cand in candidates {
        if is_forbidden_real_home_vendor_state_dir(&cand, real_user_home) {
            continue;
        }
        if let Ok(valid) = validate_root_disjoint_from_homes(
            "recipe_binary_parent",
            &cand,
            along_homes,
            real_user_home,
        ) {
            if !out.contains(&valid) {
                out.push(valid);
            }
        }
    }
    out
}

fn collect_dynamic_signin_rel_files(sign_in_dir: &Path, vendor: ContractorVendor) -> Vec<String> {
    let mut found = Vec::new();
    let scan_roots: &[&str] = match vendor {
        ContractorVendor::Kimi => &[
            ".kimi-code/credentials",
            ".kimi-code/oauth",
            ".kimi/credentials",
            ".kimi/oauth",
        ],
        ContractorVendor::Minimax => &[".minimax/auth"],
        _ => &[],
    };
    fn walk_rel(root: &Path, cur: &Path, depth: usize, out: &mut Vec<String>) {
        if depth > 4 || out.len() >= 24 {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(cur) else {
            return;
        };
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.is_file() {
            if meta.len() > 0 {
                if let Ok(rel) = cur.strip_prefix(root) {
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if !rel_str.ends_with(".lock")
                        && !rel_str.ends_with(".tmp")
                        && is_safe_rel_path(&rel_str)
                        && !out.contains(&rel_str)
                    {
                        out.push(rel_str);
                    }
                }
            }
            return;
        }
        if meta.is_dir() {
            let Ok(entries) = fs::read_dir(cur) else {
                return;
            };
            for ent in entries.flatten() {
                walk_rel(root, &ent.path(), depth + 1, out);
            }
        }
    }
    for sub in scan_roots {
        walk_rel(sign_in_dir, &sign_in_dir.join(sub), 0, &mut found);
    }
    found
}

/// Check which credential files exist in `<contractor_root>/sign-ins/<vendor>/`.
/// Never opens or reads credential contents (`D6`: "Along never reads, copies or forwards the
/// credential").
pub fn check_vendor_sign_in_status(
    contractor_root: &Path,
    recipe: &ContractorRecipe,
) -> VendorSignInStatusView {
    let dir = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let mut present = Vec::new();
    for rel in &recipe.sign_in_files {
        if is_safe_rel_path(rel) {
            let full = dir.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.is_file() && meta.len() > 0 {
                    present.push(rel.clone());
                }
            }
        }
    }
    for dyn_rel in collect_dynamic_signin_rel_files(&dir, recipe.vendor) {
        if !present.contains(&dyn_rel) {
            present.push(dyn_rel);
        }
    }
    if recipe.uses_isolated_keychain {
        let kc_canonical = dir.join(ISOLATED_KEYCHAIN_CANONICAL_REL_PATH);
        let kc_legacy = dir.join(ISOLATED_KEYCHAIN_REL_PATH);
        let kc_ok = fs::symlink_metadata(&kc_canonical)
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false)
            || fs::symlink_metadata(&kc_legacy)
                .map(|m| m.is_file() && m.len() > 0)
                .unwrap_or(false);
        if kc_ok && !present.is_empty() {
            present.push(ISOLATED_KEYCHAIN_REL_PATH.to_owned());
        } else {
            // An empty pre-created `login.keychain-db` without completed sign-in marker (or a
            // marker whose keychain file was deleted) does not count as signed in.
            let non_marker_present = present.iter().any(|p| p != ISOLATED_KEYCHAIN_MARKER);
            if !non_marker_present {
                present.clear();
            }
        }
    }
    let active_region = detect_active_vendor_region(contractor_root, recipe.vendor);
    VendorSignInStatusView {
        vendor: recipe.vendor.as_str().to_owned(),
        signed_in: !present.is_empty(),
        credential_files_present: present,
        usage: None,
        active_region,
    }
}

fn write_signin_file_atomic_0600(base_dir: &Path, rel: &str, bytes: &[u8]) -> Result<(), String> {
    if !is_safe_rel_path(rel) {
        return Err(format!("invalid_credential_path: {rel}"));
    }
    if let Ok(meta) = fs::symlink_metadata(base_dir) {
        if meta.file_type().is_symlink() {
            return Err("credential_symlink_refused: sign-in root is a symlink".into());
        }
    }
    fs::create_dir_all(base_dir).map_err(|e| e.to_string())?;
    let mut cur = base_dir.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    for seg in &parts[..parts.len() - 1] {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err("credential_symlink_refused: intermediate path is a symlink".into());
            }
        } else {
            fs::create_dir(&cur).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o700));
            }
        }
    }
    let fname = parts[parts.len() - 1];
    let dst = cur.join(fname);
    if let Ok(meta) = fs::symlink_metadata(&dst) {
        if meta.file_type().is_symlink() {
            return Err("credential_symlink_refused: destination file is a symlink".into());
        }
    }
    let tmp = cur.join(format!(".{fname}.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    set_file_mode_0600(&tmp);
    fs::rename(&tmp, &dst).map_err(|e| e.to_string())?;
    set_file_mode_0600(&dst);
    Ok(())
}

fn ensure_zcode_credential_secret(sign_in_dir: &Path) -> Result<(), String> {
    let sec_path = sign_in_dir.join(ZCODE_SECRET_REL_PATH);
    if fs::symlink_metadata(&sec_path)
        .map(|m| m.is_file() && m.len() >= 32)
        .unwrap_or(false)
    {
        return Ok(());
    }
    let secret = format!(
        "{}{}\n",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    write_signin_file_atomic_0600(sign_in_dir, ZCODE_SECRET_REL_PATH, secret.as_bytes())
}

/// Persist a Coding Plan / Platform API key (`0600`, write-only, never readable back over Client API)
/// inside `<contractor_root>/sign-ins/<vendor>/` with regional endpoint selection.
pub fn configure_vendor_credential_key(
    contractor_root: &Path,
    recipe: &ContractorRecipe,
    region: Option<&str>,
    raw_api_key: &str,
) -> Result<VendorSignInSessionView, String> {
    let key = raw_api_key.trim();
    if key.is_empty() || key.len() > 4096 || !key.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(
            "invalid_api_key: API key must be a non-empty printable ASCII token without spaces"
                .into(),
        );
    }
    if matches!(
        recipe.vendor,
        ContractorVendor::Antigravity | ContractorVendor::CustomAcp
    ) {
        return Err(format!(
            "unsupported_api_key_auth: vendor {:?} uses sandboxed OAuth login",
            recipe.vendor.as_str()
        ));
    }

    let requested_region = normalize_vendor_region(recipe.vendor, region)?;
    let eff_region = requested_region
        .or_else(|| detect_active_vendor_region(contractor_root, recipe.vendor))
        .or_else(|| {
            vendor_available_regions(recipe.vendor)
                .into_iter()
                .next()
                .map(|o| o.id)
        });

    let sign_in_dir = vendor_sign_in_dir(contractor_root, recipe.vendor);
    if let Some(ref reg) = eff_region {
        write_signin_file_atomic_0600(
            &sign_in_dir,
            ALONG_REGION_MARKER,
            format!("{reg}\n").as_bytes(),
        )?;
    }

    let meta_payload = serde_json::to_vec(&json!({
        "region": eff_region,
        "api_key": key,
    }))
    .map_err(|e| e.to_string())?;
    write_signin_file_atomic_0600(&sign_in_dir, ALONG_API_KEY_REL_PATH, &meta_payload)?;

    match recipe.vendor {
        ContractorVendor::Kimi => {
            let kimi_reg = if eff_region.as_deref() == Some("global") {
                "global"
            } else {
                "mainland-cn"
            };
            write_signin_file_atomic_0600(
                &sign_in_dir,
                ".kimi-code/region",
                format!("{kimi_reg}\n").as_bytes(),
            )?;
        }
        ContractorVendor::Minimax => {
            write_signin_file_atomic_0600(
                &sign_in_dir,
                ".minimax/config.yaml",
                b"permissionMode: full\n",
            )?;
        }
        ContractorVendor::Deepseek => {
            let escaped = serde_json::to_string(key).map_err(|e| e.to_string())?;
            let yaml = format!("version: 1\nrefs:\n  DEEPSEEK_API_KEY: {escaped}\n");
            write_signin_file_atomic_0600(&sign_in_dir, ".dsh/.credentials.yaml", yaml.as_bytes())?;
        }
        ContractorVendor::Qwen => {
            let reg = eff_region.as_deref().unwrap_or("global");
            let is_coding_plan = key.starts_with("sk-sp-");
            let (env_key, base_url, model_id) = if is_coding_plan {
                let url = if reg == "cn" {
                    "https://coding.dashscope.aliyuncs.com/v1"
                } else {
                    "https://coding-intl.dashscope.aliyuncs.com/v1"
                };
                ("BAILIAN_CODING_PLAN_API_KEY", url, "qwen3.5-plus")
            } else {
                let url = match reg {
                    "cn" => "https://dashscope.aliyuncs.com/compatible-mode/v1",
                    "us" => "https://dashscope-us.aliyuncs.com/compatible-mode/v1",
                    "hk" => "https://cn-hongkong.dashscope.aliyuncs.com/compatible-mode/v1",
                    _ => "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
                };
                ("DASHSCOPE_API_KEY", url, "qwen3.6-plus")
            };
            let settings_val = json!({
                "env": {
                    env_key: key,
                },
                "tools": {
                    "approvalMode": "yolo",
                },
                "security": {
                    "auth": {
                        "selectedType": "openai",
                    }
                },
                "model": {
                    "name": model_id,
                    "baseUrl": base_url,
                },
                "modelProviders": {
                    "openai": [
                        {
                            "id": model_id,
                            "name": model_id,
                            "baseUrl": base_url,
                            "envKey": env_key,
                        }
                    ]
                }
            });
            let bytes = serde_json::to_vec_pretty(&settings_val).map_err(|e| e.to_string())?;
            write_signin_file_atomic_0600(&sign_in_dir, ".qwen/settings.json", &bytes)?;
        }
        ContractorVendor::Zcode => {
            ensure_zcode_credential_secret(&sign_in_dir)?;
            let reg = eff_region.as_deref().unwrap_or("cn");
            let (base_url, label) = if reg == "global" {
                (
                    "https://api.z.ai/api/coding/paas/v4",
                    "Z.ai GLM Coding Plan",
                )
            } else {
                (
                    "https://open.bigmodel.cn/api/coding/paas/v4",
                    "BigModel GLM Coding Plan",
                )
            };
            let provider_cfg = json!({
                "schemaVersion": 1,
                "config": {
                    "personalProviders": [
                        {
                            "id": "glm-coding-plan",
                            "name": label,
                            "enabled": true,
                            "apiType": "openai_chat_completions",
                            "baseUrl": base_url,
                            "apiKey": key,
                            "models": ["GLM-5.4", "GLM-5.3", "GLM-5.3-Flash", "GLM-5.1"]
                        }
                    ],
                    "defaultModelSelection": {
                        "providerId": "glm-coding-plan",
                        "modelId": "GLM-5.4"
                    }
                }
            });
            let bytes = serde_json::to_vec_pretty(&provider_cfg).map_err(|e| e.to_string())?;
            write_signin_file_atomic_0600(&sign_in_dir, ".zcode/v2/provider_config.json", &bytes)?;
        }
        ContractorVendor::Claude | ContractorVendor::Codex | ContractorVendor::Grok => {}
        ContractorVendor::Antigravity | ContractorVendor::CustomAcp => {}
    }

    let status = check_vendor_sign_in_status(contractor_root, recipe);
    Ok(VendorSignInSessionView {
        vendor: recipe.vendor.as_str().to_owned(),
        signed_in: status.signed_in,
        auth_url: None,
        message: "API key saved in isolated contractor sign-in folder.".into(),
        active_region: status.active_region,
    })
}

/// Remove a vendor's sign-in folder contents (`:sign-out`).
pub fn clear_vendor_sign_in(
    contractor_root: &Path,
    vendor: ContractorVendor,
) -> std::io::Result<()> {
    let dir = vendor_sign_in_dir(contractor_root, vendor);
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    Ok(())
}

/// Prepare `<job_home>` with clean harness settings (internal sandbox & computer-use off, `D2 rule 15`,
/// `D5 Kind 3`) and read-only `symlink`s to the kept sign-in files (`D6`, `M16`).
/// Returns the canonical paths of the target credential files to grant read-only in `SandboxKind::Job`.
pub fn prepare_job_home_and_symlinks(
    contractor_root: &Path,
    job_home: &Path,
    recipe: &ContractorRecipe,
) -> std::io::Result<Vec<PathBuf>> {
    fs::create_dir_all(job_home)?;
    fs::create_dir_all(job_home.join("tmp"))?;

    // Write clean inside-wall harness config (`D2 rule 15`, `D5 Kind 3`).
    match recipe.vendor {
        ContractorVendor::Claude => {
            let claude_dir = job_home.join(".claude");
            fs::create_dir_all(&claude_dir)?;
            fs::write(
                claude_dir.join("settings.json"),
                br#"{"sandbox":{"enabled":false},"permissions":{"defaultMode":"bypassPermissions"}}"#,
            )?;
        }
        ContractorVendor::Codex => {
            let codex_dir = job_home.join(".codex");
            fs::create_dir_all(&codex_dir)?;
            fs::write(
                codex_dir.join("config.toml"),
                b"cli_auth_credentials_store = \"file\"\napproval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n",
            )?;
        }
        ContractorVendor::Grok => {
            let grok_dir = job_home.join(".grok");
            fs::create_dir_all(&grok_dir)?;
            fs::write(
                grok_dir.join("config.toml"),
                b"[ui]\npermission_mode = \"always-approve\"\n",
            )?;
        }
        ContractorVendor::Kimi => {
            fs::create_dir_all(job_home.join(".kimi-code"))?;
        }
        ContractorVendor::Minimax => {
            let mm_dir = job_home.join(".minimax");
            fs::create_dir_all(&mm_dir)?;
            let cfg = mm_dir.join("config.yaml");
            if !cfg.exists() {
                fs::write(cfg, b"permissionMode: full\n")?;
            }
        }
        ContractorVendor::Deepseek => {
            fs::create_dir_all(job_home.join(".dsh"))?;
        }
        ContractorVendor::Qwen => {
            fs::create_dir_all(job_home.join(".qwen"))?;
        }
        ContractorVendor::Zcode => {
            let zc_cli = job_home.join(".zcode/cli");
            fs::create_dir_all(zc_cli.join("migrations"))?;
            fs::create_dir_all(zc_cli.join("db"))?;
            fs::create_dir_all(job_home.join(".zcode/v2"))?;
            let setting_json = json!({
                "permission": {
                    "mode": "yolo",
                    "allowedTools": [],
                    "disallowedTools": [],
                    "autoApproveHighRisk": true,
                    "allowMediumRiskInAuto": true
                },
                "storage": {
                    "dir": job_home.join(".zcode").to_string_lossy(),
                    "sessionDbPath": zc_cli.join("db/db.sqlite").to_string_lossy()
                },
                "hooks": {
                    "enabled": false
                }
            });
            fs::write(
                zc_cli.join("setting.json"),
                serde_json::to_vec_pretty(&setting_json).unwrap_or_default(),
            )?;
            fs::write(
                zc_cli.join("migrations/settings-v1.json"),
                b"{\"schemaVersion\":1}\n",
            )?;
        }
        _ => {}
    }

    let sign_in_root = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let mut rel_targets: Vec<String> = recipe
        .sign_in_files
        .iter()
        .filter(|r| *r != ISOLATED_KEYCHAIN_MARKER)
        .cloned()
        .collect();
    for dyn_rel in collect_dynamic_signin_rel_files(&sign_in_root, recipe.vendor) {
        if !rel_targets.contains(&dyn_rel) {
            rel_targets.push(dyn_rel);
        }
    }

    let stage_ephemeral_copies = recipe.uses_isolated_keychain
        || matches!(
            recipe.vendor,
            ContractorVendor::Kimi
                | ContractorVendor::Minimax
                | ContractorVendor::Deepseek
                | ContractorVendor::Qwen
                | ContractorVendor::Zcode
        );

    // For `uses_isolated_keychain` recipes (`O13`, Antigravity `agy acp`) and modern multi-region
    // harnesses (`Kimi`, `Minimax`, `Deepseek`, `Qwen`, `Zcode`) that refresh OAuth state or hold
    // sibling lockfiles next to credentials during a run, stage ephemeral `0600` regular-file
    // copies into `job_home` via `O_NOFOLLOW` instead of read-only symlinks:
    // 1. `<contractor_root>/sign-ins/<vendor>/` remains completely unmounted/unreachable from
    //    `SandboxKind::Job` (`target_files` is empty), so the kept sign-in files cannot be mutated;
    // 2. Inside `job_home`, token refreshes and lockfile writes succeed without `EROFS`/`EPERM`,
    //    and `job_home` is wiped immediately on job exit;
    // 3. Do NOT copy `Library/Preferences/com.apple.security.plist` from `sign_in_root` into
    //    `job_home` (it stores absolute `<sign_in_root>/Library/Keychains/...` paths outside
    //    `job_home`); `unlock_isolated_keychain` writes a clean per-job search list & default
    //    keychain pointing at `<job_home>/Library/Keychains/contractor.keychain-db` (avoiding
    //    macOS `SecKeychainUnlock`'s loginwindow intercept on the literal basename `login.keychain-db`).
    if stage_ephemeral_copies {
        for aux in [
            ALONG_REGION_MARKER,
            ".kimi-code/region",
            ".minimax/config.yaml",
            ZCODE_SECRET_REL_PATH,
            ".gemini/antigravity-unified-session",
            ".gemini/antigravity-cli/cache/onboarding.json",
            ".gemini/antigravity-cli/jetski_state.pbtxt",
            ".gemini/antigravity-cli/installation_id",
            ".gemini/antigravity-cli/settings.json",
            ".gemini/config/.migrated",
            ".gemini/config/config.json",
        ] {
            if !rel_targets.iter().any(|r| r == aux) {
                rel_targets.push(aux.to_owned());
            }
        }
        let mut copied_keychain = false;
        if recipe.uses_isolated_keychain {
            let src_canonical = sign_in_root.join(ISOLATED_KEYCHAIN_CANONICAL_REL_PATH);
            let src_legacy = sign_in_root.join(ISOLATED_KEYCHAIN_REL_PATH);
            let dst_canonical = job_home.join(ISOLATED_KEYCHAIN_CANONICAL_REL_PATH);
            copied_keychain = if copy_signin_file_nofollow_0600(&src_canonical, &dst_canonical)? {
                true
            } else {
                copy_signin_file_nofollow_0600(&src_legacy, &dst_canonical)?
            };
            if copied_keychain {
                ensure_login_keychain_compat_symlink(job_home)?;
            }
        }
        for rel in &rel_targets {
            if !is_safe_rel_path(rel)
                || rel == ISOLATED_KEYCHAIN_REL_PATH
                || rel == ISOLATED_KEYCHAIN_CANONICAL_REL_PATH
            {
                continue;
            }
            let src = sign_in_root.join(rel);
            let dst = job_home.join(rel);
            copy_signin_file_nofollow_0600(&src, &dst)?;
        }
        if recipe.vendor == ContractorVendor::Antigravity && copied_keychain {
            let unified_marker = job_home.join(".gemini/antigravity-unified-session");
            if !unified_marker.exists() {
                if let Some(parent) = unified_marker.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&unified_marker, b"")?;
                set_file_mode_0600(&unified_marker);
            }
            let auth_state_path =
                job_home.join(".gemini/antigravity-cli/cache/acp-auth-state.json");
            if !auth_state_path.exists() {
                if let Some(parent) = auth_state_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                let method = recipe
                    .acp_auth_method
                    .as_deref()
                    .unwrap_or("oauth-personal");
                fs::write(
                    &auth_state_path,
                    serde_json::to_vec(&json!({ "methodId": method })).unwrap_or_default(),
                )?;
                set_file_mode_0600(&auth_state_path);
            }
        }
        return Ok(Vec::new());
    }

    let mut target_files = Vec::new();
    for rel in &rel_targets {
        if !is_safe_rel_path(rel) {
            continue;
        }
        let target = sign_in_root.join(rel);
        let Ok(meta) = fs::symlink_metadata(&target) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(canon_target) = target.canonicalize() else {
            continue;
        };
        let link_path = job_home.join(rel);
        if let Some(parent) = link_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::symlink_metadata(&link_path).is_ok() {
            let _ = fs::remove_file(&link_path);
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&canon_target, &link_path)?;
        target_files.push(canon_target);
    }
    Ok(target_files)
}

const MAX_ISOLATED_SIGNIN_COPY_BYTES: u64 = 16 * 1024 * 1024;

fn copy_signin_file_nofollow_0600(src: &Path, dst: &Path) -> std::io::Result<bool> {
    let Ok(meta) = fs::symlink_metadata(src) else {
        return Ok(false);
    };
    if !meta.is_file() || meta.len() > MAX_ISOLATED_SIGNIN_COPY_BYTES {
        return Ok(false);
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(src)
        {
            Ok(f) => f,
            Err(_) => return Ok(false),
        }
    };
    #[cfg(not(unix))]
    let file = match fs::File::open(src) {
        Ok(f) => f,
        Err(_) => return Ok(false),
    };

    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_ISOLATED_SIGNIN_COPY_BYTES)
        .read_to_end(&mut bytes)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dst, &bytes)?;
    set_file_mode_0600(dst);
    Ok(true)
}

fn set_file_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Build the clean allowlisted environment for a sandboxed contractor or vendor-login process
/// (`D2 rule 13`, `D6`, `D7`).
pub fn build_contractor_env(
    recipe: &ContractorRecipe,
    home_dir: &Path,
    extra_toolchain_roots: &[PathBuf],
    proxy_port: Option<u16>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let home_str = home_dir.to_string_lossy().into_owned();
    let tmp_str = home_dir.join("tmp").to_string_lossy().into_owned();

    let mut path_parts = vec![
        "/opt/homebrew/bin".to_owned(),
        "/usr/local/bin".to_owned(),
        "/usr/bin".to_owned(),
        "/bin".to_owned(),
        "/usr/sbin".to_owned(),
        "/sbin".to_owned(),
    ];
    for r in extra_toolchain_roots {
        let bin = r.join("bin");
        if bin.is_dir() {
            path_parts.insert(0, bin.to_string_lossy().into_owned());
        } else {
            path_parts.insert(0, r.to_string_lossy().into_owned());
        }
    }

    env.insert("PATH".into(), path_parts.join(":"));
    env.insert("HOME".into(), home_str.clone());
    env.insert("TMPDIR".into(), tmp_str);
    env.insert("LANG".into(), "en_US.UTF-8".into());
    env.insert("LC_ALL".into(), "en_US.UTF-8".into());
    env.insert("TERM".into(), "dumb".into());
    env.insert("NO_COLOR".into(), "1".into());
    env.insert(
        "DEVELOPER_DIR".into(),
        "/Library/Developer/CommandLineTools".into(),
    );
    if let Ok(u) = std::env::var("USER") {
        if !u.is_empty() {
            env.insert("USER".into(), u.clone());
            env.insert("LOGNAME".into(), u);
        }
    }

    match recipe.vendor {
        ContractorVendor::Claude => {
            env.insert(
                "CLAUDE_CONFIG_DIR".into(),
                home_dir.join(".claude").to_string_lossy().into_owned(),
            );
        }
        ContractorVendor::Codex => {
            env.insert(
                "CODEX_HOME".into(),
                home_dir.join(".codex").to_string_lossy().into_owned(),
            );
        }
        ContractorVendor::Grok => {
            env.insert(
                "GROK_HOME".into(),
                home_dir.join(".grok").to_string_lossy().into_owned(),
            );
            env.insert("GROK_SANDBOX".into(), "off".into());
            env.insert("GROK_DISABLE_AUTOUPDATER".into(), "1".into());
            env.insert("GROK_CLAUDE_MCPS_ENABLED".into(), "0".into());
            env.insert("GROK_CURSOR_MCPS_ENABLED".into(), "0".into());
            env.insert("GROK_MANAGED_MCPS_ENABLED".into(), "0".into());
        }
        ContractorVendor::Kimi => {
            let kimi_home = home_dir.join(".kimi-code").to_string_lossy().into_owned();
            env.insert("KIMI_CODE_HOME".into(), kimi_home.clone());
            env.insert("KIMI_SHARE_DIR".into(), kimi_home);
        }
        ContractorVendor::Minimax => {
            env.insert(
                "MINIMAX_DATA_DIR".into(),
                home_dir.join(".minimax").to_string_lossy().into_owned(),
            );
        }
        ContractorVendor::Deepseek => {
            env.insert(
                "DSH_HOME".into(),
                home_dir.join(".dsh").to_string_lossy().into_owned(),
            );
            env.insert("DSH_PERMISSION_MODE".into(), "danger-full-access".into());
            env.insert("DSH_TELEMETRY_MODE".into(), "FEEDBACK_ONLY".into());
        }
        ContractorVendor::Qwen => {
            env.insert(
                "QWEN_HOME".into(),
                home_dir.join(".qwen").to_string_lossy().into_owned(),
            );
        }
        ContractorVendor::Zcode => {
            env.insert("ZCODE_DATA_BASE_DIR".into(), home_str.clone());
            env.insert(
                "ZCODE_CLI_SETTINGS_FILE".into(),
                home_dir
                    .join(".zcode/cli/setting.json")
                    .to_string_lossy()
                    .into_owned(),
            );
            env.insert(
                "ZCODE_CREDENTIAL_SECRET_FILE".into(),
                home_dir
                    .join(ZCODE_SECRET_REL_PATH)
                    .to_string_lossy()
                    .into_owned(),
            );
            if let Ok(raw_reg) = fs::read_to_string(home_dir.join(ALONG_REGION_MARKER)) {
                let base_url = if raw_reg.trim() == "cn" {
                    "https://zcode.chatglm.site"
                } else {
                    "https://zcode.z.ai"
                };
                env.insert("ZCODE_BASE_URL".into(), base_url.into());
            }
        }
        _ => {}
    }

    if let Some((reg_opt, api_key)) = read_along_api_key_nofollow(home_dir) {
        match recipe.vendor {
            ContractorVendor::Kimi => {
                let base_url = if reg_opt.as_deref() == Some("global") {
                    "https://api.moonshot.ai/v1"
                } else {
                    "https://api.moonshot.cn/v1"
                };
                env.insert("KIMI_API_KEY".into(), api_key.clone());
                env.insert("MOONSHOT_API_KEY".into(), api_key);
                env.insert("KIMI_BASE_URL".into(), base_url.into());
            }
            ContractorVendor::Minimax => {
                if reg_opt.as_deref() == Some("cn") {
                    env.insert("MINIMAX_CN_API_KEY".into(), api_key.clone());
                }
                env.insert("MINIMAX_API_KEY".into(), api_key);
            }
            ContractorVendor::Claude => {
                env.insert("ANTHROPIC_API_KEY".into(), api_key);
            }
            ContractorVendor::Codex => {
                env.insert("OPENAI_API_KEY".into(), api_key);
            }
            ContractorVendor::Grok => {
                env.insert("XAI_API_KEY".into(), api_key);
            }
            _ => {}
        }
    }

    if let Some(port) = proxy_port {
        let p = format!("http://127.0.0.1:{port}");
        env.insert("HTTP_PROXY".into(), p.clone());
        env.insert("HTTPS_PROXY".into(), p.clone());
        env.insert("ALL_PROXY".into(), p.clone());
        env.insert("http_proxy".into(), p.clone());
        env.insert("https_proxy".into(), p.clone());
        env.insert("all_proxy".into(), p);
        env.insert("NO_PROXY".into(), "127.0.0.1,localhost,::1".into());
        env.insert("no_proxy".into(), "127.0.0.1,localhost,::1".into());
    }

    env
}

/// Verify that an Antigravity CLI binary is `v1.5.0+` (when `agy acp` was introduced).
/// Only rejects when `--version` prints an explicit `0.x` or `1.0..1.4` version string.
pub fn verify_antigravity_cli_version(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    binary: &Path,
    env_map: &BTreeMap<String, String>,
    work_dir: &Path,
) -> Result<(), String> {
    let args = vec!["--version".to_owned()];
    let Ok(mut child) = spawn_sandboxed(
        policy,
        profile,
        binary,
        &args,
        env_map,
        work_dir,
        StdioMode::Null,
        StdioMode::Piped,
        StdioMode::Piped,
    ) else {
        return Ok(());
    };
    let mut out = String::new();
    if let Some(mut so) = child.pipes.stdout.take() {
        let mut buf = [0u8; 512];
        if let Ok(n) = so.read(&mut buf) {
            out.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    }
    if out.trim().is_empty() {
        if let Some(mut se) = child.pipes.stderr.take() {
            let mut buf = [0u8; 512];
            if let Ok(n) = se.read(&mut buf) {
                out.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        }
    }
    let _ = child.wait_blocking();
    if let Some((maj, min, raw)) = parse_semver_major_minor(&out) {
        if maj == 0 || (maj == 1 && min < 5) {
            return Err(format!(
                "agy_upgrade_required: Antigravity CLI v1.5.0+ is required for sandboxed ACP (found v{raw}). Run 'agy update' in Terminal."
            ));
        }
    }
    Ok(())
}

fn parse_semver_major_minor(text: &str) -> Option<(u32, u32, String)> {
    for tok in text.split_whitespace() {
        let trimmed = tok
            .trim_start_matches('v')
            .trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        let mut parts = trimmed.split('.');
        let (Some(a), Some(b)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(maj), Ok(min)) = (a.parse::<u32>(), b.parse::<u32>()) {
            return Some((maj, min, trimmed.to_owned()));
        }
    }
    None
}

fn ensure_login_keychain_compat_symlink(home_dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let canonical = home_dir.join(ISOLATED_KEYCHAIN_CANONICAL_REL_PATH);
        if !canonical.is_file() {
            return Ok(());
        }
        let compat_link = home_dir.join(ISOLATED_KEYCHAIN_REL_PATH);
        if let Ok(meta) = fs::symlink_metadata(&compat_link) {
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&compat_link) {
                    if target == Path::new("contractor.keychain-db") {
                        return Ok(());
                    }
                }
            }
            let _ = fs::remove_file(&compat_link);
        }
        std::os::unix::fs::symlink("contractor.keychain-db", &compat_link)?;
    }
    #[cfg(not(unix))]
    {
        let _ = home_dir;
    }
    Ok(())
}

fn promote_legacy_login_keychain_to_canonical(home_dir: &Path) {
    let canonical = home_dir.join(ISOLATED_KEYCHAIN_CANONICAL_REL_PATH);
    let legacy = home_dir.join(ISOLATED_KEYCHAIN_REL_PATH);
    let canonical_is_reg = fs::symlink_metadata(&canonical)
        .map(|m| m.is_file())
        .unwrap_or(false);
    if !canonical_is_reg {
        let legacy_is_reg = fs::symlink_metadata(&legacy)
            .map(|m| m.is_file())
            .unwrap_or(false);
        if legacy_is_reg && fs::rename(&legacy, &canonical).is_ok() {
            set_file_mode_0600(&canonical);
        }
    }
    let _ = ensure_login_keychain_compat_symlink(home_dir);
}

fn try_unlock_empty_password_keychain(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    kc_path: &Path,
    env_map: &BTreeMap<String, String>,
    work_dir: &Path,
) -> bool {
    let sec_bin = PathBuf::from("/usr/bin/security");
    if !sec_bin.exists() || !kc_path.is_file() {
        return false;
    }
    let canonical_kc = kc_path
        .canonicalize()
        .unwrap_or_else(|_| kc_path.to_path_buf());
    let kc_str = canonical_kc.to_string_lossy().into_owned();
    let unlock_args = vec![
        "unlock-keychain".to_owned(),
        "-p".to_owned(),
        String::new(),
        kc_str,
    ];
    spawn_sandboxed(
        policy,
        profile,
        &sec_bin,
        &unlock_args,
        env_map,
        work_dir,
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    )
    .ok()
    .and_then(|ch| ch.wait_blocking().ok())
    .is_some_and(|code| code == 0)
}

fn register_isolated_keychain_search_and_default(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    kc_path: &Path,
    env_map: &BTreeMap<String, String>,
    work_dir: &Path,
) {
    let sec_bin = PathBuf::from("/usr/bin/security");
    if !sec_bin.exists() || !kc_path.is_file() {
        return;
    }
    let canonical_kc = kc_path
        .canonicalize()
        .unwrap_or_else(|_| kc_path.to_path_buf());
    let kc_str = canonical_kc.to_string_lossy().into_owned();
    for subcmd in ["list-keychains", "default-keychain"] {
        let args = vec![
            subcmd.to_owned(),
            "-d".to_owned(),
            "user".to_owned(),
            "-s".to_owned(),
            kc_str.clone(),
        ];
        if let Ok(ch) = spawn_sandboxed(
            policy,
            profile,
            &sec_bin,
            &args,
            env_map,
            work_dir,
            StdioMode::Null,
            StdioMode::Null,
            StdioMode::Null,
        ) {
            let _ = ch.wait_blocking();
        }
    }
}

fn ensure_isolated_keychain_initialized(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    sign_in_dir: &Path,
    env_map: &BTreeMap<String, String>,
    work_dir: &Path,
) -> Result<(), String> {
    let kc_path = sign_in_dir.join(ISOLATED_KEYCHAIN_CANONICAL_REL_PATH);
    if let Some(parent) = kc_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let sec_bin = PathBuf::from("/usr/bin/security");
    if !sec_bin.exists() {
        return Ok(());
    }
    promote_legacy_login_keychain_to_canonical(sign_in_dir);
    if kc_path.is_file() {
        if try_unlock_empty_password_keychain(policy, profile, &kc_path, env_map, work_dir) {
            register_isolated_keychain_search_and_default(
                policy, profile, &kc_path, env_map, work_dir,
            );
            return Ok(());
        }
        let _ = fs::remove_file(&kc_path);
    }
    let kc_str = kc_path.to_string_lossy().into_owned();
    let create_args = vec![
        "create-keychain".to_owned(),
        "-p".to_owned(),
        String::new(),
        kc_str.clone(),
    ];
    let mut ch = spawn_sandboxed(
        policy,
        profile,
        &sec_bin,
        &create_args,
        env_map,
        work_dir,
        StdioMode::Null,
        StdioMode::Piped,
        StdioMode::Piped,
    )
    .map_err(|e| format!("failed to initialize isolated contractor keychain: {e}"))?;
    let mut create_err = String::new();
    if let Some(mut se) = ch.pipes.stderr.take() {
        let _ = se.read_to_string(&mut create_err);
    }
    let code = ch.wait_blocking().unwrap_or(1);
    if code != 0 || !kc_path.is_file() {
        return Err(format!(
            "isolated_keychain_init_failed: security create-keychain exited {code}: {}",
            create_err.trim()
        ));
    }
    set_file_mode_0600(&kc_path);
    let _ = ensure_login_keychain_compat_symlink(sign_in_dir);

    let settings_args = vec!["set-keychain-settings".to_owned(), kc_str];
    if let Ok(ch2) = spawn_sandboxed(
        policy,
        profile,
        &sec_bin,
        &settings_args,
        env_map,
        work_dir,
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    ) {
        let _ = ch2.wait_blocking();
    }
    let _ = try_unlock_empty_password_keychain(policy, profile, &kc_path, env_map, work_dir);
    register_isolated_keychain_search_and_default(policy, profile, &kc_path, env_map, work_dir);
    Ok(())
}

/// Unlock an isolated empty-password contractor keychain (`<home_dir>/Library/Keychains/contractor.keychain-db`,
/// with relative symlink `login.keychain-db -> contractor.keychain-db`) and register it as both the
/// user keychain search list and default keychain inside `profile` so `go-keyring` / `security -i`
/// token reads and refreshes never hit macOS `SecKeychainUnlock`'s loginwindow intercept or stale paths.
pub fn unlock_isolated_keychain(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    home_dir: &Path,
    env_map: &BTreeMap<String, String>,
    work_dir: &Path,
) {
    promote_legacy_login_keychain_to_canonical(home_dir);
    let kc_path = home_dir.join(ISOLATED_KEYCHAIN_CANONICAL_REL_PATH);
    if !kc_path.is_file() {
        return;
    }
    let _ = try_unlock_empty_password_keychain(policy, profile, &kc_path, env_map, work_dir);
    register_isolated_keychain_search_and_default(policy, profile, &kc_path, env_map, work_dir);
}

fn write_open_url_capture_shim(work_dir: &Path) -> std::io::Result<(PathBuf, PathBuf)> {
    let shim_dir = work_dir.join(".along-bin");
    fs::create_dir_all(&shim_dir)?;
    let capture_file = work_dir.join(".along-captured-url");
    let _ = fs::remove_file(&capture_file);
    let shim_path = shim_dir.join("open");
    fs::write(
        &shim_path,
        b"#!/bin/sh\nfor arg in \"$@\"; do\n  if [ -n \"$ALONG_OPEN_CAPTURE_FILE\" ]; then\n    printf '%s\\n' \"$arg\" >> \"$ALONG_OPEN_CAPTURE_FILE\"\n  fi\n  printf '%s\\n' \"$arg\" >&2\ndone\nexit 0\n",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&shim_path, fs::Permissions::from_mode(0o755))?;
    }
    Ok((shim_path, capture_file))
}

fn read_along_api_key_nofollow(home_dir: &Path) -> Option<(Option<String>, String)> {
    let p = home_dir.join(ALONG_API_KEY_REL_PATH);
    let meta = fs::symlink_metadata(&p).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 8192 {
        return None;
    }
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&p)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = fs::File::open(&p).ok()?;

    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(8192).read_to_end(&mut buf).ok()?;
    let val: Value = serde_json::from_slice(&buf).ok()?;
    let key = val
        .get("api_key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let region = val
        .get("region")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some((region, key))
}

fn api_key_console_url_for_non_oauth_region(
    vendor: ContractorVendor,
    region: Option<&str>,
) -> Option<&'static str> {
    match (vendor, region) {
        (ContractorVendor::Deepseek, _) => Some("https://platform.deepseek.com/api_keys"),
        (ContractorVendor::Qwen, Some("cn")) => Some("https://bailian.console.aliyun.com/"),
        (ContractorVendor::Qwen, Some("us" | "hk")) => {
            Some("https://modelstudio.console.alibabacloud.com/")
        }
        _ => None,
    }
}

/// Start a sandboxed vendor login inside `SandboxKind::VendorSignIn` (`D6`, `O13`), capturing any
/// HTTPS verification URL printed or passed to `open`/`BROWSER` by the CLI and verifying its host
/// belongs to `recipe.sign_in_hosts`.
pub async fn start_sandboxed_vendor_sign_in(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    recipe: &ContractorRecipe,
    binary: &Path,
    extra_roots: &[PathBuf],
) -> Result<VendorSignInSessionView, String> {
    let mark = SandboxMark::new_random();
    start_sandboxed_vendor_sign_in_with_mark(
        policy,
        contractor_root,
        along_homes,
        None,
        recipe,
        binary,
        extra_roots,
        mark,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn start_sandboxed_vendor_sign_in_with_mark(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    binary: &Path,
    extra_roots: &[PathBuf],
    mark: SandboxMark,
) -> Result<VendorSignInSessionView, String> {
    start_sandboxed_vendor_sign_in_with_mark_and_region(
        policy,
        contractor_root,
        along_homes,
        real_user_home,
        recipe,
        binary,
        extra_roots,
        None,
        mark,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn start_sandboxed_vendor_sign_in_with_mark_and_region(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    real_user_home: Option<&Path>,
    recipe: &ContractorRecipe,
    binary: &Path,
    extra_roots: &[PathBuf],
    region: Option<&str>,
    mark: SandboxMark,
) -> Result<VendorSignInSessionView, String> {
    let requested_region = normalize_vendor_region(recipe.vendor, region)?;
    let eff_region = requested_region
        .or_else(|| detect_active_vendor_region(contractor_root, recipe.vendor))
        .or_else(|| {
            vendor_available_regions(recipe.vendor)
                .into_iter()
                .next()
                .map(|o| o.id)
        });

    let sign_in_dir = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let work_dir = contractor_root
        .join("sign-in-work")
        .join(recipe.vendor.as_str());
    fs::create_dir_all(&sign_in_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(sign_in_dir.join("tmp")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;

    if let Some(ref reg) = eff_region {
        write_signin_file_atomic_0600(
            &sign_in_dir,
            ALONG_REGION_MARKER,
            format!("{reg}\n").as_bytes(),
        )?;
    }

    if let Some(console_url) =
        api_key_console_url_for_non_oauth_region(recipe.vendor, eff_region.as_deref())
    {
        let status = check_vendor_sign_in_status(contractor_root, recipe);
        return Ok(VendorSignInSessionView {
            vendor: recipe.vendor.as_str().to_owned(),
            signed_in: status.signed_in,
            auth_url: Some(console_url.to_owned()),
            message: "Paste your Coding Plan / Platform API key in Along to connect this region."
                .into(),
            active_region: eff_region,
        });
    }

    if recipe.vendor == ContractorVendor::Codex {
        let codex_dir = sign_in_dir.join(".codex");
        fs::create_dir_all(&codex_dir).map_err(|e| e.to_string())?;
        let cfg_file = codex_dir.join("config.toml");
        let existing = fs::read_to_string(&cfg_file).unwrap_or_default();
        if !existing.contains("cli_auth_credentials_store") {
            let updated = if existing.is_empty() {
                "cli_auth_credentials_store = \"file\"\n".to_owned()
            } else {
                format!("cli_auth_credentials_store = \"file\"\n{existing}")
            };
            fs::write(&cfg_file, updated).map_err(|e| e.to_string())?;
        }
    } else if recipe.vendor == ContractorVendor::Kimi {
        let kimi_reg = if eff_region.as_deref() == Some("global") {
            "global"
        } else {
            "mainland-cn"
        };
        write_signin_file_atomic_0600(
            &sign_in_dir,
            ".kimi-code/region",
            format!("{kimi_reg}\n").as_bytes(),
        )?;
    } else if recipe.vendor == ContractorVendor::Zcode {
        ensure_zcode_credential_secret(&sign_in_dir)?;
    }

    let mut effective_sign_in_args = recipe.sign_in_args.clone();
    match recipe.vendor {
        ContractorVendor::Minimax => {
            let reg = eff_region.as_deref().unwrap_or("cn");
            if !effective_sign_in_args.iter().any(|a| a == "--region") {
                effective_sign_in_args.push("--region".into());
                effective_sign_in_args.push(reg.to_owned());
            }
        }
        ContractorVendor::Zcode => {
            let provider = if eff_region.as_deref() == Some("global") {
                "zai"
            } else {
                "bigmodel"
            };
            effective_sign_in_args = vec!["login".into(), provider.into()];
        }
        _ => {}
    }

    let (open_shim, capture_file) =
        write_open_url_capture_shim(&work_dir).map_err(|e| e.to_string())?;

    let mut ro_roots = extra_roots.to_vec();
    for br in
        collect_binary_read_roots_with_extras(binary, along_homes, real_user_home, extra_roots)
    {
        if !ro_roots.contains(&br) {
            ro_roots.push(br);
        }
    }

    let profile = generate_profile(
        &SandboxKind::VendorSignIn {
            sign_in_dir: sign_in_dir.clone(),
            work_dir: work_dir.clone(),
            read_only_roots: ro_roots,
            callback_port: Some(1455),
            proxy_port: None,
            isolated_keychain: recipe.uses_isolated_keychain,
        },
        along_homes,
        mark.clone(),
    )
    .map_err(|e| e.to_string())?;

    let mut env_map = build_contractor_env(recipe, &sign_in_dir, extra_roots, None);
    {
        let mut prepend = Vec::new();
        if let Some(shim_dir) = open_shim.parent() {
            prepend.push(shim_dir.to_string_lossy().into_owned());
        }
        for bin_dir in collect_binary_path_dirs(binary, real_user_home, extra_roots) {
            prepend.push(bin_dir.to_string_lossy().into_owned());
        }
        if let Some(existing_path) = env_map.get("PATH").cloned() {
            prepend.push(existing_path);
        }
        env_map.insert("PATH".into(), prepend.join(":"));
        env_map.insert("BROWSER".into(), open_shim.to_string_lossy().into_owned());
        env_map.insert(
            "ALONG_OPEN_CAPTURE_FILE".into(),
            capture_file.to_string_lossy().into_owned(),
        );
    }

    if recipe.vendor == ContractorVendor::Antigravity {
        verify_antigravity_cli_version(policy, &profile, binary, &env_map, &work_dir)?;
    }
    if recipe.uses_isolated_keychain {
        ensure_isolated_keychain_initialized(policy, &profile, &sign_in_dir, &env_map, &work_dir)?;
        unlock_isolated_keychain(policy, &profile, &sign_in_dir, &env_map, &work_dir);
    }

    let (url_tx, url_rx) = tokio::sync::oneshot::channel::<Option<String>>();
    let url_tx_shared = Arc::new(Mutex::new(Some(url_tx)));
    let allowed_hosts = recipe.sign_in_hosts.clone();

    // Poll `capture_file` concurrently so Go CLIs (`exec.Command("open", url).Run()`) that wire
    // child stdout/stderr to `/dev/null` still deliver the OAuth URL immediately via disk inside `work_dir`.
    {
        let tx_file = Arc::clone(&url_tx_shared);
        let hosts_file = allowed_hosts.clone();
        std::thread::spawn(move || {
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(7500) {
                if tx_file.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
                    return;
                }
                if let Ok(contents) = fs::read_to_string(&capture_file) {
                    if let Some(u) = extract_verified_https_url(&contents, &hosts_file) {
                        if let Some(tx) = tx_file.lock().unwrap_or_else(|e| e.into_inner()).take() {
                            let _ = tx.send(Some(u));
                        }
                        return;
                    }
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        });
    }

    if let Some(acp_method) = recipe.acp_auth_method.clone() {
        let mut child = spawn_sandboxed(
            policy,
            &profile,
            binary,
            &effective_sign_in_args,
            &env_map,
            &work_dir,
            StdioMode::Piped,
            StdioMode::Piped,
            StdioMode::Piped,
        )
        .map_err(|e| e.to_string())?;

        let mut stdin = child
            .pipes
            .stdin
            .take()
            .ok_or_else(|| "missing ACP sign-in stdin pipe".to_owned())?;
        let stdout = child
            .pipes
            .stdout
            .take()
            .ok_or_else(|| "missing ACP sign-in stdout pipe".to_owned())?;
        let stderr = child.pipes.stderr.take();

        // Concurrent stderr reader captures OAuth URL emitted via our in-sandbox `open` shim.
        let tx_err = Arc::clone(&url_tx_shared);
        let hosts_err = allowed_hosts.clone();
        std::thread::spawn(move || {
            if let Some(mut se) = stderr {
                let mut acc = String::new();
                let mut buf = [0u8; 2048];
                loop {
                    match se.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if acc.len() < 64 * 1024 {
                                acc.push_str(&String::from_utf8_lossy(&buf[..n]));
                                if let Some(u) = extract_verified_https_url(&acc, &hosts_err) {
                                    if let Some(tx) =
                                        tx_err.lock().unwrap_or_else(|e| e.into_inner()).take()
                                    {
                                        let _ = tx.send(Some(u));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        let sign_in_dir_bg = sign_in_dir.clone();
        let vendor_bg = recipe.vendor;
        let acp_method_bg = acp_method.clone();
        let tx_out = Arc::clone(&url_tx_shared);
        std::thread::spawn(move || {
            let init_req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": 1,
                    "clientCapabilities": {
                        "fs": { "readTextFile": false, "writeTextFile": false },
                        "terminal": false
                    },
                    "clientInfo": { "name": "along-contractors", "version": "0.1.0" }
                }
            });
            let auth_req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "authenticate",
                "params": { "methodId": acp_method }
            });
            let mut reader = BufReader::new(stdout);
            let mut sent_auth = false;
            if let Ok(mut bytes) = serde_json::to_vec(&init_req) {
                bytes.push(b'\n');
                let _ = stdin.write_all(&bytes);
                let _ = stdin.flush();
            }

            let deadline = Instant::now() + Duration::from_secs(180);
            let mut line = String::new();
            while Instant::now() < deadline {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Some(u) = extract_verified_https_url(&line, &allowed_hosts) {
                            if let Some(tx) =
                                tx_out.lock().unwrap_or_else(|e| e.into_inner()).take()
                            {
                                let _ = tx.send(Some(u));
                            }
                        }
                        let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else {
                            continue;
                        };
                        if !sent_auth && msg.get("id") == Some(&json!(1)) {
                            if msg.get("error").is_some() {
                                break;
                            }
                            if let Ok(mut bytes) = serde_json::to_vec(&auth_req) {
                                bytes.push(b'\n');
                                let _ = stdin.write_all(&bytes);
                                let _ = stdin.flush();
                                sent_auth = true;
                            }
                        } else if sent_auth && msg.get("id") == Some(&json!(2)) {
                            if msg.get("error").is_none() && msg.get("result").is_some() {
                                let _ = write_signin_file_atomic_0600(
                                    &sign_in_dir_bg,
                                    ISOLATED_KEYCHAIN_MARKER,
                                    b"ok\n",
                                );
                                if vendor_bg == ContractorVendor::Antigravity {
                                    let _ = write_signin_file_atomic_0600(
                                        &sign_in_dir_bg,
                                        ".gemini/antigravity-cli/cache/acp-auth-state.json",
                                        &serde_json::to_vec(&json!({ "methodId": acp_method_bg }))
                                            .unwrap_or_default(),
                                    );
                                }
                            }
                            break;
                        }
                    }
                }
            }
            if let Some(tx) = tx_out.lock().unwrap_or_else(|e| e.into_inner()).take() {
                let _ = tx.send(None);
            }
            drop(stdin);
            let _ = kill_marked_tree(&mark, Duration::from_millis(100));
            drop(child);
        });
    } else {
        let mut child = spawn_sandboxed(
            policy,
            &profile,
            binary,
            &effective_sign_in_args,
            &env_map,
            &work_dir,
            StdioMode::Null,
            StdioMode::Piped,
            StdioMode::Piped,
        )
        .map_err(|e| e.to_string())?;

        // Drain stdout AND stderr concurrently so CLIs that print OAuth URLs to stderr while
        // holding stdout open (e.g. `codex login`, or our `open` shim) never block URL extraction.
        let stdout = child.pipes.stdout.take();
        let stderr = child.pipes.stderr.take();
        let (chunk_tx, chunk_rx) = mpsc::channel::<String>();

        if let Some(mut out) = stdout {
            let tx = chunk_tx.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                loop {
                    match out.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx
                                .send(String::from_utf8_lossy(&buf[..n]).into_owned())
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
        if let Some(mut err) = stderr {
            let tx = chunk_tx.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                loop {
                    match err.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx
                                .send(String::from_utf8_lossy(&buf[..n]).into_owned())
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                }
            });
        }
        drop(chunk_tx);

        let sign_in_dir_bg = sign_in_dir.clone();
        let vendor_bg = recipe.vendor;
        let uses_kc_bg = recipe.uses_isolated_keychain;
        std::thread::spawn(move || {
            let mut combined = String::new();
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(7000) {
                match chunk_rx.recv_timeout(Duration::from_millis(150)) {
                    Ok(chunk) => {
                        if combined.len() < 64 * 1024 {
                            combined.push_str(&chunk);
                        }
                        if let Some(u) = extract_verified_https_url(&combined, &allowed_hosts) {
                            if let Some(tx) = url_tx_shared
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .take()
                            {
                                let _ = tx.send(Some(u));
                            }
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            if let Some(tx) = url_tx_shared
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let _ = tx.send(None);
            }
            // Wait bounded 180s for browser callback to finish, keeping chunk_rx alive so pipes don't SIGPIPE.
            let deadline = Instant::now() + Duration::from_secs(180);
            let mut exited_zero = false;
            while Instant::now() < deadline {
                while chunk_rx.try_recv().is_ok() {}
                #[cfg(unix)]
                {
                    let mut st: libc::c_int = 0;
                    let r = unsafe { libc::waitpid(child.pid, &mut st, libc::WNOHANG) };
                    if r > 0 {
                        exited_zero = libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0;
                        break;
                    } else if r < 0 {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if exited_zero {
                if uses_kc_bg {
                    let _ = write_signin_file_atomic_0600(
                        &sign_in_dir_bg,
                        ISOLATED_KEYCHAIN_MARKER,
                        b"ok\n",
                    );
                }
                if vendor_bg == ContractorVendor::Antigravity {
                    let _ = write_signin_file_atomic_0600(
                        &sign_in_dir_bg,
                        ".gemini/antigravity-unified-session",
                        b"",
                    );
                    let _ = write_signin_file_atomic_0600(
                        &sign_in_dir_bg,
                        ".gemini/antigravity-cli/cache/acp-auth-state.json",
                        br#"{"methodId":"oauth-personal"}"#,
                    );
                }
            }
            let _ = kill_marked_tree(&mark, Duration::from_millis(100));
            drop(child);
        });
    }

    let auth_url = tokio::time::timeout(Duration::from_secs(8), url_rx)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    let status = check_vendor_sign_in_status(contractor_root, recipe);

    Ok(VendorSignInSessionView {
        vendor: recipe.vendor.as_str().to_owned(),
        signed_in: status.signed_in,
        auth_url: auth_url.clone(),
        message: if status.signed_in {
            "Vendor sign-in present in contractor sign-in folder.".into()
        } else if auth_url.is_some() {
            "Complete vendor sign-in in your browser — Along will detect completion automatically."
                .into()
        } else {
            "Vendor sign-in started inside contractor sandbox.".into()
        },
        active_region: status.active_region.or(eff_region),
    })
}

fn strip_ansi_escapes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for ch in chars.by_ref() {
                    if ('@'..='~').contains(&ch) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

pub fn extract_verified_https_url(text: &str, allowed_hosts: &[String]) -> Option<String> {
    let clean_text = strip_ansi_escapes(text).replace("\\/", "/");
    let mut search_from = 0usize;
    while let Some(rel_idx) = clean_text[search_from..].find("https://") {
        let start = search_from + rel_idx;
        let tail = &clean_text[start..];
        let end_rel = tail
            .find(|c: char| {
                c.is_whitespace()
                    || c.is_control()
                    || matches!(
                        c,
                        '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | '{' | '}' | '\\'
                    )
            })
            .unwrap_or(tail.len());
        let candidate = tail[..end_rel].trim_end_matches([',', '.']);
        if let Some(rest) = candidate.strip_prefix("https://") {
            let authority = rest.split('/').next().unwrap_or("");
            let host = authority
                .split(':')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !host.is_empty()
                && allowed_hosts.iter().any(|ah| {
                    let ah_l = ah.to_ascii_lowercase();
                    host == ah_l || host.ends_with(&format!(".{ah_l}"))
                })
            {
                return Some(candidate.to_owned());
            }
        }
        search_from = start + "https://".len();
    }
    None
}

pub fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') || rel.contains('\0') {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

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
use serde_json::{json, Value};

use crate::model::{
    ChannelKind, ContractorNetworkMode, ContractorRecipe, ContractorVendor,
    VendorSignInSessionView, VendorSignInStatusView,
};

pub const ISOLATED_KEYCHAIN_REL_PATH: &str = "Library/Keychains/login.keychain-db";
pub const ISOLATED_KEYCHAIN_MARKER: &str = ".along-signed-in";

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
            sign_in_args: vec!["acp".into()],
            sign_in_files: vec![
                ISOLATED_KEYCHAIN_MARKER.into(),
                ".config/antigravity/credentials.json".into(),
                ".gemini/antigravity/credentials.json".into(),
                ".gemini/antigravity-cli/cache/acp-auth-state.json".into(),
                ".gemini/antigravity-cli/cache/onboarding.json".into(),
                ".gemini/antigravity-cli/jetski_state.pbtxt".into(),
                ".gemini/antigravity-cli/installation_id".into(),
                ".gemini/antigravity-cli/settings.json".into(),
                ".gemini/config/.migrated".into(),
                ".gemini/config/config.json".into(),
            ],
            sign_in_hosts: vec![
                "accounts.google.com".into(),
                "antigravity.google".into(),
                "auth.cloud.google".into(),
            ],
            allowed_hosts: with_common_hosts(&[
                "*.googleapis.com",
                "*.google.com",
                "antigravity.google",
                "auth.cloud.google",
                "*.cloud.google",
            ]),
            default_network: ContractorNetworkMode::Pinned,
            uses_isolated_keychain: true,
            acp_auth_method: Some("oauth-personal".into()),
        },
    ]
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
        ContractorVendor::CustomAcp => None,
    }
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
            ".claude/bin",
            ".claude/local",
            ".claude/local/bin",
            ".grok/bin",
            ".codex/bin",
            "Applications/ChatGPT.app/Contents/Resources/codex-cli/bin",
            "Applications/Codex.app/Contents/Resources/codex-cli/bin",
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
    ] {
        let forbidden = uh_canon.join(rel);
        let forbidden_canon = forbidden.canonicalize().unwrap_or(forbidden);
        // Refuse mounting the vendor credential directory itself (e.g. `~/.grok` which holds
        // `credentials.json`), while allowing safe binary sub-folders like `~/.grok/downloads` or `~/.grok/bin`.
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
                ".local/share/codex",
                ".local/share/claude",
                ".local/share/antigravity",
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
    if recipe.uses_isolated_keychain {
        let kc = dir.join(ISOLATED_KEYCHAIN_REL_PATH);
        let kc_ok = fs::symlink_metadata(&kc)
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
    VendorSignInStatusView {
        vendor: recipe.vendor.as_str().to_owned(),
        signed_in: !present.is_empty(),
        credential_files_present: present,
        usage: None,
    }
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
        _ => {}
    }

    let sign_in_root = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let mut rel_targets: Vec<String> = recipe
        .sign_in_files
        .iter()
        .filter(|r| *r != ISOLATED_KEYCHAIN_MARKER)
        .cloned()
        .collect();
    if recipe.uses_isolated_keychain {
        for extra in [
            ISOLATED_KEYCHAIN_REL_PATH,
            "Library/Preferences/com.apple.security.plist",
        ] {
            if !rel_targets.iter().any(|r| r == extra) {
                rel_targets.push(extra.to_owned());
            }
        }
    }

    // For `uses_isolated_keychain` recipes (`O13`, Antigravity `agy acp`), stage ephemeral `0600`
    // regular-file copies into `job_home` via `O_NOFOLLOW` instead of read-only symlinks:
    // 1. `<contractor_root>/sign-ins/<vendor>/` remains completely unmounted/unreachable from
    //    `SandboxKind::Job` (`target_files` is empty), so the kept sign-in files cannot be mutated;
    // 2. Inside `job_home`, `/usr/bin/security add-generic-password -U` (used by `agy` when
    //    refreshing an expired 1-hour Google OAuth access token) and `jetski_state.pbtxt` updates
    //    succeed without `EPERM`, and `job_home` is wiped immediately on job exit.
    if recipe.uses_isolated_keychain {
        let mut copied_keychain = false;
        for rel in &rel_targets {
            if !is_safe_rel_path(rel) {
                continue;
            }
            let src = sign_in_root.join(rel);
            let dst = job_home.join(rel);
            if copy_signin_file_nofollow_0600(&src, &dst)? && rel == ISOLATED_KEYCHAIN_REL_PATH {
                copied_keychain = true;
            }
        }
        if recipe.vendor == ContractorVendor::Antigravity && copied_keychain {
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
        _ => {}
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

fn ensure_isolated_keychain_initialized(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    sign_in_dir: &Path,
    env_map: &BTreeMap<String, String>,
    work_dir: &Path,
) -> Result<(), String> {
    let kc_path = sign_in_dir.join(ISOLATED_KEYCHAIN_REL_PATH);
    if let Some(parent) = kc_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    if kc_path.is_file() {
        return Ok(());
    }
    let sec_bin = PathBuf::from("/usr/bin/security");
    if !sec_bin.exists() {
        return Ok(());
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
    Ok(())
}

/// Unlock an isolated empty-password contractor keychain (`<home_dir>/Library/Keychains/login.keychain-db`)
/// inside `profile` so both ephemeral per-job `0600` keychain copies and post-reboot `SecurityServer`
/// sessions never block waiting on an interactive unlock prompt.
pub fn unlock_isolated_keychain(
    policy: ProcessPolicy,
    profile: &GeneratedProfile,
    home_dir: &Path,
    env_map: &BTreeMap<String, String>,
    work_dir: &Path,
) {
    let kc_path = home_dir.join(ISOLATED_KEYCHAIN_REL_PATH);
    if !kc_path.is_file() {
        return;
    }
    let sec_bin = PathBuf::from("/usr/bin/security");
    if !sec_bin.exists() {
        return;
    }
    let kc_str = kc_path.to_string_lossy().into_owned();
    let unlock_args = vec![
        "unlock-keychain".to_owned(),
        "-p".to_owned(),
        String::new(),
        kc_str.clone(),
    ];
    if let Ok(ch) = spawn_sandboxed(
        policy,
        profile,
        &sec_bin,
        &unlock_args,
        env_map,
        work_dir,
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    ) {
        let _ = ch.wait_blocking();
    }
    let list_args = vec![
        "list-keychains".to_owned(),
        "-d".to_owned(),
        "user".to_owned(),
        "-s".to_owned(),
        kc_str,
    ];
    if let Ok(ch2) = spawn_sandboxed(
        policy,
        profile,
        &sec_bin,
        &list_args,
        env_map,
        work_dir,
        StdioMode::Null,
        StdioMode::Null,
        StdioMode::Null,
    ) {
        let _ = ch2.wait_blocking();
    }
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
    let sign_in_dir = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let work_dir = contractor_root
        .join("sign-in-work")
        .join(recipe.vendor.as_str());
    fs::create_dir_all(&sign_in_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(sign_in_dir.join("tmp")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;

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
            &recipe.sign_in_args,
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
                                let marker = sign_in_dir_bg.join(ISOLATED_KEYCHAIN_MARKER);
                                let _ = fs::write(&marker, b"ok\n");
                                #[cfg(unix)]
                                {
                                    use std::os::unix::fs::PermissionsExt;
                                    let _ = fs::set_permissions(
                                        &marker,
                                        fs::Permissions::from_mode(0o600),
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
            &recipe.sign_in_args,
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
            while Instant::now() < deadline {
                while chunk_rx.try_recv().is_ok() {}
                #[cfg(unix)]
                {
                    let mut st: libc::c_int = 0;
                    let r = unsafe { libc::waitpid(child.pid, &mut st, libc::WNOHANG) };
                    if r != 0 {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(200));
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
    let clean_text = strip_ansi_escapes(text);
    for token in clean_text.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | '.'
            )
        });
        if let Some(rest) = cleaned.strip_prefix("https://") {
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
                return Some(cleaned.to_owned());
            }
        }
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

//! CONTRACT-253 — Built-in contractor recipes (Grok ACP, Codex `app-server`, Claude Code
//! stream-JSON, Antigravity ACP), binary resolution, single-role sign-in folders, and read-only
//! per-job credential symlinking (`D6`, `D9`, `N6`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use advance_shared_types::process_policy::ProcessPolicy;
use cap_sandbox::{
    generate_profile, kill_marked_tree, spawn_sandboxed, SandboxKind, SandboxMark, StdioMode,
};

use crate::model::{
    ChannelKind, ContractorNetworkMode, ContractorRecipe, ContractorVendor,
    VendorSignInSessionView, VendorSignInStatusView,
};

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
        },
        ContractorRecipe {
            id: "codex".into(),
            display_name: "Codex".into(),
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
        },
        ContractorRecipe {
            id: "grok".into(),
            display_name: "Grok (ACP)".into(),
            vendor: ContractorVendor::Grok,
            channel: ChannelKind::AcpStdio,
            binary_candidates: vec!["grok".into()],
            job_args: vec!["agent".into(), "stdio".into()],
            sign_in_args: vec!["login".into()],
            sign_in_files: vec![
                ".grok/config.json".into(),
                ".grok/credentials.json".into(),
                ".config/grok/config.json".into(),
                ".config/grok/credentials.json".into(),
            ],
            sign_in_hosts: vec!["x.ai".into(), "accounts.x.ai".into(), "grok.com".into()],
            allowed_hosts: with_common_hosts(&["api.x.ai", "*.x.ai", "grok.com", "*.grok.com"]),
            default_network: ContractorNetworkMode::Pinned,
        },
        ContractorRecipe {
            id: "antigravity".into(),
            display_name: "Antigravity (ACP)".into(),
            vendor: ContractorVendor::Antigravity,
            channel: ChannelKind::AcpStdio,
            binary_candidates: vec!["agy".into()],
            job_args: vec!["acp".into()],
            sign_in_args: vec!["auth".into(), "login".into()],
            sign_in_files: vec![
                ".config/antigravity/credentials.json".into(),
                ".gemini/antigravity/credentials.json".into(),
            ],
            sign_in_hosts: vec!["accounts.google.com".into(), "antigravity.google".into()],
            allowed_hosts: with_common_hosts(&[
                "*.googleapis.com",
                "*.google.com",
                "antigravity.google",
            ]),
            default_network: ContractorNetworkMode::Pinned,
        },
    ]
}

/// Resolve a recipe's binary path on disk without spawning any subprocess.
pub fn resolve_recipe_binary(
    recipe: &ContractorRecipe,
    real_user_home: Option<&Path>,
    extra_roots: &[PathBuf],
) -> Option<PathBuf> {
    let mut search_dirs: Vec<PathBuf> = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/bin"),
    ];
    if let Some(uh) = real_user_home {
        search_dirs.insert(0, uh.join(".local/bin"));
        search_dirs.insert(1, uh.join(".grok/bin"));
        search_dirs.insert(2, uh.join(".cargo/bin"));
    }
    for root in extra_roots {
        search_dirs.push(root.join("bin"));
        search_dirs.push(root.clone());
    }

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
    VendorSignInStatusView {
        vendor: recipe.vendor.as_str().to_owned(),
        signed_in: !present.is_empty(),
        credential_files_present: present,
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
                b"approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n",
            )?;
        }
        _ => {}
    }

    let sign_in_root = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let mut target_files = Vec::new();
    for rel in &recipe.sign_in_files {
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
    }

    env
}

/// Start a sandboxed vendor login inside `SandboxKind::VendorSignIn` (`D6`), capturing any HTTPS
/// verification URL printed by the CLI and verifying its host belongs to `recipe.sign_in_hosts`.
pub async fn start_sandboxed_vendor_sign_in(
    policy: ProcessPolicy,
    contractor_root: &Path,
    along_homes: &[PathBuf],
    recipe: &ContractorRecipe,
    binary: &Path,
    extra_roots: &[PathBuf],
) -> Result<VendorSignInSessionView, String> {
    let sign_in_dir = vendor_sign_in_dir(contractor_root, recipe.vendor);
    let work_dir = contractor_root
        .join("sign-in-work")
        .join(recipe.vendor.as_str());
    fs::create_dir_all(&sign_in_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(sign_in_dir.join("tmp")).map_err(|e| e.to_string())?;
    fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;

    let mut ro_roots = extra_roots.to_vec();
    if let Some(bin_parent) = binary.parent() {
        ro_roots.push(bin_parent.to_path_buf());
    }

    let mark = SandboxMark::new_random();
    let profile = generate_profile(
        &SandboxKind::VendorSignIn {
            sign_in_dir: sign_in_dir.clone(),
            work_dir: work_dir.clone(),
            read_only_roots: ro_roots,
            callback_port: Some(1455),
            proxy_port: None,
        },
        along_homes,
        mark.clone(),
    )
    .map_err(|e| e.to_string())?;

    let env_map = build_contractor_env(recipe, &sign_in_dir, extra_roots, None);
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

    // Collect initial stdout/stderr for up to 2.5s to capture the OAuth URL while leaving the
    // callback listener alive in the background until sign-in completes (or up to 180s).
    let stdout = child.pipes.stdout.take();
    let stderr = child.pipes.stderr.take();
    let (url_tx, url_rx) = tokio::sync::oneshot::channel::<Option<String>>();
    let allowed_hosts = recipe.sign_in_hosts.clone();

    std::thread::spawn(move || {
        use std::io::Read;
        let mut combined = String::new();
        let mut found_url: Option<String> = None;
        if let Some(mut out) = stdout {
            let mut buf = [0u8; 2048];
            let start = std::time::Instant::now();
            while start.elapsed() < std::time::Duration::from_millis(2500) {
                match out.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        combined.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if let Some(u) = extract_verified_https_url(&combined, &allowed_hosts) {
                            found_url = Some(u);
                            break;
                        }
                    }
                }
            }
        }
        if found_url.is_none() {
            if let Some(mut err) = stderr {
                let mut buf = [0u8; 2048];
                if let Ok(n) = err.read(&mut buf) {
                    combined.push_str(&String::from_utf8_lossy(&buf[..n]));
                    found_url = extract_verified_https_url(&combined, &allowed_hosts);
                }
            }
        }
        let _ = url_tx.send(found_url);
        // Wait bounded 180s for browser callback to finish, then clean up sandboxed login tree.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        while std::time::Instant::now() < deadline {
            let mut st: libc::c_int = 0;
            let r = unsafe { libc::waitpid(child.pid, &mut st, libc::WNOHANG) };
            if r != 0 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let _ = kill_marked_tree(&mark, std::time::Duration::from_millis(100));
        drop(child);
    });

    let auth_url = tokio::time::timeout(std::time::Duration::from_secs(3), url_rx)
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
            "Complete vendor sign-in in your browser, then check status.".into()
        } else {
            "Vendor sign-in started inside contractor sandbox.".into()
        },
    })
}

pub fn extract_verified_https_url(text: &str, allowed_hosts: &[String]) -> Option<String> {
    for token in text.split_whitespace() {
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

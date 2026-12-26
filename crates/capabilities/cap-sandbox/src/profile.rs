//! CONTRACT-251 — Parameterized 3-kind macOS Seatbelt rule-set generator.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::mark::SandboxMark;
use crate::SandboxError;

/// Known credential filenames denied by regex inside approved read-only toolchain roots (D4).
pub const CREDENTIAL_DENY_NAMES: &[&str] = &[
    "credentials.toml",
    ".npmrc",
    ".netrc",
    ".pypirc",
    "auth.json",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxNetworkRule {
    /// No network access at all (e.g. BrokerFileWorker, BrokerChannelOnly).
    None,
    /// Outbound TCP to non-local hosts + job port block; DNS allowed (`direct`).
    Direct,
    /// Outbound TCP restricted exclusively to the broker's loopback proxy port (and optional
    /// service port) + job port block; DNS lookup service omitted (`proxied` and `pinned`).
    LoopbackProxy {
        proxy_port: u16,
        service_port: Option<u16>,
    },
}

#[derive(Clone, Debug)]
pub enum SandboxKind {
    /// Contractor job process tree (`D2`, `D4`, `D6`, `D7`).
    Job {
        workspace: PathBuf,
        job_home: PathBuf,
        /// Additional read-only roots (approved toolchains, harness installation folders).
        read_only_roots: Vec<PathBuf>,
        /// Target credential files in `<contractor_root>/sign-ins/<vendor>/` that the job's
        /// symlinks resolve to (read-only).
        sign_in_files: Vec<PathBuf>,
        network: SandboxNetworkRule,
        job_ports: Option<RangeInclusive<u16>>,
        /// When true (`O13`, e.g. `agy acp`), permits `SecurityServer` / `securityd.xpc` so the
        /// harness can read its ephemeral `<job_home>/Library/Keychains/login.keychain-db` while
        /// `~/Library/Keychains`, `/Library/Keychains`, and `com.apple.secd` remain closed.
        isolated_keychain: bool,
    },
    /// Sandboxed vendor CLI sign-in / renewal / plan-usage check (`D2`, `D6`, `O13`).
    VendorSignIn {
        sign_in_dir: PathBuf,
        work_dir: PathBuf,
        read_only_roots: Vec<PathBuf>,
        callback_port: Option<u16>,
        proxy_port: Option<u16>,
        isolated_keychain: bool,
    },
    /// Broker worker that copies external inputs in or stages `outbox/` files out (`D2`, `D3`).
    BrokerFileWorker {
        job_dir: PathBuf,
        staging_dir: PathBuf,
        input_sources: Vec<PathBuf>,
    },
    /// Broker channel parser process holding stdio pipes only (`D2`, `D3`).
    BrokerChannelOnly { scratch_dir: PathBuf },
    /// Broker forward TCP proxy (`proxied` / `pinned`, `D2`, `D7`).
    BrokerProxy {
        listen_port: u16,
        scratch_dir: PathBuf,
    },
    /// Agent-owned `Environment::OsSandbox` program execution (`CONTRACT-261`).
    ///
    /// Permits reads/writes strictly within the owning Agent's `workspace` (and optional
    /// `output_dir`), plus explicit `read_only_roots`, while appending trailing last-match
    /// `(deny ...)` rules on `.advance`, `.runtime`, `.triggers`, `.agent`, `.git`, and all
    /// Vault/Along control roots, and confining network access to the owning Agent's active
    /// network grant subset.
    AgentProgram {
        workspace: PathBuf,
        output_dir: Option<PathBuf>,
        read_only_roots: Vec<PathBuf>,
        network: SandboxNetworkRule,
    },
}

#[derive(Clone, Debug)]
pub struct GeneratedProfile {
    pub sbpl: String,
    pub params: BTreeMap<String, String>,
    pub mark: SandboxMark,
    pub sha256: String,
    /// Structured cross-OS sandbox specification consumed by Linux (`Landlock` LSM) and Windows
    /// (`Job Object` + restricted environment/ACL wall) backends (`CONTRACT-251`, `ADR 2026-12-26`).
    pub kind: SandboxKind,
    /// Registered Along Vault/Home roots unconditionally denied inside the wall on every OS.
    pub along_homes: Vec<PathBuf>,
}

fn canonical_or_self(path: &Path) -> PathBuf {
    if let Ok(c) = path.canonicalize() {
        return c;
    }
    // If leaf does not exist yet (e.g. a file to be created), canonicalize existing parent.
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(cp) = parent.canonicalize() {
            return cp.join(name);
        }
    }
    path.to_path_buf()
}

fn validate_param_path(label: &str, path: &Path) -> Result<String, SandboxError> {
    if !path.is_absolute() {
        return Err(SandboxError::InvalidParameter(format!(
            "{label} must be an absolute path: {}",
            path.display()
        )));
    }
    let resolved = canonical_or_self(path);
    let s = resolved.to_str().ok_or_else(|| {
        SandboxError::InvalidParameter(format!(
            "{label} is not valid UTF-8: {}",
            resolved.display()
        ))
    })?;
    if s.contains('\0') || s.contains('\n') || s.contains('\r') || s.contains('=') {
        return Err(SandboxError::InvalidParameter(format!(
            "{label} contains forbidden control or '=' character"
        )));
    }
    Ok(s.to_owned())
}

fn collect_ancestors(path: &Path, out: &mut BTreeSet<PathBuf>) {
    let resolved = canonical_or_self(path);
    let mut cur = resolved.parent();
    while let Some(p) = cur {
        if p == Path::new("/") || p.as_os_str().is_empty() {
            break;
        }
        out.insert(p.to_path_buf());
        cur = p.parent();
    }
}

/// Generate a parameterized `(version 1) (deny default)` Seatbelt profile (`CONTRACT-251`).
///
/// Every caller-supplied filesystem path enters strictly via `(param "...")` (`-D KEY=VAL`), and
/// every registered Along home is appended as the final `(deny ...)` rule so Seatbelt's last-match
/// evaluation unconditionally blocks Vault reach.
pub fn generate_profile(
    kind: &SandboxKind,
    along_homes: &[PathBuf],
    mark: SandboxMark,
) -> Result<GeneratedProfile, SandboxError> {
    let mut params = BTreeMap::new();
    let mut ancestors = BTreeSet::new();

    params.insert("MARK_ALLOW".into(), mark.allow_name.clone());

    let mut sb = String::with_capacity(6144);
    sb.push_str("(version 1)\n(deny default)\n\n");
    sb.push_str("; close classes left open by (deny default) in version-1 profiles\n");
    sb.push_str(
        "(deny process-info*)\n(deny nvram*)\n(deny iokit-get-properties)\n(deny file-search)\n",
    );
    sb.push_str(
        "(deny syscall-unix\n  \
         (syscall-number SYS_fsgetpath_ext) (syscall-number SYS_searchfs)\n  \
         (syscall-number SYS_openbyid_np) (syscall-number SYS_fs_snapshot)\n  \
         (syscall-number SYS_getfsstat) (syscall-number SYS_getfsstat64) (syscall-number SYS___mac_getfsstat))\n",
    );
    sb.push_str(
        "(deny file-test-existence \
         (subpath \"/Users\") (subpath \"/Volumes\") (subpath \"/private/tmp\") \
         (subpath \"/private/var/folders\") (subpath \"/System/Volumes\"))\n\n",
    );

    sb.push_str("; process tree confinement\n");
    sb.push_str("(allow process-exec)\n(allow process-fork)\n");
    sb.push_str("(allow signal (target same-sandbox))\n");
    sb.push_str("(allow process-info* (target same-sandbox))\n");
    sb.push_str(
        "(allow sysctl-read\n  \
         (sysctl-name-prefix \"hw.\") (sysctl-name-prefix \"machdep.cpu.\") (sysctl-name-prefix \"sysctl.\")\n  \
         (sysctl-name \"kern.argmax\") (sysctl-name \"kern.bootargs\") (sysctl-name \"kern.boottime\") (sysctl-name \"kern.clockrate\")\n  \
         (sysctl-name \"kern.hostname\") (sysctl-name \"kern.iossupportversion\") (sysctl-name \"kern.maxfiles\")\n  \
         (sysctl-name \"kern.maxfilesperproc\") (sysctl-name \"kern.maxproc\") (sysctl-name \"kern.ngroups\")\n  \
         (sysctl-name \"kern.osproductversion\") (sysctl-name \"kern.osproductversioncompat\") (sysctl-name \"kern.osrelease\")\n  \
         (sysctl-name \"kern.ostype\") (sysctl-name \"kern.osvariant_status\") (sysctl-name \"kern.osversion\")\n  \
         (sysctl-name \"kern.secure_kernel\") (sysctl-name \"kern.usrstack64\") (sysctl-name \"kern.version\")\n  \
         (sysctl-name \"security.mac.lockdown_mode_state\") (sysctl-name \"security.mac.sandbox.sentinel\") (sysctl-name \"vm.loadavg\")\n  \
         (sysctl-name-regex #\"^net\\.routetable\\.0\\.(0|2|30)\\.3\\.[0-9]+$\"))\n\n",
    );

    sb.push_str("; read-only system and base runtime paths (never /Library as a whole, never Keychains, never /dev terminals)\n");
    sb.push_str(
        "(allow file-read*\n  \
         (literal \"/\")\n  \
         (subpath \"/usr\") (subpath \"/bin\") (subpath \"/sbin\")\n  \
         (subpath \"/System\")\n  \
         (subpath \"/Library/Developer/CommandLineTools\")\n  \
         (subpath \"/Library/Apple\")\n  \
         (subpath \"/opt/homebrew/bin\") (subpath \"/opt/homebrew/lib\") (subpath \"/opt/homebrew/Cellar\")\n  \
         (subpath \"/opt/homebrew/opt\") (subpath \"/opt/homebrew/share\") (subpath \"/opt/homebrew/include\")\n  \
         (subpath \"/opt/homebrew/Frameworks\") (subpath \"/opt/homebrew/libexec\")\n  \
         (subpath \"/opt/homebrew/etc/ca-certificates\") (regex #\"^/opt/homebrew/etc/openssl@[^/]+(/|$)\")\n  \
         (subpath \"/private/etc\")\n  \
         (subpath \"/private/var/db/timezone\") (subpath \"/private/var/db/dyld\") (subpath \"/private/var/select\")\n  \
         (literal \"/dev\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\")\n  \
         (literal \"/dev/dtracehelper\") (regex #\"^/dev/fd/[0-9]+$\"))\n",
    );
    sb.push_str("(deny file-read* (subpath \"/System/Volumes\"))\n");
    sb.push_str(
        "(allow file-read* file-test-existence (subpath \"/System/Volumes/Preboot/Cryptexes\"))\n",
    );
    sb.push_str("(allow file-read-metadata file-test-existence (literal \"/System/Volumes\") (literal \"/System/Volumes/Preboot\"))\n");
    sb.push_str(
        "(allow file-read-metadata\n  \
         (literal \"/private\") (literal \"/private/tmp\") (literal \"/private/var\") (literal \"/private/var/db\") (literal \"/private/var/run\")\n  \
         (literal \"/tmp\") (literal \"/var\") (literal \"/etc\")\n  \
         (literal \"/Users\") (literal \"/Volumes\") (literal \"/opt\") (literal \"/opt/homebrew\") (literal \"/opt/homebrew/etc\")\n  \
         (literal \"/Library\") (literal \"/Library/Developer\"))\n",
    );
    sb.push_str(
        "(allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/fd/[0-9]+$\"))\n\n",
    );

    // Kind-specific filesystem & network rules.
    let mut needs_tls_services = false;
    let mut needs_dns_services = false;
    let mut needs_isolated_keychain = false;

    match kind {
        SandboxKind::Job {
            workspace,
            job_home,
            read_only_roots,
            sign_in_files,
            network,
            job_ports,
            isolated_keychain,
        } => {
            needs_isolated_keychain = *isolated_keychain;
            params.insert(
                "WORKSPACE".into(),
                validate_param_path("workspace", workspace)?,
            );
            params.insert("CHOME".into(), validate_param_path("job_home", job_home)?);
            collect_ancestors(workspace, &mut ancestors);
            collect_ancestors(job_home, &mut ancestors);

            for (idx, root) in read_only_roots.iter().enumerate() {
                let key = format!("RO_ROOT_{idx}");
                params.insert(key.clone(), validate_param_path("read_only_root", root)?);
                collect_ancestors(root, &mut ancestors);
                sb.push_str(&format!(
                    "(allow file-read* file-test-existence (subpath (param \"{key}\")))\n"
                ));
            }
            if !read_only_roots.is_empty() {
                // Deny known credential files inside approved toolchain roots (D4).
                sb.push_str(
                    "(deny file-read* (regex #\"/(credentials\\.toml|\\.npmrc|\\.netrc|\\.pypirc|auth\\.json)$\"))\n",
                );
            }

            // Read-only vendor credential targets (placed AFTER the generic regex so explicit
            // recipe sign-in files such as Codex auth.json remain readable via their symlink).
            for (idx, sf) in sign_in_files.iter().enumerate() {
                let key = format!("SIGNIN_FILE_{idx}");
                params.insert(key.clone(), validate_param_path("sign_in_file", sf)?);
                collect_ancestors(sf, &mut ancestors);
                sb.push_str(&format!(
                    "(allow file-read* file-test-existence (literal (param \"{key}\")))\n"
                ));
                sb.push_str(&format!("(deny file-write* (literal (param \"{key}\")))\n"));
            }

            sb.push_str(
                "(allow file-read* file-write* file-test-existence (subpath (param \"WORKSPACE\")) (subpath (param \"CHOME\")))\n",
            );

            emit_network_rules(
                &mut sb,
                network,
                job_ports.clone(),
                &mut needs_tls_services,
                &mut needs_dns_services,
            )?;
            if *isolated_keychain {
                // Antigravity `agy acp` boots an in-process Go language server that binds two
                // random ephemeral loopback listeners (`127.0.0.1:0` / `localhost:0` for gRPC &
                // HTTP). Permit local loopback bind/inbound while keeping `network-outbound` to
                // host `localhost:*` strictly denied (`W1`).
                sb.push_str(
                    "(allow network-inbound (local tcp \"localhost:*\"))\n\
                     (allow network-bind (local tcp \"localhost:*\"))\n",
                );
            }
        }
        SandboxKind::VendorSignIn {
            sign_in_dir,
            work_dir,
            read_only_roots,
            callback_port,
            proxy_port,
            isolated_keychain,
        } => {
            needs_isolated_keychain = *isolated_keychain;
            params.insert(
                "SIGNIN_DIR".into(),
                validate_param_path("sign_in_dir", sign_in_dir)?,
            );
            params.insert(
                "WORK_DIR".into(),
                validate_param_path("work_dir", work_dir)?,
            );
            collect_ancestors(sign_in_dir, &mut ancestors);
            collect_ancestors(work_dir, &mut ancestors);

            for (idx, root) in read_only_roots.iter().enumerate() {
                let key = format!("RO_ROOT_{idx}");
                params.insert(key.clone(), validate_param_path("read_only_root", root)?);
                collect_ancestors(root, &mut ancestors);
                sb.push_str(&format!(
                    "(allow file-read* file-test-existence (subpath (param \"{key}\")))\n"
                ));
            }
            sb.push_str(
                "(allow file-read* file-write* file-test-existence (subpath (param \"SIGNIN_DIR\")) (subpath (param \"WORK_DIR\")))\n",
            );

            let net = match proxy_port {
                Some(p) => SandboxNetworkRule::LoopbackProxy {
                    proxy_port: *p,
                    service_port: None,
                },
                None => SandboxNetworkRule::Direct,
            };
            let cb_range = (*callback_port).map(|p| p..=p);
            emit_network_rules(
                &mut sb,
                &net,
                cb_range,
                &mut needs_tls_services,
                &mut needs_dns_services,
            )?;
            // Allow ephemeral localhost OAuth callback listener binds & inbound browser redirects
            // (Claude Code, Antigravity ACP loopback OAuth, Codex) while outbound localhost stays closed.
            sb.push_str(
                "(allow network-inbound (local tcp \"localhost:*\"))\n\
                 (allow network-bind (local tcp \"localhost:*\"))\n",
            );
        }
        SandboxKind::BrokerFileWorker {
            job_dir,
            staging_dir,
            input_sources,
        } => {
            params.insert("JOB_DIR".into(), validate_param_path("job_dir", job_dir)?);
            params.insert(
                "STAGING_DIR".into(),
                validate_param_path("staging_dir", staging_dir)?,
            );
            collect_ancestors(job_dir, &mut ancestors);
            collect_ancestors(staging_dir, &mut ancestors);
            for (idx, src) in input_sources.iter().enumerate() {
                let key = format!("INPUT_SRC_{idx}");
                params.insert(key.clone(), validate_param_path("input_source", src)?);
                collect_ancestors(src, &mut ancestors);
                sb.push_str(&format!(
                    "(allow file-read* file-test-existence (subpath (param \"{key}\")))\n"
                ));
            }
            sb.push_str(
                "(allow file-read* file-write* file-test-existence (subpath (param \"JOB_DIR\")) (subpath (param \"STAGING_DIR\")))\n",
            );
        }
        SandboxKind::BrokerChannelOnly { scratch_dir } => {
            params.insert(
                "SCRATCH_DIR".into(),
                validate_param_path("scratch_dir", scratch_dir)?,
            );
            collect_ancestors(scratch_dir, &mut ancestors);
            sb.push_str(
                "(allow file-read* file-write* file-test-existence (subpath (param \"SCRATCH_DIR\")))\n",
            );
        }
        SandboxKind::BrokerProxy {
            listen_port,
            scratch_dir,
        } => {
            params.insert(
                "SCRATCH_DIR".into(),
                validate_param_path("scratch_dir", scratch_dir)?,
            );
            collect_ancestors(scratch_dir, &mut ancestors);
            sb.push_str(
                "(allow file-read* file-write* file-test-existence (subpath (param \"SCRATCH_DIR\")))\n",
            );
            needs_tls_services = true;
            needs_dns_services = true;
            sb.push_str("(allow network-outbound (remote tcp \"*:*\"))\n");
            sb.push_str("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n");
            sb.push_str("(deny network-outbound (remote ip \"localhost:*\"))\n");
            sb.push_str(&format!(
                "(allow network-inbound (local tcp \"localhost:{listen_port}\"))\n\
                 (allow network-bind (local tcp \"localhost:{listen_port}\"))\n"
            ));
        }
        SandboxKind::AgentProgram {
            workspace,
            output_dir,
            read_only_roots,
            network,
        } => {
            params.insert(
                "WORKSPACE".into(),
                validate_param_path("workspace", workspace)?,
            );
            collect_ancestors(workspace, &mut ancestors);

            if let Some(out_dir) = output_dir {
                params.insert(
                    "OUTPUT_DIR".into(),
                    validate_param_path("output_dir", out_dir)?,
                );
                collect_ancestors(out_dir, &mut ancestors);
            }

            for (idx, root) in read_only_roots.iter().enumerate() {
                let key = format!("RO_ROOT_{idx}");
                params.insert(key.clone(), validate_param_path("read_only_root", root)?);
                collect_ancestors(root, &mut ancestors);
                sb.push_str(&format!(
                    "(allow file-read* file-test-existence (subpath (param \"{key}\")))\n"
                ));
            }
            if !read_only_roots.is_empty() {
                sb.push_str(
                    "(deny file-read* (regex #\"/(credentials\\.toml|\\.npmrc|\\.netrc|\\.pypirc|auth\\.json)$\"))\n",
                );
            }

            sb.push_str(
                "(allow file-read* file-write* file-test-existence (subpath (param \"WORKSPACE\")))\n",
            );
            if params.contains_key("OUTPUT_DIR") {
                sb.push_str(
                    "(allow file-read* file-write* file-test-existence (subpath (param \"OUTPUT_DIR\")))\n",
                );
            }

            emit_network_rules(
                &mut sb,
                network,
                None,
                &mut needs_tls_services,
                &mut needs_dns_services,
            )?;
        }
    }

    // Ancestor metadata literals so realpath/getcwd succeed for the job's deep folders without
    // listing siblings (Appendix A).
    for (idx, anc) in ancestors.iter().enumerate() {
        let key = format!("ANC_{idx}");
        params.insert(key.clone(), validate_param_path("ancestor", anc)?);
        sb.push_str(&format!(
            "(allow file-read-metadata file-test-existence (literal (param \"{key}\")))\n"
        ));
    }

    if needs_isolated_keychain {
        sb.push_str(
            "\n; isolated per-vendor keychain file in redirected HOME (O13: real ~/Library/Keychains, /Library/Keychains, and com.apple.secd remain closed)\n\
             (allow ipc-posix-shm*\n  \
             (ipc-posix-name \"apple.shm.notification_center\")\n  \
             (ipc-posix-name \"com.apple.AppleDatabaseChanged\")\n  \
             (ipc-posix-name-prefix \"com.apple.security.\"))\n",
        );
    }

    // Minimal Mach lookups (no TCC, no WindowServer, no pasteboard, no iCloud secd).
    sb.push_str("\n; minimal Mach services + unique 4-part sandbox mark\n");
    sb.push_str("(allow mach-lookup\n  (global-name \"com.apple.system.opendirectoryd.libinfo\")\n  (global-name \"com.apple.system.logger\") (global-name \"com.apple.logd\")\n");
    if needs_tls_services {
        sb.push_str(
            "  (global-name \"com.apple.trustd.agent\")\n  \
             (global-name \"com.apple.SystemConfiguration.configd\")\n  \
             (global-name \"com.apple.SystemConfiguration.DNSConfiguration\")\n",
        );
    }
    if needs_dns_services {
        sb.push_str("  (global-name \"com.apple.dnssd.service\")\n");
    }
    if needs_isolated_keychain {
        sb.push_str(
            "  (global-name \"com.apple.SecurityServer\")\n  \
             (global-name \"com.apple.securityd.xpc\")\n",
        );
    }
    sb.push_str("  (global-name (param \"MARK_ALLOW\")))\n\n");

    // Trailing unconditional deny for every registered Along home (D2 rule 8: Seatbelt applies
    // the last matching rule). For `SandboxKind::AgentProgram`, `<workspace>` legitimately lives
    // inside its owning Home, so after denying all registered `along_homes` (closing sibling
    // Agents, parent Home territory, and foreign Vaults), we re-allow ONLY the owning Agent's
    // `WORKSPACE` (and `OUTPUT_DIR`) and then append unconditional trailing denies on `.advance`,
    // `.runtime`, `.triggers`, `.agent`, and `.git` control roots!
    if !along_homes.is_empty() {
        sb.push_str("; every registered Along home/vault, unconditionally last\n");
        for (idx, home) in along_homes.iter().enumerate() {
            let key = format!("ALONG_HOME_{idx}");
            params.insert(key.clone(), validate_param_path("along_home", home)?);
            sb.push_str(&format!(
                "(deny file-read* file-write* file-test-existence (subpath (param \"{key}\")))\n"
            ));
            // If canonical path differs (e.g. /var -> /private/var), deny canonical spelling too.
            if let Ok(canon) = home.canonicalize() {
                if canon != *home {
                    let ckey = format!("ALONG_HOME_CANON_{idx}");
                    params.insert(
                        ckey.clone(),
                        validate_param_path("along_home_canon", &canon)?,
                    );
                    sb.push_str(&format!(
                        "(deny file-read* file-write* file-test-existence (subpath (param \"{ckey}\")))\n"
                    ));
                }
            }
        }
    }

    if let SandboxKind::AgentProgram {
        workspace,
        output_dir,
        ..
    } = kind
    {
        // Re-open ONLY owning Agent's territory if an enclosing `along_home` rule above covered it,
        // while keeping foreign Vaults and parent/sibling Agent territories denied.
        let ws_canon = canonical_or_self(workspace);
        if along_homes
            .iter()
            .any(|h| ws_canon.starts_with(canonical_or_self(h)))
        {
            sb.push_str(
                "(allow file-read* file-write* file-test-existence (subpath (param \"WORKSPACE\")))\n",
            );
            if let Some(out) = output_dir {
                let out_canon = canonical_or_self(out);
                if out_canon.starts_with(&ws_canon) {
                    sb.push_str(
                        "(allow file-read* file-write* file-test-existence (subpath (param \"OUTPUT_DIR\")))\n",
                    );
                }
            }
        }

        // Trailing last-match control-plane denies inside `<workspace>` (`.advance`, `.runtime`,
        // `.triggers`, `.agent`, `.git`) — Seatbelt last-match guarantees no earlier allow can
        // permit writes to these control roots.
        sb.push_str("; trailing AgentProgram control-plane protection (CONTRACT-261)\n");
        for (tag, sub, deny_reads_too) in [
            ("WS_CTRL_ADVANCE", ".advance", true),
            ("WS_CTRL_RUNTIME", ".runtime", true),
            ("WS_CTRL_TRIGGERS", ".triggers", true),
            ("WS_CTRL_AGENT", ".agent", false),
            ("WS_CTRL_GIT", ".git", false),
        ] {
            let p = ws_canon.join(sub);
            params.insert(tag.into(), validate_param_path(tag, &p)?);
            if deny_reads_too {
                sb.push_str(&format!(
                    "(deny file-read* file-write* file-test-existence (subpath (param \"{tag}\")))\n"
                ));
            } else {
                sb.push_str(&format!("(deny file-write* (subpath (param \"{tag}\")))\n"));
            }
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(sb.as_bytes());
    for (k, v) in &params {
        hasher.update(b"\0");
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
    }
    let sha256 = hex::encode(hasher.finalize());

    Ok(GeneratedProfile {
        sbpl: sb,
        params,
        mark,
        sha256,
        kind: kind.clone(),
        along_homes: along_homes.to_vec(),
    })
}

fn emit_network_rules(
    sb: &mut String,
    network: &SandboxNetworkRule,
    ports: Option<RangeInclusive<u16>>,
    needs_tls: &mut bool,
    needs_dns: &mut bool,
) -> Result<(), SandboxError> {
    if let Some(range) = &ports {
        let count = (*range.end() as usize).saturating_sub(*range.start() as usize) + 1;
        if *range.start() == 0 || count > 32 {
            return Err(SandboxError::InvalidParameter(
                "job_ports must be non-zero and at most 32 ports wide".into(),
            ));
        }
    }
    match network {
        SandboxNetworkRule::None => {}
        SandboxNetworkRule::Direct => {
            *needs_tls = true;
            *needs_dns = true;
            sb.push_str("\n; network: direct TCP to non-local hosts + job port block\n");
            sb.push_str("(allow network-outbound (remote tcp \"*:*\"))\n");
            sb.push_str("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))\n");
            sb.push_str("(deny network-outbound (remote ip \"localhost:*\"))\n");
        }
        SandboxNetworkRule::LoopbackProxy {
            proxy_port,
            service_port,
        } => {
            if *proxy_port == 0 {
                return Err(SandboxError::InvalidParameter(
                    "proxy_port must be non-zero".into(),
                ));
            }
            *needs_tls = true;
            *needs_dns = false;
            sb.push_str("\n; network: TCP restricted to broker loopback proxy (DNS dropped)\n");
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"localhost:{proxy_port}\"))\n"
            ));
            if let Some(sp) = service_port {
                if *sp == 0 {
                    return Err(SandboxError::InvalidParameter(
                        "service_port must be non-zero".into(),
                    ));
                }
                sb.push_str(&format!(
                    "(allow network-outbound (remote tcp \"localhost:{sp}\"))\n"
                ));
            }
        }
    }
    if let Some(range) = ports {
        for p in range {
            sb.push_str(&format!(
                "(allow network-outbound (remote tcp \"localhost:{p}\"))\n\
                 (allow network-inbound (local tcp \"*:{p}\"))\n\
                 (allow network-bind (local tcp \"*:{p}\"))\n"
            ));
        }
    }
    Ok(())
}

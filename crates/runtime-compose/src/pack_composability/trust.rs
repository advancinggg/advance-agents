//! Post-Quantum Hybrid (`Ed25519 + ML-DSA-65`) Publisher Trust Domains & Four-Dimensional
//! Security Manifest Inspection (`trust.rs`).
//!
//! Replaces hardcoded pack-name allowlists with cryptographic publisher verification over
//! `<pack_dir>/pack.sig` (`alg: ed25519-mldsa65`):
//! - Packs signed by the host's configured official composite public key resolve to
//!   `trust_domain = Some("publisher:@official")` (or a custom official handle such as `"@..."`).
//! - Packs signed by a registered verified publisher composite public key resolve to
//!   `trust_domain = Some("publisher:@<handle>")` (enabling intra-publisher `shared_provider`
//!   sharing while isolating cross-publisher credentials behind explicit user grants + blind
//!   signing).
//! - Unsigned local packs resolve to `trust_domain = None` (`UnverifiedLocal`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use advance_pack_manager::{
    composite_pubkey_fingerprint_hex, parse_mcp_server_manifest, verify_pack_sig_document,
    PackManifest, PACK_SIG_FILENAME,
};
use serde::{Deserialize, Serialize};

use super::byok::{load_installed_byok_manifest, PackTrustPolicy};
use super::runtime_manifest::load_installed_runtime_manifest;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum PublisherTrustBadge {
    VerifiedOfficial {
        publisher: String,
        pubkey_fingerprint: String,
    },
    VerifiedPublisher {
        publisher: String,
        pubkey_fingerprint: String,
    },
    UnverifiedLocal,
}

impl PublisherTrustBadge {
    pub fn label(&self) -> String {
        match self {
            Self::VerifiedOfficial { publisher, .. } => format!("Verified {publisher}"),
            Self::VerifiedPublisher { publisher, .. } => format!("Verified {publisher}"),
            Self::UnverifiedLocal => "Unverified Local".to_string(),
        }
    }

    pub fn is_verified(&self) -> bool {
        !matches!(self, Self::UnverifiedLocal)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackCredentialPermissionItem {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_provider: Option<String>,
    pub blind_signed: bool,
}

/// Four-dimensional transparent capability & permission card extracted deterministically from a
/// pack's signed manifest files (`pack.yaml`, `meta-schema-extensions/*.yaml`, `byok.yaml`,
/// `runtime.yaml`, and `mcp-servers/*.yaml`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackFourDimPermissions {
    pub signature: PublisherTrustBadge,
    pub signature_algorithm: Option<String>,
    /// Dimension 1: Vault `.md` Frontmatter fields read or mutated by this pack.
    pub frontmatter_read: Vec<String>,
    pub frontmatter_write: Vec<String>,
    /// Dimension 2: External network hostnames reachable via the host blind-signing proxy or MCP.
    pub egress_hosts: Vec<String>,
    /// Dimension 3: Blind-signed credential slots & shared-provider keyring bindings.
    pub credentials: Vec<PackCredentialPermissionItem>,
    /// Dimension 4: System Provider Slots implemented or consumed by this pack.
    pub implemented_slots: Vec<String>,
    pub consumed_slots: Vec<String>,
    pub required_capabilities: Vec<String>,
}

/// Cryptographic [`PackTrustPolicy`] backed by `Ed25519 + ML-DSA-65` (`ed25519-mldsa65`)
/// `pack.sig` verification over `pack.yaml`.
pub struct PqHybridPublisherTrustPolicy {
    official_handle: String,
    official_pubkey_hex: String,
    official_fingerprint_hex: String,
    /// Map of `lowercase_composite_pubkey_hex_or_fingerprint -> "@publisher"` handle.
    verified_publishers: BTreeMap<String, String>,
}

impl PqHybridPublisherTrustPolicy {
    pub fn new(official_handle: impl Into<String>, official_pubkey_hex: impl Into<String>) -> Self {
        let pk_lower = official_pubkey_hex.into().trim().to_ascii_lowercase();
        let fp = composite_pubkey_fingerprint_hex(&pk_lower).unwrap_or_default();
        Self {
            official_handle: official_handle.into(),
            official_pubkey_hex: pk_lower,
            official_fingerprint_hex: fp,
            verified_publishers: BTreeMap::new(),
        }
    }

    pub fn with_verified_publisher(
        mut self,
        publisher_handle: impl Into<String>,
        composite_pubkey_hex: impl Into<String>,
    ) -> Self {
        let pk_lower = composite_pubkey_hex.into().trim().to_ascii_lowercase();
        let handle = publisher_handle.into();
        if let Some(fp) = composite_pubkey_fingerprint_hex(&pk_lower) {
            self.verified_publishers.insert(fp, handle.clone());
        }
        self.verified_publishers.insert(pk_lower, handle);
        self
    }

    pub fn official_pubkey_hex(&self) -> &str {
        &self.official_pubkey_hex
    }

    pub fn classify_pack_dir(&self, pack_dir: &Path) -> PublisherTrustBadge {
        let Some(verified_pk) = verify_pack_dir_composite_key(pack_dir) else {
            return PublisherTrustBadge::UnverifiedLocal;
        };
        let fp = composite_pubkey_fingerprint_hex(&verified_pk).unwrap_or_default();
        if (!self.official_pubkey_hex.is_empty() && verified_pk == self.official_pubkey_hex)
            || (!self.official_fingerprint_hex.is_empty() && fp == self.official_fingerprint_hex)
        {
            return PublisherTrustBadge::VerifiedOfficial {
                publisher: self.official_handle.clone(),
                pubkey_fingerprint: fp,
            };
        }
        if let Some(handle) = self
            .verified_publishers
            .get(&verified_pk)
            .or_else(|| self.verified_publishers.get(&fp))
        {
            return PublisherTrustBadge::VerifiedPublisher {
                publisher: handle.clone(),
                pubkey_fingerprint: fp,
            };
        }
        // Valid cryptographic `ed25519-mldsa65` self-signed third-party publisher key:
        // assign an isolated cryptographic publisher domain derived from its SHA-256 fingerprint
        // prefix (`@pub-<12hex>`) so a single publisher's own multi-pack suite shares credentials
        // within their own keypair while remaining 100% isolated from `@official` and other keys!
        let short_fp = fp.chars().take(12).collect::<String>();
        PublisherTrustBadge::VerifiedPublisher {
            publisher: format!("@pub-{short_fp}"),
            pubkey_fingerprint: fp,
        }
    }
}

impl PackTrustPolicy for PqHybridPublisherTrustPolicy {
    fn trust_domain(
        &self,
        home: &Path,
        pack_name: &str,
        pack_dir: Option<&Path>,
    ) -> Option<String> {
        let resolved_dir = match pack_dir {
            Some(d) => d.to_path_buf(),
            None => super::byok::discover_installed_pack_dirs(home).remove(pack_name)?,
        };
        match self.classify_pack_dir(&resolved_dir) {
            PublisherTrustBadge::VerifiedOfficial { publisher, .. } => {
                Some(format!("publisher:{publisher}"))
            }
            PublisherTrustBadge::VerifiedPublisher {
                pubkey_fingerprint, ..
            } if !pubkey_fingerprint.is_empty() => {
                Some(format!("publisher:pq:{pubkey_fingerprint}"))
            }
            _ => None,
        }
    }
}

/// Verify `<pack_dir>/pack.sig` (`ed25519-mldsa65`) against `<pack_dir>/pack.yaml`, returning the
/// verified lower-case composite public key hex when valid.
pub fn verify_pack_dir_composite_key(pack_dir: &Path) -> Option<String> {
    let yaml_path = pack_dir.join("pack.yaml");
    let sig_path = pack_dir.join(PACK_SIG_FILENAME);
    let ymeta = fs::symlink_metadata(&yaml_path).ok()?;
    let smeta = fs::symlink_metadata(&sig_path).ok()?;
    if ymeta.file_type().is_symlink()
        || !ymeta.is_file()
        || smeta.file_type().is_symlink()
        || !smeta.is_file()
        || smeta.len() > 16_384
    {
        return None;
    }
    let yaml_bytes = fs::read(&yaml_path).ok()?;
    let sig_text = fs::read_to_string(&sig_path).ok()?;
    verify_pack_sig_document(&sig_text, &yaml_bytes).ok()
}

/// Extract the deterministic 4-dimensional security & capability summary from `pack_dir`.
pub fn inspect_pack_permissions(
    pack_dir: &Path,
    policy: Option<&PqHybridPublisherTrustPolicy>,
) -> PackFourDimPermissions {
    let badge = match policy {
        Some(p) => p.classify_pack_dir(pack_dir),
        None => match verify_pack_dir_composite_key(pack_dir) {
            Some(pk) => {
                let fp = composite_pubkey_fingerprint_hex(&pk).unwrap_or_default();
                let short_fp = fp.chars().take(12).collect::<String>();
                PublisherTrustBadge::VerifiedPublisher {
                    publisher: format!("@pub-{short_fp}"),
                    pubkey_fingerprint: fp,
                }
            }
            None => PublisherTrustBadge::UnverifiedLocal,
        },
    };
    let sig_alg = badge
        .is_verified()
        .then(|| advance_pack_manager::PACK_SIG_ALG.to_string());

    let mut fm_read = BTreeSet::new();
    let mut fm_write = BTreeSet::new();
    let mut egress_hosts = BTreeSet::new();
    let mut credentials = Vec::new();
    let mut impl_slots = BTreeSet::new();
    let mut cons_slots = BTreeSet::new();
    let mut req_caps = Vec::new();

    if let Ok(yaml_text) = fs::read_to_string(pack_dir.join("pack.yaml")) {
        if let Ok(pm) = PackManifest::from_yaml(&yaml_text) {
            req_caps = pm.required_capabilities;
        }
    }

    // 1. Meta-schema aspect keys & fields.
    let ext_dir = pack_dir.join("meta-schema-extensions");
    if let Ok(entries) = fs::read_dir(&ext_dir) {
        for entry in entries.flatten().take(8) {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("yaml") {
                if let Ok(raw) = fs::read_to_string(&p) {
                    if let Ok(val) = serde_yml::from_str::<serde_yml::Value>(&raw) {
                        if let Some(fields) = val.get("fields").and_then(|f| f.as_mapping()) {
                            for (k, _) in fields {
                                if let Some(ks) = k.as_str() {
                                    fm_read.insert(ks.to_string());
                                }
                            }
                        }
                        if val.get("views").and_then(|v| v.get("form")).is_some()
                            || val.get("operations").is_some()
                        {
                            if let Some(keys) = val.get("key").and_then(|k| k.as_sequence()) {
                                for k in keys {
                                    if let Some(ks) = k.as_str() {
                                        fm_write.insert(ks.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Runtime microkernel declarations (`runtime.yaml`).
    if let Some((_, rt)) = load_installed_runtime_manifest(pack_dir) {
        for k in rt.permissions.frontmatter_read {
            fm_read.insert(k);
        }
        for k in rt.permissions.frontmatter_write {
            fm_write.insert(k);
        }
        for h in rt.egress.allow_hosts {
            egress_hosts.insert(h);
        }
        for s in rt.slots.implements {
            impl_slots.insert(format!("{} (priority {})", s.slot, s.priority));
        }
        for s in rt.slots.consumes {
            cons_slots.insert(s);
        }
    }

    // 3. BYOK credential declarations (`byok.yaml`).
    if let Some(byok) = load_installed_byok_manifest(pack_dir) {
        for f in byok.fields {
            if !f.public {
                credentials.push(PackCredentialPermissionItem {
                    key: f.key,
                    label: f.label,
                    shared_provider: f.shared_provider,
                    blind_signed: true,
                });
            }
        }
    }

    // 4. Declared HTTP MCP server egress hosts (`mcp-servers/*.yaml`).
    let mcp_dir = pack_dir.join("mcp-servers");
    if let Ok(entries) = fs::read_dir(&mcp_dir) {
        for entry in entries.flatten().take(8) {
            if let Ok(m) = parse_mcp_server_manifest(&entry.path()) {
                if let advance_pack_manager::McpTransportDecl::Http { endpoint_url } = m.transport {
                    if let Some((_, rest)) = endpoint_url.split_once("://") {
                        if let Some(host) = rest.split(['/', '?', '#']).next() {
                            egress_hosts.insert(host.to_string());
                        }
                    }
                }
            }
        }
    }

    PackFourDimPermissions {
        signature: badge,
        signature_algorithm: sig_alg,
        frontmatter_read: fm_read.into_iter().collect(),
        frontmatter_write: fm_write.into_iter().collect(),
        egress_hosts: egress_hosts.into_iter().collect(),
        credentials,
        implemented_slots: impl_slots.into_iter().collect(),
        consumed_slots: cons_slots.into_iter().collect(),
        required_capabilities: req_caps,
    }
}

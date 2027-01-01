//! Generic Unbound-Entity Batched Placement Context Assembler (`VaultPlacementBatchAssembler`).
//!
//! Enforces `.md` Frontmatter as the single user-visible cross-pack entity source of truth while
//! strictly delegating semantic directory selection to the workspace's **existing Root or Child
//! Territory Agent** (never spawning a separate standalone archivist Agent, and never writing
//! `.md` files behind the Agent's back via stateless background LLM calls):
//! 1. **Shared Cross-Pack Idempotency Ledger (`<home>/.runtime/vault_placement.db`)**: tracks
//!    `dispatched` and `bound` entities across all connector packs so background syncs never
//!    repeatedly message the Agent or fight user deletions.
//! 2. **Workspace Business Directory & Territory Profiler (`VaultDirectoryProfile`)**: summarizes
//!    existing non-hidden business folders, child-Agent territories (`<dir>/.agent/config.yaml`),
//!    existing `.md` notes carrying matching aspect keys, and naming language preferences.
//! 3. **Single-Turn Territory-Grouped Batch Assembly**: coalesces `N` newly discovered unbound
//!    entities into **one** structured mailbox message per owning Territory/Root Agent.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use serde_yml::Mapping;

pub const PLACEMENT_DB_FILENAME: &str = "vault_placement.db";
const MAX_MD_SCAN_BYTES: u64 = 512 * 1024;
const MAX_AGENT_CFG_BYTES: u64 = 64 * 1024;
const MAX_WALK_DEPTH: usize = 10;
const MAX_WALK_FILES: usize = 10_000;

#[derive(Clone, Debug)]
pub struct ScannedVaultNote {
    pub md_path: String,
    pub agent_id: String,
    pub doc_title: String,
    pub doc_excerpt: String,
    pub frontmatter: Mapping,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultTerritorySummary {
    pub folder_prefix: String,
    pub agent_id: String,
    pub description: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultFolderSummary {
    /// Workspace-relative folder (`""` = workspace root).
    pub folder: String,
    pub note_count: usize,
    pub matching_aspect_count: usize,
    pub sample_notes: Vec<String>,
    pub sample_entities: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExistingAspectNoteSummary {
    pub md_path: String,
    pub name: String,
    pub excerpt: String,
    pub bound_values: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultDirectoryProfile {
    pub prefers_chinese: bool,
    pub child_territories: Vec<VaultTerritorySummary>,
    pub folders: Vec<VaultFolderSummary>,
    pub existing_aspect_notes: Vec<ExistingAspectNoteSummary>,
}

/// One newly discovered external entity that currently has no matching `.md` Frontmatter binding.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnboundVaultEntityCandidate {
    /// Pack reporting the unbound external entity (e.g. `"portfolio"`, `"cloud-fleet"`).
    pub source_pack: String,
    /// Human/domain entity category (e.g. `"investment_holding"`, `"cloud_server"`).
    pub entity_kind: String,
    /// Globally unique idempotency ledger key (e.g. `"portfolio:us:AAPL"`).
    pub canonical_key: String,
    /// Canonical value expected inside `primary_aspect_key` (e.g. `"us:AAPL"` or `"i-0abc123"`).
    pub entity_id: String,
    pub display_name: String,
    pub summary_line: String,
    /// Frontmatter key that binds this entity in `.md` notes (e.g. `"assets"`, `"instance_id"`).
    pub primary_aspect_key: String,
    /// Alternate legacy/alias frontmatter keys that also count as binding this entity.
    #[serde(default)]
    pub alias_aspect_keys: Vec<String>,
    /// Required/recommended frontmatter key-value pairs for the Agent when creating a new `.md`.
    #[serde(default)]
    pub suggested_frontmatter: Map<String, Value>,
    /// Optional domain keywords used to route the batch to a matching child Territory Agent.
    #[serde(default)]
    pub territory_keywords: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PlacementBatchConfig {
    /// Pack-named or generic bucket directories that MUST NOT be invented as new Vault folders.
    pub forbidden_bucket_dirs: Vec<String>,
    /// When `true`, re-dispatches candidates previously marked `'dispatched'` if still unbound.
    pub force_redispatch: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PlacementDispatchReport {
    pub newly_bound_keys: Vec<String>,
    pub skipped_already_dispatched: Vec<String>,
    pub dispatched_keys: Vec<String>,
    pub dispatched_batches: Vec<DispatchedAgentBatch>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DispatchedAgentBatch {
    pub target_agent_id: String,
    pub mailbox_id: String,
    pub message_id: String,
    pub entity_keys: Vec<String>,
}

/// Persistent SQLite WAL ledger (`<home>/.runtime/vault_placement.db`) ensuring cross-pack
/// idempotency so background syncs never repeatedly nag the Agent for the same unbound entity.
pub struct VaultPlacementLedger {
    db_path: PathBuf,
}

impl VaultPlacementLedger {
    pub fn open(home: &Path) -> Result<Self, String> {
        let runtime_dir = home.join(".runtime");
        fs::create_dir_all(&runtime_dir)
            .map_err(|e| format!("create .runtime for vault_placement.db: {e}"))?;
        let db_path = runtime_dir.join(PLACEMENT_DB_FILENAME);
        let ledger = Self { db_path };
        ledger.init_schema()?;
        Ok(ledger)
    }

    fn connect(&self) -> Result<Connection, String> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| format!("open {}: {e}", self.db_path.display()))?;
        let _ = conn.busy_timeout(Duration::from_millis(2_500));
        let _ = conn.execute_batch("PRAGMA journal_mode = WAL;");
        Ok(conn)
    }

    fn init_schema(&self) -> Result<(), String> {
        let conn = self.connect()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_entity_placement_ledger (
                canonical_key TEXT PRIMARY KEY,
                source_pack TEXT NOT NULL,
                entity_kind TEXT NOT NULL,
                state TEXT NOT NULL,
                target_agent_id TEXT NOT NULL,
                message_id TEXT,
                bound_md_path TEXT,
                dispatched_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_vault_placement_pack
                ON vault_entity_placement_ledger(source_pack, state);",
        )
        .map_err(|e| format!("init vault_placement.db schema: {e}"))
    }

    pub fn get_state(&self, canonical_key: &str) -> Option<(String, Option<String>)> {
        let conn = self.connect().ok()?;
        conn.query_row(
            "SELECT state, bound_md_path FROM vault_entity_placement_ledger WHERE canonical_key = ?1",
            params![canonical_key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn mark_bound(
        &self,
        canonical_key: &str,
        source_pack: &str,
        entity_kind: &str,
        md_path: &str,
    ) -> Result<(), String> {
        let conn = self.connect()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO vault_entity_placement_ledger (
                canonical_key, source_pack, entity_kind, state, target_agent_id,
                bound_md_path, dispatched_at, updated_at
             ) VALUES (?1, ?2, ?3, 'bound', 'root', ?4, ?5, ?5)
             ON CONFLICT(canonical_key) DO UPDATE SET
                state = 'bound',
                bound_md_path = excluded.bound_md_path,
                updated_at = excluded.updated_at",
            params![canonical_key, source_pack, entity_kind, md_path, now],
        )
        .map_err(|e| format!("mark_bound {canonical_key}: {e}"))?;
        Ok(())
    }

    pub fn mark_dispatched(
        &self,
        canonical_key: &str,
        source_pack: &str,
        entity_kind: &str,
        target_agent_id: &str,
        message_id: Option<&str>,
    ) -> Result<(), String> {
        let conn = self.connect()?;
        let now = Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO vault_entity_placement_ledger (
                canonical_key, source_pack, entity_kind, state, target_agent_id,
                message_id, dispatched_at, updated_at
             ) VALUES (?1, ?2, ?3, 'dispatched', ?4, ?5, ?6, ?6)
             ON CONFLICT(canonical_key) DO UPDATE SET
                state = 'dispatched',
                target_agent_id = excluded.target_agent_id,
                message_id = excluded.message_id,
                updated_at = excluded.updated_at",
            params![
                canonical_key,
                source_pack,
                entity_kind,
                target_agent_id,
                message_id,
                now
            ],
        )
        .map_err(|e| format!("mark_dispatched {canonical_key}: {e}"))?;
        Ok(())
    }
}

/// Returns `true` if `rel_folder`'s top segment matches any forbidden pack-bucket directory name.
pub fn is_forbidden_bucket_directory(rel_folder: &str, forbidden: &[String]) -> bool {
    let trimmed = rel_folder.trim().trim_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    let first_seg = trimmed.split('/').next().unwrap_or(trimmed);
    forbidden
        .iter()
        .any(|bad| first_seg.eq_ignore_ascii_case(bad.trim()))
}

/// Infer the user's preferred existing business folder for `.md` notes carrying any frontmatter key
/// in `aspect_keys` (e.g. `&["assets", "tickers"]` or `&["instance_id", "server_status"]`).
pub fn infer_existing_aspect_folder(home: &Path, aspect_keys: &[&str]) -> Option<String> {
    let notes = scan_vault_frontmatter_notes(home);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for note in notes {
        let has_aspect = aspect_keys
            .iter()
            .any(|k| yaml_map_get(&note.frontmatter, k).is_some());
        if !has_aspect {
            continue;
        }
        let folder = parent_rel_folder(&note.md_path);
        *counts.entry(folder).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.len().cmp(&a.0.len())))
        .map(|(folder, _)| folder)
}

/// Build a [`VaultDirectoryProfile`] summarizing existing non-hidden business folders, child-Agent
/// territories, existing `.md` notes carrying `aspect_keys`, and CJK language preferences.
pub fn build_vault_directory_profile(
    home: &Path,
    aspect_keys: &[&str],
    forbidden_bucket_dirs: &[String],
) -> VaultDirectoryProfile {
    let notes = scan_vault_frontmatter_notes(home);
    let mut folder_map: BTreeMap<String, VaultFolderSummary> = BTreeMap::new();
    let mut existing_aspect_notes = Vec::new();
    let mut cjk_titles = 0usize;
    let total_notes = notes.len();

    collect_non_hidden_business_dirs(home, home, 0, forbidden_bucket_dirs, &mut folder_map);

    for note in &notes {
        if note.doc_title.chars().any(is_cjk_char) {
            cjk_titles += 1;
        }
        let folder = parent_rel_folder(&note.md_path);
        if folder
            .split('/')
            .next()
            .is_some_and(|top| top.eq_ignore_ascii_case("Archive"))
        {
            continue;
        }
        let bound_vals = yaml_extract_string_list(&note.frontmatter, aspect_keys);
        let entry = folder_map
            .entry(folder.clone())
            .or_insert_with(|| VaultFolderSummary {
                folder,
                note_count: 0,
                matching_aspect_count: 0,
                sample_notes: Vec::new(),
                sample_entities: Vec::new(),
            });
        entry.note_count += 1;
        if !bound_vals.is_empty() {
            entry.matching_aspect_count += 1;
            for v in &bound_vals {
                if entry.sample_entities.len() < 8 && !entry.sample_entities.contains(v) {
                    entry.sample_entities.push(v.clone());
                }
            }
            if existing_aspect_notes.len() < 40 {
                existing_aspect_notes.push(ExistingAspectNoteSummary {
                    md_path: note.md_path.clone(),
                    name: note.doc_title.clone(),
                    excerpt: note.doc_excerpt.chars().take(140).collect(),
                    bound_values: bound_vals,
                });
            }
        }
        if entry.sample_notes.len() < 5 {
            entry
                .sample_notes
                .push(format!("{} ({})", note.doc_title, note.md_path));
        }
    }

    let child_territories = discover_territory_summaries(home);
    let mut folders: Vec<VaultFolderSummary> = folder_map.into_values().collect();
    folders.sort_by(|a, b| {
        b.matching_aspect_count
            .cmp(&a.matching_aspect_count)
            .then_with(|| b.note_count.cmp(&a.note_count))
            .then_with(|| a.folder.cmp(&b.folder))
    });

    let prefers_chinese = total_notes > 0 && (cjk_titles * 10 >= total_notes * 3);
    VaultDirectoryProfile {
        prefers_chinese,
        child_territories,
        folders,
        existing_aspect_notes,
    }
}

/// Deduplicate `candidates` against existing Vault `.md` bindings and `<home>/.runtime/vault_placement.db`,
/// assemble a [`VaultDirectoryProfile`], group new unbound candidates by matching Territory/Root
/// Agent, and send **one single batched placement message** per target Agent via `send_to_mailbox`.
pub fn assemble_and_dispatch_unbound_entities<F>(
    home: &Path,
    candidates: &[UnboundVaultEntityCandidate],
    cfg: &PlacementBatchConfig,
    mut send_to_mailbox: F,
) -> Result<PlacementDispatchReport, String>
where
    F: FnMut(
        &str, /* mailbox_id */
        &str, /* idempotency_key */
        &str, /* prompt */
    ) -> Result<String, String>,
{
    let mut report = PlacementDispatchReport::default();
    if candidates.is_empty() {
        return Ok(report);
    }

    let ledger = VaultPlacementLedger::open(home)?;
    let notes = scan_vault_frontmatter_notes(home);

    // Build lookup of already-bound entity IDs across all scanned `.md` notes (including inline `items:`).
    let mut bound_in_vault: BTreeMap<String, String> = BTreeMap::new();
    for note in &notes {
        for cand in candidates {
            let mut keys = vec![cand.primary_aspect_key.as_str()];
            for alias in &cand.alias_aspect_keys {
                keys.push(alias.as_str());
            }
            let mut vals = yaml_extract_string_list(&note.frontmatter, &keys);
            if let Some(seq) =
                yaml_map_get(&note.frontmatter, "items").and_then(serde_yml::Value::as_sequence)
            {
                for item in seq {
                    if let Some(m) = item.as_mapping() {
                        vals.extend(yaml_extract_string_list(m, &keys));
                    }
                }
            }
            if vals.iter().any(|v| entity_values_match(v, &cand.entity_id)) {
                bound_in_vault
                    .entry(cand.canonical_key.clone())
                    .or_insert_with(|| note.md_path.clone());
            }
        }
    }

    let mut pending: Vec<&UnboundVaultEntityCandidate> = Vec::new();
    for cand in candidates {
        if let Some(md_path) = bound_in_vault.get(&cand.canonical_key) {
            let _ = ledger.mark_bound(
                &cand.canonical_key,
                &cand.source_pack,
                &cand.entity_kind,
                md_path,
            );
            report.newly_bound_keys.push(cand.canonical_key.clone());
            continue;
        }
        if let Some((state, _)) = ledger.get_state(&cand.canonical_key) {
            // Respect user sovereignty: if already `'bound'` once (user later deleted the note) or
            // already `'dispatched'` (and `!force_redispatch`), never nag repeatedly!
            if state == "bound" || (state == "dispatched" && !cfg.force_redispatch) {
                report
                    .skipped_already_dispatched
                    .push(cand.canonical_key.clone());
                continue;
            }
        }
        pending.push(cand);
    }

    if pending.is_empty() {
        return Ok(report);
    }

    let mut aspect_key_set: BTreeSet<&str> = BTreeSet::new();
    let mut forbidden = cfg.forbidden_bucket_dirs.clone();
    for c in &pending {
        aspect_key_set.insert(c.primary_aspect_key.as_str());
        for a in &c.alias_aspect_keys {
            aspect_key_set.insert(a.as_str());
        }
        if !forbidden
            .iter()
            .any(|f| f.eq_ignore_ascii_case(&c.source_pack))
        {
            forbidden.push(c.source_pack.clone());
        }
    }
    let aspect_keys_vec: Vec<&str> = aspect_key_set.into_iter().collect();
    let profile = build_vault_directory_profile(home, &aspect_keys_vec, &forbidden);

    let mut by_agent: BTreeMap<String, Vec<&UnboundVaultEntityCandidate>> = BTreeMap::new();
    for cand in pending {
        let agent_folder = choose_matching_territory(&profile, cand);
        by_agent.entry(agent_folder).or_default().push(cand);
    }

    for (target_agent, group) in by_agent {
        let mailbox = resolve_territory_mailbox_id(home, &target_agent);
        let prompt = format_batched_placement_prompt(&target_agent, &group, &profile, &forbidden);
        let batch_fingerprint =
            compute_batch_fingerprint(&target_agent, &group, cfg.force_redispatch);
        let idem_key = format!("vault-place-{batch_fingerprint}");

        match send_to_mailbox(&mailbox, &idem_key, &prompt) {
            Ok(msg_id) => {
                let mut batch_keys = Vec::with_capacity(group.len());
                for cand in &group {
                    let _ = ledger.mark_dispatched(
                        &cand.canonical_key,
                        &cand.source_pack,
                        &cand.entity_kind,
                        &target_agent,
                        Some(&msg_id),
                    );
                    report.dispatched_keys.push(cand.canonical_key.clone());
                    batch_keys.push(cand.canonical_key.clone());
                }
                report.dispatched_batches.push(DispatchedAgentBatch {
                    target_agent_id: target_agent,
                    mailbox_id: mailbox,
                    message_id: msg_id,
                    entity_keys: batch_keys,
                });
            }
            Err(err) => {
                return Err(format!(
                    "failed to dispatch batched placement to `{mailbox}`: {err}"
                ));
            }
        }
    }

    Ok(report)
}

fn entity_values_match(raw_in_note: &str, canonical_entity_id: &str) -> bool {
    let a = raw_in_note.trim();
    let b = canonical_entity_id.trim();
    if a.eq_ignore_ascii_case(b) {
        return true;
    }
    // Also match bare ticker vs prefixed canonical ID (e.g. `"NVDA"` vs `"us:NVDA"`).
    if let Some((_, bare_b)) = b.split_once(':') {
        if a.eq_ignore_ascii_case(bare_b) {
            return true;
        }
    }
    false
}

fn choose_matching_territory(
    profile: &VaultDirectoryProfile,
    cand: &UnboundVaultEntityCandidate,
) -> String {
    if profile.child_territories.is_empty() || cand.territory_keywords.is_empty() {
        return "root".to_string();
    }
    for t in &profile.child_territories {
        let hay = format!(
            "{} {}",
            t.folder_prefix.to_ascii_lowercase(),
            t.description.as_deref().unwrap_or("").to_ascii_lowercase()
        );
        if cand
            .territory_keywords
            .iter()
            .any(|kw| !kw.is_empty() && hay.contains(&kw.to_ascii_lowercase()))
        {
            return t.folder_prefix.clone();
        }
    }
    "root".to_string()
}

fn compute_batch_fingerprint(
    target_agent: &str,
    group: &[&UnboundVaultEntityCandidate],
    force_redispatch: bool,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(target_agent.as_bytes());
    hasher.update(b"|");
    for c in group {
        hasher.update(c.canonical_key.as_bytes());
        hasher.update(b",");
    }
    if force_redispatch {
        hasher.update(Utc::now().to_rfc3339().as_bytes());
    }
    let hex_digest = hex::encode(hasher.finalize());
    hex_digest[..16].to_string()
}

fn format_batched_placement_prompt(
    target_agent: &str,
    group: &[&UnboundVaultEntityCandidate],
    profile: &VaultDirectoryProfile,
    forbidden_dirs: &[String],
) -> String {
    let mut entities_md = String::new();
    for (idx, c) in group.iter().enumerate() {
        let fm_preview =
            serde_json::to_string(&c.suggested_frontmatter).unwrap_or_else(|_| "{}".into());
        entities_md.push_str(&format!(
            "{}. **{}** (`{}` · pack `{}` · kind `{}`)\n   - Summary: {}\n   - Binding Frontmatter Key: `{}` -> `{}`\n   - Suggested Frontmatter Fields: `{}`\n",
            idx + 1,
            c.display_name,
            c.entity_id,
            c.source_pack,
            c.entity_kind,
            c.summary_line,
            c.primary_aspect_key,
            c.entity_id,
            fm_preview
        ));
    }

    let folders_summary = if profile.folders.is_empty() {
        "- `<workspace root>` (currently no subdirectories)".to_string()
    } else {
        profile
            .folders
            .iter()
            .take(12)
            .map(|f| {
                let label = if f.folder.is_empty() {
                    "<workspace root>"
                } else {
                    f.folder.as_str()
                };
                format!(
                    "- `{}` ({} notes, {} matching entity notes; samples: {:?})",
                    label, f.note_count, f.matching_aspect_count, f.sample_notes
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let existing_notes_summary = if profile.existing_aspect_notes.is_empty() {
        "- (No existing entity notes yet)".to_string()
    } else {
        profile
            .existing_aspect_notes
            .iter()
            .take(15)
            .map(|n| {
                format!(
                    "- `{}` — **{}** (currently binds {:?})",
                    n.md_path, n.name, n.bound_values
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let forbidden_preview: Vec<&str> = forbidden_dirs.iter().take(12).map(String::as_str).collect();

    format!(
        "[Batched Unbound Entity Vault Placement Request]\n\
         Target Territory: `{}` ({} newly discovered item{})\n\n\
         The following live external item(s) were discovered by connected pack(s) and do not yet have a corresponding `.md` note in the Vault:\n\n\
         {}\n\
         ### Existing Workspace Business Folders\n\
         {}\n\n\
         ### Existing Thematic Entity Notes (Eligible for Merging / Appending)\n\
         {}\n\n\
         ### Placement & Frontmatter Rules (MANDATORY)\n\
         1. **Semantic Business Organization**: Place new `.md` notes inside the user's natural business/topic/project folder hierarchy (or merge into an existing thematic `.md` note above by appending to its `{}` list if it covers the exact same thesis/project). **NEVER** create plugin-named bucket directories such as {:?}.\n\
         2. **Canonical Frontmatter Contract**: Every newly created `.md` note MUST include YAML frontmatter with `type: document`, `name:` (**NEVER** write `title:`), `slug:`, `description:`, `lifecycle: active`, plus the binding key/fields listed above so sibling watch and management packs automatically activate via `.md` Frontmatter.\n\
         3. Complete all {} placement(s) cleanly in this single turn.",
        target_agent,
        group.len(),
        if group.len() == 1 { "" } else { "s" },
        entities_md,
        folders_summary,
        existing_notes_summary,
        group.first().map(|c| c.primary_aspect_key.as_str()).unwrap_or("assets"),
        forbidden_preview,
        group.len(),
    )
}

// ── Lightweight Symlink-Safe Vault Markdown & Territory Scanner ──────────────────────────────

pub fn scan_vault_frontmatter_notes(home: &Path) -> Vec<ScannedVaultNote> {
    let territories = discover_territory_prefixes(home);
    let mut md_files = Vec::new();
    collect_markdown_files(home, home, 0, &mut md_files);
    md_files.sort();

    let mut out = Vec::new();
    for rel_path in md_files {
        let full = home.join(&rel_path);
        let Some(text) = read_capped_regular_utf8(&full, MAX_MD_SCAN_BYTES) else {
            continue;
        };
        let Some((fm_map, body)) = split_frontmatter(&text) else {
            continue;
        };
        let agent_id = resolve_owning_agent_id(&rel_path, &territories);
        let stem = Path::new(&rel_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("note")
            .to_string();
        let doc_title = yaml_map_str(&fm_map, "name")
            .or_else(|| yaml_map_str(&fm_map, "title"))
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| extract_h1(&body))
            .unwrap_or(stem);
        let doc_excerpt = summarize_excerpt(&body, &doc_title);
        out.push(ScannedVaultNote {
            md_path: rel_path,
            agent_id,
            doc_title,
            doc_excerpt,
            frontmatter: fm_map,
        });
    }
    out
}

pub fn resolve_territory_mailbox_id(home: &Path, agent_id: &str) -> String {
    if agent_id.is_empty() || agent_id == "root" {
        let cfg = home.join(".agent").join("config.yaml");
        if let Some(id) = read_agent_id_from_config(&cfg) {
            return id;
        }
        return "root".to_string();
    }
    let child_cfg = home.join(agent_id).join(".agent").join("config.yaml");
    if let Some(id) = read_agent_id_from_config(&child_cfg) {
        return id;
    }
    agent_id.to_string()
}

fn read_agent_id_from_config(cfg_path: &Path) -> Option<String> {
    let raw = read_capped_regular_utf8(cfg_path, MAX_AGENT_CFG_BYTES)?;
    let parsed: serde_yml::Value = serde_yml::from_str(&raw).ok()?;
    let map = parsed.as_mapping()?;
    yaml_map_str(map, "id")
        .or_else(|| yaml_map_str(map, "agent_id"))
        .or_else(|| yaml_map_str(map, "handle"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn read_capped_regular_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn split_frontmatter(raw: &str) -> Option<(Mapping, String)> {
    let rest = raw
        .strip_prefix("---\n")
        .or_else(|| raw.strip_prefix("---\r\n"))?;
    let end_idx = rest.find("\n---")?;
    let yaml_slice = &rest[..end_idx];
    let after = &rest[end_idx + 4..];
    let body = after
        .strip_prefix('\n')
        .or_else(|| after.strip_prefix("\r\n"))
        .unwrap_or(after)
        .to_string();
    let parsed: serde_yml::Value = serde_yml::from_str(yaml_slice).ok()?;
    let map = parsed.as_mapping()?.clone();
    Some((map, body))
}

fn yaml_map_get<'a>(map: &'a Mapping, key: &str) -> Option<&'a serde_yml::Value> {
    map.get(serde_yml::Value::String(key.to_string()))
}

fn yaml_map_str<'a>(map: &'a Mapping, key: &str) -> Option<&'a str> {
    yaml_map_get(map, key).and_then(serde_yml::Value::as_str)
}

fn yaml_extract_string_list(map: &Mapping, candidate_keys: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for key in candidate_keys {
        let Some(val) = yaml_map_get(map, key) else {
            continue;
        };
        if let Some(seq) = val.as_sequence() {
            for item in seq {
                if let Some(s) = item.as_str() {
                    let clean = s.trim();
                    if !clean.is_empty() && !out.iter().any(|e| e == clean) {
                        out.push(clean.to_string());
                    }
                }
            }
        } else if let Some(s) = val.as_str() {
            for part in s.split(',') {
                let clean = part.trim();
                if !clean.is_empty() && !out.iter().any(|e| e == clean) {
                    out.push(clean.to_string());
                }
            }
        }
    }
    out
}

fn parent_rel_folder(md_path: &str) -> String {
    match md_path.rsplit_once('/') {
        Some((dir, _)) => dir.trim_matches('/').to_string(),
        None => String::new(),
    }
}

fn is_cjk_char(c: char) -> bool {
    ('\u{4E00}'..='\u{9FFF}').contains(&c)
}

fn collect_non_hidden_business_dirs(
    root: &Path,
    dir: &Path,
    depth: usize,
    forbidden: &[String],
    out: &mut BTreeMap<String, VaultFolderSummary>,
) {
    if depth >= 2 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name.eq_ignore_ascii_case("Archive") {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(root) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if !rel_str.is_empty() && !is_forbidden_bucket_directory(&rel_str, forbidden) {
                out.entry(rel_str.clone())
                    .or_insert_with(|| VaultFolderSummary {
                        folder: rel_str,
                        note_count: 0,
                        matching_aspect_count: 0,
                        sample_notes: Vec::new(),
                        sample_entities: Vec::new(),
                    });
            }
        }
        collect_non_hidden_business_dirs(root, &path, depth + 1, forbidden, out);
    }
}

fn discover_territory_prefixes(home: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for s in discover_territory_summaries(home) {
        out.push(s.folder_prefix);
    }
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out
}

fn resolve_owning_agent_id(rel_path: &str, prefixes: &[String]) -> String {
    for p in prefixes {
        if rel_path
            .strip_prefix(p.as_str())
            .is_some_and(|r| r.starts_with('/'))
        {
            return p.clone();
        }
    }
    "root".to_string()
}

fn discover_territory_summaries(home: &Path) -> Vec<VaultTerritorySummary> {
    let mut out = Vec::new();
    collect_territory_configs(home, home, 0, &mut out);
    out
}

fn collect_territory_configs(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<VaultTerritorySummary>,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let cfg_path = path.join(".agent").join("config.yaml");
        if cfg_path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let prefix = rel.to_string_lossy().replace('\\', "/");
                let raw =
                    read_capped_regular_utf8(&cfg_path, MAX_AGENT_CFG_BYTES).unwrap_or_default();
                let parsed: Option<serde_yml::Value> = serde_yml::from_str(&raw).ok();
                let map = parsed.as_ref().and_then(serde_yml::Value::as_mapping);
                let agent_id = map
                    .and_then(|m| {
                        yaml_map_str(m, "id")
                            .or_else(|| yaml_map_str(m, "agent_id"))
                            .or_else(|| yaml_map_str(m, "name"))
                    })
                    .unwrap_or(&prefix)
                    .to_string();
                let description = map
                    .and_then(|m| {
                        yaml_map_str(m, "description").or_else(|| yaml_map_str(m, "role"))
                    })
                    .map(str::to_string);
                out.push(VaultTerritorySummary {
                    folder_prefix: prefix,
                    agent_id,
                    description,
                });
            }
        }
        collect_territory_configs(root, &path, depth + 1, out);
    }
}

fn collect_markdown_files(root: &Path, dir: &Path, depth: usize, out: &mut Vec<String>) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_WALK_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_WALK_FILES {
            break;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_markdown_files(root, &path, depth + 1, out);
        } else if meta.file_type().is_file()
            && Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
}

fn extract_h1(body: &str) -> Option<String> {
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(h1) = trimmed.strip_prefix("# ") {
            let clean = h1.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
        break;
    }
    None
}

fn summarize_excerpt(body: &str, title: &str) -> String {
    let mut parts = Vec::new();
    let mut first = true;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if first {
            first = false;
            if let Some(h1) = trimmed.strip_prefix("# ") {
                if h1.trim().eq_ignore_ascii_case(title.trim()) {
                    continue;
                }
            }
        }
        parts.push(trimmed);
        if parts.len() >= 8 {
            break;
        }
    }
    let joined = parts.join(" ");
    joined.chars().take(240).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn coalesces_multiple_unbound_entities_into_single_turn_batch_and_enforces_idempotency() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path();
        fs::create_dir_all(home.join("research")).expect("mkdir research");
        fs::write(
            home.join("research/nvda.md"),
            "---\ntype: document\nname: NVIDIA Thesis\nslug: nvda\ndescription: GPU\nlifecycle: active\nassets:\n  - us:NVDA\n---\n# NVDA\n",
        )
        .expect("write nvda.md");

        let candidates = vec![
            UnboundVaultEntityCandidate {
                source_pack: "ledger".into(),
                entity_kind: "holding".into(),
                canonical_key: "ledger:us:NVDA".into(),
                entity_id: "us:NVDA".into(),
                display_name: "NVIDIA".into(),
                summary_line: "Already bound in research/nvda.md".into(),
                primary_aspect_key: "assets".into(),
                alias_aspect_keys: vec!["tickers".into()],
                suggested_frontmatter: Map::new(),
                territory_keywords: vec!["equity".into()],
            },
            UnboundVaultEntityCandidate {
                source_pack: "ledger".into(),
                entity_kind: "holding".into(),
                canonical_key: "ledger:us:AAPL".into(),
                entity_id: "us:AAPL".into(),
                display_name: "Apple Inc.".into(),
                summary_line: "200 shares ($45,000)".into(),
                primary_aspect_key: "assets".into(),
                alias_aspect_keys: vec!["tickers".into()],
                suggested_frontmatter: {
                    let mut m = Map::new();
                    m.insert("portfolio_role".into(), json!("core"));
                    m
                },
                territory_keywords: vec!["equity".into()],
            },
            UnboundVaultEntityCandidate {
                source_pack: "ledger".into(),
                entity_kind: "holding".into(),
                canonical_key: "ledger:us:MSFT".into(),
                entity_id: "us:MSFT".into(),
                display_name: "Microsoft".into(),
                summary_line: "100 shares ($42,000)".into(),
                primary_aspect_key: "assets".into(),
                alias_aspect_keys: vec!["tickers".into()],
                suggested_frontmatter: Map::new(),
                territory_keywords: vec!["equity".into()],
            },
        ];

        let mut sent_messages: Vec<(String, String, String)> = Vec::new();
        let cfg = PlacementBatchConfig {
            forbidden_bucket_dirs: vec!["holdings".into(), "servers".into()],
            force_redispatch: false,
        };
        let rep1 = assemble_and_dispatch_unbound_entities(
            home,
            &candidates,
            &cfg,
            |mailbox, idem, prompt| {
                sent_messages.push((mailbox.to_string(), idem.to_string(), prompt.to_string()));
                Ok("msg_batch_1".into())
            },
        )
        .expect("dispatch 1");

        // `us:NVDA` was already bound in `research/nvda.md`, while `us:AAPL` + `us:MSFT` were
        // coalesced into ONE single batched message to `root`!
        assert_eq!(rep1.newly_bound_keys, vec!["ledger:us:NVDA"]);
        assert_eq!(rep1.dispatched_keys.len(), 2);
        assert_eq!(sent_messages.len(), 1);
        assert!(sent_messages[0].2.contains("Apple Inc."));
        assert!(sent_messages[0].2.contains("Microsoft"));
        assert!(sent_messages[0].2.contains("`research`"));
        assert!(sent_messages[0].2.contains("NEVER** write `title:`"));

        // Second sync MUST NOT re-send messages for already-dispatched entities!
        let rep2 = assemble_and_dispatch_unbound_entities(home, &candidates, &cfg, |_m, _i, _p| {
            panic!("must not re-dispatch already dispatched entities")
        })
        .expect("dispatch 2");
        assert_eq!(rep2.dispatched_keys.len(), 0);
        assert_eq!(rep2.skipped_already_dispatched.len(), 2);
    }
}

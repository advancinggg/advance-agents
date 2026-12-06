//! Per-workspace `.agent/memory/` folder layout and one-time crash-safe migration from
//! legacy `<home>/.agent/memory/<slug>/` buckets (`PRD §11.1.1`, `§11.6`, `§11.7`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crate::knowledge::MemoryEntry;
use crate::l6::cursor::{COMPLETED_TASKS_FILENAME, KNOWLEDGE_CURSOR_FILENAME};
use crate::l6::knowledge_map::KNOWLEDGE_MAP_FILENAME;
use crate::l6::runnable::is_synthesis_path;
use crate::persistence::{atomic_write, slug, ARCHIVE_DIR_NAME, KNOWLEDGE_JSONL_FILENAME};

/// Directory under `<home>/.agent/memory/` holding unreferenced legacy `<slug>` folders
/// from agents no longer in the tree so they are preserved on disk without hydrating into
/// active memory.
pub const LEGACY_ORPHANS_DIR_NAME: &str = "_legacy_orphans";

/// Filename of the rollback rows-reset marker inside an agent's `.agent/memory/` folder.
pub const MEMORY_ROWS_RESET_FILE: &str = "_memory_rows_reset";

/// Resolves each agent's on-disk `.agent/memory/` directory (`<agent-workspace>/.agent/memory`).
///
/// The root agent (and any single-directory standalone `MemoryStore::open(dir, cap)` caller)
/// resolves to `default_folder`; child and sub agents resolve to their registered
/// `<agent-workspace>/.agent/memory` directory, keeping that mapping across termination until
/// hand-over and L6 view cleanup complete (`forget_agent`).
#[derive(Debug)]
pub struct MemoryLayout {
    default_folder: PathBuf,
    folders: RwLock<HashMap<String, PathBuf>>,
}

impl MemoryLayout {
    /// Create a workspace-rooted layout whose default (root) folder is `default_folder`.
    pub fn workspace_rooted(default_folder: impl Into<PathBuf>) -> Self {
        Self {
            default_folder: default_folder.into(),
            folders: RwLock::new(HashMap::new()),
        }
    }

    /// Create a layout pre-populated with `(agent_id, folder)` mappings.
    pub fn with_agent_folders<I, K, P>(default_folder: impl Into<PathBuf>, mappings: I) -> Self
    where
        I: IntoIterator<Item = (K, P)>,
        K: Into<String>,
        P: Into<PathBuf>,
    {
        let layout = Self::workspace_rooted(default_folder);
        for (id, path) in mappings {
            layout.register_agent_folder(&id.into(), path.into());
        }
        layout
    }

    /// The root / default memory folder (`<home>/.agent/memory`).
    pub fn default_folder(&self) -> &Path {
        &self.default_folder
    }

    /// Bind `agent_id` (and its `agent:`-stripped/prefixed alias) to `folder`.
    pub fn register_agent_folder(&self, agent_id: &str, folder: impl Into<PathBuf>) {
        let folder = folder.into();
        let bare = agent_id.strip_prefix("agent:").unwrap_or(agent_id);
        let mut guard = self
            .folders
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(agent_id.to_string(), folder.clone());
        guard.insert(bare.to_string(), folder.clone());
        guard.insert(format!("agent:{bare}"), folder);
    }

    /// Remove `agent_id`'s explicit folder mapping after termination hand-over and L6 cleanup.
    pub fn forget_agent(&self, agent_id: &str) {
        let bare = agent_id.strip_prefix("agent:").unwrap_or(agent_id);
        let mut guard = self
            .folders
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(agent_id);
        guard.remove(bare);
        guard.remove(&format!("agent:{bare}"));
    }

    /// Current `.agent/memory/` folder for `agent_id`.
    pub fn folder_of(&self, agent_id: &str) -> PathBuf {
        let bare = agent_id.strip_prefix("agent:").unwrap_or(agent_id);
        let guard = self
            .folders
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(agent_id)
            .or_else(|| guard.get(bare))
            .cloned()
            .unwrap_or_else(|| self.default_folder.clone())
    }

    /// Legacy `<home>/.agent/memory/<slug(agent_id)>/` folder used before workspace layout
    /// migration (consulted by `rollback-memory` when inspecting pre-migration commits).
    pub fn legacy_folder_of(&self, agent_id: &str) -> PathBuf {
        self.default_folder.join(slug(agent_id))
    }

    /// Every distinct `.agent/memory/` folder currently known to this layout (`default_folder`
    /// first, followed by registered per-agent folders in deterministic path order).
    pub fn all_known_folders(&self) -> Vec<PathBuf> {
        let guard = self
            .folders
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        if seen.insert(self.default_folder.clone()) {
            out.push(self.default_folder.clone());
        }
        let mut extra: Vec<PathBuf> = guard.values().cloned().collect();
        extra.sort();
        extra.dedup();
        for p in extra {
            if seen.insert(p.clone()) {
                out.push(p);
            }
        }
        out
    }
}

/// Summary of a startup legacy-layout migration pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub migrated_agents: usize,
    pub archived_orphans: usize,
    /// Absolute paths (new files written and old tracked files removed) that should be staged
    /// in a single runtime Git commit when the home is a Git repository.
    pub tracked_paths_to_stage: Vec<PathBuf>,
    /// Agents whose live workspace was missing or symlinked so their legacy folder remains in
    /// place until a subsequent startup (`agent_id -> legacy_dir`).
    pub deferred_legacy_folders: Vec<(String, PathBuf)>,
}

const RESERVED_MEMORY_SUBDIRS: &[&str] = &[
    "syntheses",
    "tasks",
    ARCHIVE_DIR_NAME,
    LEGACY_ORPHANS_DIR_NAME,
];

/// Crash-safe, idempotent startup migration from `<home>/.agent/memory/<slug>/` to each
/// agent's `<agent-workspace>/.agent/memory/`.
///
/// `known_agents` pairs `(agent_id, agent_workspace_path)` for the root agent and every live
/// agent in the tree. Symlinks are never followed or moved. Safe to run on every boot.
pub fn adopt_legacy_memory_folders(
    home_root: &Path,
    known_agents: &[(String, PathBuf)],
) -> MigrationReport {
    let mut report = MigrationReport::default();
    let dot_agent = home_root.join(".agent");
    let home_mem = dot_agent.join("memory");
    if is_symlink(&dot_agent) || is_symlink(&home_mem) {
        return report;
    }
    let Ok(meta) = fs::symlink_metadata(&home_mem) else {
        return report;
    };
    if !meta.file_type().is_dir() {
        return report;
    }

    // Map `slug(key)` -> `(canonical_agent_id, target_workspace)` for bare and `agent:` keys.
    let mut slug_map: HashMap<String, (String, PathBuf)> = HashMap::new();
    for (id, ws) in known_agents {
        let bare = id.strip_prefix("agent:").unwrap_or(id.as_str());
        slug_map
            .entry(slug(id))
            .or_insert_with(|| (bare.to_string(), ws.clone()));
        slug_map
            .entry(slug(bare))
            .or_insert_with(|| (bare.to_string(), ws.clone()));
        slug_map
            .entry(slug(&format!("agent:{bare}")))
            .or_insert_with(|| (bare.to_string(), ws.clone()));
    }

    let Ok(rd) = fs::read_dir(&home_mem) else {
        return report;
    };
    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !md.file_type().is_dir() {
            continue;
        }
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if RESERVED_MEMORY_SUBDIRS.contains(&name) || name.starts_with('.') {
            continue;
        }
        if slug_map.contains_key(name) || looks_like_legacy_bucket(&p) {
            candidates.push((name.to_string(), p));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    let mut staged: Vec<PathBuf> = Vec::new();

    // First, sanitize any pre-existing target `knowledge.jsonl` across known workspaces so
    // non-MemoryEntry lines (such as legacy raw pack-seed lines) are set aside into
    // `knowledge.jsonl.pre-move` even when no legacy `<slug>` folder exists.
    let mut sanitized_targets: HashSet<PathBuf> = HashSet::new();
    for (_, ws) in known_agents {
        let target_mem = ws.join(".agent").join("memory");
        if sanitized_targets.insert(target_mem.clone())
            && !is_symlink(&ws.join(".agent"))
            && !is_symlink(&target_mem)
        {
            let target_kj = target_mem.join(KNOWLEDGE_JSONL_FILENAME);
            if is_regular_non_symlink(&target_kj) {
                let _ = sanitize_target_knowledge_if_needed(&target_kj);
            }
        }
    }

    for (dir_name, legacy_dir) in candidates {
        if let Some((agent_id, target_ws)) = slug_map.get(&dir_name) {
            if !is_real_dir(target_ws)
                || is_symlink(&target_ws.join(".agent"))
                || is_symlink(&target_ws.join(".agent").join("memory"))
            {
                eprintln!(
                    "cap-memory layout migration: workspace for agent {agent_id:?} is missing or symlinked; keeping legacy folder {}",
                    legacy_dir.display()
                );
                report
                    .deferred_legacy_folders
                    .push((agent_id.clone(), legacy_dir));
                continue;
            }
            let target_mem = target_ws.join(".agent").join("memory");
            if migrate_one_agent(agent_id, &legacy_dir, &target_mem, &mut staged).is_ok() {
                report.migrated_agents += 1;
            }
        } else if move_orphan_bucket(&home_mem, &dir_name, &legacy_dir, &mut staged).is_ok() {
            report.archived_orphans += 1;
        }
    }

    staged.sort();
    staged.dedup();
    report.tracked_paths_to_stage = staged;
    report
}

/// Whether `name` has the `<prefix>-<8 lowercase hex>` shape produced by [`slug`].
pub fn looks_like_slug_dir_name(name: &str) -> bool {
    if RESERVED_MEMORY_SUBDIRS.contains(&name) || name.starts_with('_') || name.starts_with('.') {
        return false;
    }
    let Some((prefix, hex)) = name.rsplit_once('-') else {
        return false;
    };
    !prefix.is_empty()
        && hex.len() == 8
        && hex
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn looks_like_legacy_bucket(dir: &Path) -> bool {
    for f in [
        KNOWLEDGE_JSONL_FILENAME,
        KNOWLEDGE_MAP_FILENAME,
        KNOWLEDGE_CURSOR_FILENAME,
        COMPLETED_TASKS_FILENAME,
        MEMORY_ROWS_RESET_FILE,
    ] {
        if fs::symlink_metadata(dir.join(f)).is_ok() {
            return true;
        }
    }
    dir.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(looks_like_slug_dir_name)
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir())
}

fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn ensure_real_dir_0700(dir: &Path) -> Result<(), String> {
    if is_symlink(dir) {
        return Err(format!("refusing symlinked dir {}", dir.display()));
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Parse valid `MemoryEntry` lines from `path`, setting aside any unparseable lines into
/// `<path>.pre-move` and rewriting `path` cleanly if any invalid lines were present.
fn sanitize_target_knowledge_if_needed(path: &Path) -> Result<Vec<MemoryEntry>, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut valid = Vec::new();
    let mut invalid_lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<MemoryEntry>(trimmed) {
            Ok(entry) if entry.validate_invariants().is_ok() => valid.push(entry),
            _ => invalid_lines.push(trimmed.to_string()),
        }
    }
    if !invalid_lines.is_empty() {
        let aside = path.with_file_name("knowledge.jsonl.pre-move");
        if !is_symlink(&aside) {
            let mut opts = fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            if let Ok(mut f) = opts.open(&aside) {
                for bad in &invalid_lines {
                    let _ = writeln!(f, "{bad}");
                }
                let _ = f.sync_all();
            }
        }
        eprintln!(
            "cap-memory layout migration: set aside {} non-store line(s) from {} into knowledge.jsonl.pre-move",
            invalid_lines.len(),
            path.display()
        );
        let mut bytes = Vec::new();
        for e in &valid {
            if let Ok(s) = serde_json::to_string(e) {
                bytes.extend_from_slice(s.as_bytes());
                bytes.push(b'\n');
            }
        }
        atomic_write(path, &bytes).map_err(|e| e.to_string())?;
    }
    Ok(valid)
}

fn read_valid_entries(path: &Path) -> Result<Vec<MemoryEntry>, String> {
    if !is_regular_non_symlink(path) {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<MemoryEntry>(trimmed) {
            if entry.validate_invariants().is_ok() {
                out.push(entry);
            }
        }
    }
    Ok(out)
}

fn migrate_one_agent(
    agent_id: &str,
    legacy_dir: &Path,
    target_mem: &Path,
    staged: &mut Vec<PathBuf>,
) -> Result<(), String> {
    ensure_real_dir_0700(target_mem)?;

    // 1. Merge `knowledge.jsonl` (target wins on id collision) and write atomically.
    let legacy_kj = legacy_dir.join(KNOWLEDGE_JSONL_FILENAME);
    let target_kj = target_mem.join(KNOWLEDGE_JSONL_FILENAME);
    let target_entries = if is_regular_non_symlink(&target_kj) {
        sanitize_target_knowledge_if_needed(&target_kj)?
    } else {
        Vec::new()
    };
    let target_was_empty = target_entries.is_empty();
    if is_regular_non_symlink(&legacy_kj) {
        let legacy_entries = read_valid_entries(&legacy_kj)?;
        let target_ids: HashSet<&str> = target_entries.iter().map(|e| e.id.as_str()).collect();
        let mut merged: Vec<MemoryEntry> =
            Vec::with_capacity(legacy_entries.len() + target_entries.len());
        for mut e in legacy_entries {
            if !target_ids.contains(e.id.as_str()) {
                e.agent_id = agent_id.to_string();
                merged.push(e);
            }
        }
        merged.extend(target_entries);
        let mut bytes = Vec::new();
        for e in &merged {
            let line = serde_json::to_string(e).map_err(|err| err.to_string())?;
            bytes.extend_from_slice(line.as_bytes());
            bytes.push(b'\n');
        }
        atomic_write(&target_kj, &bytes).map_err(|e| e.to_string())?;
        staged.push(legacy_kj.clone());
        staged.push(target_kj);
    }

    // 2. Move tracked L6 views (`_knowledge_map.yaml` and `syntheses/*.md`).
    let legacy_map = legacy_dir.join(KNOWLEDGE_MAP_FILENAME);
    let target_map = target_mem.join(KNOWLEDGE_MAP_FILENAME);
    if is_regular_non_symlink(&legacy_map) {
        if !target_map.exists() && !is_symlink(&target_map) {
            if let Ok(bytes) = fs::read(&legacy_map) {
                atomic_write(&target_map, &bytes).map_err(|e| e.to_string())?;
                staged.push(target_map);
            }
        }
        let _ = fs::remove_file(&legacy_map);
        staged.push(legacy_map);
    }

    let legacy_synths = legacy_dir.join("syntheses");
    if is_real_dir(&legacy_synths) {
        let target_synths = target_mem.join("syntheses");
        if !is_symlink(&target_synths) {
            ensure_real_dir_0700(&target_synths)?;
            if let Ok(rd) = fs::read_dir(&legacy_synths) {
                for ent in rd.flatten() {
                    let src = ent.path();
                    if !is_regular_non_symlink(&src) {
                        continue;
                    }
                    let Some(fname) = src.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    let rel = format!("syntheses/{fname}");
                    if !is_synthesis_path(&rel) {
                        continue;
                    }
                    let dst = target_synths.join(fname);
                    if !dst.exists() && !is_symlink(&dst) {
                        if let Ok(bytes) = fs::read(&src) {
                            let _ = atomic_write(&dst, &bytes);
                            staged.push(dst);
                        }
                    }
                    let _ = fs::remove_file(&src);
                    staged.push(src);
                }
            }
        }
        let _ = fs::remove_dir_all(&legacy_synths);
    }

    // 3. Move runtime-private untracked files (`_knowledge_cursor.yaml`, `_completed_tasks.jsonl`,
    //    `_memory_rows_reset`).
    let legacy_cursor = legacy_dir.join(KNOWLEDGE_CURSOR_FILENAME);
    let target_cursor = target_mem.join(KNOWLEDGE_CURSOR_FILENAME);
    if is_regular_non_symlink(&legacy_cursor) {
        if target_was_empty && !target_cursor.exists() && !is_symlink(&target_cursor) {
            if let Ok(bytes) = fs::read(&legacy_cursor) {
                let _ = atomic_write(&target_cursor, &bytes);
            }
        }
        let _ = fs::remove_file(&legacy_cursor);
    }

    let legacy_completed = legacy_dir.join(COMPLETED_TASKS_FILENAME);
    let target_completed = target_mem.join(COMPLETED_TASKS_FILENAME);
    if is_regular_non_symlink(&legacy_completed) {
        if !target_completed.exists() && !is_symlink(&target_completed) {
            if let Ok(bytes) = fs::read(&legacy_completed) {
                let _ = atomic_write(&target_completed, &bytes);
            }
        }
        let _ = fs::remove_file(&legacy_completed);
    }

    let legacy_reset = legacy_dir.join(MEMORY_ROWS_RESET_FILE);
    let target_reset = target_mem.join(MEMORY_ROWS_RESET_FILE);
    if is_regular_non_symlink(&legacy_reset) {
        if !is_symlink(&target_reset) {
            let _ = atomic_write(&target_reset, format!("{agent_id}\n").as_bytes());
        }
        let _ = fs::remove_file(&legacy_reset);
    }

    // 4. Delete the legacy directory LAST so any crash mid-migration re-runs idempotently.
    let _ = fs::remove_file(&legacy_kj);
    remove_non_symlink_dir_contents(legacy_dir);
    let _ = fs::remove_dir(legacy_dir);
    Ok(())
}

fn move_orphan_bucket(
    home_mem: &Path,
    dir_name: &str,
    legacy_dir: &Path,
    staged: &mut Vec<PathBuf>,
) -> Result<(), String> {
    // If the legacy bucket holds no entries at all, remove it directly without cluttering
    // `_legacy_orphans/`.
    let legacy_kj = legacy_dir.join(KNOWLEDGE_JSONL_FILENAME);
    let has_entries = is_regular_non_symlink(&legacy_kj)
        && fs::metadata(&legacy_kj)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
    collect_legacy_tracked_paths(legacy_dir, staged);
    if !has_entries {
        remove_non_symlink_dir_contents(legacy_dir);
        let _ = fs::remove_dir(legacy_dir);
        return Ok(());
    }

    let orphans_root = home_mem.join(LEGACY_ORPHANS_DIR_NAME);
    ensure_real_dir_0700(&orphans_root)?;
    let dst = orphans_root.join(dir_name);
    if is_symlink(&dst) {
        return Err("refusing symlinked orphan target".into());
    }
    if !dst.exists() && fs::rename(legacy_dir, &dst).is_ok() {
        return Ok(());
    }
    ensure_real_dir_0700(&dst)?;
    if let Ok(rd) = fs::read_dir(legacy_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if is_regular_non_symlink(&p) {
                if let Some(fname) = p.file_name() {
                    let target = dst.join(fname);
                    if !target.exists() && !is_symlink(&target) {
                        if let Ok(bytes) = fs::read(&p) {
                            let _ = atomic_write(&target, &bytes);
                        }
                    }
                }
                let _ = fs::remove_file(&p);
            }
        }
    }
    remove_non_symlink_dir_contents(legacy_dir);
    let _ = fs::remove_dir(legacy_dir);
    Ok(())
}

fn collect_legacy_tracked_paths(legacy_dir: &Path, staged: &mut Vec<PathBuf>) {
    let kj = legacy_dir.join(KNOWLEDGE_JSONL_FILENAME);
    if is_regular_non_symlink(&kj) {
        staged.push(kj);
    }
    let km = legacy_dir.join(KNOWLEDGE_MAP_FILENAME);
    if is_regular_non_symlink(&km) {
        staged.push(km);
    }
    let syn = legacy_dir.join("syntheses");
    if is_real_dir(&syn) {
        if let Ok(rd) = fs::read_dir(&syn) {
            for ent in rd.flatten() {
                let p = ent.path();
                if is_regular_non_symlink(&p) {
                    staged.push(p);
                }
            }
        }
    }
}

fn remove_non_symlink_dir_contents(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if md.file_type().is_symlink() {
            let _ = fs::remove_file(&p);
        } else if md.file_type().is_dir() {
            remove_non_symlink_dir_contents(&p);
            let _ = fs::remove_dir(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::{MemorySource, MemoryStatus, MemoryType};

    fn entry(id: &str, agent: &str, content: &str) -> MemoryEntry {
        MemoryEntry {
            id: id.into(),
            agent_id: agent.into(),
            entry_type: MemoryType::Fact,
            content: content.into(),
            tags: vec!["pricing".into()],
            created_at: "2026-12-01T00:00:00Z".into(),
            task_origin: None,
            is_active: true,
            superseded_by: None,
            status: MemoryStatus::Active,
            supersession_reason: None,
            cluster_id: None,
            sources: vec![MemorySource::manual()],
        }
    }

    #[test]
    fn migrates_root_and_child_is_idempotent_sets_aside_pack_seeds_and_archives_orphans() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        let child_ws = home.join("research");
        fs::create_dir_all(home.join(".agent/memory")).unwrap();
        fs::create_dir_all(child_ws.join(".agent/memory")).unwrap();

        // Spawn placeholder on root (0-byte) and legacy pack-seed garbage line on child.
        fs::write(home.join(".agent/memory/knowledge.jsonl"), b"").unwrap();
        fs::write(
            child_ws.join(".agent/memory/knowledge.jsonl"),
            format!(
                "{}\n{{\"id\":\"seed-1\",\"type\":\"fact\",\"content\":\"pack\",\"created_at\":\"t\",\"sources\":[{{\"pack\":\"p@1.0.0\"}}]}}\n",
                serde_json::to_string(&entry("c-new", "research", "newer target version")).unwrap()
            ),
        )
        .unwrap();

        // Legacy `<home>/.agent/memory/<slug>/` for root, child, and an unknown orphan.
        let root_leg = home.join(".agent/memory").join(slug("root"));
        fs::create_dir_all(root_leg.join("syntheses")).unwrap();
        fs::write(
            root_leg.join("knowledge.jsonl"),
            format!(
                "{}\n",
                serde_json::to_string(&entry("r-1", "root", "root fact")).unwrap()
            ),
        )
        .unwrap();
        fs::write(
            root_leg.join("_knowledge_map.yaml"),
            "generated_at: \"2026-12-01T00:00:00Z\"\ntopics: []\ntask_syntheses: []\n",
        )
        .unwrap();
        fs::write(root_leg.join("syntheses/pricing.md"), "# Pricing\n").unwrap();
        fs::write(
            root_leg.join("_knowledge_cursor.yaml"),
            "last_l6_at: \"2026-12-01T00:00:00Z\"\nlast_l6_knowledge_offset: 1\n",
        )
        .unwrap();

        let child_leg = home.join(".agent/memory").join(slug("research"));
        fs::create_dir_all(&child_leg).unwrap();
        fs::write(
            child_leg.join("knowledge.jsonl"),
            format!(
                "{}\n{}\n",
                serde_json::to_string(&entry("c-new", "research", "stale legacy version")).unwrap(),
                serde_json::to_string(&entry("c-old", "research", "child legacy fact")).unwrap(),
            ),
        )
        .unwrap();
        fs::write(
            child_leg.join("_knowledge_cursor.yaml"),
            "last_l6_at: \"2026-12-01T00:00:00Z\"\nlast_l6_knowledge_offset: 2\n",
        )
        .unwrap();

        let orphan_leg = home.join(".agent/memory").join(slug("deleted-agent"));
        fs::create_dir_all(&orphan_leg).unwrap();
        fs::write(
            orphan_leg.join("knowledge.jsonl"),
            format!(
                "{}\n",
                serde_json::to_string(&entry("o-1", "deleted-agent", "orphan fact")).unwrap()
            ),
        )
        .unwrap();

        let known = vec![
            ("root".to_string(), home.to_path_buf()),
            ("research".to_string(), child_ws.clone()),
        ];
        let first_run = adopt_legacy_memory_folders(home, &known);
        assert_eq!(first_run.migrated_agents, 2);
        assert_eq!(first_run.archived_orphans, 1);
        assert!(!root_leg.exists());
        assert!(!child_leg.exists());
        assert!(!orphan_leg.exists());

        // Root moved cleanly, keeping its cursor (target was empty) and synthesis.
        assert!(home.join(".agent/memory/syntheses/pricing.md").is_file());
        assert!(home.join(".agent/memory/_knowledge_cursor.yaml").is_file());
        let root_kj = fs::read_to_string(home.join(".agent/memory/knowledge.jsonl")).unwrap();
        assert!(root_kj.contains("root fact"));

        // Child merged by id (target won on c-new), set aside pack seed, and dropped stale cursor.
        let child_kj = fs::read_to_string(child_ws.join(".agent/memory/knowledge.jsonl")).unwrap();
        assert!(child_kj.contains("newer target version"));
        assert!(!child_kj.contains("stale legacy version"));
        assert!(child_kj.contains("child legacy fact"));
        assert!(child_ws
            .join(".agent/memory/knowledge.jsonl.pre-move")
            .is_file());
        assert!(!child_ws
            .join(".agent/memory/_knowledge_cursor.yaml")
            .exists());

        // Orphan moved to `_legacy_orphans/<slug>/`.
        assert!(home
            .join(".agent/memory/_legacy_orphans")
            .join(slug("deleted-agent"))
            .join("knowledge.jsonl")
            .is_file());

        // Second run is a pure no-op.
        let second_run = adopt_legacy_memory_folders(home, &known);
        assert_eq!(second_run.migrated_agents, 0);
        assert_eq!(second_run.archived_orphans, 0);
    }
}

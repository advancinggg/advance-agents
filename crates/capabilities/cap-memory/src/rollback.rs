//! rollback-memory (PRD §11.6): an agent's memory goes back to a time — its knowledge
//! (`knowledge.jsonl`) together with the views L6 compiles from it (`_knowledge_map.yaml`,
//! `syntheses/`), as the latest commit at or before the time held them, so the agent never
//! sees old facts under a newer view. The L6 cursor (`_knowledge_cursor.yaml`) is not
//! tracked by Git: it is reset to its initial state instead, so the next turn end runs L6
//! on the restored knowledge.
//!
//! cap-memory has no `advance-git` edge: the composition root injects a [`MemoryGitRestore`]
//! that reads the agent's memory folder from history and commits what the rollback wrote.
//! The handler ([`crate::wit_impl::RollbackMemoryHandler`]) holds the agent's L6 while it
//! runs (its run going on has ended, and none starts), checks that the views can be put back
//! ([`check_views`]) before anything changes, then hands the knowledge to the store (which
//! writes `knowledge.jsonl` under its own lock, so its cache and its file never part), resets
//! the cursor, restores the views here ([`restore_views_into`]) and commits what it wrote,
//! last.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;

use crate::l6::knowledge_map::KNOWLEDGE_MAP_FILENAME;
use crate::l6::runnable::is_synthesis_path;
use crate::post_processor::L6RunControl;

/// The files of an agent's memory folder that rollback-memory restores (PRD §11.6): the
/// knowledge, the map and the syntheses. `_knowledge_cursor.yaml` is not among them: it is
/// not tracked by Git and is reset rather than restored.
pub const ROLLBACK_GIT_PATHS: &[&str; 3] =
    &["knowledge.jsonl", "_knowledge_map.yaml", "syntheses/*.md"];

/// An agent's memory folder as the latest commit at or before a time held it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemorySnapshot {
    /// That commit; `None` when no commit is at or before the time.
    pub commit: Option<String>,
    /// Each file under the folder then, by its path relative to the folder (`/` between the
    /// parts), with its bytes. Empty when the folder held nothing then.
    pub files: Vec<(String, Vec<u8>)>,
}

/// The paths of an agent's memory folder rollback-memory reads from history: its
/// `knowledge.jsonl`, the map, the `syntheses/` folder and the syntheses L6 writes in it. A
/// folder's path ends with `/`.
pub fn is_rollback_path(path: &str) -> bool {
    path == crate::persistence::KNOWLEDGE_JSONL_FILENAME
        || path == "syntheses/"
        || is_view_path(path)
}

/// History for rollback-memory, injected by the composition root (cap-memory has no
/// `advance-git` edge). Its errors are short reason codes: no host path, no git detail.
#[async_trait]
pub trait MemoryGitRestore: Send + Sync {
    /// The files [`is_rollback_path`] takes of the memory folder `folder` (an agent's, in the
    /// store's root) as the latest commit at or before `timestamp_rfc3339` held them. Reads
    /// only: nothing on disk changes.
    async fn snapshot_at(
        &self,
        folder: &Path,
        timestamp_rfc3339: &str,
    ) -> Result<MemorySnapshot, String>;

    /// Read `agent_id`'s memory folder at `timestamp_rfc3339`, checking `legacy_folder`
    /// (`<home>/.agent/memory/<slug(agent_id)>/`) first when that commit predates the
    /// workspace layout migration so a pre-migration commit restores the legacy bucket rather
    /// than the empty spawn placeholder.
    async fn snapshot_at_for_agent(
        &self,
        agent_id: &str,
        folder: &Path,
        legacy_folder: Option<&Path>,
        timestamp_rfc3339: &str,
    ) -> Result<MemorySnapshot, String> {
        let _ = (agent_id, legacy_folder);
        self.snapshot_at(folder, timestamp_rfc3339).await
    }

    /// Commit `paths` — the files rollback-memory wrote or removed — as a turn of
    /// `agent_id`.
    async fn commit_restored(
        &self,
        agent_id: &str,
        timestamp_rfc3339: &str,
        paths: &[PathBuf],
    ) -> Result<(), String>;
}

/// What rollback-memory works with besides the store and the L6 cursors.
#[derive(Clone, Default)]
pub struct RollbackPorts {
    /// Reads the agent's memory folder from history and commits what the rollback wrote.
    /// `None` (or a store not kept on disk): the entries created after the time are dropped
    /// (an entry one of them superseded is active again) and the L6 cursor is reset; when one
    /// is to be dropped, the map and the syntheses go first.
    pub git: Option<Arc<dyn MemoryGitRestore>>,
    /// Holds the agent's L6 while the rollback runs: a run going on would write over what
    /// the rollback restores.
    pub l6: Option<Arc<dyn L6RunControl>>,
}

impl std::fmt::Debug for RollbackPorts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RollbackPorts")
            .field("git", &self.git.is_some())
            .field("l6", &self.l6.is_some())
            .finish()
    }
}

/// A view rollback-memory restores: the map, or a synthesis L6 writes
/// ([`is_synthesis_path`]); no other synthesis is restored or removed.
fn is_view_path(path: &str) -> bool {
    path == KNOWLEDGE_MAP_FILENAME || is_synthesis_path(path)
}

/// Whether `path` is a real folder (`Ok(true)`) or absent (`Ok(false)`); a link or a file
/// there is refused.
fn real_dir_or_absent(path: &Path, what: &str) -> Result<bool, String> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(meta) if meta.file_type().is_symlink() => Err(format!("{what} is a link")),
        Ok(_) => Err(format!("{what} is not a folder")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{what} cannot be read ({:?})", e.kind())),
    }
}

/// Whether the views of the memory folder `folder` can be put back as `snapshot` holds them
/// ([`restore_views_into`]), checked before rollback-memory changes anything, so the agent is
/// not left with old facts under a newer view: the folder and its `syntheses/` folder are
/// real folders or absent, and no view the snapshot holds has a folder where it goes. What
/// cannot be told before (a removal or a write the disk refuses) the handler meets as it
/// goes: with history, after the knowledge is back, by removing the map ([`remove_map`]);
/// without history, before any entry is dropped. The errors are short: no host path.
pub(crate) fn check_views(folder: &Path, snapshot: &MemorySnapshot) -> Result<(), String> {
    if !real_dir_or_absent(folder, "the memory folder")? {
        return Ok(());
    }
    let syntheses_there = real_dir_or_absent(&folder.join("syntheses"), "the syntheses folder")?;
    for (rel, _) in snapshot.files.iter().filter(|(path, _)| is_view_path(path)) {
        if rel.starts_with("syntheses/") && !syntheses_there {
            continue;
        }
        if std::fs::symlink_metadata(folder.join(rel)).is_ok_and(|meta| meta.is_dir()) {
            return Err("a folder is where a view goes".to_string());
        }
    }
    Ok(())
}

/// Remove the map of the memory folder `folder`, a file or a link (not what it names):
/// rollback-memory removes it before the knowledge goes back, and when the views could not be
/// put back or removed; the agent is shown its newest facts until L6 compiles the map again.
/// The path removed; `Ok(None)` when there was no map.
pub(crate) fn remove_map(folder: &Path) -> Result<Option<PathBuf>, String> {
    let path = folder.join(KNOWLEDGE_MAP_FILENAME);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_dir() => Err("a folder is where the map goes".to_string()),
        Ok(_) => std::fs::remove_file(&path)
            .map(|()| Some(path))
            .map_err(|e| format!("the map could not be removed ({:?})", e.kind())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("the map cannot be read ({:?})", e.kind())),
    }
}

/// Whether the map of the memory folder `folder` is not the one `snapshot` holds (a map
/// there and none then, or none there and one then, count too): rollback-memory removes it
/// before the knowledge goes back ([`remove_map`]), and writes the snapshot's after.
pub(crate) fn map_differs(folder: &Path, snapshot: &MemorySnapshot) -> bool {
    let path = folder.join(KNOWLEDGE_MAP_FILENAME);
    let then = snapshot
        .files
        .iter()
        .find(|(rel, _)| rel == KNOWLEDGE_MAP_FILENAME)
        .map(|(_, bytes)| bytes.as_slice());
    match (std::fs::symlink_metadata(&path), then) {
        (Err(e), None) if e.kind() == std::io::ErrorKind::NotFound => false,
        (Ok(meta), Some(bytes)) if meta.is_file() && meta.len() == bytes.len() as u64 => {
            !std::fs::read(&path).is_ok_and(|now| now == bytes)
        }
        _ => true,
    }
}

/// Remove the views of the memory folder `folder` — the map and the syntheses L6 writes —:
/// they were compiled from knowledge the agent no longer holds as it was (rollback-memory
/// without history; an agent terminated, its knowledge handed over). The paths removed.
pub fn remove_l6_views(folder: &Path) -> Result<Vec<PathBuf>, String> {
    restore_views(folder, &MemorySnapshot::default())
}

/// [`restore_views_into`], returning the paths written or removed.
pub(crate) fn restore_views(
    folder: &Path,
    snapshot: &MemorySnapshot,
) -> Result<Vec<PathBuf>, String> {
    let mut changed = Vec::new();
    restore_views_into(folder, snapshot, &mut changed)?;
    Ok(changed)
}

/// Put the views of the memory folder `folder` — the map and the syntheses L6 writes — back
/// as `snapshot` holds them: each it does not hold is removed, then each it holds is
/// written where the folder differs (in that order: on a volume that does not tell case
/// apart, a view removed after another was written under a name differing in case only
/// would take that one with it). No other file is touched. A link where the folder or
/// its `syntheses/` folder goes is refused before anything is written; a file is replaced
/// (written aside, then renamed over it), never written through. Each path written or
/// removed is added to `changed` as it is, so a failure part-way leaves there what it
/// changed. The errors are short: no host path.
pub(crate) fn restore_views_into(
    folder: &Path,
    snapshot: &MemorySnapshot,
    changed: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let wanted: BTreeMap<&str, &[u8]> = snapshot
        .files
        .iter()
        .filter(|(path, _)| is_view_path(path))
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    let syntheses = folder.join("syntheses");
    let folder_there = real_dir_or_absent(folder, "the memory folder")?;
    let syntheses_there = folder_there && real_dir_or_absent(&syntheses, "the syntheses folder")?;

    // The views the folder holds now.
    let mut present: BTreeSet<String> = BTreeSet::new();
    if folder_there {
        match std::fs::symlink_metadata(folder.join(KNOWLEDGE_MAP_FILENAME)) {
            Ok(_) => {
                present.insert(KNOWLEDGE_MAP_FILENAME.to_string());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("the map cannot be read ({:?})", e.kind())),
        }
    }
    if syntheses_there {
        let listing = std::fs::read_dir(&syntheses)
            .map_err(|e| format!("the syntheses folder cannot be read ({:?})", e.kind()))?;
        for dirent in listing {
            let dirent = dirent
                .map_err(|e| format!("the syntheses folder cannot be read ({:?})", e.kind()))?;
            let name = dirent.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let rel = format!("syntheses/{name}");
            if is_synthesis_path(&rel) {
                present.insert(rel);
            }
        }
    }

    for rel in &present {
        if wanted.contains_key(rel.as_str()) {
            continue;
        }
        let path = folder.join(rel);
        match std::fs::symlink_metadata(&path) {
            // A folder of that name is not a view: left as it is.
            Ok(meta) if meta.is_dir() => continue,
            // A file, or a link (the link goes, not what it names).
            Ok(_) => std::fs::remove_file(&path)
                .map_err(|e| format!("a view could not be removed ({:?})", e.kind()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("a view cannot be read ({:?})", e.kind())),
        }
        changed.push(path);
    }
    for (rel, bytes) in &wanted {
        let path = folder.join(rel);
        let same = present.contains(*rel)
            && std::fs::symlink_metadata(&path)
                .is_ok_and(|meta| meta.is_file() && meta.len() == bytes.len() as u64)
            && std::fs::read(&path).is_ok_and(|now| now == *bytes);
        if same {
            continue;
        }
        crate::persistence::atomic_write(&path, bytes).map_err(|e| {
            eprintln!("cap-memory: rollback-memory could not write a view: {e}");
            "a view could not be written".to_string()
        })?;
        changed.push(path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path set is the one MODULE-011 §1.4 AC-18 names.
    #[test]
    fn path_set_const() {
        assert_eq!(ROLLBACK_GIT_PATHS.len(), 3);
        assert_eq!(
            ROLLBACK_GIT_PATHS,
            &["knowledge.jsonl", "_knowledge_map.yaml", "syntheses/*.md"]
        );
    }

    fn snapshot(files: &[(&str, &str)]) -> MemorySnapshot {
        MemorySnapshot {
            commit: Some("c1".into()),
            files: files
                .iter()
                .map(|(p, b)| (p.to_string(), b.as_bytes().to_vec()))
                .collect(),
        }
    }

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn names(folder: &Path, changed: &[PathBuf]) -> Vec<String> {
        let mut names: Vec<String> = changed
            .iter()
            .map(|p| {
                p.strip_prefix(folder)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_views_go_back_to_the_snapshot_and_nothing_else_is_touched() {
        let td = tempfile::tempdir().unwrap();
        let folder = td.path().join("agent-root");
        write(&folder.join("_knowledge_map.yaml"), "map v2\n");
        write(&folder.join("syntheses/kept.md"), "same\n");
        write(&folder.join("syntheses/changed.md"), "v2\n");
        write(&folder.join("syntheses/newer.md"), "only after\n");
        write(&folder.join("syntheses/not a view.md"), "left\n");
        write(&folder.join("knowledge.jsonl"), "rows\n");
        write(&folder.join("_knowledge_cursor.yaml"), "cursor\n");

        let changed = restore_views(
            &folder,
            &snapshot(&[
                ("_knowledge_map.yaml", "map v1\n"),
                ("syntheses/kept.md", "same\n"),
                ("syntheses/changed.md", "v1\n"),
                ("syntheses/older.md", "only before\n"),
                ("knowledge.jsonl", "old rows\n"),
                ("syntheses/../escape.md", "never\n"),
                ("other.txt", "never\n"),
            ]),
        )
        .unwrap();

        assert_eq!(
            names(&folder, &changed),
            vec![
                "_knowledge_map.yaml",
                "syntheses/changed.md",
                "syntheses/newer.md",
                "syntheses/older.md",
            ]
        );
        let read = |rel: &str| std::fs::read_to_string(folder.join(rel)).ok();
        assert_eq!(read("_knowledge_map.yaml").as_deref(), Some("map v1\n"));
        assert_eq!(read("syntheses/changed.md").as_deref(), Some("v1\n"));
        assert_eq!(read("syntheses/older.md").as_deref(), Some("only before\n"));
        assert_eq!(read("syntheses/newer.md"), None);
        assert_eq!(read("syntheses/kept.md").as_deref(), Some("same\n"));
        // Not views: the store writes the knowledge, the cursor is reset, others stay.
        assert_eq!(read("knowledge.jsonl").as_deref(), Some("rows\n"));
        assert_eq!(read("_knowledge_cursor.yaml").as_deref(), Some("cursor\n"));
        assert_eq!(read("syntheses/not a view.md").as_deref(), Some("left\n"));
        assert!(!td.path().join("escape.md").exists());
        assert!(!folder.join("other.txt").exists());
    }

    /// A view the folder holds under a name that differs in case only from one the snapshot
    /// holds is removed before that one is written: on a volume that does not tell case
    /// apart, the other order would remove what was just written.
    #[test]
    fn a_view_differing_in_case_only_is_removed_before_the_snapshots_is_written() {
        let td = tempfile::tempdir().unwrap();
        let folder = td.path().join("agent-root");
        write(&folder.join("syntheses/Topic.md"), "after\n");
        restore_views(&folder, &snapshot(&[("syntheses/topic.md", "then\n")])).unwrap();
        let mut listed: Vec<String> = std::fs::read_dir(folder.join("syntheses"))
            .unwrap()
            .map(|d| d.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        listed.sort();
        assert_eq!(listed, vec!["topic.md"]);
        assert_eq!(
            std::fs::read_to_string(folder.join("syntheses/topic.md")).unwrap(),
            "then\n"
        );
    }

    /// The map differs from the snapshot's unless both hold the same bytes, or neither holds
    /// one.
    #[test]
    fn the_map_differs_unless_it_is_the_snapshots() {
        let td = tempfile::tempdir().unwrap();
        let folder = td.path().join("agent-root");
        let then = snapshot(&[("_knowledge_map.yaml", "map v1\n")]);
        assert!(
            !map_differs(&folder, &MemorySnapshot::default()),
            "neither holds one"
        );
        assert!(map_differs(&folder, &then), "one then, none now");
        write(&folder.join("_knowledge_map.yaml"), "map v1\n");
        assert!(!map_differs(&folder, &then), "the same bytes");
        assert!(
            map_differs(&folder, &MemorySnapshot::default()),
            "one now, none then"
        );
        write(&folder.join("_knowledge_map.yaml"), "map v2\n");
        assert!(
            map_differs(&folder, &then),
            "other bytes of the same length"
        );
    }

    #[test]
    fn the_paths_read_from_history() {
        for yes in [
            "knowledge.jsonl",
            "_knowledge_map.yaml",
            "syntheses/",
            "syntheses/a-b_1.md",
        ] {
            assert!(is_rollback_path(yes), "{yes}");
        }
        for no in [
            "_knowledge_cursor.yaml",
            "_memory_rows_reset",
            "notes/",
            "syntheses/deeper/",
            "syntheses/a.txt",
            "syntheses/../x.md",
            "other.md",
        ] {
            assert!(!is_rollback_path(no), "{no}");
        }
    }

    #[test]
    fn a_folder_where_a_view_goes_is_seen_before_anything_changes() {
        let td = tempfile::tempdir().unwrap();
        let folder = td.path().join("agent-root");
        std::fs::create_dir_all(folder.join("_knowledge_map.yaml")).unwrap();
        let with_map = snapshot(&[("_knowledge_map.yaml", "m\n")]);
        assert!(check_views(&folder, &with_map).is_err());
        assert!(check_views(&folder, &MemorySnapshot::default()).is_ok());
        assert!(check_views(&td.path().join("nobody"), &with_map).is_ok());
        assert!(
            remove_map(&folder).is_err(),
            "a folder is not removed as the map"
        );
    }

    #[test]
    fn an_empty_snapshot_removes_the_views() {
        let td = tempfile::tempdir().unwrap();
        let folder = td.path().join("agent-root");
        write(&folder.join("_knowledge_map.yaml"), "map\n");
        write(&folder.join("syntheses/a.md"), "a\n");
        let changed = restore_views(&folder, &MemorySnapshot::default()).unwrap();
        assert_eq!(
            names(&folder, &changed),
            vec!["_knowledge_map.yaml", "syntheses/a.md"]
        );
        assert!(!folder.join("_knowledge_map.yaml").exists());
        assert!(!folder.join("syntheses/a.md").exists());
        // A folder that is not there: nothing to do.
        let none = restore_views(&td.path().join("nobody"), &MemorySnapshot::default()).unwrap();
        assert!(none.is_empty());
    }

    #[test]
    fn the_folder_is_made_when_the_snapshot_holds_views() {
        let td = tempfile::tempdir().unwrap();
        let folder = td.path().join("agent-child");
        let changed = restore_views(
            &folder,
            &snapshot(&[("_knowledge_map.yaml", "m\n"), ("syntheses/s.md", "s\n")]),
        )
        .unwrap();
        assert_eq!(
            names(&folder, &changed),
            vec!["_knowledge_map.yaml", "syntheses/s.md"]
        );
        assert_eq!(
            std::fs::read_to_string(folder.join("syntheses/s.md")).unwrap(),
            "s\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_never_written_through() {
        let td = tempfile::tempdir().unwrap();
        let outside = td.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        write(&outside.join("target.yaml"), "outside\n");

        // A link where the map goes is replaced, and what it names is untouched.
        let folder = td.path().join("agent-root");
        std::fs::create_dir_all(&folder).unwrap();
        std::os::unix::fs::symlink(
            outside.join("target.yaml"),
            folder.join("_knowledge_map.yaml"),
        )
        .unwrap();
        restore_views(&folder, &snapshot(&[("_knowledge_map.yaml", "map\n")])).unwrap();
        assert_eq!(
            std::fs::read_to_string(outside.join("target.yaml")).unwrap(),
            "outside\n"
        );
        assert!(
            !std::fs::symlink_metadata(folder.join("_knowledge_map.yaml"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // A link where the syntheses folder goes is refused before anything is written.
        let linked = td.path().join("agent-linked");
        std::fs::create_dir_all(&linked).unwrap();
        std::os::unix::fs::symlink(&outside, linked.join("syntheses")).unwrap();
        let refused = restore_views(
            &linked,
            &snapshot(&[("_knowledge_map.yaml", "m\n"), ("syntheses/x.md", "x\n")]),
        );
        assert!(refused.is_err());
        assert!(!outside.join("x.md").exists());
        assert!(!linked.join("_knowledge_map.yaml").exists());

        // A link where the memory folder goes is refused.
        let alias = td.path().join("agent-alias");
        std::os::unix::fs::symlink(&outside, &alias).unwrap();
        assert!(restore_views(&alias, &snapshot(&[("_knowledge_map.yaml", "m\n")])).is_err());
        assert!(!outside.join("_knowledge_map.yaml").exists());
    }
}

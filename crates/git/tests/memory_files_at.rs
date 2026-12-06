//! `DefaultWorkspaceRollback::memory_files_at`: what a memory folder held at the latest commit
//! at or before a time (the read of rollback-memory, PRD §11.6) — only the paths the caller
//! selects, sized before they are read, and an error, never a part, when history cannot be
//! read. Fixtures commit with fixed commit times.

use advance_git::{bootstrap_repo_at, DefaultWorkspaceRollback, RollbackError};
use git2::{Repository, Signature, Time};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const T_A: i64 = 1_700_000_000;
const T_B: i64 = 1_700_000_100;

fn rfc3339(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

/// Write `files`, remove `removed`, and commit the result at `secs`.
fn commit_at(p: &Path, files: &[(&str, &str)], removed: &[&str], secs: i64) {
    let repo = Repository::open(p).unwrap();
    let mut idx = repo.index().unwrap();
    for (rel, content) in files {
        let path = p.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        idx.add_path(Path::new(rel)).unwrap();
    }
    for rel in removed {
        std::fs::remove_file(p.join(rel)).unwrap();
        idx.remove_path(Path::new(rel)).unwrap();
    }
    idx.write().unwrap();
    let tree = repo.find_tree(idx.write_tree().unwrap()).unwrap();
    let sig = Signature::new("t", "t@x", &Time::new(secs, 0)).unwrap();
    let parents: Vec<git2::Commit> = match repo.head() {
        Ok(h) => vec![h.peel_to_commit().unwrap()],
        Err(_) => vec![],
    };
    let parent_refs: Vec<&git2::Commit> = parents.iter().collect();
    repo.commit(Some("HEAD"), &sig, &sig, "t", &tree, &parent_refs)
        .unwrap();
}

/// Every path.
fn everything(_: &str) -> bool {
    true
}

/// The paths rollback-memory reads (`cap_memory::is_rollback_path`).
fn rollback_paths(path: &str) -> bool {
    path == "knowledge.jsonl"
        || path == "_knowledge_map.yaml"
        || path == "syntheses/"
        || path
            .strip_prefix("syntheses/")
            .and_then(|rest| rest.strip_suffix(".md"))
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

fn as_map(files: Vec<(PathBuf, Vec<u8>)>) -> BTreeMap<String, String> {
    files
        .into_iter()
        .map(|(p, b)| (p.display().to_string(), String::from_utf8(b).unwrap()))
        .collect()
}

#[tokio::test]
async fn the_folder_as_of_a_time() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();
    commit_at(
        &p,
        &[
            (".agent/memory/root/knowledge.jsonl", "a"),
            (".agent/memory/root/_knowledge_map.yaml", "m1"),
            (".agent/memory/root/syntheses/x.md", "sx"),
            (".agent/memory/other/knowledge.jsonl", "o"),
        ],
        &[],
        T_A,
    );
    commit_at(
        &p,
        &[
            (".agent/memory/root/knowledge.jsonl", "b"),
            (".agent/memory/root/syntheses/y.md", "sy"),
        ],
        &[".agent/memory/root/syntheses/x.md"],
        T_B,
    );
    let roll = DefaultWorkspaceRollback::new(p.clone()).unwrap();

    let at_a = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_A + 50), everything)
        .await
        .unwrap()
        .expect("a commit at or before");
    assert_eq!(
        as_map(at_a.files),
        BTreeMap::from([
            ("_knowledge_map.yaml".to_string(), "m1".to_string()),
            ("knowledge.jsonl".to_string(), "a".to_string()),
            ("syntheses/x.md".to_string(), "sx".to_string()),
        ]),
        "the commit at A, and only the folder asked for"
    );

    let at_b = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_B), everything)
        .await
        .unwrap()
        .unwrap();
    let at_b = as_map(at_b.files);
    assert_eq!(at_b.get("knowledge.jsonl").map(String::as_str), Some("b"));
    assert!(at_b.contains_key("syntheses/y.md"));
    assert!(!at_b.contains_key("syntheses/x.md"));

    assert_eq!(
        roll.memory_files_at(".agent/memory/root", &rfc3339(T_A - 1), everything)
            .await
            .unwrap(),
        None,
        "no commit at or before the time"
    );
    let none_there = roll
        .memory_files_at(".agent/memory/nobody", &rfc3339(T_B), everything)
        .await
        .unwrap()
        .unwrap();
    assert!(none_there.files.is_empty());

    // Read-only: the workdir is as the last commit left it.
    assert_eq!(
        std::fs::read_to_string(p.join(".agent/memory/root/knowledge.jsonl")).unwrap(),
        "b"
    );
    assert!(!p.join(".agent/memory/root/syntheses/x.md").exists());
}

#[tokio::test]
async fn a_folder_outside_the_workspace_is_refused() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();
    commit_at(&p, &[(".agent/memory/root/knowledge.jsonl", "a")], &[], T_A);
    let roll = DefaultWorkspaceRollback::new(p).unwrap();
    for bad in [
        "",
        "../x",
        "/abs",
        ".agent/../x",
        "./.agent/memory",
        "a\\b",
        "a\nb",
    ] {
        let r = roll.memory_files_at(bad, &rfc3339(T_B), everything).await;
        assert!(
            matches!(r, Err(RollbackError::PermissionDenied { .. })),
            "{bad:?}: {r:?}"
        );
    }
    assert!(matches!(
        roll.memory_files_at(".agent/memory/root", "yesterday", everything)
            .await,
        Err(RollbackError::NotFound { .. })
    ));
}

#[tokio::test]
async fn an_unborn_head_holds_nothing() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    Repository::init(&p).unwrap();
    let roll = DefaultWorkspaceRollback::new(p).unwrap();
    assert_eq!(
        roll.memory_files_at(".agent/memory/root", &rfc3339(T_B), everything)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn only_the_paths_selected_are_read() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();
    commit_at(
        &p,
        &[
            (".agent/memory/root/knowledge.jsonl", "k"),
            (".agent/memory/root/_knowledge_map.yaml", "m"),
            (".agent/memory/root/_knowledge_cursor.yaml", "c"),
            (".agent/memory/root/syntheses/x.md", "sx"),
            (".agent/memory/root/syntheses/x.txt", "not a synthesis"),
            (".agent/memory/root/syntheses/deeper/y.md", "too deep"),
            (".agent/memory/root/notes/z.md", "another folder"),
        ],
        &[],
        T_A,
    );
    let roll = DefaultWorkspaceRollback::new(p).unwrap();
    let at = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_B), rollback_paths)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        as_map(at.files),
        BTreeMap::from([
            ("_knowledge_map.yaml".to_string(), "m".to_string()),
            ("knowledge.jsonl".to_string(), "k".to_string()),
            ("syntheses/x.md".to_string(), "sx".to_string()),
        ])
    );
}

/// The byte cap counts the files taken, by the size their headers give: a large file not
/// taken does not count; one taken is refused whole.
#[tokio::test]
async fn the_byte_cap_counts_only_the_files_taken() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();
    let big = "0".repeat(advance_git::MAX_MEMORY_SNAPSHOT_BYTES + 1);
    commit_at(
        &p,
        &[
            (".agent/memory/root/knowledge.jsonl", "k"),
            (".agent/memory/root/notes/big.md", big.as_str()),
            (".agent/memory/big/knowledge.jsonl", big.as_str()),
        ],
        &[],
        T_A,
    );
    let roll = DefaultWorkspaceRollback::new(p).unwrap();
    let at = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_B), rollback_paths)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        as_map(at.files),
        BTreeMap::from([("knowledge.jsonl".to_string(), "k".to_string())])
    );
    let over = roll
        .memory_files_at(".agent/memory/big", &rfc3339(T_B), rollback_paths)
        .await;
    assert!(
        matches!(over, Err(RollbackError::NotFound { .. })),
        "{over:?}"
    );
}

/// A file where the folder goes holds nothing; a blob history no longer has is an error, not
/// a folder without that file.
#[tokio::test]
async fn a_missing_blob_is_an_error_not_a_smaller_folder() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();
    commit_at(
        &p,
        &[
            (
                ".agent/memory/root/knowledge.jsonl",
                "a line no other file holds",
            ),
            (".agent/memory/flat", "a file, not a folder"),
        ],
        &[],
        T_A,
    );
    let roll = DefaultWorkspaceRollback::new(p.clone()).unwrap();
    let flat = roll
        .memory_files_at(".agent/memory/flat", &rfc3339(T_B), everything)
        .await
        .unwrap()
        .unwrap();
    assert!(flat.files.is_empty());

    let repo = Repository::open(&p).unwrap();
    let blob = repo
        .head()
        .unwrap()
        .peel_to_tree()
        .unwrap()
        .get_path(Path::new(".agent/memory/root/knowledge.jsonl"))
        .unwrap()
        .id()
        .to_string();
    std::fs::remove_file(p.join(".git/objects").join(&blob[..2]).join(&blob[2..])).unwrap();
    let r = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_B), everything)
        .await;
    assert!(matches!(r, Err(RollbackError::Libgit2 { .. })), "{r:?}");
}

/// A name that is not UTF-8 is an error: the folder is not read without it.
/// Commit, at `secs`, `.agent/memory/root/` holding `knowledge.jsonl` and the entries
/// `names` (raw bytes), each with the blob `x`.
#[cfg(unix)]
fn commit_folder_of(p: &Path, names: &[&[u8]], secs: i64) {
    use std::os::unix::ffi::OsStrExt;
    let repo = Repository::open(p).unwrap();
    let blob = repo.blob(b"x").unwrap();
    let mut leaf = repo.treebuilder(None).unwrap();
    leaf.insert("knowledge.jsonl", blob, 0o100644).unwrap();
    for name in names {
        leaf.insert(Path::new(std::ffi::OsStr::from_bytes(name)), blob, 0o100644)
            .unwrap();
    }
    let mut tree = leaf.write().unwrap();
    for name in ["root", "memory", ".agent"] {
        let mut up = repo.treebuilder(None).unwrap();
        up.insert(name, tree, 0o040000).unwrap();
        tree = up.write().unwrap();
    }
    let tree = repo.find_tree(tree).unwrap();
    let sig = Signature::new("t", "t@x", &Time::new(secs, 0)).unwrap();
    let parent = repo.head().unwrap().peel_to_commit().unwrap();
    repo.commit(Some("HEAD"), &sig, &sig, "t", &tree, &[&parent])
        .unwrap();
}

/// A name that is not UTF-8 and that the caller takes, read as best it can be, is an error:
/// the folder cannot be given whole.
#[cfg(unix)]
#[tokio::test]
async fn a_name_that_is_not_utf8_is_an_error() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();
    commit_at(&p, &[("README", "r")], &[], T_A);
    commit_folder_of(&p, &[b"bad\xff.md"], T_A + 10);
    let roll = DefaultWorkspaceRollback::new(p).unwrap();
    let r = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_B), everything)
        .await;
    assert!(
        matches!(r, Err(RollbackError::PermissionDenied { .. })),
        "{r:?}"
    );
}

/// A name that is not UTF-8 and that the caller would never take is passed over: it is no
/// path of what the caller reads, and the rest comes back.
#[cfg(unix)]
#[tokio::test]
async fn a_name_that_is_not_utf8_and_not_taken_is_passed_over() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();
    commit_at(&p, &[("README", "r")], &[], T_A);
    commit_folder_of(&p, &[b"caf\xe9.txt", b"syntheses-\xff"], T_A + 10);
    let roll = DefaultWorkspaceRollback::new(p).unwrap();
    let at = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_B), rollback_paths)
        .await
        .unwrap()
        .expect("a commit at the time");
    assert_eq!(
        as_map(at.files),
        BTreeMap::from([("knowledge.jsonl".to_string(), "x".to_string())])
    );
}

/// The entry cap counts every entry looked at, those the caller does not take too: a folder
/// of more entries than it allows is an error, one of as many is read.
#[cfg(unix)]
#[tokio::test]
async fn the_entry_cap_counts_every_entry_looked_at() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();
    commit_at(&p, &[("README", "r")], &[], T_A);
    // knowledge.jsonl and 9 999 others: 10 000 entries, the cap.
    let names: Vec<Vec<u8>> = (0..9_999)
        .map(|i| format!("n{i:05}.txt").into_bytes())
        .collect();
    let refs: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    commit_folder_of(&p, &refs, T_A + 10);
    // One more, in a later commit.
    let more: Vec<Vec<u8>> = (0..10_000)
        .map(|i| format!("n{i:05}.txt").into_bytes())
        .collect();
    let refs: Vec<&[u8]> = more.iter().map(Vec::as_slice).collect();
    commit_folder_of(&p, &refs, T_B + 10);
    let roll = DefaultWorkspaceRollback::new(p).unwrap();
    let at_cap = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_B), rollback_paths)
        .await
        .unwrap()
        .expect("a commit at the time");
    assert_eq!(at_cap.files.len(), 1, "only knowledge.jsonl is taken");
    let over = roll
        .memory_files_at(".agent/memory/root", &rfc3339(T_B + 100), rollback_paths)
        .await;
    assert!(over.is_err(), "{over:?}");
}

#[tokio::test]
async fn candidates_prefer_legacy_bucket_before_move_and_workspace_folder_after_move() {
    let td = TempDir::new().unwrap();
    let p = td.path().to_path_buf();
    bootstrap_repo_at(&p).unwrap();

    // Pre-move commit at T_A: root has a 0-byte spawn placeholder at `.agent/memory/knowledge.jsonl`
    // AND its real data at `.agent/memory/root-11223344/knowledge.jsonl`.
    commit_at(
        &p,
        &[
            (".agent/memory/knowledge.jsonl", ""),
            (
                ".agent/memory/root-11223344/knowledge.jsonl",
                "{\"id\":\"pre\"}\n",
            ),
        ],
        &[],
        T_A,
    );

    // Migration commit at T_B: moves data into `.agent/memory/knowledge.jsonl` and deletes the
    // legacy `.agent/memory/root-11223344/knowledge.jsonl`.
    commit_at(
        &p,
        &[(".agent/memory/knowledge.jsonl", "{\"id\":\"post\"}\n")],
        &[".agent/memory/root-11223344/knowledge.jsonl"],
        T_B,
    );

    let roll = DefaultWorkspaceRollback::new(p).unwrap();
    let candidates = vec![
        ".agent/memory/root-11223344".to_string(),
        ".agent/memory".to_string(),
    ];

    let pre = roll
        .memory_files_at_candidates(&candidates, &rfc3339(T_A + 5), rollback_paths)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pre.files.len(), 1);
    assert_eq!(pre.files[0].1, b"{\"id\":\"pre\"}\n");

    let post = roll
        .memory_files_at_candidates(&candidates, &rfc3339(T_B + 5), rollback_paths)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(post.files.len(), 1);
    assert_eq!(post.files[0].1, b"{\"id\":\"post\"}\n");
}

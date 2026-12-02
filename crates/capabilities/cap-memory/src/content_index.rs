//! The content index of an agent's workspace (PRD §8.2 `content_index`, §8.4; MODULE-010
//! ⑮): a row for every file of the workspace, holding its path, its first
//! [`CONTENT_PREVIEW_BYTES`] bytes when they are text, and a vector of that text. The
//! post-processor keeps it at every turn end (`Components::sync_content_index`); recall reads
//! it for ⑮'s files.
//!
//! - **What a scan looks at.** The files under the workspace, down to
//!   [`CONTENT_SCAN_MAX_DEPTH`] directories and at most [`CONTENT_SCAN_MAX_FILES`] of them,
//!   leaving out every entry whose name starts with a dot (`.agent`, `.git`, a `.meta.yaml`),
//!   every directory that holds a `.agent` entry (the workspace of another agent, a child's:
//!   its files are that agent's), every directory a tool keeps ([`is_tool_directory`]: its
//!   files are the tool's, and may be many), every symlink, and every name that is not UTF-8.
//!   It goes breadth first, each directory's entries in the order of their names, so a
//!   workspace with more files than a scan takes keeps the ones nearest its top; and it
//!   looks at no more than [`CONTENT_SCAN_MAX_ENTRIES`] entries (a directory that bound
//!   cuts keeps the names the system listed first, which need not be the first by name).
//! - **What it reads.** A file whose modification time or size differs from its row is read
//!   again, the most recently modified first, at most [`CONTENT_READS_PER_SCAN`] of them a
//!   scan; the rest wait for the next. Its preview is its first [`CONTENT_PREVIEW_BYTES`]
//!   bytes, cut back to a whole character. A file with a NUL byte among them, or bytes that
//!   are not UTF-8, or nothing but white space, is no text: its row keeps an empty preview,
//!   so the scan does not read it again until it changes, and recall never finds it. A file
//!   that cannot be read as a regular file reached with no symlink on the way
//!   ([`read_preview`]) gets no row from that scan, and the next one tries it again, after
//!   the files whose read did not fail, the one whose read failed longest ago first
//!   ([`ReadFailures`]).
//! - **What it forgets.** The rows of files a scan did not see go — when the scan saw the
//!   whole workspace, all of them; else those whose file is not there any more.
//! - **The vector** is of the path and the preview ([`content_embedding_text`]), and comes
//!   with the vector catch-up of the post-processor, after the task briefs, the turn digests
//!   and the knowledge entries.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

/// The bytes of a file its row keeps as the preview: about 2000 tokens at 4 bytes a token
/// (PRD §8.2 `content_preview`: the first 2000 tokens).
pub const CONTENT_PREVIEW_BYTES: usize = 8000;
/// The files one scan looks at, at most. A workspace that holds more is not seen whole, and
/// the rows of its files are kept.
pub const CONTENT_SCAN_MAX_FILES: usize = 10_000;
/// The entries one scan looks at, at most — files, directories, symlinks and names it leaves
/// out alike —, so that a tree of entries that are no files costs a bounded scan.
pub const CONTENT_SCAN_MAX_ENTRIES: usize = 50_000;
/// The directories a scan goes down below the workspace, at most.
pub const CONTENT_SCAN_MAX_DEPTH: usize = 16;
/// The new or changed files one scan reads, at most; the rest are read at the next.
pub const CONTENT_READS_PER_SCAN: usize = 256;

/// The files of each agent's workspace whose last read failed (no permission yet, too many
/// open files), so that a scan reads them after the files whose read did not fail, the one
/// whose read failed longest ago first: files it cannot read do not take the
/// [`CONTENT_READS_PER_SCAN`] reads of those it can, and each is tried again in turn, so one
/// that became readable is read within the scans it takes to try each of them once. Process
/// memory, shared by the clones of the post-processor's bundle (the runtime builds one for each
/// agent's loop): after a restart, each such file is tried once more in its place.
#[derive(Debug, Default)]
pub struct ReadFailures(Mutex<FailedReads>);

/// What [`ReadFailures`] holds.
#[derive(Debug, Default)]
struct FailedReads {
    /// The order the next failed read gets: a later failure has a higher one.
    next: u64,
    /// Each agent's files whose last read failed, with that read's order.
    agents: HashMap<String, HashMap<String, u64>>,
}

impl ReadFailures {
    /// Whether the last read of `agent_id`'s file `path` failed: the order of that read among
    /// the failed reads (an earlier one is lower), or `None`.
    pub fn failed(&self, agent_id: &str, path: &str) -> Option<u64> {
        self.lock()
            .agents
            .get(agent_id)
            .and_then(|paths| paths.get(path).copied())
    }

    /// Record whether the read of `agent_id`'s file `path` failed.
    pub fn record(&self, agent_id: &str, path: &str, failed: bool) {
        let mut guard = self.lock();
        if failed {
            let order = guard.next;
            guard.next = order.saturating_add(1);
            guard
                .agents
                .entry(agent_id.to_owned())
                .or_default()
                .insert(path.to_owned(), order);
        } else if let Some(paths) = guard.agents.get_mut(agent_id) {
            paths.remove(path);
        }
    }

    /// Forget the files of `agent_id` that `seen` does not hold: those a scan did not find.
    pub fn retain_seen(&self, agent_id: &str, seen: &HashSet<&str>) {
        let mut guard = self.lock();
        if let Some(paths) = guard.agents.get_mut(agent_id) {
            paths.retain(|path, _| seen.contains(path.as_str()));
            if paths.is_empty() {
                guard.agents.remove(agent_id);
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, FailedReads> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A row of an agent's content index: one file of its workspace.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ContentIndexRow {
    pub agent_id: String,
    /// The file's path relative to the agent's workspace, `/` between its names.
    pub path: String,
    /// The file's first [`CONTENT_PREVIEW_BYTES`] bytes as text; empty when they are no text.
    pub preview: String,
    /// The file's modification time when it was read ([`modified_stamp`]).
    pub modified: String,
    /// The file's size in bytes when it was read.
    pub size: u64,
    /// The vector of [`content_embedding_text`], of `embedding_model`.
    pub embedding: Option<Vec<f32>>,
    pub embedding_model: Option<String>,
    /// How many recall reads returned the row, and when the last did (PRD §8.4).
    pub access_count: u32,
    pub last_accessed: Option<String>,
    /// When the row was last written.
    pub updated_at: String,
}

/// What a row records of its file when the file was read: what tells a scan the file
/// changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentStamp {
    pub path: String,
    pub modified: String,
    pub size: u64,
}

/// A row's vector, for a recall read: the row without its preview.
#[derive(Clone, Debug, PartialEq)]
pub struct ContentVector {
    pub path: String,
    pub embedding: Vec<f32>,
    pub modified: String,
    pub access_count: u32,
    pub last_accessed: Option<String>,
}

/// The text a row's vector is computed from: the file's path, then its preview.
pub fn content_embedding_text(path: &str, preview: &str) -> String {
    format!("{path}\n\n{preview}")
}

/// A modification time as a row records it: RFC 3339 in UTC to the nanosecond, so that two
/// stamps compare in time as they compare as text.
pub fn modified_stamp(modified: SystemTime) -> String {
    let at: advance_shared_types::chrono::DateTime<advance_shared_types::chrono::Utc> =
        modified.into();
    at.to_rfc3339_opts(advance_shared_types::chrono::SecondsFormat::Nanos, true)
}

/// A file a scan found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedFile {
    /// Its path relative to the workspace, `/` between its names.
    pub path: String,
    /// Its path on disk.
    pub full: PathBuf,
    /// [`modified_stamp`] of its modification time.
    pub modified: String,
    pub size: u64,
}

/// What a scan of a workspace found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceScan {
    pub files: Vec<ScannedFile>,
    /// Whether the scan saw every file it looks at: no directory it could not read, and no
    /// more files than [`CONTENT_SCAN_MAX_FILES`].
    pub complete: bool,
}

/// The files of the workspace at `root` (see the module doc for which), breadth first. The
/// paths on disk are under `root` as resolved (`canonicalize`), so that none holds a symlink;
/// a workspace that cannot be resolved has no files, and is not seen whole.
pub fn scan_workspace(root: &Path) -> WorkspaceScan {
    let mut scan = WorkspaceScan {
        files: Vec::new(),
        complete: true,
    };
    match root.canonicalize() {
        Ok(root) => walk(&root, &mut scan, CONTENT_SCAN_MAX_ENTRIES),
        Err(_) => scan.complete = false,
    }
    scan
}

/// Whether the directory `name` at `full` is one a tool keeps rather than the user: the
/// packages of a JavaScript project (`node_modules`), Python's byte code (`__pycache__`), a
/// Python virtual environment (it holds `pyvenv.cfg`), and a cache directory that says it is
/// one (it holds `CACHEDIR.TAG`, as a Rust `target` directory does).
pub fn is_tool_directory(name: &str, full: &Path) -> bool {
    name == "node_modules"
        || name == "__pycache__"
        || ["pyvenv.cfg", "CACHEDIR.TAG"]
            .iter()
            .any(|marker| std::fs::symlink_metadata(full.join(marker)).is_ok())
}

/// The scan of `root`, breadth first: every directory of one depth before any of the next,
/// each one's entries in the order of their names, looking at `max_entries` entries at most
/// (a directory that bound cuts keeps the names the system listed first, which need not be
/// the first by name).
fn walk(root: &Path, scan: &mut WorkspaceScan, max_entries: usize) {
    let mut examined = 0usize;
    let mut level: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    for depth in 0..=CONTENT_SCAN_MAX_DEPTH {
        let mut next: Vec<(PathBuf, String)> = Vec::new();
        for (dir, prefix) in level {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                scan.complete = false;
                continue;
            };
            let mut names: Vec<(String, PathBuf)> = Vec::new();
            for entry in entries {
                if examined + names.len() >= max_entries {
                    scan.complete = false;
                    break;
                }
                let Ok(entry) = entry else {
                    scan.complete = false;
                    continue;
                };
                let Ok(name) = entry.file_name().into_string() else {
                    examined += 1;
                    continue;
                };
                if name.starts_with('.') {
                    examined += 1;
                } else {
                    names.push((name, entry.path()));
                }
            }
            names.sort();
            for (name, full) in names {
                examined += 1;
                if scan.files.len() >= CONTENT_SCAN_MAX_FILES {
                    scan.complete = false;
                    return;
                }
                let Ok(meta) = std::fs::symlink_metadata(&full) else {
                    scan.complete = false;
                    continue;
                };
                let path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}/{name}")
                };
                if meta.is_dir() {
                    if depth == CONTENT_SCAN_MAX_DEPTH {
                        continue;
                    }
                    if std::fs::symlink_metadata(full.join(".agent")).is_ok() {
                        // Another agent's workspace: its files are its own.
                        continue;
                    }
                    if is_tool_directory(&name, &full) {
                        continue;
                    }
                    next.push((full, path));
                } else if meta.is_file() {
                    let Ok(modified) = meta.modified() else {
                        scan.complete = false;
                        continue;
                    };
                    scan.files.push(ScannedFile {
                        path,
                        full,
                        modified: modified_stamp(modified),
                        size: meta.len(),
                    });
                }
            }
            if examined >= max_entries {
                scan.complete = false;
                return;
            }
        }
        if next.is_empty() {
            return;
        }
        level = next;
    }
}

/// What the start of a file holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Preview {
    /// Its first [`CONTENT_PREVIEW_BYTES`] bytes, cut back to a whole character.
    Text(String),
    /// A NUL byte, bytes that are not UTF-8, or white space alone.
    NotText,
}

/// Read the preview of the file at `full`, a path with no symlink in it
/// ([`ScannedFile::full`]). Only a regular file reached with no symlink on the way is read. On
/// unix the file is opened with `O_NOFOLLOW | O_NONBLOCK` and checked on the handle, so that a
/// symlink put in its place after the scan fails the open, and a FIFO or a device neither
/// holds the read up nor is read; and a path that resolves to another one — a directory on
/// the way replaced by a symlink — is refused. (A directory on the way swapped for a symlink
/// and back between the open and that check is not caught; a hard link is a file of the
/// workspace like any other.)
pub fn read_preview(full: &Path) -> std::io::Result<Preview> {
    #[cfg(unix)]
    let opened = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(full)
    };
    #[cfg(not(unix))]
    let opened = std::fs::File::open(full);
    let file = opened?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if full.canonicalize()? != full {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a link on the way to the file",
        ));
    }
    let mut bytes = Vec::with_capacity(CONTENT_PREVIEW_BYTES);
    file.take(CONTENT_PREVIEW_BYTES as u64)
        .read_to_end(&mut bytes)?;
    Ok(preview_of(&bytes))
}

/// The preview of a file that starts with `bytes` (see [`Preview`]): their first
/// [`CONTENT_PREVIEW_BYTES`], the bytes past them left unjudged.
pub fn preview_of(bytes: &[u8]) -> Preview {
    let bytes = &bytes[..bytes.len().min(CONTENT_PREVIEW_BYTES)];
    if bytes.contains(&0) {
        return Preview::NotText;
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        // A character the preview's end cuts in two is left out: the text before it is whole.
        Err(e) if e.error_len().is_none() => match std::str::from_utf8(&bytes[..e.valid_up_to()]) {
            Ok(text) => text,
            Err(_) => return Preview::NotText,
        },
        Err(_) => return Preview::NotText,
    };
    if text.trim().is_empty() {
        Preview::NotText
    } else {
        Preview::Text(text.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    fn paths(scan: &WorkspaceScan) -> Vec<&str> {
        scan.files.iter().map(|f| f.path.as_str()).collect()
    }

    /// A file whose read fails again goes after those whose read failed before it; a read that
    /// does not fail clears it, and a scan that does not find it forgets it.
    #[test]
    fn read_failures_order_the_files_by_their_last_failed_read() {
        let failures = ReadFailures::default();
        failures.record("a", "p", true);
        failures.record("a", "q", true);
        assert!(failures.failed("a", "p") < failures.failed("a", "q"));
        failures.record("a", "p", true);
        assert!(
            failures.failed("a", "q") < failures.failed("a", "p"),
            "tried again: last"
        );
        assert_eq!(failures.failed("b", "p"), None, "another agent's");
        failures.record("a", "q", false);
        assert_eq!(failures.failed("a", "q"), None);
        failures.retain_seen("a", &HashSet::new());
        assert_eq!(failures.failed("a", "p"), None);
    }

    #[test]
    fn a_scan_leaves_out_dot_entries_and_other_agents_workspaces() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "notes/plan.md", b"plan");
        write(root, "a.txt", b"a");
        write(root, ".agent/memory/knowledge.jsonl", b"{}");
        write(root, "notes/.meta.yaml", b"x: 1");
        write(root, ".git/HEAD", b"ref");
        write(root, "children/researcher/.agent/config.yaml", b"x");
        write(root, "children/researcher/findings.md", b"theirs");
        write(root, "children/shared.md", b"ours");
        let scan = scan_workspace(root);
        assert!(scan.complete);
        assert_eq!(
            paths(&scan),
            ["a.txt", "children/shared.md", "notes/plan.md"]
        );
        let plan = &scan.files[2];
        assert_eq!(plan.size, 4);
        assert_eq!(
            plan.full,
            root.canonicalize().unwrap().join("notes/plan.md")
        );
        assert_eq!(
            read_preview(&plan.full).unwrap(),
            Preview::Text("plan".into())
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_scan_does_not_follow_links() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        write(outside.path(), "secret.md", b"secret");
        write(dir.path(), "kept.md", b"kept");
        std::os::unix::fs::symlink(outside.path(), dir.path().join("linked")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.md"),
            dir.path().join("secret.md"),
        )
        .unwrap();
        let scan = scan_workspace(dir.path());
        assert_eq!(paths(&scan), ["kept.md"]);
        let root = dir.path().canonicalize().unwrap();
        // A link in a file's place is not followed; nor is a directory on the way that is one.
        assert!(read_preview(&root.join("secret.md")).is_err());
        assert!(read_preview(&root.join("linked").join("secret.md")).is_err());
        assert!(read_preview(&root.join("kept.md")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let fifo = root.join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        // Neither held up (no writer) nor read.
        assert!(read_preview(&fifo).is_err());
        assert!(scan_workspace(&root).files.is_empty());
    }

    #[test]
    fn a_scan_past_its_file_limit_is_not_whole() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..3 {
            write(dir.path(), &format!("f{i}.md"), b"x");
        }
        let mut scan = WorkspaceScan {
            files: Vec::new(),
            complete: true,
        };
        // A scan that already holds the limit takes no more.
        scan.files = (0..CONTENT_SCAN_MAX_FILES)
            .map(|i| ScannedFile {
                path: format!("seen{i}"),
                full: PathBuf::new(),
                modified: String::new(),
                size: 0,
            })
            .collect();
        walk(dir.path(), &mut scan, CONTENT_SCAN_MAX_ENTRIES);
        assert!(!scan.complete);
        assert_eq!(scan.files.len(), CONTENT_SCAN_MAX_FILES);
    }

    #[test]
    fn a_scan_leaves_out_the_directories_tools_keep() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "app/src/main.js", b"main");
        write(root, "app/node_modules/left-pad/index.js", b"pad");
        write(root, "tool/__pycache__/mod.cpython-312.pyc", b"pyc");
        write(root, "env/pyvenv.cfg", b"home = /usr/bin");
        write(root, "env/lib/site.py", b"site");
        write(
            root,
            "build/CACHEDIR.TAG",
            b"Signature: 8a477f597d28d172789f06886806bc55",
        );
        write(root, "build/debug/out.txt", b"out");
        // A directory named as a cache is the user's when it says nothing of being one.
        write(root, "target/customers.md", b"ours");
        let scan = scan_workspace(root);
        assert!(scan.complete);
        let mut found = paths(&scan);
        found.sort_unstable();
        assert_eq!(found, ["app/src/main.js", "target/customers.md"]);
    }

    #[test]
    fn a_scan_goes_breadth_first_so_its_limit_keeps_the_top_of_the_workspace() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "a/deep/deeper/one.md", b"1");
        write(root, "a/two.md", b"2");
        write(root, "b/three.md", b"3");
        write(root, "top.md", b"t");
        let scan = scan_workspace(root);
        assert_eq!(
            paths(&scan),
            ["top.md", "a/two.md", "b/three.md", "a/deep/deeper/one.md"]
        );
    }

    #[test]
    fn a_scan_looks_at_a_bounded_number_of_entries() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        // Empty directories are no files, so only the entry bound ends a scan of them.
        for i in 0..8 {
            std::fs::create_dir(root.join(format!("d{i}"))).unwrap();
        }
        let mut scan = WorkspaceScan {
            files: Vec::new(),
            complete: true,
        };
        walk(&root, &mut scan, 5);
        assert!(!scan.complete);
        // With room for every entry, the scan is whole.
        write(&root, "z.md", b"z");
        let mut scan = WorkspaceScan {
            files: Vec::new(),
            complete: true,
        };
        walk(&root, &mut scan, 100);
        assert!(scan.complete);
        assert_eq!(paths(&scan), ["z.md"]);
    }

    #[test]
    fn a_missing_workspace_is_not_seen_whole() {
        let dir = tempfile::tempdir().unwrap();
        let scan = scan_workspace(&dir.path().join("gone"));
        assert!(!scan.complete);
        assert!(scan.files.is_empty());
    }

    #[test]
    fn a_preview_is_the_text_the_file_starts_with() {
        assert_eq!(preview_of(b"hello\n"), Preview::Text("hello\n".into()));
        assert_eq!(preview_of(b"bin\0ary"), Preview::NotText);
        assert_eq!(preview_of(b"\xff\xfe broken"), Preview::NotText);
        assert_eq!(preview_of(b" \n\t "), Preview::NotText);
        assert_eq!(preview_of(b""), Preview::NotText);
        // A character cut at the end of what was read is left out.
        let mut bytes = "é".repeat(3).into_bytes();
        bytes.push(0xc3);
        assert_eq!(preview_of(&bytes), Preview::Text("ééé".into()));
        // Bytes past the preview are not judged: a NUL or a broken character there leaves
        // the preview text.
        let mut text = "x".repeat(CONTENT_PREVIEW_BYTES).into_bytes();
        text.extend_from_slice(b"\0\xff");
        assert_eq!(
            preview_of(&text),
            Preview::Text("x".repeat(CONTENT_PREVIEW_BYTES))
        );
    }

    #[test]
    fn a_preview_holds_at_most_its_bytes_and_whole_characters() {
        let long = "ab".repeat(CONTENT_PREVIEW_BYTES);
        match preview_of(long.as_bytes()) {
            Preview::Text(text) => assert_eq!(text.len(), CONTENT_PREVIEW_BYTES),
            other => panic!("{other:?}"),
        }
        // 'é' is 2 bytes: the limit falls in a character, which is left out.
        let accents = format!("a{}", "é".repeat(CONTENT_PREVIEW_BYTES));
        match preview_of(&accents.as_bytes()[..CONTENT_PREVIEW_BYTES + 3]) {
            Preview::Text(text) => {
                assert_eq!(text.len(), CONTENT_PREVIEW_BYTES - 1);
                assert!(text.ends_with('é'));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_file_is_read_up_to_its_preview() {
        let dir = tempfile::tempdir().unwrap();
        let text = format!("{}tail", "x".repeat(CONTENT_PREVIEW_BYTES));
        write(dir.path(), "big.md", text.as_bytes());
        let root = dir.path().canonicalize().unwrap();
        match read_preview(&root.join("big.md")).unwrap() {
            Preview::Text(preview) => assert_eq!(preview, "x".repeat(CONTENT_PREVIEW_BYTES)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn stamps_compare_in_time_as_text() {
        let early =
            SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(1_700_000_000_000_000_001);
        let late = early + std::time::Duration::from_nanos(9);
        let (a, b) = (modified_stamp(early), modified_stamp(late));
        assert!(a < b, "{a} < {b}");
        assert_eq!(a.len(), b.len());
        assert!(a.ends_with('Z'));
    }

    #[test]
    fn the_embedded_text_names_the_path_first() {
        assert_eq!(
            content_embedding_text("notes/a.md", "body"),
            "notes/a.md\n\nbody"
        );
    }
}

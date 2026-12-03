//! The L6 cursor store: `_knowledge_cursor.yaml`, one per agent beside its
//! `knowledge.jsonl` (`<root>/<agent-slug>/`). It is runtime-private (PRD §11.3.3 L6,
//! step 4a: not tracked by Git), and rollback-memory resets it to epoch/0/0 instead of
//! checking it out (PRD §11.6), so the next turn end runs L6 again.
//!
//! The turn end's trigger reads the cursor at every turn end, so the store keeps each
//! agent's cursor in memory once read: the first read loads the file (or notes that there
//! is none) and every flush writes through. A flush writes a temporary file and renames
//! it over the old one, and reports a failure (PRD 4a: a flush that fails stops the run
//! before its commit). A file that cannot be read as a cursor (malformed, larger than
//! [`MAX_CURSOR_FILE_BYTES`], a symlink, not a regular file) counts as absent and is
//! logged: the next turn end starts the cursor again, as for an agent that never ran L6
//! (its first run comes after 24 h or 20 new rows). A
//! cursor file of earlier builds (`last_completed_at_epoch_secs`) reads as a cursor whose
//! `last_l6_at` is that time and whose counts are 0.
//!
//! [`L6CursorStore::new`] keeps cursors in memory only (no file).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use advance_shared_types::memory::L6Cursor;
use serde::Deserialize;

/// Filename of the per-agent on-disk cursor (not tracked by Git).
pub const KNOWLEDGE_CURSOR_FILENAME: &str = "_knowledge_cursor.yaml";

/// A cursor file larger than this is not read (it is a few lines).
pub const MAX_CURSOR_FILE_BYTES: u64 = 4096;

/// The longest wait a cursor read from disk can impose before the next run (the retry
/// back-off doubles up to 24 h).
pub const MAX_CURSOR_WAIT: Duration = Duration::from_secs(24 * 3600);

/// The wait after a run that failed; it doubles with each failure in a row, up to
/// [`MAX_CURSOR_WAIT`].
pub const L6_RETRY_BASE: Duration = Duration::from_secs(600);

/// The wait before the next run after `consecutive_failures` failed runs in a row.
pub fn retry_wait(consecutive_failures: u32) -> Duration {
    let doublings = consecutive_failures.saturating_sub(1).min(16);
    L6_RETRY_BASE
        .saturating_mul(1u32 << doublings)
        .min(MAX_CURSOR_WAIT)
}

/// A flush that did not reach the disk.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum L6CursorError {
    #[error("the L6 cursor could not be written: {0}")]
    Write(String),
}

#[derive(Default)]
pub struct L6CursorStore {
    /// agent → its cursor once read: `Some` a cursor, `None` none on disk.
    inner: Mutex<HashMap<String, Option<L6Cursor>>>,
    /// Where the files live (`None`: memory only).
    root: Option<PathBuf>,
}

/// The file as written, read leniently: unknown fields are ignored, and the field of the
/// earlier two-field file is read too.
#[derive(Default, Deserialize)]
#[serde(default)]
struct CursorFile {
    last_l6_at: Option<String>,
    last_l6_knowledge_offset: Option<u64>,
    last_l6_completed_tasks: Option<u64>,
    consecutive_failures: Option<u32>,
    next_attempt_at: Option<String>,
    pending_batch_id: Option<String>,
    last_completed_at_epoch_secs: Option<u64>,
}

impl L6CursorStore {
    /// Cursors in memory only.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cursors in `<root>/<agent-slug>/_knowledge_cursor.yaml`, `root` being the
    /// directory the [`crate::store::MemoryStore`] keeps its `knowledge.jsonl` files in.
    pub fn with_root(root: PathBuf) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            root: Some(root),
        }
    }

    /// The file this store keeps `agent_id`'s cursor in (`None` in memory only).
    pub fn cursor_file_path(&self, agent_id: &str) -> Option<PathBuf> {
        self.root.as_ref().map(|r| {
            r.join(crate::persistence::slug(agent_id))
                .join(KNOWLEDGE_CURSOR_FILENAME)
        })
    }

    /// The agent's cursor: the one in memory, else the one on disk (read once), else
    /// `None` (L6 never ran for this agent, or its cursor could not be read).
    pub fn read(&self, agent_id: &str) -> Option<L6Cursor> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.get(agent_id) {
            return slot.clone();
        }
        let loaded = self.load(agent_id, SystemTime::now());
        guard.insert(agent_id.to_string(), loaded.clone());
        loaded
    }

    /// Write `cursor` as the agent's cursor. On a failure the cursor in memory stays as
    /// it was and the error is returned.
    pub fn flush(&self, agent_id: &str, cursor: L6Cursor) -> Result<(), L6CursorError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(path) = self.cursor_file_path(agent_id) {
            write_cursor_file(&path, &cursor)?;
        }
        guard.insert(agent_id.to_string(), Some(cursor));
        Ok(())
    }

    /// Forget the agent's cursor (and remove its file): the next turn end runs L6 as if
    /// it never ran.
    pub fn reset(&self, agent_id: &str) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(path) = self.cursor_file_path(agent_id) {
            let _ = std::fs::remove_file(path);
        }
        guard.insert(agent_id.to_string(), None);
    }

    /// Forget the agent's cursor, in memory and on disk (its file removed): the agent is gone
    /// (terminated, its knowledge handed over), and an agent that takes its id later starts
    /// a cursor of its own.
    pub fn forget(&self, agent_id: &str) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(path) = self.cursor_file_path(agent_id) {
            let _ = std::fs::remove_file(path);
        }
        guard.remove(agent_id);
    }

    /// Reset the agent's cursor to the initial state, epoch/0/0 (PRD §11.6, rollback-memory
    /// step 3), on disk too: condition 1 then holds at the next turn end.
    pub fn reset_to_epoch(&self, agent_id: &str) -> Result<(), L6CursorError> {
        self.flush(agent_id, L6Cursor::initial())
    }

    /// Start the agent's cursor at `cursor` (the agent has none: L6 never ran for it, or its
    /// file could not be read). The cursor in memory is set even when the file cannot be
    /// written.
    pub fn start(&self, agent_id: &str, cursor: L6Cursor) -> Result<(), L6CursorError> {
        self.update(agent_id, |c| *c = cursor)
    }

    /// Note a run that failed at `now`: one more failure in a row, no run before
    /// [`retry_wait`] is over, and `pending_batch` (when given: a run whose commit failed)
    /// kept for the retry to reuse. The cursor in memory changes even when the file cannot
    /// be written, so the wait holds while the process runs.
    pub fn record_failure(
        &self,
        agent_id: &str,
        now: SystemTime,
        pending_batch: Option<&str>,
    ) -> Result<(), L6CursorError> {
        self.update(agent_id, |c| {
            c.consecutive_failures = c.consecutive_failures.saturating_add(1);
            c.next_attempt_at = now.checked_add(retry_wait(c.consecutive_failures));
            if let Some(batch) = pending_batch.filter(|b| is_batch_id(b)) {
                c.pending_batch_id = Some(batch.to_string());
            }
        })
    }

    /// Note a run that committed: no failures, no wait, no batch pending. The cursor in
    /// memory changes even when the file cannot be written.
    pub fn record_success(&self, agent_id: &str) -> Result<(), L6CursorError> {
        self.update(agent_id, |c| {
            c.consecutive_failures = 0;
            c.next_attempt_at = None;
            c.pending_batch_id = None;
        })
    }

    /// Change the agent's cursor (the initial one when it has none) with `f`, in memory
    /// whatever happens, then on disk.
    fn update(&self, agent_id: &str, f: impl FnOnce(&mut L6Cursor)) -> Result<(), L6CursorError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = match guard.get(agent_id) {
            Some(slot) => slot.clone(),
            None => self.load(agent_id, SystemTime::now()),
        };
        let mut cursor = current.unwrap_or_else(L6Cursor::initial);
        f(&mut cursor);
        let written = match self.cursor_file_path(agent_id) {
            Some(path) => write_cursor_file(&path, &cursor),
            None => Ok(()),
        };
        guard.insert(agent_id.to_string(), Some(cursor));
        written
    }

    fn load(&self, agent_id: &str, now: SystemTime) -> Option<L6Cursor> {
        let path = self.cursor_file_path(agent_id)?;
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => {
                log_unreadable(&path, &format!("metadata: {}", e.kind()));
                return None;
            }
        };
        if !meta.file_type().is_file() {
            log_unreadable(&path, "not a regular file");
            return None;
        }
        if meta.len() > MAX_CURSOR_FILE_BYTES {
            log_unreadable(&path, "larger than a cursor file can be");
            return None;
        }
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => {
                log_unreadable(&path, &format!("read: {}", e.kind()));
                return None;
            }
        };
        match parse_cursor(&text, now) {
            Some(c) => Some(c),
            None => {
                log_unreadable(&path, "not a cursor");
                None
            }
        }
    }
}

/// The cursor a file's text holds, `None` when it holds none. A `last_l6_at` after `now`
/// reads as `now`, and a wait never lasts past `now` + [`MAX_CURSOR_WAIT`].
fn parse_cursor(text: &str, now: SystemTime) -> Option<L6Cursor> {
    let file: CursorFile = serde_yml::from_str(text).ok()?;
    let last_l6_at = match (&file.last_l6_at, file.last_completed_at_epoch_secs) {
        (Some(s), _) => crate::clock::parse_rfc3339(s)?,
        (None, Some(secs)) => SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs))?,
        (None, None) => return None,
    };
    let last_l6_at = last_l6_at.min(now);
    let next_attempt_at = match &file.next_attempt_at {
        Some(s) => {
            let t = crate::clock::parse_rfc3339(s)?;
            Some(t.min(now.checked_add(MAX_CURSOR_WAIT).unwrap_or(now)))
        }
        None => None,
    };
    let pending_batch_id = match file.pending_batch_id {
        Some(id) if is_batch_id(&id) => Some(id),
        Some(_) => return None,
        None => None,
    };
    Some(L6Cursor {
        last_l6_at,
        last_l6_knowledge_offset: file.last_l6_knowledge_offset.unwrap_or(0),
        last_l6_completed_tasks: file.last_l6_completed_tasks.unwrap_or(0),
        consecutive_failures: file.consecutive_failures.unwrap_or(0),
        next_attempt_at,
        pending_batch_id,
    })
}

/// A batch id the cursor keeps: 1–64 ASCII letters, digits, `-` or `_`.
pub(crate) fn is_batch_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The file's text: one field a line.
fn render_cursor(c: &L6Cursor) -> String {
    let next = match c.next_attempt_at {
        Some(t) => format!("\"{}\"", crate::clock::rfc3339_z(t)),
        None => "null".to_string(),
    };
    let pending = match &c.pending_batch_id {
        Some(id) if is_batch_id(id) => format!("\"{id}\""),
        _ => "null".to_string(),
    };
    format!(
        "# The L6 cursor: runtime-private, not tracked by Git; rollback-memory resets it.\n\
         last_l6_at: \"{}\"\n\
         last_l6_knowledge_offset: {}\n\
         last_l6_completed_tasks: {}\n\
         consecutive_failures: {}\n\
         next_attempt_at: {next}\n\
         pending_batch_id: {pending}\n",
        crate::clock::rfc3339_z(c.last_l6_at),
        c.last_l6_knowledge_offset,
        c.last_l6_completed_tasks,
        c.consecutive_failures,
    )
}

fn write_cursor_file(path: &Path, cursor: &L6Cursor) -> Result<(), L6CursorError> {
    if let Some(dir) = path.parent() {
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if !meta.file_type().is_dir() {
                return Err(L6CursorError::Write(
                    "the agent's memory directory is not a directory".into(),
                ));
            }
        }
        std::fs::create_dir_all(dir).map_err(|e| L6CursorError::Write(e.kind().to_string()))?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_file() {
            return Err(L6CursorError::Write(
                "the cursor path is not a regular file".into(),
            ));
        }
    }
    crate::persistence::atomic_write(path, render_cursor(cursor).as_bytes())
        .map_err(|e| L6CursorError::Write(format!("{e:?}")))
}

fn log_unreadable(path: &Path, why: &str) {
    eprintln!(
        "cap-memory: {} not read as an L6 cursor ({why}); L6 runs at the next turn end",
        path.display()
    );
}

impl std::fmt::Debug for L6CursorStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.inner.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("L6CursorStore")
            .field("tracked_agents", &n)
            .field("on_disk", &self.root.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn cursor(offset: u64) -> L6Cursor {
        L6Cursor {
            last_l6_at: at(1_700_000_000),
            last_l6_knowledge_offset: offset,
            last_l6_completed_tasks: 2,
            consecutive_failures: 0,
            next_attempt_at: None,
            pending_batch_id: None,
        }
    }

    #[test]
    fn flush_read_reset_in_memory() {
        let cs = L6CursorStore::new();
        assert!(cs.read("a").is_none());
        cs.flush("a", cursor(10)).unwrap();
        assert_eq!(cs.read("a").unwrap().last_l6_knowledge_offset, 10);
        cs.flush("a", cursor(20)).unwrap();
        assert_eq!(cs.read("a").unwrap().last_l6_knowledge_offset, 20);
        cs.reset("a");
        assert!(cs.read("a").is_none());
    }

    #[test]
    fn reset_to_epoch_materializes_the_initial_state() {
        let cs = L6CursorStore::new();
        cs.flush("a", cursor(100)).unwrap();
        cs.reset_to_epoch("a").unwrap();
        assert_eq!(cs.read("a"), Some(L6Cursor::initial()));
        cs.reset_to_epoch("never-ran").unwrap();
        assert_eq!(cs.read("never-ran"), Some(L6Cursor::initial()));
    }

    #[test]
    fn a_flushed_cursor_is_read_back_by_a_new_store() {
        let tmp = tempfile::tempdir().unwrap();
        let first = L6CursorStore::with_root(tmp.path().to_path_buf());
        let mut c = cursor(42);
        c.consecutive_failures = 2;
        c.next_attempt_at = Some(at(1_700_000_600));
        c.pending_batch_id = Some("0b1c-batch_2".into());
        first.flush("agent:a", c.clone()).unwrap();
        let text = std::fs::read_to_string(first.cursor_file_path("agent:a").unwrap()).unwrap();
        assert!(text.contains("last_l6_knowledge_offset: 42\n"), "{text}");
        assert!(
            text.contains("last_l6_at: \"2023-11-14T22:13:20Z\"\n"),
            "{text}"
        );

        let second = L6CursorStore::with_root(tmp.path().to_path_buf());
        assert_eq!(second.read("agent:a"), Some(c));
    }

    #[test]
    fn the_cursor_file_of_earlier_builds_is_read() {
        let tmp = tempfile::tempdir().unwrap();
        let cs = L6CursorStore::with_root(tmp.path().to_path_buf());
        let path = cs.cursor_file_path("a").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "last_knowledge_id: k-10\nlast_completed_at_epoch_secs: 1700000000\n",
        )
        .unwrap();
        let c = cs.read("a").unwrap();
        assert_eq!(c.last_l6_at, at(1_700_000_000));
        assert_eq!(c.last_l6_knowledge_offset, 0);
        assert_eq!(c.pending_batch_id, None);
    }

    #[test]
    fn a_file_that_is_not_a_cursor_counts_as_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let cs = L6CursorStore::with_root(tmp.path().to_path_buf());
        let write = |agent: &str, body: &[u8]| {
            let p = cs.cursor_file_path(agent).unwrap();
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        };
        write("malformed", b"last_l6_at: [not, a, time]\n");
        write("no-time", b"last_l6_knowledge_offset: 3\n");
        write("bad-time", b"last_l6_at: \"yesterday\"\n");
        write(
            "bad-batch",
            b"last_l6_at: \"2027-01-15T08:00:00Z\"\npending_batch_id: \"../x\"\n",
        );
        let big = format!(
            "last_l6_at: \"2027-01-15T08:00:00Z\"\n#{}\n",
            "x".repeat(MAX_CURSOR_FILE_BYTES as usize)
        );
        write("big", big.as_bytes());
        for agent in ["malformed", "no-time", "bad-time", "bad-batch", "big"] {
            assert!(cs.read(agent).is_none(), "{agent}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_cursor_file_is_not_read() {
        let tmp = tempfile::tempdir().unwrap();
        let cs = L6CursorStore::with_root(tmp.path().join("mem"));
        let target = tmp.path().join("elsewhere.yaml");
        std::fs::write(&target, "last_l6_at: \"2027-01-15T08:00:00Z\"\n").unwrap();
        let p = cs.cursor_file_path("a").unwrap();
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &p).unwrap();
        assert!(cs.read("a").is_none());
        assert!(
            cs.flush("a", cursor(1)).is_err(),
            "a flush does not write through a symlink"
        );
    }

    #[test]
    fn times_ahead_of_now_are_held_to_now() {
        let now = at(1_800_000_000);
        let c = parse_cursor(
            "last_l6_at: \"2099-01-01T00:00:00Z\"\nnext_attempt_at: \"2099-01-01T00:00:00Z\"\n",
            now,
        )
        .unwrap();
        assert_eq!(c.last_l6_at, now);
        assert_eq!(c.next_attempt_at, Some(now + MAX_CURSOR_WAIT));
    }

    #[test]
    fn the_wait_doubles_up_to_a_day() {
        assert_eq!(retry_wait(1), Duration::from_secs(600));
        assert_eq!(retry_wait(2), Duration::from_secs(1200));
        assert_eq!(retry_wait(4), Duration::from_secs(4800));
        assert_eq!(retry_wait(9), MAX_CURSOR_WAIT);
        assert_eq!(retry_wait(u32::MAX), MAX_CURSOR_WAIT);
    }

    #[test]
    fn failures_and_success_are_recorded() {
        let cs = L6CursorStore::new();
        let now = at(1_700_000_000);
        cs.flush("a", cursor(3)).unwrap();
        cs.record_failure("a", now, None).unwrap();
        let c = cs.read("a").unwrap();
        assert_eq!(c.consecutive_failures, 1);
        assert_eq!(c.next_attempt_at, Some(now + Duration::from_secs(600)));
        assert_eq!(c.pending_batch_id, None);
        assert_eq!(c.last_l6_knowledge_offset, 3, "the watermarks stay");
        cs.record_failure("a", now, Some("batch-7")).unwrap();
        let c = cs.read("a").unwrap();
        assert_eq!(c.consecutive_failures, 2);
        assert_eq!(c.next_attempt_at, Some(now + Duration::from_secs(1200)));
        assert_eq!(c.pending_batch_id.as_deref(), Some("batch-7"));
        cs.record_success("a").unwrap();
        let c = cs.read("a").unwrap();
        assert_eq!(
            (
                c.consecutive_failures,
                c.next_attempt_at,
                c.pending_batch_id
            ),
            (0, None, None)
        );
        assert_eq!(c.last_l6_knowledge_offset, 3);
        // An agent with no cursor starts from the initial one.
        cs.record_failure("b", now, None).unwrap();
        assert_eq!(cs.read("b").unwrap().last_l6_at, SystemTime::UNIX_EPOCH);
    }

    #[test]
    fn a_failure_is_kept_in_memory_when_the_file_cannot_be_written() {
        let tmp = tempfile::tempdir().unwrap();
        let cs = L6CursorStore::with_root(tmp.path().join("mem"));
        cs.flush("a", cursor(5)).unwrap();
        let dir = cs
            .cursor_file_path("a")
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"not a directory").unwrap();
        let now = at(1_700_000_000);
        assert!(cs.record_failure("a", now, None).is_err());
        assert_eq!(cs.read("a").unwrap().consecutive_failures, 1);
        assert!(
            cs.start("b", cursor(1)).is_ok(),
            "another agent's folder is fine"
        );
    }

    #[test]
    fn a_flush_that_fails_keeps_the_cursor_in_memory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("mem");
        let cs = L6CursorStore::with_root(root);
        cs.flush("a", cursor(5)).unwrap();
        // The agent's directory becomes a file: the next flush cannot write.
        let dir = cs
            .cursor_file_path("a")
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"not a directory").unwrap();
        assert!(cs.flush("a", cursor(9)).is_err());
        assert_eq!(cs.read("a").unwrap().last_l6_knowledge_offset, 5);
    }
}

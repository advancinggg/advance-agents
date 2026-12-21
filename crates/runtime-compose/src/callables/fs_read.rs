//! The model-facing `read` (MODULE-002): a page of a text file ([`cap_fs::read_page`]), sized
//! to the window of the model the agent chats on, with a note whenever the page is not the
//! whole file as it stands.
//!
//! A page is up to [`FS_READ_DEFAULT_LINES`] lines from line 1 unless the call names an
//! `offset` and a `limit`, and takes about a tenth of the model's window, within
//! [`READ_PAGE_MIN_TOKENS`] and [`READ_PAGE_MAX_TOKENS`] tokens. The note names the lines the
//! page holds, of how many, and the offset to read on from, and the lines it cut, and says when
//! the file's last line has no line end (the note goes on a line of its own). A file with a NUL
//! byte is refused as binary, and an offset past the last line is refused, as is one past the
//! lines a read reads of a longer file's first [`READ_PAGE_SCAN_BYTES`] bytes, which no read
//! reads past.
//!
//! The reads of `read` take permits of a semaphore of their own, of
//! [`cap_fs::host_fn::DEFAULT_FS_CONCURRENCY`] permits, apart from the one the WIT fs functions
//! share.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use advance_runtime::callable_registry::{CallableError, CallableHandler, CallableOutcome};
use advance_runtime::host_registry::HostCallContext;
use advance_shared_types::traits::EventBusEmit;
use advance_shared_types::turn_log::{read_line_argument, FS_READ_DEFAULT_LINES};
use cap_fs::read_page::{
    read_text_page, PageError, PageRequest, TextPage, READ_PAGE_MAX_LINE_CHARS,
    READ_PAGE_SCAN_BYTES,
};
use cap_fs::resolver::VirtualPathResolver;
use cap_fs::FsError;
use serde_json::{json, Value};
use tokio::sync::Semaphore;

/// The tokens a page of `read` may take, for the agent a call is made as.
pub type ReadPageTokens = Arc<dyn Fn(&str) -> usize + Send + Sync>;

/// A page takes a tenth of the model's window ...
pub const READ_PAGE_WINDOW_SHARE: usize = 10;
/// ... and no fewer tokens than this, which is also the page on a window not known ...
pub const READ_PAGE_MIN_TOKENS: usize = 12_000;
/// ... and no more.
pub const READ_PAGE_MAX_TOKENS: usize = 32_000;
/// The bytes a token stands for in the shared estimate (`token_estimate`: a token per 4 bytes).
const BYTES_PER_TOKEN: usize = 4;
/// The cut lines a note names by number.
const NAMED_CUT_LINES: usize = 10;

/// The model-facing description of `read`.
pub(crate) const READ_DESCRIPTION: &str = "Read a text file at the given path, a page of lines at a time: up to 2000 lines from `offset` (line 1 unless given), within a size cap. When the file goes on past the page, the result ends with a note naming the offset to read on from. Lines longer than 2000 characters are cut.";

/// The JSON schema of `read`'s arguments.
pub(crate) fn read_parameters() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": { "type": "string" },
            "offset": {
                "type": "integer",
                "minimum": 1,
                "description": "The first line to read, counted from 1 (default 1)."
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "description": "The most lines to read (default 2000)."
            }
        },
        "required": ["path"],
        "additionalProperties": false
    })
}

/// The tokens a page takes on a model of `window` tokens: a tenth of it, within
/// [`READ_PAGE_MIN_TOKENS`] and [`READ_PAGE_MAX_TOKENS`]; [`READ_PAGE_MIN_TOKENS`] when the
/// window is not known.
pub fn read_page_tokens(window: Option<usize>) -> usize {
    window.map_or(READ_PAGE_MIN_TOKENS, |w| {
        (w / READ_PAGE_WINDOW_SHARE).clamp(READ_PAGE_MIN_TOKENS, READ_PAGE_MAX_TOKENS)
    })
}

/// What the model-facing `read` reads with: the agents' fs root and the page size.
#[derive(Clone)]
pub struct FsReadPaging {
    pub resolver: Arc<dyn VirtualPathResolver>,
    pub emitter: Arc<dyn EventBusEmit>,
    pub page_tokens: ReadPageTokens,
}

/// The `SKILL.md` an installed pack ships for a skill name (`None` when no applied pack ships
/// that skill). Backs the read-only fallback of `read` on `.agent/skills/<name>/SKILL.md`.
pub type PackSkillDocs = Arc<dyn Fn(&str) -> Option<PathBuf> + Send + Sync>;

/// The bound on a pack skill document `read` serves through the fallback.
const MAX_PACK_SKILL_DOC_BYTES: u64 = 64 * 1024;

/// The `read` callable.
pub(crate) struct PagedRead {
    paging: FsReadPaging,
    concurrency: Arc<Semaphore>,
    pack_skill_docs: Option<PackSkillDocs>,
}

impl PagedRead {
    pub(crate) fn new(paging: FsReadPaging) -> Self {
        Self {
            paging,
            concurrency: Arc::new(Semaphore::new(cap_fs::host_fn::DEFAULT_FS_CONCURRENCY)),
            pack_skill_docs: None,
        }
    }

    /// Serve an installed pack's `SKILL.md` when the agent reads
    /// `.agent/skills/<name>/SKILL.md` and its own skills hold no such file. The prompt's
    /// `# Available Skills` lists pack skills next to the agent's own and tells it to load the
    /// full instructions from that path, while the pack itself lives under the operator's
    /// packs dir, which no agent reads.
    pub(crate) fn with_pack_skill_docs(mut self, docs: Option<PackSkillDocs>) -> Self {
        self.pack_skill_docs = docs;
        self
    }
}

/// The skill name of a `.agent/skills/<name>/SKILL.md` path (a leading `/` or `./` allowed).
pub(crate) fn pack_skill_name(path: &str) -> Option<&str> {
    let rest = path.trim_start_matches("./").trim_start_matches('/');
    let name = rest
        .strip_prefix(".agent/skills/")?
        .strip_suffix("/SKILL.md")?;
    cap_skills::security_scan::validate_skill_name(name).ok()?;
    Some(name)
}

/// A page of a pack's `SKILL.md` (a regular file of at most [`MAX_PACK_SKILL_DOC_BYTES`]), in
/// the shape of a `read` page, with a note naming where it comes from.
pub(crate) fn pack_skill_page(name: &str, doc: &Path, offset: u64, limit: u64) -> Option<String> {
    let meta = std::fs::symlink_metadata(doc).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_PACK_SKILL_DOC_BYTES {
        return None;
    }
    let text = String::from_utf8(std::fs::read(doc).ok()?).ok()?;
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len() as u64;
    let first = offset.max(1);
    if first > total.max(1) {
        return None;
    }
    let last = (first - 1).saturating_add(limit).min(total);
    let mut content = String::new();
    for line in &lines[(first - 1) as usize..last as usize] {
        content.push_str(line);
        content.push('\n');
    }
    let mut note = format!(
        "[fs.read: the instructions of skill `{name}`, shipped by an installed pack (read-only)"
    );
    if last < total {
        note.push_str(&format!(
            "; lines {first}–{last} of {total}; read on with offset {}",
            last + 1
        ));
    }
    note.push(']');
    content.push_str(&note);
    Some(content)
}

impl CallableHandler for PagedRead {
    fn call(
        &self,
        ctx: HostCallContext,
        call_id: String,
        arguments: Value,
    ) -> Pin<Box<dyn Future<Output = Result<CallableOutcome, CallableError>> + Send + 'static>>
    {
        let paging = self.paging.clone();
        let concurrency = Arc::clone(&self.concurrency);
        let pack_docs = self.pack_skill_docs.clone();
        Box::pin(async move {
            let path = arguments
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CallableError::InvalidArguments("missing string field `path`".into())
                })?
                .to_string();
            let offset = line_argument(&arguments, "offset", 1)?;
            let limit = line_argument(&arguments, "limit", FS_READ_DEFAULT_LINES)?;
            let tokens = (paging.page_tokens)(&ctx.agent_id);
            let request = PageRequest {
                offset,
                limit,
                max_bytes: tokens.saturating_mul(BYTES_PER_TOKEN),
            };
            let read = read_text_page(
                paging.resolver,
                &*paging.emitter,
                &concurrency,
                &ctx.agent_id,
                &ctx.trace_id,
                &path,
                request,
            )
            .await;
            if let (Err(PageError::Fs(FsError::NotFound(_))), Some(docs)) = (&read, &pack_docs) {
                if let Some(content) = pack_skill_name(&path).and_then(|name| {
                    let doc = docs(name)?;
                    pack_skill_page(name, &doc, offset, limit)
                }) {
                    return Ok(CallableOutcome {
                        call_id,
                        content,
                        is_error: false,
                    });
                }
            }
            Ok(match read {
                Ok(page) => CallableOutcome {
                    call_id,
                    content: page_content(page, tokens),
                    is_error: false,
                },
                Err(err) => CallableOutcome {
                    call_id,
                    content: error_content(&err, offset),
                    is_error: true,
                },
            })
        })
    }
}

/// A line argument ([`read_line_argument`]), refused when it is not a whole number of 1 or
/// more.
fn line_argument(args: &Value, key: &str, default: u64) -> Result<u64, CallableError> {
    read_line_argument(args, key, default).ok_or_else(|| {
        CallableError::InvalidArguments(format!("`{key}` must be a whole number of 1 or more"))
    })
}

/// The page's text, and the note that says how it stands to the file: the lines it holds of
/// how many and where to read on (when it is not the whole file), the lines it cut, and a last
/// line with no line end.
pub(crate) fn page_content(page: TextPage, tokens: usize) -> String {
    let mut notes = Vec::new();
    let why = if page.budget_reached {
        format!(" (a page holds about {tokens} tokens)")
    } else {
        String::new()
    };
    let scanned = READ_PAGE_SCAN_BYTES / (1024 * 1024);
    match page.lines {
        None => notes.push("the file is empty".to_string()),
        Some((first, last)) if page.goes_on && last >= page.total_lines => notes.push(format!(
            "lines {first}–{last} of at least {}; read reads no further than a file's first \
             {scanned} MiB",
            page.total_lines
        )),
        Some((first, last)) if page.goes_on => notes.push(format!(
            "lines {first}–{last} of at least {}{why}; read on with offset {}",
            page.total_lines,
            last + 1
        )),
        Some((first, last)) if last < page.total_lines => {
            notes.push(format!(
                "lines {first}–{last} of {}{why}; read on with offset {}",
                page.total_lines,
                last + 1
            ));
        }
        Some((first, last)) if first > 1 => notes.push(format!(
            "lines {first}–{last} of {}, the end of the file",
            page.total_lines
        )),
        Some(_) => {}
    }
    if !page.cut_lines.is_empty() {
        notes.push(cut_note(&page.cut_lines));
    }
    let mut content = page.text;
    if !notes.is_empty() {
        if !content.is_empty() && !content.ends_with('\n') {
            // Only the file's last line has no line end, and the line the scan's bound split,
            // whose end lies past it (its cut says so): the one before the note is not the
            // file's.
            if let (Some((_, last)), false) = (page.lines, page.goes_on) {
                notes.push(format!("line {last}, the file's last, has no line end"));
            }
            content.push('\n');
        }
        content.push_str(&format!("[fs.read: {}]", notes.join("; ")));
    }
    content
}

fn cut_note(lines: &[u64]) -> String {
    let named: Vec<String> = lines
        .iter()
        .take(NAMED_CUT_LINES)
        .map(u64::to_string)
        .collect();
    let one = lines.len() == 1;
    let which = match lines.len().saturating_sub(NAMED_CUT_LINES) {
        _ if one => format!("line {}", named[0]),
        0 => format!("lines {}", named.join(", ")),
        more => format!("lines {} and {more} more", named.join(", ")),
    };
    let (verb, pronoun) = if one {
        ("is", "its end")
    } else {
        ("are", "their ends")
    };
    format!(
        "{which} {verb} longer than {READ_PAGE_MAX_LINE_CHARS} characters and cut here, so \
         writing this text back as the file would lose {pronoun}"
    )
}

/// What a refused read says: a path or read failure as every fs callable reports it, the
/// binary refusal, or how many lines the file has.
fn error_content(err: &PageError, offset: u64) -> String {
    match err {
        PageError::Fs(e) => super::specs::fs_error_content(e),
        PageError::Binary => {
            "the file holds binary data (a NUL byte); read takes text files only".to_string()
        }
        PageError::PastEnd { total_lines } => format!(
            "offset {offset} is past the end of the file, which has {total_lines} line{}",
            if *total_lines == 1 { "" } else { "s" }
        ),
        PageError::PastScan { total_lines } => format!(
            "offset {offset} is past what read reads of this file: its first {total_lines} \
             line{}, in its first {} MiB",
            if *total_lines == 1 { "" } else { "s" },
            READ_PAGE_SCAN_BYTES / (1024 * 1024),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_page(text: &str, lines: Option<(u64, u64)>, total: u64) -> TextPage {
        TextPage {
            text: text.to_string(),
            lines,
            total_lines: total,
            goes_on: false,
            cut_lines: Vec::new(),
            budget_reached: false,
        }
    }

    #[test]
    fn a_page_takes_a_tenth_of_the_window_within_its_bounds() {
        assert_eq!(read_page_tokens(None), READ_PAGE_MIN_TOKENS);
        assert_eq!(read_page_tokens(Some(32_768)), READ_PAGE_MIN_TOKENS);
        assert_eq!(read_page_tokens(Some(200_000)), 20_000);
        assert_eq!(read_page_tokens(Some(1_048_576)), READ_PAGE_MAX_TOKENS);
    }

    #[test]
    fn the_whole_file_has_no_note() {
        let page = text_page("a\nb\n", Some((1, 2)), 2);
        assert_eq!(page_content(page, 12_000), "a\nb\n");
    }

    #[test]
    fn a_page_short_of_the_end_names_the_offset_to_read_on_from() {
        let page = text_page("a\nb\n", Some((1, 2)), 9);
        assert_eq!(
            page_content(page, 12_000),
            "a\nb\n[fs.read: lines 1–2 of 9; read on with offset 3]"
        );
        let mut page = text_page("c\n", Some((3, 3)), 9);
        page.budget_reached = true;
        assert_eq!(
            page_content(page, 12_000),
            "c\n[fs.read: lines 3–3 of 9 (a page holds about 12000 tokens); read on with offset 4]"
        );
        let page = text_page("i\n", Some((9, 9)), 9);
        assert_eq!(
            page_content(page, 12_000),
            "i\n[fs.read: lines 9–9 of 9, the end of the file]"
        );
        // The note goes on a line of its own, and says the file's last line has none.
        let page = text_page("i", Some((9, 9)), 9);
        assert_eq!(
            page_content(page, 12_000),
            "i\n[fs.read: lines 9–9 of 9, the end of the file; line 9, the file's last, has \
             no line end]"
        );
        // The whole file needs no note, and gets none.
        assert_eq!(
            page_content(text_page("a\nb", Some((1, 2)), 2), 12_000),
            "a\nb"
        );
        assert_eq!(
            page_content(text_page("", None, 0), 12_000),
            "[fs.read: the file is empty]"
        );
    }

    #[test]
    fn cut_lines_are_named_with_what_writing_them_back_would_lose() {
        let mut page = text_page("x [… cut]\n", Some((1, 1)), 1);
        page.cut_lines = vec![1];
        assert_eq!(
            page_content(page, 12_000),
            "x [… cut]\n[fs.read: line 1 is longer than 2000 characters and cut here, so \
             writing this text back as the file would lose its end]"
        );
        let mut page = text_page("x\n", Some((1, 12)), 20);
        page.cut_lines = (1..=12).collect();
        let note = page_content(page, 12_000);
        assert!(
            note.contains("; lines 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 2 more are longer"),
            "{note}"
        );
        assert!(note.ends_with("would lose their ends]"), "{note}");
    }

    #[test]
    fn a_page_of_a_file_past_the_scan_says_so() {
        let mut page = text_page("a\nb\n", Some((1, 2)), 9);
        page.goes_on = true;
        assert_eq!(
            page_content(page.clone(), 12_000),
            "a\nb\n[fs.read: lines 1–2 of at least 9; read on with offset 3]"
        );
        page.lines = Some((8, 9));
        assert_eq!(
            page_content(page, 12_000),
            "a\nb\n[fs.read: lines 8–9 of at least 9; read reads no further than a file's \
             first 64 MiB]"
        );
        assert_eq!(
            error_content(&PageError::PastScan { total_lines: 9 }, 12),
            "offset 12 is past what read reads of this file: its first 9 lines, in its first \
             64 MiB"
        );
    }

    #[test]
    fn the_line_the_scan_split_is_not_called_the_files_last() {
        let cut = cap_fs::read_page::READ_PAGE_CUT_MARK;
        let text = format!("a\n{}{cut}", "x".repeat(READ_PAGE_MAX_LINE_CHARS));
        let mut page = text_page(&text, Some((1, 2)), 2);
        page.goes_on = true;
        page.cut_lines = vec![2];
        let content = page_content(page, 12_000);
        assert!(!content.contains("has no line end"), "{content}");
        assert!(
            content.ends_with(&format!(
                "{cut}\n[fs.read: lines 1–2 of at least 2; read reads no further than a file's \
                 first 64 MiB; line 2 is longer than 2000 characters and cut here, so writing \
                 this text back as the file would lose its end]"
            )),
            "{content}"
        );
    }

    #[test]
    fn a_refusal_says_why() {
        assert_eq!(
            error_content(&PageError::PastEnd { total_lines: 1 }, 5),
            "offset 5 is past the end of the file, which has 1 line"
        );
        assert!(error_content(&PageError::Binary, 1).contains("binary"));
    }

    #[test]
    fn pack_skill_paths_are_recognized_only_in_the_skills_layout() {
        assert_eq!(
            pack_skill_name(".agent/skills/agenda/SKILL.md"),
            Some("agenda")
        );
        assert_eq!(
            pack_skill_name("/.agent/skills/agenda/SKILL.md"),
            Some("agenda")
        );
        assert_eq!(
            pack_skill_name("./.agent/skills/agenda/SKILL.md"),
            Some("agenda")
        );
        assert_eq!(pack_skill_name(".agent/skills/agenda/notes.md"), None);
        assert_eq!(pack_skill_name(".agent/skills/../secrets/SKILL.md"), None);
        assert_eq!(pack_skill_name(".agent/skills/a/b/SKILL.md"), None);
        assert_eq!(pack_skill_name("skills/agenda/SKILL.md"), None);
    }

    #[test]
    fn a_pack_skill_doc_reads_as_a_page_with_its_origin_named() {
        let dir = tempfile::tempdir().unwrap();
        let doc = dir.path().join("SKILL.md");
        std::fs::write(&doc, "---\nname: agenda\n---\n\n# Agenda\n\nline\n").unwrap();
        let page = pack_skill_page("agenda", &doc, 1, 2000).unwrap();
        assert!(page.starts_with("---\nname: agenda\n---\n"), "{page}");
        assert!(page.contains("# Agenda\n"), "{page}");
        assert!(
            page.ends_with("shipped by an installed pack (read-only)]"),
            "{page}"
        );
        let part = pack_skill_page("agenda", &doc, 2, 1).unwrap();
        assert!(part.starts_with("name: agenda\n"), "{part}");
        assert!(part.contains("read on with offset 3"), "{part}");
        assert!(pack_skill_page("agenda", &doc, 99, 1).is_none());
        assert!(pack_skill_page("agenda", &dir.path().join("missing"), 1, 1).is_none());
    }
}

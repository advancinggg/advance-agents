//! A text file read a page of lines at a time: the model-facing `read` (MODULE-002).
//!
//! A page holds up to `limit` lines from line `offset` (counted from 1), and ends early, after
//! its last whole line, when the next line would take its text past `max_bytes`. Its first line
//! is always in it, so every page moves the read on. A line longer than
//! [`READ_PAGE_MAX_LINE_CHARS`] characters is cut there and ends with [`READ_PAGE_CUT_MARK`]
//! (its line end stays). The file is read as a stream, in one pass that also counts its lines,
//! while no more than a page and one buffer is held.
//!
//! A read scans the file's first [`READ_PAGE_SCAN_BYTES`] bytes at most, so each read's work is
//! bounded: its page comes from them, and its line count is theirs. In a longer file, the line
//! the bound splits is read only when at least `LINE_KEEP_BYTES` of its bytes lie in them (room
//! for [`READ_PAGE_MAX_LINE_CHARS`] characters of up to 4 bytes, and one more; a `\r` they end
//! on is not counted, as it may begin the line's `\r\n`): those characters are then whole, and
//! the line is cut there, as a read of the whole file cuts it, with no line end (that lies past
//! the bound). A split line with fewer bytes in them, and
//! every line after the split, are not read; a read that would start there is refused
//! ([`PageError::PastScan`]).
//!
//! A NUL byte in the file's first [`READ_PAGE_BINARY_PROBE_BYTES`] bytes, or in a line of the
//! page, refuses the read: the file is not text. Bytes that are not UTF-8 read as U+FFFD.

use std::sync::Arc;

use advance_shared_types::traits::EventBusEmit;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, BufReader};
use tokio::sync::Semaphore;

use crate::error::FsError;
use crate::events::{emit_fs_event, FsEvent, FsSource};
use crate::host_fn::{map_io_error, resolve_via_blocking, validate_path_param};
use crate::resolver::VirtualPathResolver;

/// The longest line a page carries whole, in characters.
pub const READ_PAGE_MAX_LINE_CHARS: usize = 2000;
/// What a line cut at [`READ_PAGE_MAX_LINE_CHARS`] characters ends with in its page.
pub const READ_PAGE_CUT_MARK: &str = " [… cut]";
/// How much of the file's start is probed for a NUL byte.
pub const READ_PAGE_BINARY_PROBE_BYTES: usize = 8 * 1024;
/// The most bytes of a file a read scans: 64 MiB.
pub const READ_PAGE_SCAN_BYTES: u64 = 64 * 1024 * 1024;
/// The bytes of a page line kept while it is read: room for [`READ_PAGE_MAX_LINE_CHARS`]
/// characters of up to 4 bytes each, and one more byte, so a longer line is known to be longer.
const LINE_KEEP_BYTES: usize = READ_PAGE_MAX_LINE_CHARS * 4 + 1;
/// The read buffer.
const READ_BUFFER_BYTES: usize = 64 * 1024;

/// The lines a read asks for, and the room its page has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRequest {
    /// The page's first line, counted from 1 (0 reads as 1).
    pub offset: u64,
    /// The most lines the page holds (0 reads as 1).
    pub limit: u64,
    /// The most bytes the page's text takes, past its first line.
    pub max_bytes: usize,
}

/// A page of a text file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextPage {
    /// The page's lines as the file holds them, each with its line end; a cut line holds its
    /// first [`READ_PAGE_MAX_LINE_CHARS`] characters and [`READ_PAGE_CUT_MARK`].
    pub text: String,
    /// The page's first and last line (counted from 1); `None` for an empty file.
    pub lines: Option<(u64, u64)>,
    /// The lines the file holds; when it goes on past the bytes a read scans (`goes_on`), the
    /// lines a read reads in them: the whole lines, and the line the bound splits when it is
    /// read (see the module doc).
    pub total_lines: u64,
    /// The file goes on past the [`READ_PAGE_SCAN_BYTES`] a read scans: it holds at least
    /// `total_lines` lines, and no read reads past them.
    pub goes_on: bool,
    /// The page's lines that were cut.
    pub cut_lines: Vec<u64>,
    /// The page ended before `limit` lines at `max_bytes`: the line after it did not fit.
    pub budget_reached: bool,
}

/// Why a page could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PageError {
    /// The path, its resolution or the read failed.
    Fs(FsError),
    /// The file holds a NUL byte: it is not text.
    Binary,
    /// `offset` is past the file's last line.
    PastEnd { total_lines: u64 },
    /// `offset` is past the lines a read reads of the [`READ_PAGE_SCAN_BYTES`] it scans
    /// ([`TextPage::total_lines`]), in a file that goes on past them.
    PastScan { total_lines: u64 },
}

/// Read the page `request` asks for of the file `path` names for `agent_id`, under the path
/// checks of the agent's other reads, and report it as an `fs.read` of the page's bytes.
#[allow(clippy::too_many_arguments)]
pub async fn read_text_page(
    resolver: Arc<dyn VirtualPathResolver>,
    emitter: &dyn EventBusEmit,
    concurrency: &Semaphore,
    agent_id: &str,
    trace_id: &str,
    path: &str,
    request: PageRequest,
) -> Result<TextPage, PageError> {
    validate_path_param(path).map_err(PageError::Fs)?;
    // The permit is taken after the cheap check and held for the disk work, as every fs
    // handler holds its own.
    let _permit = concurrency.acquire().await.map_err(|_| {
        PageError::Fs(FsError::IoError(
            "fs.read concurrency semaphore closed".into(),
        ))
    })?;
    let physical = resolve_via_blocking(resolver, agent_id.to_string(), path.to_string(), false)
        .await
        .map_err(PageError::Fs)?;
    let file = tokio::fs::File::open(&physical)
        .await
        .map_err(|e| PageError::Fs(map_io_error(&e)))?;
    let page = read_page_from(BufReader::with_capacity(READ_BUFFER_BYTES, file), request).await?;
    emit_fs_event(
        emitter,
        agent_id,
        trace_id,
        FsEvent::Read {
            agent_id: agent_id.to_string(),
            path: path.to_string(),
            source: FsSource::Private,
            size: page.text.len(),
        },
    );
    Ok(page)
}

/// The page builder: the lines as they end, in order.
struct PageBuilder {
    request: PageRequest,
    text: String,
    lines: Option<(u64, u64)>,
    cut_lines: Vec<u64>,
    budget_reached: bool,
    /// Lines may still join the page.
    open: bool,
}

impl PageBuilder {
    fn new(request: PageRequest) -> Self {
        Self {
            request,
            text: String::new(),
            lines: None,
            cut_lines: Vec::new(),
            budget_reached: false,
            open: true,
        }
    }

    /// Whether line `line` belongs to the page, if it fits.
    fn wants(&self, line: u64) -> bool {
        self.open && line >= self.request.offset
    }

    /// Line `line` ended: `kept` holds its first bytes (without its line end), `longer` says
    /// the line went on past them, `line_end` is how it ended (empty at the end of the file),
    /// `nul` that it holds a NUL byte, which refuses the read when the line is in the page.
    fn finish(
        &mut self,
        line: u64,
        kept: &[u8],
        longer: bool,
        line_end: &str,
        nul: bool,
    ) -> Result<(), PageError> {
        let content = String::from_utf8_lossy(kept);
        let cut = longer || content.chars().count() > READ_PAGE_MAX_LINE_CHARS;
        let mut piece = if cut {
            let end = content
                .char_indices()
                .nth(READ_PAGE_MAX_LINE_CHARS)
                .map_or(content.len(), |(i, _)| i);
            let mut s = content[..end].to_string();
            s.push_str(READ_PAGE_CUT_MARK);
            s
        } else {
            content.into_owned()
        };
        piece.push_str(line_end);
        if self.lines.is_some() && self.text.len() + piece.len() > self.request.max_bytes {
            self.budget_reached = true;
            self.open = false;
            return Ok(());
        }
        if nul {
            return Err(PageError::Binary);
        }
        self.text.push_str(&piece);
        let first = self.lines.map_or(line, |(first, _)| first);
        self.lines = Some((first, line));
        if cut {
            self.cut_lines.push(line);
        }
        if line - first + 1 >= self.request.limit {
            self.open = false;
        }
        Ok(())
    }
}

/// [`read_text_page`] on an open reader.
pub(crate) async fn read_page_from<R: AsyncBufRead + Unpin>(
    reader: R,
    request: PageRequest,
) -> Result<TextPage, PageError> {
    read_page_within(reader, request, READ_PAGE_SCAN_BYTES).await
}

/// [`read_page_from`], scanning at most `scan_bytes` of the reader.
async fn read_page_within<R: AsyncBufRead + Unpin>(
    mut reader: R,
    request: PageRequest,
    scan_bytes: u64,
) -> Result<TextPage, PageError> {
    let request = PageRequest {
        offset: request.offset.max(1),
        limit: request.limit.max(1),
        max_bytes: request.max_bytes,
    };
    let mut page = PageBuilder::new(request);
    // The line the next byte belongs to, and the bytes of it read so far.
    let mut line: u64 = 1;
    let mut line_started = false;
    // Where in the file that line began.
    let mut line_start: u64 = 0;
    // A page line's first bytes, without its line end, whether it went on past them, its last
    // byte, and whether it holds a NUL byte.
    let mut kept: Vec<u8> = Vec::new();
    let mut longer = false;
    let mut last_byte: Option<u8> = None;
    let mut nul = false;
    let mut probed = 0usize;
    let mut scanned: u64 = 0;
    let mut goes_on = false;
    // The last byte scanned.
    let mut last_scanned: Option<u8> = None;
    loop {
        let buf = reader
            .fill_buf()
            .await
            .map_err(|e| PageError::Fs(map_io_error(&e)))?;
        if buf.is_empty() {
            break;
        }
        if scanned >= scan_bytes {
            goes_on = true;
            break;
        }
        let room = usize::try_from(scan_bytes - scanned).unwrap_or(usize::MAX);
        let n = buf.len().min(room);
        let buf = &buf[..n];
        last_scanned = buf.last().copied();
        if probed < READ_PAGE_BINARY_PROBE_BYTES {
            let take = (READ_PAGE_BINARY_PROBE_BYTES - probed).min(n);
            if buf[..take].contains(&0) {
                return Err(PageError::Binary);
            }
            probed += take;
        }
        let mut at = 0;
        while at < n {
            let newline = buf[at..].iter().position(|&b| b == b'\n').map(|i| at + i);
            let end = newline.unwrap_or(n);
            if !line_started {
                line_start = scanned + at as u64;
            }
            line_started = true;
            if page.wants(line) {
                let bytes = &buf[at..end];
                nul |= bytes.contains(&0);
                if let Some(&last) = bytes.last() {
                    last_byte = Some(last);
                }
                let room = LINE_KEEP_BYTES.saturating_sub(kept.len());
                kept.extend_from_slice(&bytes[..bytes.len().min(room)]);
                longer |= bytes.len() > room;
            }
            match newline {
                Some(nl) => {
                    if page.wants(line) {
                        // A `\r` before the `\n` is the line's end, as the file holds it. A line
                        // that went on past its kept bytes keeps them whole.
                        let crlf = last_byte == Some(b'\r');
                        if crlf && !longer {
                            kept.pop();
                        }
                        let line_end = if crlf { "\r\n" } else { "\n" };
                        page.finish(line, &kept, longer, line_end, nul)?;
                    }
                    kept.clear();
                    longer = false;
                    last_byte = None;
                    nul = false;
                    line += 1;
                    line_started = false;
                    at = nl + 1;
                }
                None => at = n,
            }
        }
        reader.consume(n);
        scanned += n as u64;
    }
    // The file's last line, with no line end; or the line the scan's bound split. That one is
    // read only when at least LINE_KEEP_BYTES of its bytes lie in the bound: they hold more than
    // READ_PAGE_MAX_LINE_CHARS characters, so it is cut, as a read of the whole file cuts it, and
    // its page piece is the one that read gives, but for the line end past the bound. A `\r` the
    // bound ends on is not counted: it may begin the line's `\r\n`, which that read does not
    // count either. Whether it counts as a line does not depend on the page asked for.
    if line_started {
        let mut in_bound = scanned.saturating_sub(line_start);
        if goes_on && last_scanned == Some(b'\r') {
            in_bound = in_bound.saturating_sub(1);
        }
        let readable = !goes_on || in_bound >= LINE_KEEP_BYTES as u64;
        if readable {
            if page.wants(line) {
                page.finish(line, &kept, longer || goes_on, "", nul)?;
            }
            line += 1;
        }
    }
    let total_lines = line - 1;
    if page.lines.is_none() {
        if goes_on {
            return Err(PageError::PastScan { total_lines });
        }
        if request.offset > total_lines.max(1) {
            return Err(PageError::PastEnd { total_lines });
        }
    }
    Ok(TextPage {
        text: page.text,
        lines: page.lines,
        total_lines,
        goes_on,
        cut_lines: page.cut_lines,
        budget_reached: page.budget_reached,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(offset: u64, limit: u64, max_bytes: usize) -> PageRequest {
        PageRequest {
            offset,
            limit,
            max_bytes,
        }
    }

    async fn page(bytes: &[u8], request: PageRequest) -> Result<TextPage, PageError> {
        read_page_from(bytes, request).await
    }

    /// A reader that hands its bytes out a few at a time, so lines span buffers.
    struct Trickle<'a> {
        bytes: &'a [u8],
        step: usize,
    }

    impl tokio::io::AsyncRead for Trickle<'_> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let this = self.get_mut();
            let take = this.step.min(this.bytes.len()).min(buf.remaining());
            buf.put_slice(&this.bytes[..take]);
            this.bytes = &this.bytes[take..];
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn numbered(n: u64) -> String {
        (1..=n).map(|i| format!("line {i}\n")).collect()
    }

    #[tokio::test]
    async fn a_small_file_is_one_page_as_it_stands() {
        let p = page(b"a\nb\r\nc", req(1, 2000, 1 << 20)).await.unwrap();
        assert_eq!(p.text, "a\nb\r\nc");
        assert_eq!(p.lines, Some((1, 3)));
        assert_eq!(p.total_lines, 3);
        assert!(p.cut_lines.is_empty());
        assert!(!p.budget_reached);
    }

    #[tokio::test]
    async fn a_page_holds_limit_lines_from_offset_and_counts_them_all() {
        let file = numbered(5000);
        let p = page(file.as_bytes(), req(2001, 2000, 1 << 20))
            .await
            .unwrap();
        assert_eq!(p.lines, Some((2001, 4000)));
        assert_eq!(p.total_lines, 5000);
        assert!(p.text.starts_with("line 2001\n"));
        assert!(p.text.ends_with("line 4000\n"));
        assert!(!p.budget_reached);
        let last = page(file.as_bytes(), req(4001, 2000, 1 << 20))
            .await
            .unwrap();
        assert_eq!(last.lines, Some((4001, 5000)));
    }

    #[tokio::test]
    async fn a_page_ends_at_the_budget_after_a_whole_line() {
        let file = numbered(100);
        // "line 1\n" .. "line 9\n" take 7 bytes each.
        let p = page(file.as_bytes(), req(1, 2000, 20)).await.unwrap();
        assert_eq!(p.text, "line 1\nline 2\n");
        assert_eq!(p.lines, Some((1, 2)));
        assert!(p.budget_reached);
        assert_eq!(p.total_lines, 100);
    }

    #[tokio::test]
    async fn the_first_line_is_in_the_page_past_the_budget() {
        let p = page(b"a long first line\nb\n", req(1, 10, 4))
            .await
            .unwrap();
        assert_eq!(p.text, "a long first line\n");
        assert_eq!(p.lines, Some((1, 1)));
        assert!(p.budget_reached);
    }

    #[tokio::test]
    async fn a_line_that_fills_the_budget_exactly_is_in_the_page() {
        let p = page(b"ab\ncd\n", req(1, 10, 6)).await.unwrap();
        assert_eq!(p.lines, Some((1, 2)));
        assert!(!p.budget_reached);
    }

    #[tokio::test]
    async fn a_long_line_is_cut_and_keeps_its_line_end() {
        let long = "é".repeat(READ_PAGE_MAX_LINE_CHARS + 5);
        let file = format!("short\n{long}\r\nafter");
        let p = page(file.as_bytes(), req(1, 10, 1 << 20)).await.unwrap();
        let cut = format!(
            "{}{READ_PAGE_CUT_MARK}\r\n",
            "é".repeat(READ_PAGE_MAX_LINE_CHARS)
        );
        assert_eq!(p.text, format!("short\n{cut}after"));
        assert_eq!(p.cut_lines, vec![2]);
        // A line of exactly the limit stands.
        let exact = "x".repeat(READ_PAGE_MAX_LINE_CHARS);
        let p = page(exact.as_bytes(), req(1, 10, 1 << 20)).await.unwrap();
        assert_eq!(p.text, exact);
        assert!(p.cut_lines.is_empty());
    }

    #[tokio::test]
    async fn a_line_far_past_the_kept_bytes_is_cut_without_holding_it() {
        let file = format!("{}\nnext\n", "y".repeat(READ_BUFFER_BYTES * 3));
        let p = page(file.as_bytes(), req(1, 10, 1 << 20)).await.unwrap();
        assert_eq!(
            p.text,
            format!(
                "{}{READ_PAGE_CUT_MARK}\nnext\n",
                "y".repeat(READ_PAGE_MAX_LINE_CHARS)
            )
        );
        assert_eq!(p.total_lines, 2);
    }

    #[tokio::test]
    async fn lines_that_span_buffers_read_the_same() {
        let file = format!("{}ab\r\ncd\n{}", numbered(3), "z".repeat(2100));
        let whole = page(file.as_bytes(), req(2, 10, 1 << 20)).await.unwrap();
        for step in [1, 2, 3, 7] {
            let reader = BufReader::with_capacity(
                step,
                Trickle {
                    bytes: file.as_bytes(),
                    step,
                },
            );
            assert_eq!(
                read_page_from(reader, req(2, 10, 1 << 20)).await.unwrap(),
                whole,
                "step {step}"
            );
        }
        assert_eq!(whole.cut_lines, vec![6]);
        assert_eq!(whole.total_lines, 6);
    }

    #[tokio::test]
    async fn an_empty_file_is_an_empty_page_and_an_offset_past_the_end_is_refused() {
        let p = page(b"", req(1, 10, 100)).await.unwrap();
        assert_eq!(p.lines, None);
        assert_eq!(p.total_lines, 0);
        assert_eq!(
            page(b"", req(2, 10, 100)).await,
            Err(PageError::PastEnd { total_lines: 0 })
        );
        assert_eq!(
            page(b"a\nb\n", req(3, 10, 100)).await,
            Err(PageError::PastEnd { total_lines: 2 })
        );
        // Offset 0 and limit 0 read as 1.
        let p = page(b"a\nb\n", req(0, 0, 100)).await.unwrap();
        assert_eq!((p.text.as_str(), p.lines), ("a\n", Some((1, 1))));
    }

    #[tokio::test]
    async fn a_nul_byte_refuses_the_read() {
        assert_eq!(
            page(b"ab\0cd", req(1, 10, 100)).await,
            Err(PageError::Binary)
        );
        // In the probe, a NUL refuses the read though its line is not on the page.
        assert_eq!(
            page(b"a\0b\nc\n", req(2, 10, 100)).await,
            Err(PageError::Binary)
        );
        // Past the probe, a NUL in a page line refuses it, and one in a line before it does not.
        let mut file = "t\n".repeat(READ_PAGE_BINARY_PROBE_BYTES).into_bytes();
        file.extend_from_slice(b"x\0y\nlast\n");
        let nul_line = READ_PAGE_BINARY_PROBE_BYTES as u64 + 1;
        assert_eq!(
            page(&file, req(nul_line, 10, 1 << 20)).await,
            Err(PageError::Binary)
        );
        let after = page(&file, req(nul_line + 1, 10, 1 << 20)).await.unwrap();
        assert_eq!(after.text, "last\n");
    }

    /// A NUL byte in the line after a page that ended at its budget is in no line of the page.
    #[tokio::test]
    async fn a_nul_byte_past_the_page_does_not_refuse_it() {
        let mut file = "t\n".repeat(READ_PAGE_BINARY_PROBE_BYTES).into_bytes();
        file.extend_from_slice(b"x\0y\n");
        let from = READ_PAGE_BINARY_PROBE_BYTES as u64 - 1;
        // Lines `from` and `from + 1` ("t\n" each) fill the budget; the NUL line does not fit.
        let p = page(&file, req(from, 10, 4)).await.unwrap();
        assert_eq!(p.text, "t\nt\n");
        assert!(p.budget_reached);
    }

    /// A cut line keeps its `\r\n` however long it is.
    #[tokio::test]
    async fn a_cut_line_far_past_its_kept_bytes_keeps_its_crlf() {
        let file = format!("{}\r\nnext", "y".repeat(LINE_KEEP_BYTES + 10));
        let p = page(file.as_bytes(), req(1, 10, 1 << 20)).await.unwrap();
        assert_eq!(
            p.text,
            format!(
                "{}{READ_PAGE_CUT_MARK}\r\nnext",
                "y".repeat(READ_PAGE_MAX_LINE_CHARS)
            )
        );
        // The `\r` alone in a buffer of its own, the `\n` in the next.
        let reader = BufReader::with_capacity(
            1,
            Trickle {
                bytes: file.as_bytes(),
                step: 1,
            },
        );
        assert_eq!(
            read_page_from(reader, req(1, 10, 1 << 20)).await.unwrap(),
            p
        );
    }

    /// A read scans a bounded part of the file: its page and its count come from the whole
    /// lines in it; the line the bound splits and those after it are not read.
    #[tokio::test]
    async fn a_read_scans_a_bounded_part_of_the_file() {
        // "line 1\n" .. "line 9\n" take 7 bytes each: 30 bytes hold four whole lines and the
        // start of a fifth.
        let file = numbered(9);
        let scan = |request: PageRequest| read_page_within(file.as_bytes(), request, 30);
        let p = scan(req(1, 2, 1 << 20)).await.unwrap();
        assert_eq!(p.lines, Some((1, 2)));
        assert_eq!((p.total_lines, p.goes_on), (4, true));
        let p = scan(req(3, 10, 1 << 20)).await.unwrap();
        assert_eq!(p.text, "line 3\nline 4\n");
        assert_eq!((p.total_lines, p.goes_on), (4, true));
        for offset in [5, 9, 20] {
            assert_eq!(
                scan(req(offset, 10, 1 << 20)).await,
                Err(PageError::PastScan { total_lines: 4 }),
                "offset {offset}"
            );
        }
        // A file that ends at the bound is whole.
        let p = read_page_within(&file.as_bytes()[..28], req(1, 10, 1 << 20), 28)
            .await
            .unwrap();
        assert_eq!((p.total_lines, p.goes_on), (4, false));
        // So is one shorter than it.
        let p = page(file.as_bytes(), req(1, 10, 1 << 20)).await.unwrap();
        assert_eq!((p.total_lines, p.goes_on), (9, false));
    }

    #[tokio::test]
    async fn a_line_the_bound_splits_is_read_cut_when_enough_of_it_is_in_the_bound() {
        // One line longer than the bound: its first characters are read, cut.
        let long = "x".repeat(9_000);
        let p = read_page_within(long.as_bytes(), req(1, 10, 1 << 20), 8_500)
            .await
            .unwrap();
        assert_eq!(p.lines, Some((1, 1)));
        assert_eq!(
            p.text,
            format!(
                "{}{READ_PAGE_CUT_MARK}",
                "x".repeat(READ_PAGE_MAX_LINE_CHARS)
            )
        );
        assert_eq!((p.total_lines, p.goes_on), (1, true));
        assert_eq!(p.cut_lines, vec![1]);
        assert_eq!(
            read_page_within(long.as_bytes(), req(2, 10, 1 << 20), 8_500).await,
            Err(PageError::PastScan { total_lines: 1 })
        );
        // It counts whatever page is asked for.
        let file = format!("a\n{long}");
        let p = read_page_within(file.as_bytes(), req(1, 1, 1 << 20), 8_500)
            .await
            .unwrap();
        assert_eq!((p.lines, p.total_lines), (Some((1, 1)), 2));
        // A split line with fewer of its bytes in the bound is not read.
        let p = read_page_within(file.as_bytes(), req(1, 10, 1 << 20), 5_000)
            .await
            .unwrap();
        assert_eq!((p.lines, p.total_lines, p.goes_on), (Some((1, 1)), 1, true));
        assert_eq!(
            read_page_within(file.as_bytes(), req(2, 10, 1 << 20), 5_000).await,
            Err(PageError::PastScan { total_lines: 1 })
        );
        // The threshold, to the byte: 2000 characters of 4 bytes and one byte more are read cut;
        // the 2000 characters alone are not, as they may be the whole line.
        let wide = "\u{1F600}".repeat(READ_PAGE_MAX_LINE_CHARS);
        let file = format!("{wide}x{}", "y".repeat(100));
        let bound = LINE_KEEP_BYTES as u64;
        let p = read_page_within(file.as_bytes(), req(1, 10, 1 << 20), bound)
            .await
            .unwrap();
        assert_eq!(p.text, format!("{wide}{READ_PAGE_CUT_MARK}"));
        assert_eq!((p.total_lines, p.cut_lines), (1, vec![1]));
        assert_eq!(
            read_page_within(file.as_bytes(), req(1, 10, 1 << 20), bound - 1).await,
            Err(PageError::PastScan { total_lines: 0 })
        );
        // A `\r` the bound ends on may begin the line's end: 2000 such characters and `\r\n`
        // are a whole line, which the bound does not show cut.
        let file = format!("{wide}\r\nnext");
        assert_eq!(
            read_page_within(file.as_bytes(), req(1, 10, 1 << 20), bound).await,
            Err(PageError::PastScan { total_lines: 0 })
        );
        let whole = page(file.as_bytes(), req(1, 10, 1 << 20)).await.unwrap();
        assert_eq!(whole.text, format!("{wide}\r\nnext"));
        assert!(whole.cut_lines.is_empty());
    }

    #[tokio::test]
    async fn bytes_that_are_not_utf8_read_as_replacement_characters() {
        let p = page(b"caf\xe9\n", req(1, 10, 100)).await.unwrap();
        assert_eq!(p.text, "caf\u{fffd}\n");
    }
}

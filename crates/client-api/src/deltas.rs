//! Tee T2 — CONTRACT-235 `LlmDeltaHub` over the CONTRACT-234 `LlmDeltaSink` port (§2.4).
//!
//! The hub owns the bounded per-(agent, stream_key) delta buffer, the egress release
//! frontier (hold-to-the-end scan discipline), the release-gated read path, and the
//! subscriber semaphore. The WS pump + scope-gated subscribe handler land in tee slice 2;
//! everything here is transport-agnostic sync core (the `publish` hot path never awaits).
//!
//! Normative mechanism: MODULE-020 §2.4 pins (i)–(xv), §2.11 LLM-delta rows, §2.12
//! `LlmDeltaHub` owned-state row, §3.8 T2 decisions; port invariants 1/2/3/3b/4/5/6 in
//! `shared-types/src/traits.rs`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use advance_shared_types::security_validator::{LeakDetector, ScanContext, ScanResult};
use advance_shared_types::traits::{LlmDeltaEvent, LlmDeltaFrame, LlmDeltaSink, LlmTerminalReason};

use crate::clock::Clock;
use crate::cursor::{
    encode_delta_cursor_body, ClientCursorCodec, OpenedSeal, SealPurpose, SEAL_TAG_DELTA_CURSOR,
};
use crate::envelope::{ClientError, ClientErrorCode};

// ─────────────────────────────────────────────────────────────────────────
// §2.11 operational constants (enforcement site)
// ─────────────────────────────────────────────────────────────────────────

/// Per-stream window: released + pending text bytes (≤256 KiB). Pending alone reaching this
/// bound triggers the pin-(iii) `Delta` drop (control frames exempt).
pub(crate) const DELTA_WINDOW_BYTES: usize = 256 * 1024;
/// Shared discontinuity budget (seen-range gaps ⊇ storage gaps). Counts GAPS, not seqs.
pub(crate) const DELTA_MAX_DISCONTINUITIES: usize = 1024;
/// Live-stream admission caps (checked ONLY at `Begin`).
pub(crate) const DELTA_GLOBAL_STREAM_CAP: usize = 64;
pub(crate) const DELTA_PER_AGENT_STREAM_CAP: usize = 8;
/// Lingering (terminated, replay-serving) entry cap; overflow displaces the OLDEST.
pub(crate) const DELTA_LINGERING_CAP: usize = 64;
/// Coalesced dropped-seq ranges per stream; overflow merges (over-report, never under).
pub(crate) const DELTA_DROPPED_RANGES_CAP: usize = 64;
/// Egress scan step bound: the release candidate is the maximal prefix of pending WHOLE
/// frames within this bound, or ONE larger frame alone.
pub(crate) const DELTA_SCAN_STEP_BYTES: usize = 64 * 1024;
/// The most a scan step may keep: a step that would keep this much or more degrades the span to
/// `Blocked` (closed-with-progress; never a stall). A step keeps whole frames, from the one its
/// hold begins in (a held redaction, its whole input), and the cap weighs them. It is one scan
/// step below the window, which caps pending with what a step keeps in it: a cap at the window
/// (cap-http's `MAX_HOLD_BYTES`, 256 KiB) is reached only when frames fill the window to the
/// byte, and otherwise the frames dropped at admission would stall the stream behind a hold
/// that never reaches it. Below the cap, a frame of up to one scan step always fits beside what
/// a step keeps. The stream's closing step, which the completed-match sweep settles, keeps
/// nothing, and the cap does not weigh it.
pub(crate) const DELTA_MAX_HOLD_BYTES: usize = DELTA_WINDOW_BYTES - DELTA_SCAN_STEP_BYTES;
/// Facade budget passed to the injected `decoded_hold_split` closure (§2.4 pin ii).
pub(crate) const DELTA_MAX_CANONICAL_BYTES: usize = 4 * 1024 * 1024;
/// Page assembly bound (multi-item); a single INDIVISIBLE item may exceed it and ships
/// alone on an oversized page (§2.4 page-bound exception).
pub(crate) const DELTA_PAGE_MAX_BYTES: usize = 64 * 1024;
/// Subscriber cap (RAII permits; transport maps overflow to `stream_backpressure` → 429).
pub(crate) const DELTA_SUBSCRIBER_CAP: usize = 4;
/// Bounded released-item index (the minted-item list is the replay index); overflow evicts
/// the released HEAD only (never unreleased bytes), recorded in the evicted ranges.
const DELTA_RELEASED_ITEMS_CAP: usize = 8192;

/// Slice-2 pump timing constants, pinned at the enforcement site (§2.11 rows; U-17 leg (i)
/// asserts CADENCE ≤ 5s ∧ 2×CADENCE + ALLOWANCE ≤ REAUTH_MAX_AGE ≤ 15s). NOT
/// operator-configurable; test override only behind the `test-support` feature.
pub(crate) const DELTA_PUMP_CADENCE: Duration = Duration::from_secs(5);
pub(crate) const DELTA_PUMP_REAUTH_MAX_AGE: Duration = Duration::from_secs(15);
pub(crate) const DELTA_PUMP_ALLOWANCE: Duration = Duration::from_secs(1);
/// Terminal linger (~30 s): lazy-evicted on read past the deadline; post-terminal
/// publishes do NOT re-arm it (§2.4 round 12).
pub(crate) const DELTA_TERMINAL_LINGER: Duration = Duration::from_secs(30);

/// The `stream_id` slot fed to the cursor codec AAD for delta cursors (the stream identity
/// itself rides INSIDE the sealed body, both-or-neither, so `open` needs no prior key).
pub const DELTA_CURSOR_STREAM_DOMAIN: &str = "llm-deltas";

/// §2.4 pin (xv): THE canonical client-facing absent-semantics string, provenance-token-free.
/// Pinned byte-exactly onto all five `conformance/fixtures/*/surface.json` (the G-1 ship gate
/// compares THIS string) and stated in `sdk-artifacts/README.md`.
pub const LLM_DELTA_ABSENT_NOTE: &str = "An absent stream that this surface previously served \
will never be served again; a stream key you have never received content for reads absent with \
no delivery promise.";

// ─────────────────────────────────────────────────────────────────────────
// Observer seam (§2.4 pin xiv) — the only telemetry; static kinds, never raw text.
// ─────────────────────────────────────────────────────────────────────────

/// Fail-closed drop observations witnessable only through the injected observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubEvent {
    /// A residual nonzero live hold was dropped fail-closed at an entry's final eviction.
    ResidualHoldDropped,
    /// A frame for an unknown/refused key (or an over-cap / duplicate `Begin`) was discarded.
    RefusedStreamDiscard,
    /// A `Terminal` carried a non-finite `cost_usd`; serialized as `Some` + `0.0`.
    NonFiniteCost,
    /// Pending content accepted after linger expiry was evicted unread.
    EvictedUnreadPending,
}

/// Injected hold-geometry closure (composition root wraps
/// `cap_http::canonical_facade::decoded_hold_split`): returns the SPLIT point;
/// hold = input len − split. `Err` fails closed (`Blocked`-advance).
pub type DeltaHoldSplit = Arc<dyn Fn(&[u8], usize) -> Result<usize, ()> + Send + Sync>;
/// Injected completed-match sweep (composition root wraps
/// `cap_http::canonical_facade::decoded_region_has_completed_match`, the wire layer's EOF
/// rule): does the input hold a COMPLETED Block/Redact match? Consulted only at the end of a
/// complete stream, before the tail it held back is released. `Err` fails closed (`Blocked`).
pub type DeltaCompletedMatchSweep = Arc<dyn Fn(&[u8], usize) -> Result<bool, ()> + Send + Sync>;
/// Injected end-growth check for the input of a redaction, which a step releases whole
/// (composition root wraps `cap_http::canonical_facade::decoded_end_can_grow`): can the input's
/// END still grow into a Block/Redact match (a possible secret's start running on to it, or a
/// match a further byte extends), a match a later byte closed left out? `Err` fails closed
/// (`Blocked`). Without it the hold split stands in; cap-http's holds a completed match too, so
/// a redaction would then wait for the stream's closing step.
pub type DeltaEndCanGrow = Arc<dyn Fn(&[u8], usize) -> Result<bool, ()> + Send + Sync>;
/// Injected observer (production: tracing-backed at the cli root; absent ⇒ no-op).
pub type DeltaObserver = Arc<dyn Fn(HubEvent) + Send + Sync>;

// ─────────────────────────────────────────────────────────────────────────
// Wire DTOs (serde, snake_case, deny_unknown_fields). NO not_teed_count field
// (ADR 2026-08-03 B1: producer-side tee suppression is unobservable here).
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct LlmDeltaPage {
    pub stream_key: String,
    pub agent_id: String,
    pub run_id: Option<String>,
    pub from_seq: u64,
    pub to_seq: u64,
    pub deltas: Vec<LlmDeltaItem>,
    pub dropped_count: u32,
    pub rejected_count: u32,
    pub redacted_count: u32,
    pub warned_count: u32,
    pub page_limit_reached: bool,
    pub absent: bool,
    pub cursor: Option<LlmDeltaCursor>,
    pub terminal: Option<LlmDeltaTerminal>,
}

/// One wire item: a verbatim per-seq delta (`from_seq == to_seq`) or a synthetic
/// seq-RANGE replacement entry (ADR Correction §C-A3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct LlmDeltaItem {
    pub from_seq: u64,
    pub to_seq: u64,
    pub text: String,
}

/// Ships on every page assembled after the `Terminal` frame ARRIVES (a settlement
/// watermark decoupled from the release frontier — §2.4 pin xi).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct LlmDeltaTerminal {
    pub seq: u64,
    pub reason: String,
    pub usage: Option<LlmDeltaUsage>,
}

/// Wire usage. A non-finite `cost_usd` serializes as `Some` with `0.0` (+ observer
/// [`HubEvent::NonFiniteCost`]) — never flips `usage` to `None`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct LlmDeltaUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
}

/// Plain (unsealed) cursor DTO; the sealed form rides [`seal_delta_cursor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct LlmDeltaCursor {
    pub stream_key: String,
    pub from_cursor: u64,
}

/// The WIRE form of a delta page (what the WS pump sends): identical to [`LlmDeltaPage`]
/// except `cursor` carries the AEAD-SEALED reconnect token (`SealPurpose::DeltaCursor`,
/// minted at the last included item's boundary — pin ix: cursors mint ONLY at wire-item
/// boundaries) instead of the plain DTO. `None` when no item shipped or when no cursor
/// codec is wired (fail closed: page without a resume token, never a plain cursor).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct LlmDeltaWirePage {
    pub stream_key: String,
    pub agent_id: String,
    pub run_id: Option<String>,
    pub from_seq: u64,
    pub to_seq: u64,
    pub deltas: Vec<LlmDeltaItem>,
    pub dropped_count: u32,
    pub rejected_count: u32,
    pub redacted_count: u32,
    pub warned_count: u32,
    pub page_limit_reached: bool,
    pub absent: bool,
    pub cursor: Option<String>,
    pub terminal: Option<LlmDeltaTerminal>,
}

impl LlmDeltaWirePage {
    /// Convert a hub page to the wire form, sealing the item-boundary cursor. A seal failure
    /// (or an absent codec) drops the cursor, never the page.
    pub fn seal_from(page: LlmDeltaPage, codec: Option<&dyn ClientCursorCodec>) -> Self {
        let cursor = page.cursor.as_ref().and_then(|c| {
            codec.and_then(|codec| seal_delta_cursor(codec, &c.stream_key, c.from_cursor).ok())
        });
        Self {
            stream_key: page.stream_key,
            agent_id: page.agent_id,
            run_id: page.run_id,
            from_seq: page.from_seq,
            to_seq: page.to_seq,
            deltas: page.deltas,
            dropped_count: page.dropped_count,
            rejected_count: page.rejected_count,
            redacted_count: page.redacted_count,
            warned_count: page.warned_count,
            page_limit_reached: page.page_limit_reached,
            absent: page.absent,
            cursor,
            terminal: page.terminal,
        }
    }
}

/// Inbound WS Text-frame request selecting/resuming a delta stream. Stream selection rides
/// ONLY this frame — never the upgrade query string. `from_cursor` is the sealed token from a
/// prior page; its sealed body carries BOTH `{stream_key, seq}` (both-or-neither) and the
/// decoded `stream_key` must equal the presented plaintext one.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct LlmDeltaStreamRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_cursor: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────
// Timing (test-overridable behind `test-support`)
// ─────────────────────────────────────────────────────────────────────────

/// Effective hub/pump timing. Defaults are the §2.11 constants above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaTiming {
    pub cadence: Duration,
    pub reauth_max_age: Duration,
    pub allowance: Duration,
    pub linger: Duration,
}

impl Default for DeltaTiming {
    fn default() -> Self {
        Self {
            cadence: DELTA_PUMP_CADENCE,
            reauth_max_age: DELTA_PUMP_REAUTH_MAX_AGE,
            allowance: DELTA_PUMP_ALLOWANCE,
            linger: DELTA_TERMINAL_LINGER,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Re-auth deadline anchor (U-14): pure state machine the slice-2 pump drives.
// ─────────────────────────────────────────────────────────────────────────

/// Start-anchored revocation-cut deadline (§2.4, corrected 2026-08-05): the anchor is the
/// BEAT-START timestamp of the last SUCCESSFUL full-`handle()` re-auth (completion-anchoring
/// would add the check's own latency and lose the ≤15 s bound). The subscribe-time seed
/// `handle()` pass is the INITIAL anchor, so the deadline is well-defined before any beat
/// completes. A failed or saturated beat never refreshes the anchor (saturation fails CLOSED).
///
/// Unit-agnostic: the anchor and window are an abstract monotonic `u64` tick count. THIS is the
/// production revocation-cut state machine — the tee-T2 pump ([`crate::transport`]) drives it in
/// nanosecond ticks (mapping to/from `tokio::time::Instant` at the `sleep_until` boundary only),
/// and U-14 witnesses the exact same [`seed`](Self::seed) /
/// [`record_success_start`](Self::record_success_start) / [`must_cut`](Self::must_cut) /
/// [`deadline`](Self::deadline) methods in millisecond ticks. There is no parallel inline copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReauthDeadline {
    anchor_start: u64,
    max_age: u64,
}

impl ReauthDeadline {
    /// Seed with the subscribe-time `handle()` pass start tick and the deadline window.
    pub fn seed(seed_beat_start: u64, max_age: u64) -> Self {
        Self {
            anchor_start: seed_beat_start,
            max_age,
        }
    }

    /// Record a SUCCESSFUL re-auth by its beat-START tick. Monotonic (an out-of-order older
    /// success never regresses the anchor).
    pub fn record_success_start(&mut self, beat_start: u64) {
        self.anchor_start = self.anchor_start.max(beat_start);
    }

    /// True when the pump must cut: the last successful re-auth's START is older than the
    /// deadline window. Fires on or off the beat grid.
    pub fn must_cut(&self, now: u64) -> bool {
        now.saturating_sub(self.anchor_start) > self.max_age
    }

    /// The cut tick (anchor + window). The pump maps this to a `tokio::time::Instant` for its
    /// unconditional `sleep_until`; U-14 asserts it directly.
    pub fn deadline(&self) -> u64 {
        self.anchor_start.saturating_add(self.max_age)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Coalesced seq-range structures
// ─────────────────────────────────────────────────────────────────────────

/// Sorted, disjoint, non-adjacent inclusive seq ranges.
#[derive(Debug, Default, Clone)]
struct SeqRanges {
    ranges: Vec<(u64, u64)>,
}

impl SeqRanges {
    fn contains(&self, seq: u64) -> bool {
        let idx = self.ranges.partition_point(|&(lo, _)| lo <= seq);
        idx > 0 && self.ranges[idx - 1].1 >= seq
    }

    /// Would inserting `seq` create a NEW disjoint range (not inside, not adjacent)?
    fn is_new_range(&self, seq: u64) -> bool {
        if self.contains(seq) {
            return false;
        }
        let idx = self.ranges.partition_point(|&(lo, _)| lo <= seq);
        let touches_prev = idx > 0 && self.ranges[idx - 1].1.saturating_add(1) == seq;
        let touches_next = idx < self.ranges.len() && seq.saturating_add(1) == self.ranges[idx].0;
        !(touches_prev || touches_next)
    }

    fn insert(&mut self, seq: u64) {
        self.insert_span(seq, seq);
    }

    fn insert_span(&mut self, lo: u64, hi: u64) {
        debug_assert!(lo <= hi);
        let (mut new_lo, mut new_hi) = (lo, hi);
        let start = self
            .ranges
            .partition_point(|&(_, rhi)| rhi.saturating_add(1) < lo);
        let mut end = start;
        while end < self.ranges.len() && self.ranges[end].0 <= hi.saturating_add(1) {
            new_lo = new_lo.min(self.ranges[end].0);
            new_hi = new_hi.max(self.ranges[end].1);
            end += 1;
        }
        self.ranges
            .splice(start..end, std::iter::once((new_lo, new_hi)));
    }

    fn range_count(&self) -> usize {
        self.ranges.len()
    }

    /// Total seqs recorded at/above `from` (for page counter derivation).
    fn count_at_or_above(&self, from: u64) -> u64 {
        let mut total: u64 = 0;
        for &(lo, hi) in &self.ranges {
            if hi < from {
                continue;
            }
            let eff_lo = lo.max(from);
            total = total.saturating_add(hi - eff_lo + 1);
        }
        total
    }
}

/// Capped coalesced ranges; on overflow the two closest ranges MERGE — derived counts may
/// then OVER-report (the pinned direction) but never under-report.
#[derive(Debug, Default, Clone)]
struct BoundedRanges {
    inner: SeqRanges,
}

impl BoundedRanges {
    fn record_span(&mut self, lo: u64, hi: u64) {
        self.inner.insert_span(lo, hi);
        while self.inner.ranges.len() > DELTA_DROPPED_RANGES_CAP {
            let mut best = 0usize;
            let mut best_gap = u64::MAX;
            for i in 0..self.inner.ranges.len() - 1 {
                let gap = self.inner.ranges[i + 1].0 - self.inner.ranges[i].1;
                if gap < best_gap {
                    best_gap = gap;
                    best = i;
                }
            }
            let merged = (self.inner.ranges[best].0, self.inner.ranges[best + 1].1);
            self.inner
                .ranges
                .splice(best..best + 2, std::iter::once(merged));
        }
    }

    fn count_at_or_above(&self, from: u64) -> u64 {
        self.inner.count_at_or_above(from)
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Entry state
// ─────────────────────────────────────────────────────────────────────────

#[derive(Debug)]
struct PendingFrame {
    seq: u64,
    text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemKind {
    Verbatim,
    Warned,
    Redacted,
    Blocked,
}

#[derive(Debug)]
struct ReleasedItem {
    from_seq: u64,
    to_seq: u64,
    /// Actual seen seqs in the span (contiguous runs ⇒ exact).
    seq_count: u64,
    kind: ItemKind,
    text: String,
}

#[derive(Debug)]
struct EntryState {
    run_id: Option<String>,
    /// Seq-ordered pending frames (the natural per-frame `(seq, len)` queue, pin ix).
    pending: Vec<PendingFrame>,
    pending_bytes: usize,
    /// Live-hold boundary: pending frames with `seq <= hold_end_seq` are the retained hold
    /// from the previous scan step (they re-enter the next scan input).
    hold_end_seq: Option<u64>,
    /// Release-frontier floor in seq space: seqs below it are below-floor.
    floor: u64,
    /// Coalesced ranges of actually-PUBLISHED seqs (exact de-dup; shared 1024-gap budget).
    seen: SeqRanges,
    dropped: BoundedRanges,
    /// Seq spans of released items evicted from the window head (replay floor risen).
    evicted: BoundedRanges,
    /// The immutable shared release history (every subscriber sees identical bytes).
    released: VecDeque<ReleasedItem>,
    released_bytes: usize,
    terminal: Option<LlmDeltaTerminal>,
    /// The `seq` of the stream's first `Terminal`, when that one was complete: the stream's
    /// end. Its producer published every delta below it, its text whole, and publishes
    /// nothing after it.
    closes_at: Option<u64>,
    /// A committed step lost the scan's hold on the stream's text: it consumed its whole
    /// input (blocked, collapsed by a redaction, or over the hold cap), or it released text
    /// from an input that skipped a seq. The text after a consumed input may hold the rest
    /// of a secret whose start went with it, and a seq that fills the skipped one later
    /// would change the text that step judged (the hub drops it, `judged_to`, so the stream
    /// misses it). Such a stream never closes: its held tail stays held.
    scan_broken: bool,
    /// One past the last seq of the last step that released text. That step judged the text
    /// below it without any seq it skipped, and released part of it: a skipped seq that comes
    /// later is dropped and counted, as one below the floor is, so the text a reader puts
    /// together is the text the scan judged, in order. Admitted, it would join the held tail
    /// and be scanned without the released text before it, which may hold the start of a
    /// secret that the late seq completes.
    judged_to: u64,
    /// The hub evicted the stream (`finalize_evicted_entry`) and dropped the text it had not
    /// released, its held tail with it. A reader or a publisher that took the entry just
    /// before its removal may still reach it, but no scan of it releases anything more: the
    /// text that reaches it after the dropped tail would be scanned without that tail, and
    /// may hold the rest of a secret whose start went with it.
    finalized: bool,
    linger_deadline_ms: Option<u64>,
}

impl EntryState {
    fn new(run_id: Option<String>) -> Self {
        Self {
            run_id,
            pending: Vec::new(),
            pending_bytes: 0,
            hold_end_seq: None,
            floor: 0,
            seen: SeqRanges::default(),
            dropped: BoundedRanges::default(),
            evicted: BoundedRanges::default(),
            released: VecDeque::new(),
            released_bytes: 0,
            terminal: None,
            closes_at: None,
            scan_broken: false,
            judged_to: 0,
            finalized: false,
            linger_deadline_ms: None,
        }
    }

    /// Whether the hub took every seq below `end`: each was published and admitted, so none
    /// is missing and none was only dropped. `seen` records admitted seqs alone, exactly
    /// (sorted, coalesced, never merged across a gap), so that is one range from 0.
    fn took_every_seq_below(&self, end: u64) -> bool {
        self.seen
            .ranges
            .first()
            .is_some_and(|&(lo, hi)| lo == 0 && hi.saturating_add(1) >= end)
    }

    fn record_drop(&mut self, seq: u64) {
        self.dropped.record_span(seq, seq);
    }

    /// Enforce window/count bounds by consuming the RELEASED head only (pin iii: the window
    /// never evicts unreleased bytes). Evicted spans join the evicted ranges.
    fn evict_released_head_to_fit(&mut self) {
        while (self.released_bytes + self.pending_bytes > DELTA_WINDOW_BYTES
            || self.released.len() > DELTA_RELEASED_ITEMS_CAP)
            && !self.released.is_empty()
        {
            if let Some(item) = self.released.pop_front() {
                self.released_bytes -= item.text.len();
                self.evicted.record_span(item.from_seq, item.to_seq);
            }
        }
    }

    fn hold_frame_count(&self) -> usize {
        match self.hold_end_seq {
            Some(h) => self.pending.partition_point(|f| f.seq <= h),
            None => 0,
        }
    }
}

struct StreamEntry {
    agent_id: Arc<str>,
    /// First-`Terminal` latch (absorbs ONLY a second `Terminal`, never deltas). Atomic so the
    /// registry-lock path never needs the entry lock (one hub lock at a time).
    terminal_latched: AtomicBool,
    /// Per-entry single-advancer claim token (pin iv): lock-free CAS + RAII clear.
    claim: AtomicBool,
    state: Mutex<EntryState>,
}

/// RAII advancer-claim guard: drop clears the ATOMIC only — it never retakes the entry lock,
/// so an unwind through a panicking detector cannot wedge the claim (pin iv).
struct ClaimGuard<'a> {
    claim: &'a AtomicBool,
}

impl Drop for ClaimGuard<'_> {
    fn drop(&mut self) {
        self.claim.store(false, Ordering::Release);
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Registry
// ─────────────────────────────────────────────────────────────────────────

#[derive(Default)]
struct Registry {
    map: HashMap<Arc<str>, Arc<StreamEntry>>,
    admitted_global: usize,
    admitted_per_agent: HashMap<Arc<str>, usize>,
    /// Terminated-but-replayable entries, oldest first (cap 64; overflow displaces oldest).
    lingering: VecDeque<Arc<str>>,
}

/// RAII subscriber permit (cap 4). Released on ANY drop path, including panic unwinds.
pub struct DeltaSubscriberPermit {
    _permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for DeltaSubscriberPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeltaSubscriberPermit").finish()
    }
}

// ─────────────────────────────────────────────────────────────────────────
// The hub
// ─────────────────────────────────────────────────────────────────────────

/// CONTRACT-235 `LlmDeltaHub`: in-memory only, no background tasks, no timers. Entry
/// lifecycle Live → Terminal-arrived → lingering → absent (lazy linger eviction on read, or
/// lingering-cap displacement). Absent detector OR hold closure ⇒ releases nothing and
/// refuses subscriptions (fail closed).
pub struct LlmDeltaHub {
    detector: Option<Arc<dyn LeakDetector>>,
    hold_split: Option<DeltaHoldSplit>,
    completed_match_sweep: Option<DeltaCompletedMatchSweep>,
    end_can_grow: Option<DeltaEndCanGrow>,
    clock: Arc<dyn Clock>,
    observer: Option<DeltaObserver>,
    timing: DeltaTiming,
    registry: Mutex<Registry>,
    generation_tx: watch::Sender<u64>,
    generation_rx: watch::Receiver<u64>,
    subscribers: Arc<Semaphore>,
    #[cfg(feature = "test-support")]
    registry_acquisitions: std::sync::atomic::AtomicU64,
}

enum Disposition {
    /// Clean/Warned: release input frames wholly below `ceiling` (rounded OUTWARD to frame
    /// boundaries); the rest is retained as the live hold.
    Release { ceiling: usize, warned: bool },
    /// Redacted: the WHOLE input collapses; one synthetic item per contiguous seen run. Only
    /// when neither the replacement nor the end of its input could still grow into a secret,
    /// or at the stream's end once the sweep finds no completed match in the replacement.
    Collapse { replacement: String },
    /// Redacted, the replacement or the end of its input could still grow into a secret: the
    /// whole input joins the live hold, and the next step scans it again with the text after it.
    Hold,
    /// Blocked (incl. `scan_overflow`, facade `Err`, hold-cap overflow): drop the span
    /// fail-closed, count it, advance the frontier — never a stall.
    Blocked,
}

enum StepResult {
    /// Released or advanced (a release-commit) — bump the generation watch.
    Committed,
    /// The whole candidate joined the hold; nothing released. Keep stepping.
    HeldAll,
    /// No step possible (no pending beyond the hold).
    Idle,
}

impl LlmDeltaHub {
    /// Construct the hub. `detector`/`hold_split` are CONSTRUCTION dependencies (§2.4): a hub
    /// composed without either releases nothing and [`Self::subscribe`] refuses. Absent
    /// `observer` ⇒ no-op.
    pub fn new(
        detector: Option<Arc<dyn LeakDetector>>,
        hold_split: Option<DeltaHoldSplit>,
        clock: Arc<dyn Clock>,
        observer: Option<DeltaObserver>,
    ) -> Self {
        Self::build(
            detector,
            hold_split,
            clock,
            observer,
            DeltaTiming::default(),
        )
    }

    /// Timing-override ctor (witnesses drive linger/cadence without wall-clock sleeps).
    #[cfg(feature = "test-support")]
    pub fn with_timing(
        detector: Option<Arc<dyn LeakDetector>>,
        hold_split: Option<DeltaHoldSplit>,
        clock: Arc<dyn Clock>,
        observer: Option<DeltaObserver>,
        timing: DeltaTiming,
    ) -> Self {
        Self::build(detector, hold_split, clock, observer, timing)
    }

    /// U-17 leg (ii): the effective timing (default ctor ⇒ the §2.11 constants).
    #[cfg(feature = "test-support")]
    pub fn effective_timing(&self) -> DeltaTiming {
        self.timing
    }

    /// Crate-internal timing read (the WS pump derives its cadence/deadline/linger from the
    /// hub's effective timing — production = the §2.11 constants; tests override behind
    /// `test-support` only).
    pub(crate) fn timing(&self) -> DeltaTiming {
        self.timing
    }

    /// Registry-acquisition counter (U-7 witness).
    #[cfg(feature = "test-support")]
    pub fn registry_acquisition_count(&self) -> u64 {
        self.registry_acquisitions.load(Ordering::Relaxed)
    }

    fn build(
        detector: Option<Arc<dyn LeakDetector>>,
        hold_split: Option<DeltaHoldSplit>,
        clock: Arc<dyn Clock>,
        observer: Option<DeltaObserver>,
        timing: DeltaTiming,
    ) -> Self {
        let (generation_tx, generation_rx) = watch::channel(0u64);
        Self {
            detector,
            hold_split,
            completed_match_sweep: None,
            end_can_grow: None,
            clock,
            observer,
            timing,
            registry: Mutex::new(Registry::default()),
            generation_tx,
            generation_rx,
            subscribers: Arc::new(Semaphore::new(DELTA_SUBSCRIBER_CAP)),
            #[cfg(feature = "test-support")]
            registry_acquisitions: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Attach the completed-match sweep. With it, the tail a stream held back because it
    /// could begin a secret is released at the stream's end when all of these hold: its
    /// `Terminal` was complete; the hub took every seq below that end; no step consumed its
    /// whole input (a block, a redaction, a hold over its cap) or released text from an input
    /// that skipped a seq; the hub has not evicted the stream; and the sweep finds no
    /// completed match (cap-llm's EOF rule). Without it, such a tail is never released, as on
    /// a stream whose `Terminal` is not complete.
    pub fn with_completed_match_sweep(mut self, sweep: DeltaCompletedMatchSweep) -> Self {
        self.completed_match_sweep = Some(sweep);
        self
    }

    /// Attach the end-growth check a redaction's input is judged by ([`DeltaEndCanGrow`]).
    /// With it, a redaction collapses once neither its replacement nor the end of its input
    /// could still grow into a secret. Without it the hold split stands in, which with
    /// cap-http's geometry keeps a redaction to the stream's closing step.
    pub fn with_end_can_grow(mut self, grows: DeltaEndCanGrow) -> Self {
        self.end_can_grow = Some(grows);
        self
    }

    /// The ONE registry-map acquisition helper (pin C-10: `publish` performs exactly one).
    fn registry(&self) -> MutexGuard<'_, Registry> {
        #[cfg(feature = "test-support")]
        self.registry_acquisitions.fetch_add(1, Ordering::Relaxed);
        self.registry.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn observe(&self, event: HubEvent) {
        if let Some(obs) = &self.observer {
            obs(event);
        }
    }

    fn bump_generation(&self) {
        self.generation_tx.send_modify(|g| *g = g.wrapping_add(1));
    }

    /// Watch receiver: bumped by every accepted publish AND every release-commit (pin v).
    pub fn generation_watch(&self) -> watch::Receiver<u64> {
        self.generation_rx.clone()
    }

    /// Acquire a subscriber slot (cap 4, RAII). Fails closed with `module_unavailable` when
    /// the hub lacks its egress detector or hold-geometry closure; overflow maps to the
    /// EXISTING `stream_backpressure` (→ 429 at the transport, no new error code).
    pub fn subscribe(&self) -> Result<DeltaSubscriberPermit, ClientError> {
        if self.detector.is_none() || self.hold_split.is_none() {
            return Err(ClientError::new(
                ClientErrorCode::ModuleUnavailable,
                "llm delta subscription unavailable",
            ));
        }
        match Arc::clone(&self.subscribers).try_acquire_owned() {
            Ok(permit) => Ok(DeltaSubscriberPermit { _permit: permit }),
            Err(_) => Err(ClientError::new(
                ClientErrorCode::StreamBackpressure,
                "llm delta subscriber cap reached",
            )),
        }
    }

    // ── publish legs (hot path: no await, no I/O, bounded work, one registry acquisition,
    //    never two hub locks at once; `catch_unwind` is the PRODUCER's job) ──────────────

    fn publish_begin(&self, agent_id: Arc<str>, stream_key: Arc<str>, run_id: Option<String>) {
        let admitted = {
            let mut reg = self.registry();
            if reg.map.contains_key(&stream_key) {
                // Duplicate Begin (producer-contract violation, CONTRACT-234 invariant 6):
                // dropped at membership — no upsert, no state disturbance.
                false
            } else if reg.admitted_global >= DELTA_GLOBAL_STREAM_CAP
                || reg.admitted_per_agent.get(&agent_id).copied().unwrap_or(0)
                    >= DELTA_PER_AGENT_STREAM_CAP
            {
                // Over-cap Begin refused: NO entry, NO memory — the refused key reads absent
                // and its later frames drop at the membership check (§2.4 pin xii).
                false
            } else {
                let entry = Arc::new(StreamEntry {
                    agent_id: Arc::clone(&agent_id),
                    terminal_latched: AtomicBool::new(false),
                    claim: AtomicBool::new(false),
                    state: Mutex::new(EntryState::new(run_id)),
                });
                reg.admitted_global += 1;
                *reg.admitted_per_agent
                    .entry(Arc::clone(&agent_id))
                    .or_insert(0) += 1;
                reg.map.insert(stream_key, entry);
                true
            }
        };
        if admitted {
            self.bump_generation();
        } else {
            self.observe(HubEvent::RefusedStreamDiscard);
        }
    }

    fn publish_delta(&self, stream_key: &str, seq: u64, text: String) {
        let entry = {
            let reg = self.registry();
            reg.map.get(stream_key).cloned()
        };
        let Some(entry) = entry else {
            // Unknown/refused/evicted key: dropped, no entry ever created (no-upsert).
            self.observe(HubEvent::RefusedStreamDiscard);
            return;
        };
        let accepted = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            // Admission is NOT pre-judged against any in-flight scan snapshot span: the snapshot
            // is a READ concern, never an admission gate. A concurrent scan holds only the atomic
            // advancer claim and the entry lock is free while it scans, so an in-bounds
            // out-of-order gap-fill that arrives mid-scan is buffered here by the normal
            // window/dedup/discontinuity/below-floor rules below. The frontier advance then
            // decides release vs retain: a truly-below-floor seq is caught by the `seq < floor`
            // split; a seq that stays PENDING above the post-commit floor (including every
            // `HeldAll` case) is retained and picked up by a later scan step. A mid-span insert
            // that mutates the snapshot prefix is caught by `commit_step`'s defensive bail, which
            // re-snapshots on the next step — never a manufactured drop for an in-bounds stream.
            if st.seen.contains(seq) {
                // Exact de-dup on (stream_key, seq) — incl. the below-floor in-seen drain
                // (invariant 4's re-drain case): ignored, NOT counted.
                return;
            }
            if st.closes_at.is_some_and(|end| seq >= end) {
                // At or past a complete stream's end: its producer publishes nothing there, so
                // this is no text of the stream. Dropped AND counted, never released.
                st.record_drop(seq);
                return;
            }
            if seq < st.floor {
                // First-time content the window can no longer serve: dropped AND counted.
                st.record_drop(seq);
                return;
            }
            if seq < st.judged_to {
                // A seq the last step that released text skipped (`judged_to`): that step
                // judged the text without it, so it is dropped AND counted, as one below the
                // floor is. A gap-fill that arrives while a step is in flight is not: the step
                // commits nothing then (`commit_step` bails), and the next one scans it in place.
                st.record_drop(seq);
                return;
            }
            if st.seen.is_new_range(seq) && st.seen.range_count() > DELTA_MAX_DISCONTINUITIES {
                // Would create the 1025th discontinuity (shared seen/storage budget).
                st.record_drop(seq);
                return;
            }
            if st.pending_bytes + text.len() > DELTA_WINDOW_BYTES {
                // Pending-full (pin iii): `Delta` drops with its seq recorded; the window
                // never evicts UNRELEASED bytes to make room. Begin/Terminal are exempt.
                st.record_drop(seq);
                return;
            }
            let pos = st.pending.partition_point(|f| f.seq < seq);
            st.pending_bytes += text.len();
            st.pending.insert(pos, PendingFrame { seq, text });
            st.seen.insert(seq);
            st.evict_released_head_to_fit();
            true
        };
        if accepted {
            self.bump_generation();
        }
    }

    fn publish_terminal(
        &self,
        stream_key: &str,
        seq: u64,
        reason: LlmTerminalReason,
        usage: Option<advance_shared_types::traits::LlmDeltaUsage>,
        complete: bool,
    ) {
        enum TerminalPath {
            Unknown,
            Absorbed,
            First(Arc<StreamEntry>, Option<Arc<StreamEntry>>),
        }
        let path = {
            let mut reg = self.registry();
            match reg.map.get(stream_key).cloned() {
                None => TerminalPath::Unknown,
                Some(entry) => {
                    if entry.terminal_latched.swap(true, Ordering::AcqRel) {
                        // Terminal absorbs ONLY a second Terminal: no transition, no
                        // displacement, nothing else.
                        TerminalPath::Absorbed
                    } else {
                        // First Terminal on an ADMITTED entry: frees the admission slot and
                        // transitions the entry to lingering. Only THIS transition may
                        // displace the oldest lingering entry (§2.4 round 6).
                        reg.admitted_global = reg.admitted_global.saturating_sub(1);
                        let remove_agent = match reg.admitted_per_agent.get_mut(&entry.agent_id) {
                            Some(c) => {
                                *c = c.saturating_sub(1);
                                *c == 0
                            }
                            None => false,
                        };
                        if remove_agent {
                            reg.admitted_per_agent.remove(&entry.agent_id);
                        }
                        let displaced = if reg.lingering.len() >= DELTA_LINGERING_CAP {
                            reg.lingering
                                .pop_front()
                                .and_then(|oldest| reg.map.remove(&oldest))
                        } else {
                            None
                        };
                        // Re-key from the map so the lingering list owns the map's Arc key.
                        let key_arc: Arc<str> = reg
                            .map
                            .get_key_value(stream_key)
                            .map(|(k, _)| Arc::clone(k))
                            .unwrap_or_else(|| Arc::from(stream_key));
                        reg.lingering.push_back(key_arc);
                        TerminalPath::First(entry, displaced)
                    }
                }
            }
        };
        match path {
            TerminalPath::Unknown => {
                // A refused/unknown key's Terminal was already dropped at the membership
                // check — it displaces nothing.
                self.observe(HubEvent::RefusedStreamDiscard);
            }
            TerminalPath::Absorbed => {}
            TerminalPath::First(entry, displaced) => {
                if let Some(d) = displaced {
                    self.finalize_evicted_entry(&d);
                }
                let now = self.clock.now_millis();
                let mut non_finite = false;
                {
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    let usage_dto = usage.map(|u| {
                        let cost = if u.cost_usd.is_finite() {
                            u.cost_usd
                        } else {
                            non_finite = true;
                            0.0
                        };
                        LlmDeltaUsage {
                            input_tokens: u.input_tokens,
                            output_tokens: u.output_tokens,
                            cost_usd: cost,
                        }
                    });
                    st.terminal = Some(LlmDeltaTerminal {
                        seq,
                        reason: terminal_reason_str(reason).to_string(),
                        usage: usage_dto,
                    });
                    st.closes_at = complete.then_some(seq);
                    st.linger_deadline_ms =
                        Some(now.saturating_add(self.timing.linger.as_millis() as u64));
                }
                if non_finite {
                    self.observe(HubEvent::NonFiniteCost);
                }
                self.bump_generation();
            }
        }
    }

    /// Final-eviction bookkeeping (lingering-cap displacement or lazy linger eviction):
    /// residual unreleased content drops fail-closed, witnessed via the observer seam.
    fn finalize_evicted_entry(&self, entry: &Arc<StreamEntry>) {
        let (residual_hold, unread_pending) = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            let hold_frames = st.hold_frame_count();
            let hold_bytes: usize = st.pending[..hold_frames].iter().map(|f| f.text.len()).sum();
            let beyond_hold = st.pending.len() > hold_frames;
            st.pending.clear();
            st.pending_bytes = 0;
            st.hold_end_seq = None;
            // No scan of the entry releases anything more. A scan in flight commits nothing
            // either: its input is no longer the pending prefix (`commit_step`).
            st.finalized = true;
            (hold_bytes > 0, beyond_hold)
        };
        if residual_hold {
            self.observe(HubEvent::ResidualHoldDropped);
        }
        if unread_pending {
            self.observe(HubEvent::EvictedUnreadPending);
        }
    }

    // ── egress scan / release frontier (on-demand at read time; never inside publish) ────

    fn run_scan_steps(&self, entry: &Arc<StreamEntry>) {
        let (Some(detector), Some(hold_split)) = (&self.detector, &self.hold_split) else {
            // Fail closed: a hub without its detector or hold geometry releases nothing.
            return;
        };
        // Per-entry single-advancer claim (pin iv): lock-free CAS; RAII clear on any exit,
        // including a detector panic unwinding through this frame.
        if entry
            .claim
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _guard = ClaimGuard {
            claim: &entry.claim,
        };
        // Hard safety bound; the loop terminates naturally (every step consumes candidate
        // frames into released/advanced/hold, and the hold is capped).
        for _ in 0..4096 {
            // Snapshot under the entry lock; scan OUTSIDE it. Read-only now (the scan span is no
            // longer recorded as an admission gate), so an immutable guard suffices.
            let snapshot = {
                let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                let hold_count = st.hold_frame_count();
                let mut cand_count = 0usize;
                let mut cand_bytes = 0usize;
                for f in st.pending[hold_count..].iter() {
                    if cand_count == 0 && f.text.len() > DELTA_SCAN_STEP_BYTES {
                        // One larger frame alone (entry-aligned step).
                        cand_count = 1;
                        break;
                    }
                    if cand_bytes + f.text.len() > DELTA_SCAN_STEP_BYTES {
                        break;
                    }
                    cand_bytes += f.text.len();
                    cand_count += 1;
                }
                let total = hold_count + cand_count;
                // The stream's last step: its `Terminal` was complete, the hub took every seq below
                // that end, no committed step lost the scan's hold on the text (`scan_broken`), and
                // this input runs to the last pending frame, which is the stream's last seq. Every
                // seq taken and not yet committed is pending (an evicted stream, whose pending text
                // the hub dropped, is never scanned again), so the input runs unbroken from the
                // floor to the end. No step before it consumed its input, and each one that
                // released text had scanned an input that ran from the floor without a gap, keeping
                // for the next step what could still begin a secret. So the hub has scanned the
                // stream's whole text, in order: the text ends with this input, whose tail can no
                // longer grow into a secret. A seq the hub dropped and never took keeps the stream
                // from closing, wherever it lies. After the tail, the text went on; before it, the
                // start of a secret may be gone, and the tail may hold its rest. The tail is then
                // held for good, as it is after a step that lost the scan's hold.
                let closing = total > 0
                    && !st.scan_broken
                    && st.closes_at.is_some_and(|end| {
                        total == st.pending.len()
                            && st.pending[total - 1].seq.checked_add(1) == Some(end)
                            && st.took_every_seq_below(end)
                    });
                // An evicted stream releases nothing more (`finalized`). A hold with nothing
                // after it is scanned again only for that last step, and only with the sweep,
                // which settles it: every closing step then consumes its whole input, so the
                // loop ends.
                if st.finalized
                    || (cand_count == 0 && !(closing && self.completed_match_sweep.is_some()))
                {
                    None
                } else {
                    let mut input = String::new();
                    let mut frames: Vec<(u64, usize)> = Vec::with_capacity(total);
                    for f in st.pending[..total].iter() {
                        input.push_str(&f.text);
                        frames.push((f.seq, f.text.len()));
                    }
                    let span = (frames[0].0, frames[total - 1].0);
                    Some((input, frames, span, closing))
                }
            };
            let Some((input, frames, span, closing)) = snapshot else {
                break;
            };
            // Scan + hold geometry, outside every entry lock, serialized by the claim.
            let verdict = detector.scan(&input, ScanContext::LogOutput);
            let disposition = match verdict {
                ScanResult::Clean | ScanResult::Warned { .. } => {
                    let warned = matches!(verdict, ScanResult::Warned { .. });
                    match hold_split(input.as_bytes(), DELTA_MAX_CANONICAL_BYTES) {
                        Err(()) => Disposition::Blocked,
                        Ok(split) => {
                            let hold = input.len().saturating_sub(split.min(input.len()));
                            match &self.completed_match_sweep {
                                // The stream's end: the held tail is released whole unless the
                                // sweep finds a COMPLETED match (cap-llm's EOF rule, never
                                // trusting the whole-string Clean). A hit or an `Err` blocks the
                                // step's whole input: the tail, and the text before it in this
                                // step, which a reader that read before the end has already.
                                // (cap-llm, which releases its head as it goes, clears only its
                                // hold.) The step keeps nothing, so the hold cap does not weigh
                                // it. Without a sweep the tail stays held.
                                Some(sweep) if hold > 0 && closing => {
                                    match sweep(input.as_bytes(), DELTA_MAX_CANONICAL_BYTES) {
                                        Ok(false) => Disposition::Release {
                                            ceiling: input.len(),
                                            warned,
                                        },
                                        Ok(true) | Err(()) => Disposition::Blocked,
                                    }
                                }
                                _ => {
                                    // The step keeps the frames from the one the hold begins
                                    // in, whole: the cap weighs them, as the window does.
                                    let kept = input.len()
                                        - whole_frames_below(&frames, input.len() - hold).1;
                                    if kept >= DELTA_MAX_HOLD_BYTES {
                                        // Hold-cap overflow (pin xiii): closed with progress.
                                        Disposition::Blocked
                                    } else {
                                        Disposition::Release {
                                            ceiling: input.len() - hold,
                                            warned,
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                ScanResult::Redacted { redacted, .. } => {
                    if redacted.len() > input.len() {
                        // Replacement-expansion guard (round 5): degrade to Block.
                        Disposition::Blocked
                    } else {
                        // The replacement goes out whole, so the hold geometry applies to it: a
                        // tail of it that could still begin a secret must not reach a reader
                        // before the text after it is scanned with it. The end of the text the
                        // replacement was scanned from is judged too: a redaction may take a
                        // secret's start with it (a match whose characters run on into it), or
                        // end in an open-ended match the next frame goes on with, and the rest of
                        // that secret, scanned alone, is no match. That end is judged by the
                        // end-growth check, which leaves out the matches a later byte closed: the
                        // hold geometry holds a completed match too, so it would hold every
                        // redaction's input (without the check it stands in, and cap-http's then
                        // keeps a redaction to the stream's closing step). A replacement maps to
                        // its whole input, never to part of it, so when either could still grow
                        // the step holds that input whole, and the next step scans it again with
                        // the text after it. At the stream's end neither can grow: the sweep
                        // settles the replacement, as it settles a held tail, and without the
                        // sweep the input stays held.
                        let replacement_grows =
                            hold_split(redacted.as_bytes(), DELTA_MAX_CANONICAL_BYTES)
                                .map(|split| split < redacted.len());
                        let input_grows = match &self.end_can_grow {
                            Some(grows) => grows(input.as_bytes(), DELTA_MAX_CANONICAL_BYTES),
                            None => hold_split(input.as_bytes(), DELTA_MAX_CANONICAL_BYTES)
                                .map(|split| split < input.len()),
                        };
                        match (replacement_grows, input_grows, &self.completed_match_sweep) {
                            (Err(()), _, _) | (_, Err(()), _) => Disposition::Blocked,
                            (Ok(false), Ok(false), _) => Disposition::Collapse {
                                replacement: redacted,
                            },
                            // The stream's end: the sweep settles the replacement. The step
                            // keeps nothing, so the hold cap does not weigh it.
                            (_, _, Some(sweep)) if closing => {
                                match sweep(redacted.as_bytes(), DELTA_MAX_CANONICAL_BYTES) {
                                    Ok(false) => Disposition::Collapse {
                                        replacement: redacted,
                                    },
                                    Ok(true) | Err(()) => Disposition::Blocked,
                                }
                            }
                            // Hold-cap overflow (pin xiii), as for a held tail.
                            _ if input.len() >= DELTA_MAX_HOLD_BYTES => Disposition::Blocked,
                            // Held whole until the text after it settles its end; without a
                            // sweep, at the stream's end, for good.
                            _ => Disposition::Hold,
                        }
                    }
                }
                ScanResult::Blocked { .. } => Disposition::Blocked,
            };
            let result = {
                let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                commit_step(&mut st, &frames, disposition, span)
            };
            match result {
                StepResult::Committed => {
                    // A release-commit bumps the same generation watch a publish bumps (pin v).
                    self.bump_generation();
                }
                StepResult::HeldAll => {}
                StepResult::Idle => break,
            }
        }
    }

    // ── release-gated reads ──────────────────────────────────────────────────────────────

    /// Read a page of RELEASED items at/after `from_seq` (≤64 KiB multi-item, with the
    /// single-indivisible-item exception). Unknown/refused/evicted keys read
    /// `absent: true`; a live-but-quiet admitted stream reads `absent: false` empty. A read
    /// of a linger-expired entry lazily evicts it, then answers absent.
    pub fn read_page(&self, stream_key: &str, from_seq: u64) -> LlmDeltaPage {
        let entry = {
            let reg = self.registry();
            reg.map.get(stream_key).cloned()
        };
        let Some(entry) = entry else {
            return absent_page(stream_key, from_seq);
        };
        // Lazy linger eviction (Clock-injected; post-terminal publishes never re-armed it).
        let now = self.clock.now_millis();
        let expired = {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            matches!(st.linger_deadline_ms, Some(d) if now >= d)
        };
        if expired {
            let removed = {
                let mut reg = self.registry();
                match reg.map.get(stream_key) {
                    Some(e) if Arc::ptr_eq(e, &entry) => {
                        let e = reg.map.remove(stream_key);
                        reg.lingering.retain(|k| &**k != stream_key);
                        e
                    }
                    _ => None,
                }
            };
            if let Some(e) = removed {
                self.finalize_evicted_entry(&e);
            }
            return absent_page(stream_key, from_seq);
        }
        // On-demand scan steps (never inside publish, never under the entry lock).
        self.run_scan_steps(&entry);
        // Assemble from the immutable released history (structurally release-gated; the
        // ≤64-KiB copy happens under the per-stream lock).
        let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut deltas: Vec<LlmDeltaItem> = Vec::new();
        let mut bytes = 0usize;
        let mut included = 0usize;
        let mut matching_total = 0usize;
        let mut rejected: u64 = 0;
        let mut redacted: u64 = 0;
        let mut warned: u64 = 0;
        for item in st.released.iter().filter(|i| i.to_seq >= from_seq) {
            matching_total += 1;
            if included < matching_total - 1 {
                // Already stopped including; keep counting the remainder for the flag.
                continue;
            }
            let len = item.text.len();
            if included > 0 && bytes + len > DELTA_PAGE_MAX_BYTES {
                continue; // page full; remaining matches only feed `page_limit_reached`
            }
            if included == 0 || bytes + len <= DELTA_PAGE_MAX_BYTES {
                bytes += len;
                match item.kind {
                    ItemKind::Verbatim => {}
                    ItemKind::Warned => warned = warned.saturating_add(item.seq_count),
                    ItemKind::Redacted => redacted = redacted.saturating_add(item.seq_count),
                    ItemKind::Blocked => rejected = rejected.saturating_add(item.seq_count),
                }
                deltas.push(LlmDeltaItem {
                    from_seq: item.from_seq,
                    to_seq: item.to_seq,
                    text: item.text.clone(),
                });
                included += 1;
            }
        }
        let page_limit_reached = included < matching_total;
        let dropped = st
            .dropped
            .count_at_or_above(from_seq)
            .saturating_add(st.evicted.count_at_or_above(from_seq));
        let to_seq = deltas.last().map(|i| i.to_seq).unwrap_or(from_seq);
        let cursor = deltas.last().map(|i| LlmDeltaCursor {
            stream_key: stream_key.to_string(),
            from_cursor: i.to_seq,
        });
        LlmDeltaPage {
            stream_key: stream_key.to_string(),
            agent_id: entry.agent_id.to_string(),
            run_id: st.run_id.clone(),
            from_seq,
            to_seq,
            deltas,
            dropped_count: saturating_u32(dropped),
            rejected_count: saturating_u32(rejected),
            redacted_count: saturating_u32(redacted),
            warned_count: saturating_u32(warned),
            page_limit_reached,
            absent: false,
            cursor,
            terminal: st.terminal.clone(),
        }
    }
}

impl LlmDeltaSink for LlmDeltaHub {
    fn publish(&self, event: LlmDeltaEvent) {
        match event.frame {
            // `task_id` is guest-influenced and untrusted (CONTRACT-234): the hub neither
            // stores nor surfaces it.
            LlmDeltaFrame::Begin { run_id, task_id: _ } => {
                self.publish_begin(event.agent_id, event.stream_key, run_id)
            }
            LlmDeltaFrame::Delta { seq, text } => self.publish_delta(&event.stream_key, seq, text),
            LlmDeltaFrame::Terminal {
                seq,
                reason,
                usage,
                complete,
            } => self.publish_terminal(&event.stream_key, seq, reason, usage, complete),
        }
    }

    /// Constant for the hub's lifetime (invariant 3b) and trivially panic-free
    /// (invariant 3): "nobody is listening" is modeled inside `publish`, never here.
    fn is_wired(&self) -> bool {
        true
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Step commit (under the entry lock, claim held)
// ─────────────────────────────────────────────────────────────────────────

fn commit_step(
    st: &mut EntryState,
    frames: &[(u64, usize)],
    disposition: Disposition,
    span: (u64, u64),
) -> StepResult {
    // The snapshot must still be the pending prefix. A mid-span publish now BUFFERS into pending
    // (there is no scan-span admission guard), so an in-bounds out-of-order gap-fill can mutate
    // this prefix; the check below then bails without consuming and the next scan step
    // re-snapshots the (now longer) prefix — so the gap-fill is released in order, never dropped.
    if st.pending.len() < frames.len()
        || !st
            .pending
            .iter()
            .zip(frames.iter())
            .all(|(p, (seq, _))| p.seq == *seq)
    {
        return StepResult::Idle;
    }
    match disposition {
        Disposition::Release { ceiling, warned } => {
            // Frames wholly below the ceiling release; the retained region rounds OUTWARD
            // to frame boundaries (a frame not wholly inside is retained whole).
            let (release_count, _) = whole_frames_below(frames, ceiling);
            if release_count == 0 {
                // Whole input became the live hold. The viable tail is released only by the
                // last step of a stream whose `Terminal` was complete, and only with the
                // completed-match sweep attached (`run_scan_steps`); on any other stream
                // terminal and post-terminal steps are ordinary steps.
                st.hold_end_seq = Some(span.1);
                return StepResult::HeldAll;
            }
            // Text judged across a skipped seq: a seq that fills the gap later would change the
            // text this step judged, so the hub drops it (`judged_to`) and the stream no longer
            // closes. (A step that holds its whole input releases nothing, and the next one
            // scans the filled gap with it.)
            if frames[0].0 != st.floor
                || frames
                    .windows(2)
                    .any(|w| w[0].0.checked_add(1) != Some(w[1].0))
            {
                st.scan_broken = true;
            }
            st.judged_to = st.judged_to.max(span.1.saturating_add(1));
            let kind = if warned {
                ItemKind::Warned
            } else {
                ItemKind::Verbatim
            };
            let drained: Vec<PendingFrame> = st.pending.drain(..release_count).collect();
            for frame in drained {
                st.pending_bytes -= frame.text.len();
                st.released_bytes += frame.text.len();
                st.released.push_back(ReleasedItem {
                    from_seq: frame.seq,
                    to_seq: frame.seq,
                    seq_count: 1,
                    kind,
                    text: frame.text,
                });
            }
            let retained = frames.len() - release_count;
            if retained > 0 {
                st.hold_end_seq = Some(span.1);
                st.floor = frames[release_count].0;
            } else {
                st.hold_end_seq = None;
                st.floor = span.1.saturating_add(1);
            }
            st.evict_released_head_to_fit();
            StepResult::Committed
        }
        Disposition::Collapse { replacement } => {
            commit_consume_all(st, frames, span, ItemKind::Redacted, replacement);
            StepResult::Committed
        }
        Disposition::Hold => {
            // The whole input joins the live hold, as when a release keeps every frame.
            st.hold_end_seq = Some(span.1);
            StepResult::HeldAll
        }
        Disposition::Blocked => {
            commit_consume_all(st, frames, span, ItemKind::Blocked, String::new());
            StepResult::Committed
        }
    }
}

/// The frames of a step's input wholly below `ceiling`, from its start: how many, and their
/// bytes. A release rounds outward to frame boundaries: a frame not wholly below is kept whole.
fn whole_frames_below(frames: &[(u64, usize)], ceiling: usize) -> (usize, usize) {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for (_, len) in frames {
        if bytes + len > ceiling {
            break;
        }
        bytes += len;
        count += 1;
    }
    (count, bytes)
}

/// Consume the WHOLE input span, minting ONE synthetic seq-range item per CONTIGUOUS seen
/// run (never papering over an unseen gap). For `Redacted` the FIRST run carries the
/// detector's whole replacement (offset splicing is forbidden — a replacement applies to a
/// whole scan input or not at all); subsequent runs carry empty text. `Blocked` runs are
/// empty. The frontier advances past the input either way.
fn commit_consume_all(
    st: &mut EntryState,
    frames: &[(u64, usize)],
    span: (u64, u64),
    kind: ItemKind,
    replacement: String,
) {
    let total = frames.len();
    let mut runs: Vec<(u64, u64, u64)> = Vec::new(); // (from, to, seq_count)
    for (seq, _) in frames {
        match runs.last_mut() {
            Some((_, to, count)) if to.saturating_add(1) == *seq => {
                *to = *seq;
                *count += 1;
            }
            _ => runs.push((*seq, *seq, 1)),
        }
    }
    let drained: Vec<PendingFrame> = st.pending.drain(..total).collect();
    for frame in &drained {
        st.pending_bytes -= frame.text.len();
    }
    drop(drained);
    let mut replacement = Some(replacement);
    for (from, to, count) in runs {
        let text = replacement.take().unwrap_or_default();
        st.released_bytes += text.len();
        st.released.push_back(ReleasedItem {
            from_seq: from,
            to_seq: to,
            seq_count: count,
            kind,
            text,
        });
    }
    st.hold_end_seq = None;
    st.floor = span.1.saturating_add(1);
    // The input went whole, and the text after it is scanned without it, so the stream no
    // longer closes: a blocked input may end in a secret's start. A redacted one is treated
    // alike, conservatively: the end check judged its end, but only for the patterns of the
    // hold set, and a stream that held a secret keeps its tail held.
    st.scan_broken = true;
    st.evict_released_head_to_fit();
}

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

fn absent_page(stream_key: &str, from_seq: u64) -> LlmDeltaPage {
    LlmDeltaPage {
        stream_key: stream_key.to_string(),
        agent_id: String::new(),
        run_id: None,
        from_seq,
        to_seq: from_seq,
        deltas: Vec::new(),
        dropped_count: 0,
        rejected_count: 0,
        redacted_count: 0,
        warned_count: 0,
        page_limit_reached: false,
        absent: true,
        cursor: None,
        terminal: None,
    }
}

fn saturating_u32(v: u64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

fn terminal_reason_str(reason: LlmTerminalReason) -> &'static str {
    match reason {
        LlmTerminalReason::Completed => "completed",
        LlmTerminalReason::Aborted => "aborted",
        LlmTerminalReason::BudgetExhausted => "budget_exhausted",
        LlmTerminalReason::ProviderError => "provider_error",
        LlmTerminalReason::Reaped => "reaped",
        LlmTerminalReason::Abandoned => "abandoned",
    }
}

/// Seal a delta reconnect cursor: the body carries BOTH `{stream_key, seq}` under the
/// independent `DeltaCursor` AAD domain (event↔delta tokens are mutually non-replayable).
/// No freshness policy beyond the codec's own retention horizon.
pub fn seal_delta_cursor(
    codec: &dyn ClientCursorCodec,
    stream_key: &str,
    seq: u64,
) -> Result<String, ClientError> {
    let body = encode_delta_cursor_body(stream_key, seq).ok_or_else(|| {
        ClientError::new(
            ClientErrorCode::ModuleUnavailable,
            "delta cursor unavailable",
        )
    })?;
    codec.seal(
        SealPurpose::DeltaCursor,
        DELTA_CURSOR_STREAM_DOMAIN,
        SEAL_TAG_DELTA_CURSOR,
        &body,
    )
}

/// Open a sealed delta cursor to its `(stream_key, seq)` pair (both-or-neither).
pub fn open_delta_cursor(
    codec: &dyn ClientCursorCodec,
    token: &str,
) -> Result<(String, u64), ClientError> {
    match codec.open(SealPurpose::DeltaCursor, DELTA_CURSOR_STREAM_DOMAIN, token)? {
        OpenedSeal::DeltaCursor { stream_key, seq } => Ok((stream_key, seq)),
        _ => Err(ClientError::new(
            ClientErrorCode::NotFound,
            "delta cursor not found",
        )),
    }
}

/// Resolve an inbound [`LlmDeltaStreamRequest`] to `(stream_key, from_seq)`.
///
/// Request shape (T24-d): `stream_key` alone = fresh subscribe from seq 0; `stream_key` +
/// `from_cursor` = resume AFTER the sealed cursor's seq; a cursor WITHOUT its plaintext
/// `stream_key` (or an empty frame) rejects — the pair is both-or-neither on the wire exactly
/// as it is inside the sealed body. The sealed body's `stream_key` is compared to the presented
/// plaintext one; a mismatch (incl. an event-domain or tampered token, which fails at `open`)
/// rejects with the codec's uniform `not_found`.
pub fn resolve_stream_request(
    codec: Option<&dyn ClientCursorCodec>,
    request: &LlmDeltaStreamRequest,
) -> Result<(String, u64), ClientError> {
    match (&request.stream_key, &request.from_cursor) {
        (None, None) => Err(ClientError::new(
            ClientErrorCode::InvalidState,
            "stream_key required",
        )),
        (None, Some(_)) => Err(ClientError::new(
            ClientErrorCode::InvalidState,
            "cursor without stream_key",
        )),
        (Some(key), None) => Ok((key.clone(), 0)),
        (Some(key), Some(token)) => {
            let codec = codec.ok_or_else(|| {
                ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    "delta cursor unavailable",
                )
            })?;
            let (sealed_key, seq) = open_delta_cursor(codec, token)?;
            if sealed_key != *key {
                return Err(ClientError::new(
                    ClientErrorCode::NotFound,
                    "delta cursor not found",
                ));
            }
            // Resume AFTER the item boundary the cursor was minted at.
            Ok((key.clone(), seq.saturating_add(1)))
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────
// Pump exit reasons (transport observability) + the scope-gated subscribe handler
// ─────────────────────────────────────────────────────────────────────────

/// Why the WS delta pump ended. A small closed enum, observable for tests through the
/// `test-support` pump-exit observer on `ClientApi` (T26-e discriminates `PeerDead` vs
/// `PongTimeout` by THIS reason, not wall time).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaPumpExit {
    /// A re-auth beat's full-`handle()` verdict failed (revocation/expiry/scope loss/kill
    /// switch, or a panic escaping `handle()`): cut IMMEDIATELY (§2.4 A1).
    AuthFailureImmediate,
    /// The unconditional start-anchored deadline fired: the last SUCCESSFUL re-auth's beat
    /// START is older than `reauth_max_age` (saturation fails CLOSED into this cut).
    ReauthDeadline,
    /// The subscribe-time session `expires_at` cap.
    ExpiresAt,
    /// The pong for the previous beat's ping did not arrive by this beat (~2 beats).
    PongTimeout,
    /// Peer-initiated orderly end: a Close frame or a cleanly finished stream.
    PeerClosed,
    /// Socket-error leg (B3(ii)): recv error, or a ping-SEND error (same dead-peer class).
    PeerDead,
    /// The server is shutting down (`ClientApiServer::shutdown_ingress`): the pump sent
    /// `Close` and ended.
    ServerShutdown,
}

impl DeltaPumpExit {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeltaPumpExit::AuthFailureImmediate => "auth_failure_immediate",
            DeltaPumpExit::ReauthDeadline => "reauth_deadline",
            DeltaPumpExit::ExpiresAt => "expires_at",
            DeltaPumpExit::PongTimeout => "pong_timeout",
            DeltaPumpExit::PeerClosed => "peer_closed",
            DeltaPumpExit::PeerDead => "peer_dead",
            DeltaPumpExit::ServerShutdown => "server_shutdown",
        }
    }
}

/// Test-support pump-exit observer (transport-level seam; NOT the §2.4 pin-(xiv) hub observer).
pub type DeltaPumpExitObserver = Arc<dyn Fn(DeltaPumpExit) + Send + Sync>;

/// Interior-mutable hub slot (provider-slot precedent): the route closures capture a clone so
/// the composition root / a witness can inject the hub AFTER registration.
pub(crate) type LlmDeltaHubSlot = Arc<RwLock<Option<Arc<LlmDeltaHub>>>>;

/// Register the tee T2 subscribe route: `GET /client/llm/deltas/stream`, scope-gated on
/// `Scope::ReadLlmDeltas` (pipeline-enforced BEFORE the handler runs). The handler is the FULL
/// `handle()` face of the surface — the WS seed pass and every re-auth beat go through it. It
/// never touches the subscriber semaphore (the async transport acquires the RAII permit AFTER a
/// successful seed), so a plain HTTP GET consumes no slot.
pub(crate) fn register(api: &mut crate::api::ClientApi, slot: LlmDeltaHubSlot, enabled: bool) {
    api.register(
        crate::request::Method::Get,
        crate::routes::PATH_LLM_DELTAS_STREAM,
        crate::api::HandlerSpec::read(true, move |_ctx| {
            // Kill switch `client_api.llm_deltas_enabled` (§2.13): evaluated AFTER the scope
            // gate (an under-scoped caller sees 403 whatever the flag) and answers with the
            // EXISTING module_unavailable code — routes stay registered, never a routing oracle.
            if !enabled {
                return Err(ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    "llm delta subscription disabled",
                ));
            }
            if slot.read().unwrap_or_else(|e| e.into_inner()).is_none() {
                return Err(ClientError::new(
                    ClientErrorCode::ModuleUnavailable,
                    "llm delta hub not wired",
                ));
            }
            Ok(serde_json::json!({ "subscribed": true }))
        })
        .with_scopes(vec![crate::session::Scope::ReadLlmDeltas]),
    );
}

// ─────────────────────────────────────────────────────────────────────────
// §3.3 T2 unit-witness enumeration (in-crate)
// ─────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::TestClock;
    use advance_shared_types::security_validator::{Action, Finding};
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::atomic::AtomicUsize;

    // ── stubs ────────────────────────────────────────────────────────────

    /// Stub detector honoring a script of verdicts (default Clean); can panic on demand.
    struct ScriptedDetector {
        script: Mutex<VecDeque<ScanResult>>,
        panics_remaining: AtomicUsize,
        /// When set, returns Blocked iff the input contains this needle (else Clean).
        block_needle: Option<String>,
    }

    impl ScriptedDetector {
        fn clean() -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::new(VecDeque::new()),
                panics_remaining: AtomicUsize::new(0),
                block_needle: None,
            })
        }
        fn scripted(verdicts: Vec<ScanResult>) -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::new(verdicts.into()),
                panics_remaining: AtomicUsize::new(0),
                block_needle: None,
            })
        }
        fn panicking_once() -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::new(VecDeque::new()),
                panics_remaining: AtomicUsize::new(1),
                block_needle: None,
            })
        }
        fn blocking_on(needle: &str) -> Arc<Self> {
            Arc::new(Self {
                script: Mutex::new(VecDeque::new()),
                panics_remaining: AtomicUsize::new(0),
                block_needle: Some(needle.to_string()),
            })
        }
    }

    impl LeakDetector for ScriptedDetector {
        fn scan(&self, text: &str, _context: ScanContext) -> ScanResult {
            if self
                .panics_remaining
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
                .is_ok()
            {
                panic!("injected detector panic (U-15)");
            }
            if let Some(needle) = &self.block_needle {
                return if text.contains(needle.as_str()) {
                    ScanResult::Blocked {
                        findings: vec![finding("test_secret")],
                    }
                } else {
                    ScanResult::Clean
                };
            }
            let mut script = self.script.lock().unwrap();
            script.pop_front().unwrap_or(ScanResult::Clean)
        }
        fn scan_headers(&self, _headers: &[(String, String)]) -> ScanResult {
            ScanResult::Clean
        }
    }

    fn finding(name: &str) -> Finding {
        Finding {
            pattern_name: name.to_string(),
            offset: 0,
            length: 1,
            action: Action::Block,
        }
    }

    fn release_all_split() -> DeltaHoldSplit {
        Arc::new(|b: &[u8], _max: usize| Ok(b.len()))
    }
    fn hold_all_split() -> DeltaHoldSplit {
        Arc::new(|_b: &[u8], _max: usize| Ok(0))
    }
    fn err_split() -> DeltaHoldSplit {
        Arc::new(|_b: &[u8], _max: usize| Err(()))
    }
    /// Hold everything from the LAST occurrence of `needle` (viable-prefix over-hold stub).
    fn hold_from_needle(needle: &'static [u8]) -> DeltaHoldSplit {
        Arc::new(move |b: &[u8], _max: usize| {
            let pos = b
                .windows(needle.len())
                .rposition(|w| w == needle)
                .unwrap_or(b.len());
            Ok(pos)
        })
    }
    /// Hold from the earliest point whose suffix could still grow into `key`: the exact
    /// viable-prefix split for that one literal.
    fn viable_prefix_of(key: &'static str) -> DeltaHoldSplit {
        Arc::new(move |b: &[u8], _max: usize| {
            let key = key.as_bytes();
            Ok((0..b.len())
                .find(|&at| b.len() - at < key.len() && key.starts_with(&b[at..]))
                .unwrap_or(b.len()))
        })
    }

    const TOKEN: &str = "Bearer eyJhbGciOiJIUzI1NiJ9";
    const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

    /// Redacts [`TOKEN`] and blocks [`KEY`] wherever a scanned text holds them, as a real
    /// detector treats any input that holds its patterns.
    struct ContentDetector;

    impl LeakDetector for ContentDetector {
        fn scan(&self, text: &str, _context: ScanContext) -> ScanResult {
            if text.contains(KEY) {
                ScanResult::Blocked {
                    findings: vec![finding("key")],
                }
            } else if text.contains(TOKEN) {
                ScanResult::Redacted {
                    redacted: text.replace(TOKEN, "[REDACTED]"),
                    findings: vec![finding("token")],
                }
            } else {
                ScanResult::Clean
            }
        }
        fn scan_headers(&self, _headers: &[(String, String)]) -> ScanResult {
            ScanResult::Clean
        }
    }

    /// A hub that redacts [`TOKEN`], blocks [`KEY`] and holds what could still grow into it.
    fn redacting_hub(sweep: Option<DeltaCompletedMatchSweep>) -> Arc<LlmDeltaHub> {
        let hub = LlmDeltaHub::new(
            Some(Arc::new(ContentDetector) as Arc<dyn LeakDetector>),
            Some(viable_prefix_of(KEY)),
            Arc::new(TestClock::new(1_000_000)) as Arc<dyn Clock>,
            None,
        );
        Arc::new(match sweep {
            Some(sweep) => hub.with_completed_match_sweep(sweep),
            None => hub,
        })
    }

    struct Capture {
        events: Arc<Mutex<Vec<HubEvent>>>,
    }

    fn capture_observer() -> (DeltaObserver, Capture) {
        let events: Arc<Mutex<Vec<HubEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        (
            Arc::new(move |e: HubEvent| sink.lock().unwrap().push(e)),
            Capture { events },
        )
    }

    impl Capture {
        fn contains(&self, e: HubEvent) -> bool {
            self.events.lock().unwrap().contains(&e)
        }
        fn count(&self, e: HubEvent) -> usize {
            self.events
                .lock()
                .unwrap()
                .iter()
                .filter(|x| **x == e)
                .count()
        }
    }

    fn hub_with(
        detector: Option<Arc<dyn LeakDetector>>,
        split: Option<DeltaHoldSplit>,
    ) -> (Arc<LlmDeltaHub>, Arc<TestClock>, Capture) {
        let clock = Arc::new(TestClock::new(1_000_000));
        let (obs, cap) = capture_observer();
        let hub = Arc::new(LlmDeltaHub::new(
            detector,
            split,
            Arc::clone(&clock) as Arc<dyn Clock>,
            Some(obs),
        ));
        (hub, clock, cap)
    }

    fn clean_hub() -> (Arc<LlmDeltaHub>, Arc<TestClock>, Capture) {
        hub_with(Some(ScriptedDetector::clean()), Some(release_all_split()))
    }

    fn begin(hub: &LlmDeltaHub, agent: &str, key: &str) {
        hub.publish(LlmDeltaEvent {
            agent_id: Arc::from(agent),
            stream_key: Arc::from(key),
            frame: LlmDeltaFrame::Begin {
                run_id: Some(format!("run-{key}")),
                task_id: None,
            },
        });
    }

    fn delta(hub: &LlmDeltaHub, key: &str, seq: u64, text: &str) {
        hub.publish(LlmDeltaEvent {
            agent_id: Arc::from("agent"),
            stream_key: Arc::from(key),
            frame: LlmDeltaFrame::Delta {
                seq,
                text: text.to_string(),
            },
        });
    }

    fn terminal(hub: &LlmDeltaHub, key: &str, seq: u64) {
        terminal_with_cost(hub, key, seq, 0.01);
    }

    fn terminal_with_cost(hub: &LlmDeltaHub, key: &str, seq: u64, cost: f64) {
        hub.publish(LlmDeltaEvent {
            agent_id: Arc::from("agent"),
            stream_key: Arc::from(key),
            frame: LlmDeltaFrame::Terminal {
                seq,
                reason: LlmTerminalReason::Completed,
                usage: Some(advance_shared_types::traits::LlmDeltaUsage {
                    input_tokens: 10,
                    output_tokens: 20,
                    cost_usd: cost,
                }),
                complete: false,
            },
        });
    }

    /// A `Terminal` whose producer claims completeness: nothing follows it.
    fn terminal_complete(hub: &LlmDeltaHub, key: &str, seq: u64) {
        hub.publish(LlmDeltaEvent {
            agent_id: Arc::from("agent"),
            stream_key: Arc::from(key),
            frame: LlmDeltaFrame::Terminal {
                seq,
                reason: LlmTerminalReason::Completed,
                usage: None,
                complete: true,
            },
        });
    }

    /// A completed-match sweep that answers `verdict` and counts its calls.
    fn counting_sweep(
        verdict: Result<bool, ()>,
    ) -> (
        DeltaCompletedMatchSweep,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        (
            Arc::new(move |_b: &[u8], _max: usize| {
                seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                verdict
            }),
            calls,
        )
    }

    /// A clean detector over a hold from the last "AKIA", with `sweep` attached.
    fn akia_hub_with_sweep(sweep: Option<DeltaCompletedMatchSweep>) -> Arc<LlmDeltaHub> {
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = LlmDeltaHub::new(
            Some(ScriptedDetector::clean()),
            Some(hold_from_needle(b"AKIA")),
            clock as Arc<dyn Clock>,
            None,
        );
        Arc::new(match sweep {
            Some(sweep) => hub.with_completed_match_sweep(sweep),
            None => hub,
        })
    }

    fn item_seqs(page: &LlmDeltaPage) -> Vec<u64> {
        page.deltas.iter().map(|i| i.from_seq).collect()
    }

    fn joined_text(page: &LlmDeltaPage) -> String {
        page.deltas.iter().map(|i| i.text.as_str()).collect()
    }

    // ── U-1.1 hub model: seq-ordered store ───────────────────────────────
    // Isolating mutation: an arrival-ordered store would release [2, 0, 1].
    #[test]
    fn u1_1_seq_ordered_store() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        delta(&hub, "s", 2, "C");
        delta(&hub, "s", 0, "A");
        delta(&hub, "s", 1, "B");
        let page = hub.read_page("s", 0);
        assert_eq!(item_seqs(&page), vec![0, 1, 2]);
        assert_eq!(joined_text(&page), "ABC");
    }

    // ── U-1.2 window bounds: eviction consumes the RELEASED head only ────
    // Isolating mutations: a window that evicts unreleased bytes would drop pending seq 3;
    // an unenforced window would still serve seq 0 with dropped_count 0.
    #[test]
    fn u1_2_window_bounds_evict_released_head_only() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        let big = "x".repeat(30 * 1024);
        for seq in 0..8 {
            delta(&hub, "s", seq, &big);
        }
        // Release all 240 KiB.
        let p = hub.read_page("s", 0);
        assert_eq!(p.dropped_count, 0);
        // 60 KiB more: released(240K) + pending would exceed 256K → the released HEAD
        // (seqs 0 then 1) is evicted; the new frames are NOT dropped (pending alone is
        // far below the window — the window never evicts UNRELEASED bytes).
        delta(&hub, "s", 8, &big);
        delta(&hub, "s", 9, &big);
        let p = hub.read_page("s", 0);
        assert_eq!(
            item_seqs(&p),
            vec![2, 3],
            "head evicted (floor risen), tail released; page bound cuts at two 30K items"
        );
        assert!(p.page_limit_reached);
        assert_eq!(
            p.dropped_count, 2,
            "evicted seqs 0-1 reported below the floor"
        );
        // The freshly published tail frames survived and are replayable.
        let p = hub.read_page("s", 8);
        assert_eq!(item_seqs(&p), vec![8, 9]);
    }

    // ── U-1.3 tail-coalesce: a contiguous stream never consumes the budget ─
    // Isolating mutation: without tail-coalesce the 1024-discontinuity budget trips.
    #[test]
    fn u1_3_tail_coalesce_contiguous_stream() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        for seq in 0..3000u64 {
            delta(&hub, "s", seq, "x");
        }
        let p = hub.read_page("s", 0);
        assert_eq!(p.dropped_count, 0, "no budget trip for contiguous seqs");
        assert_eq!(p.deltas.len(), 3000);
    }

    // ── U-1.4 range-discontinuity budget (counts GAPS, not seqs) ─────────
    // Isolating mutations: a seq-count cap would drop long contiguous streams (U-1.3);
    // no budget would accept the 1025th discontinuity.
    #[test]
    fn u1_4_discontinuity_budget() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        // 1025 disjoint ranges = 1024 discontinuities (the budget, exactly).
        for i in 0..=1024u64 {
            delta(&hub, "s", i * 2, "x");
        }
        let p = hub.read_page("s", 0);
        assert_eq!(p.dropped_count, 0, "1024 discontinuities are within budget");
        // The 1025th discontinuity drops-and-counts.
        delta(&hub, "s", 2050, "x");
        let p = hub.read_page("s", 2050);
        assert_eq!(p.dropped_count, 1);
        assert!(p.deltas.is_empty());
        // An adjacent seq (extends an existing range, no new discontinuity) still lands.
        delta(&hub, "s", 2049, "y");
        let p = hub.read_page("s", 2049);
        assert_eq!(item_seqs(&p), vec![2049]);
    }

    // ── U-1.5 admission caps (64 global / 8 per agent), Begin-only ───────
    // Isolating mutation: admission checked anywhere but Begin, or an over-cap upsert.
    #[test]
    fn u1_5_admission_caps() {
        let (hub, _, cap) = clean_hub();
        for i in 0..8 {
            begin(&hub, "agent-a", &format!("a{i}"));
        }
        begin(&hub, "agent-a", "a8"); // 9th for one agent → refused
        assert!(
            hub.read_page("a8", 0).absent,
            "per-agent refused key reads absent"
        );
        assert!(!hub.read_page("a7", 0).absent);
        assert!(cap.contains(HubEvent::RefusedStreamDiscard));
        // Fill to the global cap with 7 more agents × 8.
        for a in 0..7 {
            for i in 0..8 {
                begin(&hub, &format!("agent-g{a}"), &format!("g{a}-{i}"));
            }
        }
        begin(&hub, "agent-z", "z0"); // 65th globally → refused
        assert!(
            hub.read_page("z0", 0).absent,
            "global refused key reads absent"
        );
    }

    // ── U-1.6 refused-Begin no-entry (no-upsert on later frames) ─────────
    // Isolating mutation: a Delta/Terminal upserting an entry for a refused key.
    #[test]
    fn u1_6_refused_begin_no_entry() {
        let (hub, _, cap) = clean_hub();
        for i in 0..8 {
            begin(&hub, "agent-a", &format!("k{i}"));
        }
        begin(&hub, "agent-a", "refused");
        let before = cap.count(HubEvent::RefusedStreamDiscard);
        delta(&hub, "refused", 0, "text");
        terminal(&hub, "refused", 1);
        assert!(hub.read_page("refused", 0).absent, "no entry ever created");
        assert_eq!(
            cap.count(HubEvent::RefusedStreamDiscard),
            before + 2,
            "both frames discarded at the membership check"
        );
    }

    // ── U-1.7 de-dup exact via seen-ranges; an unseen gap seq is accepted ─
    // Isolating mutation: range-membership de-dup would discard first-time gap seq 2.
    #[test]
    fn u1_7_dedup_exact_unseen_gap_accepted() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "A");
        delta(&hub, "s", 1, "B");
        delta(&hub, "s", 3, "D");
        delta(&hub, "s", 1, "DUP"); // exact duplicate → ignored (drain), not counted
        delta(&hub, "s", 2, "C"); // unseen seq inside the span → first-time content
        let p = hub.read_page("s", 0);
        assert_eq!(item_seqs(&p), vec![0, 1, 2, 3]);
        assert_eq!(
            joined_text(&p),
            "ABCD",
            "duplicate text never replaces the original"
        );
        assert_eq!(p.dropped_count, 0);
    }

    // ── U-1.8 below-floor split: in-seen drains, not-in-seen counts ──────
    // Isolating mutations: counting the drain (over-report of 2) or ignoring the unseen
    // below-floor frame (under-report of 0).
    #[test]
    fn u1_8_below_floor_split() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        for (seq, t) in [(0, "A"), (1, "B"), (3, "D"), (4, "E")] {
            delta(&hub, "s", seq, t);
        }
        let p = hub.read_page("s", 0);
        assert_eq!(item_seqs(&p), vec![0, 1, 3, 4]); // frontier floor now 5
        delta(&hub, "s", 1, "B"); // below-floor IN seen → drain, ignored
        let p = hub.read_page("s", 0);
        assert_eq!(p.dropped_count, 0, "in-seen drain is never counted");
        delta(&hub, "s", 2, "C"); // below-floor NOT in seen → dropped AND counted
        let p = hub.read_page("s", 0);
        assert_eq!(p.dropped_count, 1);
        assert_eq!(
            item_seqs(&p),
            vec![0, 1, 3, 4],
            "no late insert below the floor"
        );
    }

    /// Detector that, exactly once, publishes an in-bounds out-of-order gap-fill DURING its
    /// `scan` — reproducing the publish-races-an-in-flight-scan window deterministically on one
    /// thread. `run_scan_steps` releases the entry lock before it scans (holding only the atomic
    /// advancer claim), so this reentrant publish drives the exact admission path a concurrent
    /// producer would hit while a scan step is in flight.
    struct GapfillDuringScanDetector {
        hub: Mutex<Option<std::sync::Weak<LlmDeltaHub>>>,
        fired: AtomicBool,
        key: String,
        seq: u64,
        text: String,
    }

    impl GapfillDuringScanDetector {
        fn new(key: &str, seq: u64, text: &str) -> Arc<Self> {
            Arc::new(Self {
                hub: Mutex::new(None),
                fired: AtomicBool::new(false),
                key: key.to_string(),
                seq,
                text: text.to_string(),
            })
        }
        fn set_hub(&self, hub: std::sync::Weak<LlmDeltaHub>) {
            *self.hub.lock().unwrap() = Some(hub);
        }
    }

    impl LeakDetector for GapfillDuringScanDetector {
        fn scan(&self, _text: &str, _context: ScanContext) -> ScanResult {
            if self
                .fired
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                if let Some(hub) = self.hub.lock().unwrap().as_ref().and_then(|w| w.upgrade()) {
                    // Entry lock is free here (scan runs outside it); the advancer claim is held.
                    hub.publish_delta(&self.key, self.seq, self.text.clone());
                }
            }
            ScanResult::Clean
        }
        fn scan_headers(&self, _headers: &[(String, String)]) -> ScanResult {
            ScanResult::Clean
        }
    }

    // ── U-1.11 an in-flight scan never drops a still-pending in-bounds gap-fill ──
    // A gap-fill seq that arrives WHILE a scan step is in flight (entry lock free, advancer
    // claim held) and that stays above the post-commit floor must be BUFFERED, not dropped: the
    // removed scan-span guard dropped-and-counted it against the snapshot span even though the
    // imminent commit was a viable-prefix HeldAll that left the floor unchanged — manufacturing a
    // phantom `dropped_count>0` and a permanent frontier hole for an otherwise in-bounds stream.
    // Isolating mutation: reinstating that scan-span admission guard (seq 1 dropped, seqs 0/2
    // wedged in the hold → a later read returns [] with dropped_count 1 instead of [0,1,2]/0).
    #[test]
    fn u1_11_inflight_scan_does_not_drop_pending_gapfill() {
        // Viable-prefix over-hold stub: a short prefix (<= 4 bytes) is HELD whole (HeldAll — the
        // floor stays put); once enough context accrues (> 4 bytes) the whole span releases.
        let split: DeltaHoldSplit =
            Arc::new(|b: &[u8], _max: usize| if b.len() <= 4 { Ok(0) } else { Ok(b.len()) });
        // Fire the gap-fill (seq 1) DURING the first scan step, whose input is frames [0, 2].
        let detector = GapfillDuringScanDetector::new("s", 1, "bb");
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(LlmDeltaHub::new(
            Some(Arc::clone(&detector) as Arc<dyn LeakDetector>),
            Some(split),
            Arc::clone(&clock) as Arc<dyn Clock>,
            None,
        ));
        detector.set_hub(Arc::downgrade(&hub));

        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "aa");
        delta(&hub, "s", 2, "cc"); // pending [0, 2]; the gap at seq 1 is still open

        // First read drives the scan: scanning input "aacc" (<= 4 ⇒ would HeldAll, floor stays 0)
        // publishes gap-fill seq 1 mid-flight. Post-fix it is buffered into pending (prefix now
        // [0, 1, 2]); commit_step's defensive bail re-snapshots and NOTHING is dropped. With the
        // old guard seq 1 is dropped-and-counted here and the span wedges as a HeldAll hold.
        let p1 = hub.read_page("s", 0);
        assert_eq!(
            p1.dropped_count, 0,
            "an in-bounds gap-fill published mid-scan is never dropped-and-counted"
        );

        // Second read re-scans the full prefix "aabbcc" (> 4 ⇒ releases the whole span): the
        // retained gap-fill is released IN ORDER with no hole. The old guard leaves the stream
        // wedged (seq 1 gone, seqs 0/2 held forever) — this read returns [] with dropped_count 1.
        let p2 = hub.read_page("s", 0);
        assert_eq!(
            item_seqs(&p2),
            vec![0, 1, 2],
            "the mid-scan gap-fill is retained and released in order"
        );
        assert_eq!(joined_text(&p2), "aabbcc");
        assert_eq!(
            p2.dropped_count, 0,
            "structurally-zero dropped_count within the hub bounds (AC-17)"
        );
    }

    // ── U-1.9 post-terminal deltas accepted AND releasable ───────────────
    // Isolating mutation: any arrival-order or seq-order latch over deltas at Terminal.
    #[test]
    fn u1_9_post_terminal_accept_and_release() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "A");
        terminal(&hub, "s", 5); // watermark ABOVE and BELOW later deltas
        delta(&hub, "s", 1, "B"); // below the terminal watermark
        delta(&hub, "s", 7, "H"); // above the terminal watermark
        let p = hub.read_page("s", 0);
        assert_eq!(
            item_seqs(&p),
            vec![0, 1, 7],
            "post-terminal deltas released"
        );
        assert!(
            p.terminal.is_some(),
            "terminal ships on every page after arrival"
        );
        assert_eq!(p.terminal.as_ref().unwrap().reason, "completed");
    }

    // ── U-1.10 lingering-cap displacement ONLY on an admitted entry's first Terminal ─
    // Isolating mutation: unconditional displacement (refused-key or absorbed second
    // Terminal wiping the lingering set).
    #[test]
    fn u1_10_lingering_displacement_only_on_admitted_first_terminal() {
        let (hub, _, _) = clean_hub();
        // 64 terminated entries fill the lingering list.
        for i in 0..64 {
            let key = format!("s{i}");
            begin(&hub, "a", &key);
            delta(&hub, &key, 0, "x");
            terminal(&hub, &key, 1);
        }
        assert!(!hub.read_page("s0", 0).absent);
        // A refused key's Terminal displaces nothing (dropped at membership).
        terminal(&hub, "never-admitted", 1);
        assert!(
            !hub.read_page("s0", 0).absent,
            "refused-key terminal displaced nothing"
        );
        // An absorbed SECOND Terminal displaces nothing.
        terminal(&hub, "s1", 2);
        assert!(
            !hub.read_page("s0", 0).absent,
            "absorbed terminal displaced nothing"
        );
        // A 65th admitted entry's FIRST Terminal displaces the OLDEST lingering entry.
        begin(&hub, "a", "s64");
        terminal(&hub, "s64", 0);
        assert!(
            hub.read_page("s0", 0).absent,
            "oldest lingering entry displaced"
        );
        assert!(
            !hub.read_page("s1", 0).absent,
            "younger lingering entries retained"
        );
    }

    // ── U-3 page assembly: ≤64 KiB, single-indivisible-item exception ────
    // Isolating mutations: offset splicing of a big item; a bound ignoring the exception
    // (stalling on the oversized item); page_limit_reached never set.
    #[test]
    fn u3_page_assembly_bound_and_indivisible_exception() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        let chunk = "x".repeat(30 * 1024);
        for seq in 0..3 {
            delta(&hub, "s", seq, &chunk);
        }
        let p = hub.read_page("s", 0);
        assert_eq!(
            item_seqs(&p),
            vec![0, 1],
            "two 30 KiB items fit; the third would not"
        );
        assert!(p.page_limit_reached);
        assert_eq!(p.cursor.as_ref().unwrap().from_cursor, 1);
        let p2 = hub.read_page("s", 2);
        assert_eq!(item_seqs(&p2), vec![2]);
        assert!(!p2.page_limit_reached);
        // Indivisible: one frame larger than the page bound ships ALONE, oversized.
        begin(&hub, "a", "big");
        let giant = "y".repeat(100 * 1024);
        delta(&hub, "big", 0, &giant);
        delta(&hub, "big", 1, "tail");
        let p = hub.read_page("big", 0);
        assert_eq!(item_seqs(&p), vec![0], "oversized item ships alone");
        assert_eq!(p.deltas[0].text.len(), 100 * 1024, "never spliced");
        assert!(p.page_limit_reached, "the small tail item remains");
        let p2 = hub.read_page("big", 1);
        assert_eq!(joined_text(&p2), "tail");
    }

    // ── U-7/U-8 publish: exactly ONE registry-map acquisition, no await ──
    // Isolating mutation: a second lookup (e.g. re-acquiring for bookkeeping) counts 2.
    // `publish` is a sync fn (structurally no await) driven here with no runtime at all.
    #[test]
    fn u7_u8_publish_single_registry_acquisition() {
        let (hub, _, _) = clean_hub();
        let base = hub.registry_acquisition_count();
        begin(&hub, "a", "s");
        assert_eq!(
            hub.registry_acquisition_count(),
            base + 1,
            "Begin: one acquisition"
        );
        delta(&hub, "s", 0, "x");
        assert_eq!(
            hub.registry_acquisition_count(),
            base + 2,
            "Delta: one acquisition"
        );
        terminal(&hub, "s", 1);
        assert_eq!(
            hub.registry_acquisition_count(),
            base + 3,
            "Terminal: one acquisition"
        );
        delta(&hub, "unknown", 0, "x");
        assert_eq!(
            hub.registry_acquisition_count(),
            base + 4,
            "unknown-key drop: one"
        );
    }

    // ── U-9 `is_wired` constant for the sink's lifetime ──────────────────
    // Isolating mutation: is_wired tracking subscriber count / detector presence.
    #[test]
    fn u9_is_wired_constant() {
        let (hub, _, _) = clean_hub();
        assert!(hub.is_wired());
        let sub = hub.subscribe().unwrap();
        assert!(hub.is_wired());
        drop(sub);
        assert!(hub.is_wired());
        // Even a fail-closed hub (no detector/hold) stays wired: "nobody listening" is
        // modeled inside publish, never by flipping is_wired (invariant 3b).
        let (bare, _, _) = hub_with(None, None);
        assert!(bare.is_wired());
        begin(&bare, "a", "s");
        terminal(&bare, "s", 0);
        assert!(bare.is_wired());
    }

    // ── U-10 shared-history determinism across anchors + timings ─────────
    // Isolating mutation: per-reader scan state (a second reader re-scanning pending and
    // minting different collapse spans than the first reader observed).
    #[test]
    fn u10_shared_history_determinism() {
        let det = ScriptedDetector::scripted(vec![
            ScanResult::Redacted {
                redacted: "[R]".to_string(),
                findings: vec![finding("p")],
            },
            // every later scan: Clean (script default)
        ]);
        let (hub, _, _) = hub_with(Some(det), Some(release_all_split()));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "secret-a");
        delta(&hub, "s", 1, "secret-b");
        // Reader 1 triggers the collapse over seqs [0,1].
        let r1_early = hub.read_page("s", 0);
        assert_eq!(r1_early.redacted_count, 2);
        delta(&hub, "s", 2, "clean");
        let r1_late = hub.read_page("s", 2);
        assert_eq!(joined_text(&r1_late), "clean");
        // Reader 2 joins later at anchor 0: identical released history, byte for byte.
        let r2 = hub.read_page("s", 0);
        assert_eq!(r2.deltas.len(), 2);
        assert_eq!(
            r2.deltas[0].text, "[R]",
            "same collapse item, not a re-scan"
        );
        assert_eq!(r2.deltas[0].from_seq, 0);
        assert_eq!(r2.deltas[0].to_seq, 1);
        assert_eq!(r2.deltas[1].text, "clean");
        assert_eq!(r2.redacted_count, 2);
    }

    // ── U-11 collapse per contiguous seen run + resume counters + expansion guard ─
    // Isolating mutations: one item papering over the unseen gap [2]; counters not derived
    // from included items on resume; a replacement longer than its bytes shipping.
    #[test]
    fn u11_collapse_runs_resume_counters_expansion_guard() {
        let det = ScriptedDetector::scripted(vec![ScanResult::Redacted {
            redacted: "[R]".to_string(),
            findings: vec![finding("p")],
        }]);
        let (hub, _, _) = hub_with(Some(det), Some(release_all_split()));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "aaaa");
        delta(&hub, "s", 1, "bbbb");
        delta(&hub, "s", 3, "dddd"); // unseen gap at 2
        let p = hub.read_page("s", 0);
        assert_eq!(
            p.deltas.len(),
            2,
            "one synthetic item per CONTIGUOUS seen run"
        );
        assert_eq!((p.deltas[0].from_seq, p.deltas[0].to_seq), (0, 1));
        assert_eq!(p.deltas[0].text, "[R]");
        assert_eq!((p.deltas[1].from_seq, p.deltas[1].to_seq), (3, 3));
        assert_eq!(p.redacted_count, 3, "seq-denominated across runs");
        // Resume across the range boundary: counters derive from THIS page's items.
        let p2 = hub.read_page("s", 3);
        assert_eq!(p2.deltas.len(), 1);
        assert_eq!(p2.redacted_count, 1);
        // Expansion guard: a replacement longer than the bytes it replaces → Blocked.
        let det2 = ScriptedDetector::scripted(vec![ScanResult::Redacted {
            redacted: "MUCH-LONGER-REPLACEMENT".to_string(),
            findings: vec![finding("p")],
        }]);
        let (hub2, _, _) = hub_with(Some(det2), Some(release_all_split()));
        begin(&hub2, "a", "s");
        delta(&hub2, "s", 0, "ab");
        let p = hub2.read_page("s", 0);
        assert_eq!(p.rejected_count, 1, "degraded to Blocked");
        assert_eq!(p.redacted_count, 0);
        assert_eq!(p.deltas.len(), 1);
        assert!(p.deltas[0].text.is_empty(), "blocked item is EMPTY");
    }

    // ── U-12 hold straddle: pre-terminal head + post-terminal tail caught WHOLE ─
    // Isolating mutations: a terminal release-all (shipping the held head at Terminal);
    // a scan not joining the live hold (the tail alone looks clean).
    #[test]
    fn u12_hold_straddle_across_terminal() {
        let det = ScriptedDetector::blocking_on("AKIA1234SECRET");
        let (hub, _, _) = hub_with(Some(det), Some(hold_from_needle(b"AKIA")));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "hello AKIA");
        let p = hub.read_page("s", 0);
        assert!(
            p.deltas.is_empty(),
            "viable-prefix tail withheld (frame rounds outward, nothing releases)"
        );
        terminal(&hub, "s", 1);
        let p = hub.read_page("s", 0);
        assert!(
            p.deltas.is_empty(),
            "a terminal that is not complete releases nothing: the viable tail stays held"
        );
        assert!(
            p.terminal.is_some(),
            "terminal marker decoupled from the frontier"
        );
        // The tail arrives post-terminal; the joined hold scan sees the WHOLE secret.
        delta(&hub, "s", 1, "1234SECRET rest");
        let p = hub.read_page("s", 0);
        assert_eq!(
            joined_text(&p),
            "",
            "secret never on the wire, not even a fragment"
        );
        assert_eq!(p.rejected_count, 2, "whole joined span dropped fail-closed");
        assert_eq!(
            p.deltas.len(),
            1,
            "one empty synthetic item for the contiguous run"
        );
    }

    // ── U-12-c a complete stream's end releases the tail it held (MODULE-020-T24-h, v0.1.59) ─
    // Isolating mutations: no release at a complete terminal (the tail stays held); a release
    // that skips the sweep; a release at a terminal that is not complete.
    #[test]
    fn u12c_a_complete_terminal_releases_the_held_tail_after_the_sweep() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "hello AKIA");
        assert!(
            hub.read_page("s", 0).deltas.is_empty(),
            "held while more may follow"
        );
        terminal_complete(&hub, "s", 1);
        let p = hub.read_page("s", 0);
        assert_eq!(
            joined_text(&p),
            "hello AKIA",
            "the stream ended: its tail is released"
        );
        assert_eq!(item_seqs(&p), vec![0]);
        assert_eq!((p.rejected_count, p.dropped_count), (0, 0));
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "swept once"
        );
        // A terminal that is not complete keeps the tail held (U-12), and is never swept.
        let (sweep, calls) = counting_sweep(Ok(false));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "hello AKIA");
        terminal(&hub, "s", 1);
        assert!(hub.read_page("s", 0).deltas.is_empty());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    // Isolating mutation: trusting the whole-string Clean at a complete end (no sweep, or a
    // sweep hit or error that still releases).
    #[test]
    fn u12c_a_sweep_hit_or_error_at_a_complete_end_fails_closed() {
        for verdict in [Ok(true), Err(())] {
            // Read before the end: the head is released by an ordinary step, and the closing
            // step over the held tail alone blocks it.
            let (sweep, calls) = counting_sweep(verdict);
            let hub = akia_hub_with_sweep(Some(sweep));
            begin(&hub, "a", "s");
            delta(&hub, "s", 0, "hello ");
            delta(&hub, "s", 1, "AKIA");
            assert_eq!(joined_text(&hub.read_page("s", 0)), "hello ");
            terminal_complete(&hub, "s", 2);
            let p = hub.read_page("s", 0);
            assert_eq!(
                joined_text(&p),
                "hello ",
                "{verdict:?}: the tail is never released"
            );
            assert_eq!(
                p.rejected_count, 1,
                "{verdict:?}: the held seq is blocked, counted"
            );
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            // Read only after the end: the closing step's whole input fails closed.
            let (sweep, _) = counting_sweep(verdict);
            let hub = akia_hub_with_sweep(Some(sweep));
            begin(&hub, "a", "s");
            delta(&hub, "s", 0, "hello ");
            delta(&hub, "s", 1, "AKIA");
            terminal_complete(&hub, "s", 2);
            let p = hub.read_page("s", 0);
            assert_eq!(
                joined_text(&p),
                "",
                "{verdict:?}: nothing of the input is released"
            );
            assert_eq!(p.rejected_count, 2, "{verdict:?}");
        }
    }

    // Isolating mutation: a closing step that stops before the last of a stream larger than one
    // scan step (64 KiB), or that runs before the step reaching the last frame.
    #[test]
    fn u12c_a_complete_end_releases_the_tail_of_a_stream_past_one_step() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        let chunk = "y".repeat(30 * 1024);
        for seq in 0..5 {
            delta(&hub, "s", seq, &chunk);
        }
        delta(&hub, "s", 5, "end AKIA");
        terminal_complete(&hub, "s", 6);
        let mut text = String::new();
        let mut from = 0;
        loop {
            let p = hub.read_page("s", from);
            for item in &p.deltas {
                text.push_str(&item.text);
                from = item.to_seq + 1;
            }
            if !p.page_limit_reached {
                break;
            }
        }
        assert_eq!(text.len(), 5 * 30 * 1024 + "end AKIA".len());
        assert!(text.ends_with("end AKIA"));
        assert_eq!(from, 6, "every seq read, to the terminal's");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "swept at the end only"
        );
    }

    // Isolating mutation: releasing at a complete end before the hub took every seq below it
    // (a late seq could still join the tail).
    #[test]
    fn u12c_a_complete_end_waits_for_every_seq_below_it() {
        let (sweep, _) = counting_sweep(Ok(false));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        delta(&hub, "s", 1, "AKIA");
        terminal_complete(&hub, "s", 2);
        assert!(
            hub.read_page("s", 0).deltas.is_empty(),
            "seq 0 not yet published: still held"
        );
        delta(&hub, "s", 0, "hello ");
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "hello AKIA");
        assert_eq!(item_seqs(&p), vec![0, 1]);
    }

    /// Reads `key` page by page from `*from`, adding the text to `text`; the last page.
    fn read_on(hub: &LlmDeltaHub, key: &str, from: &mut u64, text: &mut String) -> LlmDeltaPage {
        loop {
            let p = hub.read_page(key, *from);
            for item in &p.deltas {
                text.push_str(&item.text);
                *from = item.to_seq + 1;
            }
            if !p.page_limit_reached {
                return p;
            }
        }
    }

    // Isolating mutation: counting a seq the hub dropped toward the end (published OR
    // dropped). The hub dropped the start of a key (the pending window was full); the seq
    // after it holds the key's rest and ends in a held start. Releasing that tail at the end
    // would release the key's rest, which no step can scan whole.
    #[test]
    fn u12c_a_seq_dropped_before_the_held_tail_keeps_it_held() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(
            LlmDeltaHub::new(
                Some(ScriptedDetector::blocking_on("AKIAIOSFODNN7EXAMPLE")),
                Some(hold_from_needle(b"AKIA")),
                clock as Arc<dyn Clock>,
                None,
            )
            .with_completed_match_sweep(sweep),
        );
        begin(&hub, "a", "s");
        let chunk = "y".repeat(30 * 1024);
        for seq in 0..8 {
            delta(&hub, "s", seq, &chunk);
        }
        let start = format!("{} my key AKIAIOSFOD", "z".repeat(16 * 1024));
        delta(&hub, "s", 8, &start); // the pending window is full: dropped and counted
        delta(&hub, "s", 9, "NN7EXAMPLE then AKIA");
        terminal_complete(&hub, "s", 10);
        let (mut from, mut text) = (0, String::new());
        let p = read_on(&hub, "s", &mut from, &mut text);
        assert_eq!(text, chunk.repeat(8), "the tail is held");
        assert_eq!((from, p.dropped_count), (8, 1));
        assert!(p.terminal.is_some());
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "never swept"
        );
        // The dropped seq sent again lies below the floor now: dropped again, the tail held.
        delta(&hub, "s", 8, &start);
        let p = read_on(&hub, "s", &mut from, &mut text);
        assert!(!text.contains("NN7EXAMPLE"), "no part of the key");
        assert_eq!((from, p.dropped_count), (8, 1));
    }

    // Isolating mutation: refusing a seq the hub dropped once even after it took it. Sent again
    // before any step released text past it (the one step since held its whole input), the
    // seq joins the stream's text in order, and the stream is whole.
    #[test]
    fn u12c_a_dropped_seq_taken_when_sent_again_counts_toward_the_end() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        let chunk = "y".repeat(30 * 1024);
        for seq in 0..8 {
            delta(&hub, "s", seq, &chunk);
        }
        let middle = "w".repeat(16 * 1024 + 1);
        delta(&hub, "s", 8, &middle); // the pending window is full: dropped and counted
        let tail = format!("{} end AKIA", "z".repeat(10 * 1024));
        delta(&hub, "s", 9, &tail);
        terminal_complete(&hub, "s", 10);
        let (mut from, mut text) = (0, String::new());
        read_on(&hub, "s", &mut from, &mut text);
        assert_eq!(
            (text.len(), from),
            (8 * 30 * 1024, 8),
            "seq 8 missing: the tail is held"
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        delta(&hub, "s", 8, &middle);
        read_on(&hub, "s", &mut from, &mut text);
        assert_eq!(text, format!("{}{middle}{tail}", chunk.repeat(8)));
        assert_eq!(from, 10, "every seq read, to the terminal's");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "swept once, at the end"
        );
    }

    // Guarded twice: the closing step's last frame is not the stream's last seq, and the hub
    // never took that seq (either guard alone keeps this tail held). The text after the held
    // tail was dropped (the pending window was full): releasing the tail would release a
    // secret's start, and the dropped seq sent again would then be released alone.
    #[test]
    fn u12c_a_seq_dropped_after_the_held_tail_keeps_it_held() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(
            LlmDeltaHub::new(
                Some(ScriptedDetector::blocking_on("AKIAIOSFODNN7EXAMPLE")),
                Some(hold_from_needle(b"AKIA")),
                clock as Arc<dyn Clock>,
                None,
            )
            .with_completed_match_sweep(sweep),
        );
        begin(&hub, "a", "s");
        let chunk = "y".repeat(30 * 1024);
        for seq in 0..8 {
            delta(&hub, "s", seq, &chunk);
        }
        delta(&hub, "s", 8, "my key is AKIAIOSFOD");
        let rest = format!("NN7EXAMPLE {}", "z".repeat(20 * 1024));
        delta(&hub, "s", 9, &rest); // the pending window is full: dropped and counted
        terminal_complete(&hub, "s", 10);
        let read_all = |from: &mut u64, text: &mut String, rejected: &mut u32| loop {
            let p = hub.read_page("s", *from);
            *rejected += p.rejected_count;
            for item in &p.deltas {
                text.push_str(&item.text);
                *from = item.to_seq + 1;
            }
            if !p.page_limit_reached {
                break p;
            }
        };
        let (mut from, mut text, mut rejected) = (0, String::new(), 0);
        let p = read_all(&mut from, &mut text, &mut rejected);
        assert_eq!(text.len(), 8 * 30 * 1024, "the tail is held");
        assert!(!text.contains("AKIA"));
        assert_eq!(from, 8);
        assert!(p.terminal.is_some());
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "never swept"
        );
        // The dropped seq sent again joins the held tail, and the joined scan blocks the key.
        delta(&hub, "s", 9, &rest);
        read_all(&mut from, &mut text, &mut rejected);
        assert!(
            !text.contains("AKIA") && !text.contains("NN7EXAMPLE"),
            "no part of the key"
        );
        assert_eq!(rejected, 2);
    }

    // Isolating mutation: counting a seq the hub dropped toward the end, here one inside the
    // input (the dropped text would join the held tail to what follows it).
    #[test]
    fn u12c_a_seq_dropped_inside_the_input_keeps_the_tail_held() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "hello AKIAIO");
        delta(&hub, "s", 1, &"q".repeat(DELTA_WINDOW_BYTES + 1)); // past the window: dropped
        delta(&hub, "s", 2, "SFOD");
        terminal_complete(&hub, "s", 3);
        let p = hub.read_page("s", 0);
        assert!(
            p.deltas.is_empty(),
            "held: the text went on in the dropped seq"
        );
        assert_eq!(p.dropped_count, 1);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    // Isolating mutations: closing a stream after a step that consumed its whole input, or not
    // marking that step. The blocked step took a second key's start along with the first key;
    // the next frame holds the second key's rest and ends in a held start. Releasing it at the
    // end would release the key's rest. (A redaction's collapse consumes its input the same
    // way.)
    #[test]
    fn u12c_a_step_that_consumed_its_input_keeps_the_next_tail_held() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(
            LlmDeltaHub::new(
                Some(ScriptedDetector::blocking_on("AKIAIOSFODNN7EXAMPLE")),
                Some(hold_from_needle(b"AKIA")),
                clock as Arc<dyn Clock>,
                None,
            )
            .with_completed_match_sweep(sweep),
        );
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "first AKIAIOSFODNN7EXAMPLE second AKIAIOSFOD");
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "", "the first key is blocked");
        assert_eq!(p.rejected_count, 1);
        delta(&hub, "s", 1, "NN7EXAMPLE then AKIA");
        terminal_complete(&hub, "s", 2);
        let p = hub.read_page("s", 0);
        assert_eq!(item_seqs(&p), vec![0], "the tail is held");
        assert!(!joined_text(&p).contains("NN7EXAMPLE"));
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "never swept"
        );
    }

    // Isolating mutation: admitting a seq that a step which released text skipped (no drop is
    // counted). The step scanned seqs 0, 1 and 3, released seq 0 and held the rest. Seq 2, sent
    // after it, would fill the gap inside the held tail and complete a key that starts in the
    // released seq 0 (the needle stands for a key whose middle reads as a held start). No scan
    // sees that key whole, so the hub drops seq 2, and the stream, missing it, never closes:
    // the tail stays held. (Marking that step, and closing only a stream that took every seq
    // below its end, are second guards here: each alone keeps the tail held.)
    #[test]
    fn u12c_a_gap_a_step_released_across_keeps_the_tail_held() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(
            LlmDeltaHub::new(
                Some(ScriptedDetector::blocking_on("ghp_XYZAKIA77")),
                Some(hold_from_needle(b"AKIA")),
                clock as Arc<dyn Clock>,
                None,
            )
            .with_completed_match_sweep(sweep),
        );
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "see ghp_XYZ");
        delta(&hub, "s", 1, "AKIA");
        delta(&hub, "s", 3, " end");
        assert_eq!(joined_text(&hub.read_page("s", 0)), "see ghp_XYZ");
        delta(&hub, "s", 2, "77");
        terminal_complete(&hub, "s", 4);
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "see ghp_XYZ", "the tail is held");
        assert_eq!(
            (p.dropped_count, p.rejected_count),
            (1, 0),
            "seq 2 is dropped"
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "never swept"
        );
    }

    // Isolating mutation: not marking a step whose input a redaction collapsed (the mark on the
    // blocked step alone). Neither the replacement nor the text it was scanned from ends in what
    // could begin a secret, so the step collapses at once; what the redaction took, the hub
    // cannot see. The next frame ends in a held start: the stream no longer closes, so its end
    // does not release it. (A hold over its cap, a hold split's `Err` and `scan_overflow` block
    // the step, as a detector's block does.)
    #[test]
    fn u12c_a_step_whose_input_a_redaction_collapsed_keeps_the_next_tail_held() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(
            LlmDeltaHub::new(
                Some(ScriptedDetector::scripted(vec![ScanResult::Redacted {
                    redacted: "x [REDACTED]".to_string(),
                    findings: vec![finding("bearer")],
                }])),
                Some(hold_from_needle(b"AKIA")),
                clock as Arc<dyn Clock>,
                None,
            )
            .with_completed_match_sweep(sweep),
        );
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "x Bearer eyJhbGciOiJIUzI1NiJ9");
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "x [REDACTED]");
        assert_eq!(p.redacted_count, 1);
        delta(&hub, "s", 1, "NN7EXAMPLE then AKIA");
        terminal_complete(&hub, "s", 2);
        let p = hub.read_page("s", 0);
        assert_eq!(item_seqs(&p), vec![0], "the tail is held");
        assert!(!joined_text(&p).contains("NN7EXAMPLE"));
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "never swept"
        );
    }

    /// Blocks [`KEY`] wherever a scanned text holds it, and redacts `Bearer ` with the run of
    /// letters and digits after it: a match that runs on into a key the token meets with no
    /// space between.
    struct GreedyTokenDetector;

    impl LeakDetector for GreedyTokenDetector {
        fn scan(&self, text: &str, _context: ScanContext) -> ScanResult {
            if text.contains(KEY) {
                return ScanResult::Blocked {
                    findings: vec![finding("key")],
                };
            }
            let Some(at) = text.find("Bearer ") else {
                return ScanResult::Clean;
            };
            let rest = &text[at + "Bearer ".len()..];
            let run = rest
                .find(|c: char| !c.is_ascii_alphanumeric())
                .unwrap_or(rest.len());
            ScanResult::Redacted {
                redacted: format!("{}[REDACTED]{}", &text[..at], &rest[run..]),
                findings: vec![finding("token")],
            }
        }
        fn scan_headers(&self, _headers: &[(String, String)]) -> ScanResult {
            ScanResult::Clean
        }
    }

    // ── a redaction whose input ends in what could begin a secret is held whole ───────────────
    // Isolating mutation: judging the replacement's end alone. The redaction takes the key's
    // start with it, so its replacement ends in nothing that could begin a secret; collapsed at
    // once, it would leave the key's rest to the next frame, which, scanned alone, is no match.
    #[test]
    fn a_redaction_whose_input_ends_in_a_possible_secret_start_is_held_whole() {
        let hub = Arc::new(LlmDeltaHub::new(
            Some(Arc::new(GreedyTokenDetector) as Arc<dyn LeakDetector>),
            Some(viable_prefix_of(KEY)),
            Arc::new(TestClock::new(1_000_000)) as Arc<dyn Clock>,
            None,
        ));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "x Bearer eyJhbGciOiJIUzI1NiJ9AKIAIOSFOD");
        let p = hub.read_page("s", 0);
        assert!(p.deltas.is_empty(), "held whole: {:?}", joined_text(&p));
        delta(&hub, "s", 1, "NN7EXAMPLE then done.");
        let p = hub.read_page("s", 0);
        assert!(
            !joined_text(&p).contains("NN7EXAMPLE"),
            "no part of the key reaches a reader: {:?}",
            joined_text(&p)
        );
        assert_eq!(p.rejected_count, 2, "both seqs go with the key");
    }

    /// A hub wired as the composition root wires it: cap-http's detector, hold split and
    /// completed-match sweep, and, when `grows`, its end-growth check.
    fn production_geometry_hub(grows: bool) -> Arc<LlmDeltaHub> {
        use cap_http::canonical_facade as cf;
        let hold: DeltaHoldSplit = Arc::new(|b: &[u8], max: usize| cf::decoded_hold_split(b, max));
        let sweep: DeltaCompletedMatchSweep =
            Arc::new(|b: &[u8], max: usize| cf::decoded_region_has_completed_match(b, max));
        let hub = LlmDeltaHub::new(
            Some(Arc::new(cap_http::DefaultLeakDetector::new()) as Arc<dyn LeakDetector>),
            Some(hold),
            Arc::new(TestClock::new(1_000_000)) as Arc<dyn Clock>,
            None,
        )
        .with_completed_match_sweep(sweep);
        Arc::new(if grows {
            hub.with_end_can_grow(Arc::new(|b: &[u8], max: usize| {
                cf::decoded_end_can_grow(b, max)
            }))
        } else {
            hub
        })
    }

    // ── with cap-http's geometry, a redaction collapses once its match is closed ──────────────
    // Isolating mutation: judging the input's end by the hold split, which holds the redacted
    // match itself, so every redaction would wait for the stream's closing step.
    #[test]
    fn with_the_production_geometry_a_closed_redaction_collapses_before_the_end() {
        let hub = production_geometry_hub(true);
        begin(&hub, "a", "s");
        // A frame that ends inside the token: held whole, as the token may go on.
        delta(&hub, "s", 0, "Use Bearer eyJhbGciOiJIUzI1");
        assert!(
            hub.read_page("s", 0).deltas.is_empty(),
            "the token may go on"
        );
        // Its rest, and words: the token is closed, so the redaction collapses at once.
        delta(&hub, "s", 1, "NiJ9 to sign in.");
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "Use [REDACTED] to sign in.");
        assert_eq!(p.redacted_count, 2);
        // The text after it is released as it comes.
        delta(&hub, "s", 2, " Then go on.");
        assert_eq!(
            joined_text(&hub.read_page("s", 0)),
            "Use [REDACTED] to sign in. Then go on."
        );
    }

    // ── with cap-http's geometry, a key a redaction took the start of is held ─────────────────
    // Isolating mutation: collapsing on the replacement's end alone. The Basic header's match
    // closes at `sk`, taking the start of an API key with it; the key's rest comes next.
    #[test]
    fn with_the_production_geometry_a_key_a_redaction_took_the_start_of_is_held() {
        let hub = production_geometry_hub(true);
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "Authorization: Basic sk-proj-abc");
        assert!(hub.read_page("s", 0).deltas.is_empty(), "held whole");
        delta(&hub, "s", 1, "defghijklmnopqrstuvwxyz0123 then done.");
        let p = hub.read_page("s", 0);
        assert!(!joined_text(&p).contains("defgh"), "{:?}", joined_text(&p));
        assert_eq!(p.rejected_count, 2, "the key blocks both seqs");
    }

    // ── without the end-growth check, cap-http's hold split stands in ──────────────────────────
    // It holds the redacted match itself, so the redaction waits for the stream's closing step,
    // where the sweep settles it.
    #[test]
    fn without_the_end_check_a_redaction_waits_for_the_closing_step() {
        let hub = production_geometry_hub(false);
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "Use Bearer eyJhbGciOiJIUzI1NiJ9 to sign in.");
        assert!(hub.read_page("s", 0).deltas.is_empty(), "held to the end");
        terminal_complete(&hub, "s", 1);
        assert_eq!(
            joined_text(&hub.read_page("s", 0)),
            "Use [REDACTED] to sign in."
        );
    }

    // ── a redaction whose replacement ends in what could begin a secret is held whole ─────────
    // Isolating mutation: collapsing such an input at once. Its replacement would give a reader
    // the key's start, and the next frame, scanned alone, the key's rest.
    #[test]
    fn a_redaction_ending_in_a_possible_secret_start_is_held_whole() {
        let hub = redacting_hub(None);
        let first = format!("x {TOKEN} second AKIAIOSFOD");
        // The key's rest comes next: the input, scanned again with it, holds the whole key.
        begin(&hub, "a", "key");
        delta(&hub, "key", 0, &first);
        let p = hub.read_page("key", 0);
        assert!(p.deltas.is_empty(), "held whole: {:?}", joined_text(&p));
        assert_eq!((p.redacted_count, p.rejected_count), (0, 0));
        delta(&hub, "key", 1, "NN7EXAMPLE then done.");
        let p = hub.read_page("key", 0);
        assert_eq!(joined_text(&p), "", "no part of the key reaches a reader");
        assert_eq!(p.rejected_count, 2, "both seqs go with the key");
        // Words come next: the input, scanned again with them, collapses whole.
        begin(&hub, "a", "words");
        delta(&hub, "words", 0, &first);
        assert!(hub.read_page("words", 0).deltas.is_empty(), "held whole");
        delta(&hub, "words", 1, " then done.");
        let p = hub.read_page("words", 0);
        assert_eq!(joined_text(&p), "x [REDACTED] second AKIAIOSFOD then done.");
        assert_eq!(p.redacted_count, 2);
        assert_eq!((p.deltas[0].from_seq, p.deltas[0].to_seq), (0, 1));
    }

    // ── a held redaction is settled at a complete end by the sweep ─────────────────────────────
    // Isolating mutations: releasing it at the end without the sweep, or past a sweep hit or
    // error; never releasing it at the end; releasing it at an end that is not complete.
    #[test]
    fn a_held_redaction_is_settled_at_a_complete_end() {
        let first = format!("x {TOKEN} second AKIAIOSFOD");
        // The page after the stream's end; `read_first` reads (and holds) before the end comes.
        let ended = |sweep: Option<DeltaCompletedMatchSweep>, complete: bool, read_first: bool| {
            let hub = redacting_hub(sweep);
            begin(&hub, "a", "s");
            delta(&hub, "s", 0, &first);
            if read_first {
                assert!(
                    hub.read_page("s", 0).deltas.is_empty(),
                    "held before the end"
                );
            }
            if complete {
                terminal_complete(&hub, "s", 1);
            } else {
                terminal(&hub, "s", 1);
            }
            hub.read_page("s", 0)
        };
        for read_first in [true, false] {
            let (sweep, calls) = counting_sweep(Ok(false));
            let p = ended(Some(sweep), true, read_first);
            assert_eq!(
                joined_text(&p),
                "x [REDACTED] second AKIAIOSFOD",
                "no completed match: released whole (read first: {read_first})"
            );
            assert_eq!(p.redacted_count, 1);
            assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
            let p = ended(None, true, read_first);
            assert!(p.deltas.is_empty(), "without the sweep it stays held");
        }
        for verdict in [Ok(true), Err(())] {
            let (sweep, _) = counting_sweep(verdict);
            let p = ended(Some(sweep), true, false);
            assert_eq!(
                (joined_text(&p).as_str(), p.rejected_count),
                ("", 1),
                "a sweep {verdict:?} blocks it"
            );
        }
        let (sweep, calls) = counting_sweep(Ok(false));
        let p = ended(Some(sweep), false, false);
        assert!(
            p.deltas.is_empty(),
            "an end that is not complete releases nothing"
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "never swept"
        );
    }

    // ── a held redaction at the hold cap is blocked ────────────────────────────────────────────
    // Isolating mutation: holding it past the cap.
    #[test]
    fn a_held_redaction_at_the_hold_cap_is_blocked() {
        let input = |len: usize| {
            let (head, tail) = (format!("x {TOKEN} "), " second AKIAIOSFOD");
            format!("{head}{}{tail}", "y".repeat(len - head.len() - tail.len()))
        };
        let hub = redacting_hub(None);
        begin(&hub, "a", "under");
        delta(&hub, "under", 0, &input(DELTA_MAX_HOLD_BYTES - 1));
        let p = hub.read_page("under", 0);
        assert!(p.deltas.is_empty(), "under the cap it is held");
        assert_eq!(p.rejected_count, 0);
        begin(&hub, "a", "at");
        delta(&hub, "at", 0, &input(DELTA_MAX_HOLD_BYTES));
        let p = hub.read_page("at", 0);
        assert_eq!(
            (joined_text(&p).as_str(), p.rejected_count),
            ("", 1),
            "at the cap it is blocked"
        );
    }

    // ── a seq that a step which released text skipped is dropped ───────────────────────────────
    // Isolating mutation: admitting it. The step scanned seqs 0, 1 and 3, released seq 0 with a
    // key's start and held the rest (the needle stands for a hold that starts after that start).
    // Seq 2 holds the key's middle: admitted, it would join the held tail, be scanned without
    // the start, and go out with that tail, completing the key for a reader.
    #[test]
    fn a_seq_a_releasing_step_skipped_is_dropped() {
        let (hub, _, _) = hub_with(
            Some(ScriptedDetector::blocking_on(KEY)),
            Some(hold_from_needle(b"NN")),
        );
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "ok AKIAIOSFOD");
        delta(&hub, "s", 1, "NN");
        delta(&hub, "s", 3, " then");
        assert_eq!(joined_text(&hub.read_page("s", 0)), "ok AKIAIOSFOD");
        delta(&hub, "s", 2, "7EXAMPLE");
        delta(&hub, "s", 4, " NN.");
        let p = hub.read_page("s", 0);
        assert_eq!(item_seqs(&p), vec![0, 1, 3]);
        assert_eq!(joined_text(&p), "ok AKIAIOSFODNN then");
        assert_eq!(p.dropped_count, 1, "seq 2 is dropped and counted");
    }

    // ── a gap that a step held across, releasing nothing, is filled ────────────────────────────
    // Isolating mutation: dropping a seq inside the held tail whatever the steps released. No
    // step judged text without seq 1 and released it, so seq 1 joins the hold and goes out in
    // order.
    #[test]
    fn a_gap_a_holding_step_skipped_is_filled() {
        // An input of 4 bytes or fewer is held whole; a longer one releases whole.
        let split: DeltaHoldSplit =
            Arc::new(|b: &[u8], _max: usize| if b.len() <= 4 { Ok(0) } else { Ok(b.len()) });
        let (hub, _, _) = hub_with(Some(ScriptedDetector::clean()), Some(split));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "a");
        delta(&hub, "s", 2, "c");
        assert!(
            hub.read_page("s", 0).deltas.is_empty(),
            "the step holds its whole input"
        );
        delta(&hub, "s", 1, "b");
        delta(&hub, "s", 3, "dd");
        let p = hub.read_page("s", 0);
        assert_eq!(item_seqs(&p), vec![0, 1, 2, 3]);
        assert_eq!(joined_text(&p), "abcdd");
        assert_eq!(p.dropped_count, 0);
    }

    // Isolating mutations: scanning a stream after its eviction, or only keeping it from
    // closing. Eviction drops the text the hub had not released, the held tail with it, while a
    // reader or a publisher that took the entry just before its removal may still reach it (the
    // test calls the eviction on an entry it leaves in the map, so its own publish and read reach
    // the entry as theirs would). The text that comes after the dropped tail holds the rest of a
    // key whose start was in the tail. At a complete end the closing step would release such
    // text that ends in a held start; on a stream whose `Terminal` is not complete an ordinary
    // step would release such text that ends in none.
    #[test]
    fn u12c_an_evicted_stream_releases_nothing_more() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(
            LlmDeltaHub::new(
                Some(ScriptedDetector::blocking_on("AKIAIOSFODNN7EXAMPLE")),
                Some(hold_from_needle(b"AKIA")),
                clock as Arc<dyn Clock>,
                None,
            )
            .with_completed_match_sweep(sweep),
        );
        let evict = |key: &str| {
            let entry = hub.registry().map.get(key).cloned().expect("admitted");
            hub.finalize_evicted_entry(&entry);
        };
        // A complete stream: seq 1 holds the key's start, and seq 2, below the end, comes late.
        begin(&hub, "a", "c");
        delta(&hub, "c", 0, "ok ");
        delta(&hub, "c", 1, "AKIAIOSFOD");
        assert_eq!(joined_text(&hub.read_page("c", 0)), "ok ");
        terminal_complete(&hub, "c", 3);
        evict("c");
        delta(&hub, "c", 2, "NN7EXAMPLE then AKIA");
        let p = hub.read_page("c", 0);
        assert_eq!(item_seqs(&p), vec![0], "nothing after the eviction");
        assert!(!joined_text(&p).contains("NN7EXAMPLE"));
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "never swept"
        );
        // A stream whose `Terminal` is not complete: a live call may publish after it.
        begin(&hub, "a", "l");
        delta(&hub, "l", 0, "ok ");
        delta(&hub, "l", 1, "AKIAIOSFOD");
        assert_eq!(joined_text(&hub.read_page("l", 0)), "ok ");
        terminal(&hub, "l", 2);
        evict("l");
        delta(&hub, "l", 2, "NN7EXAMPLE then");
        let p = hub.read_page("l", 0);
        assert_eq!(item_seqs(&p), vec![0], "nothing after the eviction");
        assert!(!joined_text(&p).contains("NN7EXAMPLE"));
    }

    // Isolating mutation: a closing step that does not run to the last pending frame. A
    // producer that breaks its claim (a delta at its end, sent before its `Terminal`) would
    // otherwise have the first step, cut by the 64 KiB step bound inside a key, released whole
    // and the key's rest released alone after it.
    #[test]
    fn u12c_a_closing_step_runs_to_the_last_pending_frame() {
        let (sweep, _) = counting_sweep(Ok(false));
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(
            LlmDeltaHub::new(
                Some(ScriptedDetector::blocking_on("AKIAIOSFODNN7EXAMPLE")),
                Some(hold_from_needle(b"AKIA")),
                clock as Arc<dyn Clock>,
                None,
            )
            .with_completed_match_sweep(sweep),
        );
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, &format!("{} AKIA", "y".repeat(60 * 1024)));
        delta(
            &hub,
            "s",
            1,
            &format!("IOSFODNN7EXAMPLE {}", "z".repeat(10 * 1024)),
        );
        terminal_complete(&hub, "s", 1);
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "", "the joined scan blocks the key");
        assert_eq!(p.rejected_count, 2);
    }

    // Isolating mutation: a closing step whose last frame need not be the stream's last seq.
    // A producer that breaks its claim (a delta at its end, sent before its `Terminal`) would
    // otherwise have the start of a key released at the end, its rest (past the end) dropped.
    #[test]
    fn u12c_a_closing_step_ends_at_the_streams_last_seq() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let clock = Arc::new(TestClock::new(1_000_000));
        let hub = Arc::new(
            LlmDeltaHub::new(
                Some(ScriptedDetector::blocking_on("AKIAIOSFODNN7EXAMPLE")),
                Some(hold_from_needle(b"AKIA")),
                clock as Arc<dyn Clock>,
                None,
            )
            .with_completed_match_sweep(sweep),
        );
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "my key ");
        delta(&hub, "s", 1, "AKIAIOSFOD");
        terminal_complete(&hub, "s", 1);
        delta(&hub, "s", 2, "NN7EXAMPLE"); // past the end: dropped and counted
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "my key ", "the tail is held");
        assert_eq!(p.dropped_count, 1);
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "never swept"
        );
    }

    // Isolating mutation: a delta past a complete stream's end accepted (and released, or
    // joined to the released tail).
    #[test]
    fn u12c_a_delta_past_a_complete_end_is_dropped_and_counted() {
        let (sweep, _) = counting_sweep(Ok(false));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "hello AKIA");
        terminal_complete(&hub, "s", 1);
        assert_eq!(joined_text(&hub.read_page("s", 0)), "hello AKIA");
        delta(&hub, "s", 1, "1234SECRET rest");
        delta(&hub, "s", 9, "later");
        let p = hub.read_page("s", 0);
        assert_eq!(
            joined_text(&p),
            "hello AKIA",
            "nothing past the end is released"
        );
        assert_eq!(p.dropped_count, 2, "both counted");
    }

    // Isolating mutation: a hub without the sweep releasing at a complete end.
    #[test]
    fn u12c_without_the_sweep_a_complete_end_keeps_the_tail_held() {
        let hub = akia_hub_with_sweep(None);
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "hello AKIA");
        terminal_complete(&hub, "s", 1);
        let p = hub.read_page("s", 0);
        assert!(
            p.deltas.is_empty(),
            "fail closed: never released without the sweep"
        );
        assert_eq!((p.rejected_count, p.dropped_count), (0, 0));
    }

    // Isolating mutation: sweeping (or releasing whole) where nothing is held.
    #[test]
    fn u12c_a_complete_end_with_no_held_tail_is_not_swept() {
        let (sweep, calls) = counting_sweep(Ok(true));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "plain text.");
        terminal_complete(&hub, "s", 1);
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "plain text.");
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    // ── U-13 `scan_overflow` fail-closed (synthetic Blocked from a hot-lowered cap) ─
    // Isolating mutation: treating scan_overflow as Clean (open) or stalling the frontier.
    #[test]
    fn u13_scan_overflow_fail_closed() {
        let det = ScriptedDetector::scripted(vec![ScanResult::Blocked {
            findings: vec![Finding {
                pattern_name: "scan_overflow".to_string(),
                offset: 0,
                length: 0,
                action: Action::Block,
            }],
        }]);
        let (hub, _, _) = hub_with(Some(det), Some(release_all_split()));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "aa");
        delta(&hub, "s", 1, "bb");
        let p = hub.read_page("s", 0);
        assert_eq!(p.rejected_count, 2, "span dropped and counted");
        assert_eq!(joined_text(&p), "", "nothing released");
        // Frontier advanced (no re-fetch loop): the stream continues clean afterwards.
        delta(&hub, "s", 2, "ok");
        let p = hub.read_page("s", 2);
        assert_eq!(joined_text(&p), "ok");
    }

    // ── U-14 deadline-anchor state machine (pure, synthetic clock) ───────
    // This drives the SAME `ReauthDeadline` methods the tee-T2 pump runs in production
    // (`delta_pump` in crate::transport constructs one via `ReauthDeadline::seed` and advances it
    // with `record_success_start`, reading `deadline()` for its unconditional `sleep_until`); the
    // pump ticks in nanoseconds, this witness in milliseconds — the state machine is identical.
    // Isolating mutations: completion-anchoring (adds check latency to the bound);
    // a failed/saturated beat refreshing the anchor; a non-monotonic anchor regression.
    #[test]
    fn u14_reauth_deadline_anchor() {
        let clock = TestClock::new(1_000);
        // Seed = the subscribe-time handle() pass start (deadline defined before any beat).
        let mut d = ReauthDeadline::seed(clock.now_millis(), 15_000);
        assert!(!d.must_cut(16_000), "at the deadline exactly: not yet cut");
        assert!(
            d.must_cut(16_001),
            "past the deadline: cut, on or off the beat grid"
        );
        // A successful beat STARTS at 5_000 and completes at 8_000. Start-anchoring pins
        // the next deadline at 20_000; completion-anchoring would stretch it to 23_000.
        clock.advance(4_000); // now 5_000: beat start
        let beat_start = clock.now_millis();
        clock.advance(3_000); // now 8_000: beat completes
        d.record_success_start(beat_start);
        assert_eq!(d.deadline(), 20_000);
        assert!(!d.must_cut(20_000));
        assert!(
            d.must_cut(20_001),
            "completion-anchoring would NOT cut until 23_001"
        );
        // A saturated/failed beat records nothing: the anchor holds.
        assert!(d.must_cut(25_000));
        // Out-of-order older success never regresses the anchor.
        d.record_success_start(2_000);
        assert_eq!(d.deadline(), 20_000);
    }

    // ── U-15 release-gated reads; single advancer; unwind clears the claim; watch bump ─
    // Isolating mutations: serving pending bytes directly (release gate bypass); a claim
    // left set after a detector panic (all later scans skipped); a release-commit that
    // does not bump the generation watch.
    #[test]
    fn u15_release_gate_unwind_claim_watch() {
        // (a) release gate: a hold-everything geometry keeps ALL content pending.
        let (hub, _, _) = hub_with(Some(ScriptedDetector::clean()), Some(hold_all_split()));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "withheld");
        let p = hub.read_page("s", 0);
        assert!(p.deltas.is_empty(), "reads return ONLY released items");
        assert!(
            !p.absent,
            "live-quiet admitted stream is absent:false empty"
        );

        // (b) panicking detector: the unwind clears the atomic claim lock-free.
        let det = ScriptedDetector::panicking_once();
        let (hub2, _, _) = hub_with(Some(det), Some(release_all_split()));
        begin(&hub2, "a", "s");
        delta(&hub2, "s", 0, "text");
        let panicked = catch_unwind(AssertUnwindSafe(|| hub2.read_page("s", 0))).is_err();
        assert!(panicked, "injected detector panic propagates");
        // The claim was cleared on unwind: the next read claims, scans, releases.
        let p = hub2.read_page("s", 0);
        assert_eq!(joined_text(&p), "text", "claim not wedged by the panic");

        // (c) a release-commit bumps the same generation watch a publish bumps.
        let (hub3, _, _) = clean_hub();
        let rx = hub3.generation_watch();
        begin(&hub3, "a", "s");
        delta(&hub3, "s", 0, "x");
        let after_publish = *rx.borrow();
        let _ = hub3.read_page("s", 0); // triggers the release commit
        assert!(
            *rx.borrow() > after_publish,
            "release-commit bumped the watch"
        );

        // (d) single advancer: concurrent readers never double-release (exact-once items).
        let (hub4, _, _) = clean_hub();
        begin(&hub4, "a", "s");
        for seq in 0..50 {
            delta(&hub4, "s", seq, "y");
        }
        let h1 = Arc::clone(&hub4);
        let h2 = Arc::clone(&hub4);
        let t1 = std::thread::spawn(move || h1.read_page("s", 0));
        let t2 = std::thread::spawn(move || h2.read_page("s", 0));
        t1.join().unwrap();
        t2.join().unwrap();
        let p = hub4.read_page("s", 0);
        let seqs = item_seqs(&p);
        let mut dedup = seqs.clone();
        dedup.dedup();
        assert_eq!(seqs, dedup, "no seq released twice by racing advancers");
        assert_eq!(seqs, (0..50).collect::<Vec<_>>());
    }

    // ── U-17 pump timing: leg (i) constant inequality; leg (ii) effective_timing ─
    // Isolating mutation: a cadence/deadline pair with no re-auth latency margin (the
    // pre-A1 15 s cadence) violates 2×CADENCE + ALLOWANCE ≤ REAUTH_MAX_AGE.
    #[test]
    fn u17_timing_constants_and_effective_timing() {
        // Leg (i): CADENCE ≤ 5s ∧ 2×CADENCE + ALLOWANCE ≤ REAUTH_MAX_AGE ∧ ≤ 15s.
        assert!(DELTA_PUMP_CADENCE <= Duration::from_secs(5));
        assert!(DELTA_PUMP_CADENCE * 2 + DELTA_PUMP_ALLOWANCE <= DELTA_PUMP_REAUTH_MAX_AGE);
        assert!(DELTA_PUMP_REAUTH_MAX_AGE <= Duration::from_secs(15));
        // Leg (ii): default-ctor effective_timing equals the constants.
        let (hub, _, _) = clean_hub();
        let t = hub.effective_timing();
        assert_eq!(t.cadence, DELTA_PUMP_CADENCE);
        assert_eq!(t.reauth_max_age, DELTA_PUMP_REAUTH_MAX_AGE);
        assert_eq!(t.allowance, DELTA_PUMP_ALLOWANCE);
        assert_eq!(t.linger, DELTA_TERMINAL_LINGER);
        // Override ctor takes effect (linger witnessed via lazy eviction elsewhere).
        let clock = Arc::new(TestClock::new(0));
        let hub2 = LlmDeltaHub::with_timing(
            Some(ScriptedDetector::clean()),
            Some(release_all_split()),
            clock as Arc<dyn Clock>,
            None,
            DeltaTiming {
                linger: Duration::from_millis(10),
                ..DeltaTiming::default()
            },
        );
        assert_eq!(hub2.effective_timing().linger, Duration::from_millis(10));
    }

    // ── U-18 bidi/zero-width byte-exact round-trip ───────────────────────
    // Isolating mutation: a hub-side strip/normalization altering released bytes.
    #[test]
    fn u18_bidi_zero_width_byte_exact() {
        let (hub, _, _) = clean_hub();
        begin(&hub, "a", "s");
        let tricky = "\u{200B}\u{200E}\u{202E}abc\u{2066}def\u{FEFF}";
        delta(&hub, "s", 0, tricky);
        let p = hub.read_page("s", 0);
        assert_eq!(p.deltas.len(), 1);
        assert_eq!(
            p.deltas[0].text.as_bytes(),
            tricky.as_bytes(),
            "released verbatim, byte-exact (scan is CONTRACT-112's job, not a hub strip)"
        );
    }

    // ── U-19 `decoded_hold_split` Err ⇒ Blocked-advance (never a stall) ──
    // Isolating mutation: a release-nothing stall on facade Err (frontier frozen).
    #[test]
    fn u19_hold_split_err_blocked_advance() {
        let (hub, _, _) = hub_with(Some(ScriptedDetector::clean()), Some(err_split()));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "aa");
        delta(&hub, "s", 1, "bb");
        let p = hub.read_page("s", 0);
        assert_eq!(p.rejected_count, 2, "span dropped + counted");
        assert!(joined_text(&p).is_empty(), "nothing released on Err");
        // The frontier ADVANCED: a later frame is processed as a fresh span, proving the
        // Err did not wedge the stream.
        delta(&hub, "s", 2, "cc");
        let p2 = hub.read_page("s", 0);
        assert_eq!(
            p2.rejected_count, 3,
            "later spans keep progressing (no stall)"
        );
    }

    // ── U-20 pending-full: Delta drops recorded; Begin/Terminal exempt; merge never
    //    under-counts; small streams inside bounds drop NOTHING ──────────
    // Isolating mutations: dropping control frames at pending-full (stranding the entry
    // outside linger); a range set that forgets drops on overflow (under-report).
    #[test]
    fn u20_pending_full_discipline() {
        // Hold-everything geometry keeps pending resident (nothing releases before the
        // read; NO read happens until every publish below has hit the full window).
        let (hub, _, _) = hub_with(Some(ScriptedDetector::clean()), Some(hold_all_split()));
        begin(&hub, "a", "s");
        let chunk = "x".repeat(64 * 1024);
        for seq in 0..4 {
            delta(&hub, "s", seq, &chunk); // exactly 256 KiB pending
        }
        delta(&hub, "s", 4, "overflow"); // pending-full → dropped, seq recorded
                                         // 70 further disjoint dropped seqs overflow the 64-range cap; merged ranges may
                                         // over-report but NEVER under-report.
        for i in 0..70u64 {
            delta(&hub, "s", 1_000 + i * 2, "y");
        }
        // Terminal is EXEMPT from the pending-full drop (else the entry strands).
        terminal(&hub, "s", 4);
        let p = hub.read_page("s", 0);
        assert!(p.terminal.is_some(), "Terminal accepted while pending-full");
        assert!(
            p.dropped_count >= 71,
            "merge-on-overflow never under-counts"
        );
        // A small-delta stream inside bounds drops NOTHING.
        let (hub2, _, _) = clean_hub();
        begin(&hub2, "a", "t");
        for seq in 0..1000 {
            delta(&hub2, "t", seq, "tok");
        }
        let p = hub2.read_page("t", 0);
        assert_eq!(p.dropped_count, 0);
        assert_eq!(p.deltas.len(), 1000);
    }

    // ── U-21 `operator_default` membership ───────────────────────────────
    // Isolating mutation: the scope minted but not granted to the single operator.
    #[test]
    fn u21_operator_default_membership() {
        use crate::session::Scope;
        assert!(Scope::operator_default().contains(&Scope::ReadLlmDeltas));
    }

    // ── U-22 hold ≥ MAX_HOLD_BYTES in the degenerate all-pending state ───
    // Isolating mutation: an uncapped hold stalling the stream forever (open, not closed).
    #[test]
    fn u22_hold_cap_overflow_blocked_advance() {
        let (hub, _, _) = hub_with(Some(ScriptedDetector::clean()), Some(hold_all_split()));
        begin(&hub, "a", "s");
        let chunk = "x".repeat(64 * 1024);
        for seq in 0..4 {
            delta(&hub, "s", seq, &chunk); // 256 KiB pending — the whole window
        }
        let p = hub.read_page("s", 0);
        // Steps: hold grows 64K → 128K; the 3rd step's computed hold reaches
        // 192 KiB = DELTA_MAX_HOLD_BYTES → the span degrades to Blocked (closed WITH
        // progress). The 4th frame starts a hold of its own.
        assert_eq!(
            p.rejected_count, 3,
            "whole over-held span dropped fail-closed"
        );
        assert!(joined_text(&p).is_empty());
        assert!(!p.absent);
        // The stream CONTINUES: new content is accepted and processed.
        delta(&hub, "s", 4, "next");
        let p2 = hub.read_page("s", 0);
        assert!(!p2.absent);
        assert_eq!(p2.rejected_count, 3, "no further rejects; entry alive");
        assert_eq!(p2.dropped_count, 0);
    }

    // ── a hold reaches its cap when frames do not fill the window to the byte ─────────────────
    // Isolating mutation: a cap at the window. Frames of 50 000 bytes fill it to 250 000 bytes:
    // with the cap there, the hold never reaches it, the next frame is dropped at admission, and
    // the stream stalls behind the hold.
    #[test]
    fn a_hold_reaches_its_cap_when_frames_do_not_fill_the_window() {
        let (hub, _, _) = hub_with(Some(ScriptedDetector::clean()), Some(hold_all_split()));
        begin(&hub, "a", "s");
        let chunk = "x".repeat(50_000);
        for seq in 0..6 {
            delta(&hub, "s", seq, &chunk);
            // A reader reads as the stream goes.
            let _ = hub.read_page("s", 0);
        }
        let p = hub.read_page("s", 0);
        assert_eq!(p.dropped_count, 0, "every frame fits");
        assert_eq!(
            p.rejected_count, 4,
            "the hold that reached the cap is blocked"
        );
        assert!(joined_text(&p).is_empty());
    }

    // ── a hold is weighed by the whole frames it keeps ─────────────────────────────────────────
    // Isolating mutation: weighing the hold itself. A hold that begins at the end of a large
    // frame keeps that frame whole: below the cap by its own bytes, it fills the window with the
    // frames after it, and the next frame would be dropped behind it.
    #[test]
    fn a_hold_is_weighed_by_the_whole_frames_it_keeps() {
        let (hub, _, _) = hub_with(
            Some(ScriptedDetector::clean()),
            Some(hold_from_needle(b"AKIA")),
        );
        begin(&hub, "a", "s");
        let chunk = "x".repeat(60_000);
        let held = format!("{}AKIA", "x".repeat(59_996));
        // A reader reads as the stream goes, on from what it read: the released text the hub
        // lets go to fit its window is text it has read.
        let (mut from, mut text, mut rejected) = (0, String::new(), 0);
        for (seq, frame) in [&chunk, &held, &chunk, &chunk, &chunk, &chunk]
            .into_iter()
            .enumerate()
        {
            delta(&hub, "s", seq as u64, frame);
            let p = read_on(&hub, "s", &mut from, &mut text);
            assert_eq!(p.dropped_count, 0, "every frame fits (seq {seq})");
            rejected += p.rejected_count;
        }
        assert_eq!(rejected, 4, "the frames the hold kept are blocked");
        assert_eq!(text.len(), 120_000, "the frames around them go out");
    }

    // ── the stream's closing step keeps nothing ─────────────────────────────────────────────
    // Isolating mutation: weighing the closing step against the hold cap. A last frame of the
    // cap or more, whose end could begin a secret, is settled at a complete end by the sweep, as
    // a smaller one is: released whole when it finds no secret.
    #[test]
    fn a_last_frame_of_the_cap_or_more_is_settled_by_the_sweep() {
        let (sweep, calls) = counting_sweep(Ok(false));
        let hub = akia_hub_with_sweep(Some(sweep));
        begin(&hub, "a", "s");
        let last = format!("{} then AKIA", "x".repeat(DELTA_MAX_HOLD_BYTES));
        delta(&hub, "s", 0, &last);
        terminal_complete(&hub, "s", 1);
        let (mut from, mut text) = (0, String::new());
        let p = read_on(&hub, "s", &mut from, &mut text);
        assert_eq!(text, last, "released whole");
        assert_eq!((p.rejected_count, p.dropped_count), (0, 0));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1, "swept");
    }

    // Isolating mutation: weighing a redaction's closing step against the hold cap. A redaction
    // of the cap or more at the stream's end is settled by the sweep: its replacement goes out.
    #[test]
    fn a_redaction_of_the_cap_or_more_at_the_end_is_settled_by_the_sweep() {
        let (sweep, _) = counting_sweep(Ok(false));
        let hub = redacting_hub(Some(sweep));
        begin(&hub, "a", "s");
        let filler = "x".repeat(DELTA_MAX_HOLD_BYTES);
        delta(&hub, "s", 0, &format!("{filler} {TOKEN} then AKIA"));
        terminal_complete(&hub, "s", 1);
        let (mut from, mut text) = (0, String::new());
        let p = read_on(&hub, "s", &mut from, &mut text);
        assert_eq!(text, format!("{filler} [REDACTED] then AKIA"));
        assert_eq!((p.redacted_count, p.rejected_count), (1, 0));
    }

    // ── U-23 non-finite `cost_usd` ⇒ Some + 0.0 + observer event ─────────
    // Isolating mutation: flipping usage to None (erasing token counts).
    #[test]
    fn u23_non_finite_cost() {
        let (hub, _, cap) = clean_hub();
        begin(&hub, "a", "s");
        terminal_with_cost(&hub, "s", 3, f64::NAN);
        let p = hub.read_page("s", 0);
        let term = p.terminal.expect("terminal present");
        let usage = term.usage.expect("usage NEVER flipped to None");
        assert_eq!(usage.cost_usd, 0.0);
        assert_eq!(usage.input_tokens, 10);
        assert_eq!(usage.output_tokens, 20);
        assert!(cap.contains(HubEvent::NonFiniteCost));
    }

    // ── supplementary: subscribe fail-closed + cap; linger lazy eviction ─

    #[test]
    fn subscribe_fail_closed_and_cap() {
        // Absent detector OR hold closure ⇒ subscribe refuses (fail closed).
        let (bare, _, _) = hub_with(None, Some(release_all_split()));
        assert_eq!(
            bare.subscribe().unwrap_err().code,
            ClientErrorCode::ModuleUnavailable
        );
        let (bare2, _, _) = hub_with(Some(ScriptedDetector::clean()), None);
        assert_eq!(
            bare2.subscribe().unwrap_err().code,
            ClientErrorCode::ModuleUnavailable
        );
        // Cap 4 with RAII release; overflow maps to the EXISTING stream_backpressure.
        let (hub, _, _) = clean_hub();
        let permits: Vec<_> = (0..4).map(|_| hub.subscribe().unwrap()).collect();
        assert_eq!(
            hub.subscribe().unwrap_err().code,
            ClientErrorCode::StreamBackpressure
        );
        drop(permits);
        assert!(hub.subscribe().is_ok(), "RAII release frees the slot");
    }

    #[test]
    fn linger_lazy_eviction_no_rearm() {
        let clock = Arc::new(TestClock::new(1_000_000));
        let (obs, cap) = capture_observer();
        let hub = LlmDeltaHub::with_timing(
            Some(ScriptedDetector::clean()),
            Some(release_all_split()),
            Arc::clone(&clock) as Arc<dyn Clock>,
            Some(obs),
            DeltaTiming {
                linger: Duration::from_secs(30),
                ..DeltaTiming::default()
            },
        );
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "x");
        terminal(&hub, "s", 1);
        clock.advance(29_999);
        assert!(!hub.read_page("s", 0).absent, "within linger: replayable");
        // A post-terminal publish does NOT re-arm the linger (round 12).
        delta(&hub, "s", 1, "late");
        clock.advance(1);
        let p = hub.read_page("s", 0);
        assert!(
            p.absent,
            "linger expired ⇒ lazy eviction ⇒ absent (no re-arm)"
        );
        assert!(
            p.terminal.is_none(),
            "late reconnect never sees the Terminal"
        );
        // Content accepted after expiry evicted unread → observer event.
        assert!(cap.contains(HubEvent::EvictedUnreadPending));
        // Previously-served ⇒ never served again: still absent on the next read.
        assert!(hub.read_page("s", 0).absent);
    }

    #[test]
    fn no_detector_hub_releases_nothing() {
        let (hub, _, _) = hub_with(None, None);
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "sensitive");
        let p = hub.read_page("s", 0);
        assert!(
            p.deltas.is_empty(),
            "a hub without egress deps releases NOTHING"
        );
        assert!(!p.absent);
    }

    #[test]
    fn warned_verbatim_and_counted() {
        let det = ScriptedDetector::scripted(vec![ScanResult::Warned {
            findings: vec![finding("w")],
        }]);
        let (hub, _, _) = hub_with(Some(det), Some(release_all_split()));
        begin(&hub, "a", "s");
        delta(&hub, "s", 0, "warned-text");
        let p = hub.read_page("s", 0);
        assert_eq!(joined_text(&p), "warned-text", "Warned delivers verbatim");
        assert_eq!(p.warned_count, 1);
    }
}

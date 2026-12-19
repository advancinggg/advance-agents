//! L3 epochs (PRD §11.3.3 L3, §11.2.1 `epochs`, §11.4 step 7b.v).
//!
//! At a turn end, Step 7 asks [`due_epoch_turns`] whether the task's index owes an epoch: twenty
//! indexed turns that no epoch covers yet, or two hours since the last epoch (before the first
//! one, since the task's first indexed turn) with at least [`EPOCH_MIN_TURNS_BY_TIME`] such turns
//! waiting. The epoch covers the oldest of the waiting turns, twenty at most, and only turns
//! among the task's newest [`EPOCH_BACKLOG_TURNS`]: a backlog gets one epoch per turn end, oldest
//! first, and what lies before the newest 200 turns is never covered. A failed turn has no index
//! entry, so it counts for nothing.
//!
//! The turns go to one model call ([`EpochGenerator`]), made as the agent on its own route, as
//! data the prompt says to follow nothing of. [`epoch_request`] bounds them to
//! [`EPOCH_INPUT_BYTES`]. The answer is checked and bounded by [`settle_epoch`]. A call that
//! fails, runs past [`EPOCH_CALL_TIME`] or answers nothing usable gives a mechanical epoch made
//! of the turns' own digests ([`mechanical_epoch`]). The turns are not asked about again. Step
//! 2's cooldown does not hold the call back: PRD §11.4 runs 7b.v as normal when Step 2 fails,
//! on the degraded digests.
//!
//! [`hold_epochs`] keeps a task's newest epochs within [`MAX_EPOCHS_KEPT`] and
//! [`MAX_EPOCHS_YAML_BYTES`] at every turn end, so they never crowd the turns out of the index
//! (Step 7 moves the oldest turns out past three quarters of the file's cap). An index written
//! elsewhere is set right first: a cursor past the newest indexed turn is set back
//! ([`mend_epoch_cursor`]), and an epoch that ends past that turn is dropped
//! ([`drop_epochs_past_turns`]).
//!
//! An epoch's task-local signals (`recurring_patterns`, `preference_signals`, `correction_drift`)
//! are for L6 (PRD §11.3.3 关键约束). The context engine shows only an epoch's summary.

use std::time::{Duration, SystemTime};

use serde::Serialize;

use crate::turn_index::{
    single_line, CorrectionDrift, Epoch, Importance, PreferenceSignal, RecurringPattern, TurnEntry,
    TurnIndex, EPOCH_TURN_THRESHOLD, MECHANICAL_TURN_DIGEST,
};

/// The time trigger (two hours, PRD §11.3.3) fires only once this many indexed turns wait.
pub const EPOCH_MIN_TURNS_BY_TIME: usize = 5;

/// Only the task's newest this many indexed turns are ever covered by an epoch.
pub const EPOCH_BACKLOG_TURNS: usize = 200;

/// The most bytes of turn text one epoch call carries: each turn's digest, excerpt and
/// identifiers, in equal shares per turn.
pub const EPOCH_INPUT_BYTES: usize = 8 * 1024;

/// The most bytes of a turn's collapsed view (L0) the call carries, as one line.
pub const EPOCH_EXCERPT_BYTES: usize = 300;

/// The most identifiers (files, ids the turn named) of a turn the call carries.
pub const EPOCH_IDENTIFIERS_PER_TURN: usize = 8;

/// The most bytes of one identifier the call carries.
pub const EPOCH_IDENTIFIER_BYTES: usize = 160;

/// How long the epoch call may take: the turn end waits for it, and so does the agent's next
/// turn. A reasoning model on a hosted service can take half a minute over twenty turns; the
/// entry's own bound on a call applies too.
pub const EPOCH_CALL_TIME: Duration = Duration::from_secs(60);

/// The most bytes of an epoch's summary the model wrote.
pub const MAX_EPOCH_SUMMARY_BYTES: usize = 1536;

/// The most bytes of a mechanical epoch's summary: the covered turns' digests, as many as fit.
pub const MAX_MECHANICAL_EPOCH_BYTES: usize = 4096;

/// The most key turns an epoch keeps.
pub const MAX_EPOCH_KEY_TURNS: usize = 5;

/// The most items an epoch keeps of each of its task-local lists.
pub const MAX_EPOCH_SIGNALS: usize = 3;

/// The most bytes of one text of an epoch's task-local items.
pub const MAX_EPOCH_SIGNAL_BYTES: usize = 300;

/// The most epochs a task's `turn-index.yaml` keeps: past it, the oldest is dropped.
pub const MAX_EPOCHS_KEPT: usize = 100;

/// The most bytes a task's epochs take in its `turn-index.yaml`: a quarter of the most the
/// file may hold ([`crate::post_processor::MAX_TASK_YAML_BYTES`]), so that most of the three
/// quarters Step 7 keeps the file within are left to the turns.
pub const MAX_EPOCHS_YAML_BYTES: usize = (crate::post_processor::MAX_TASK_YAML_BYTES / 4) as usize;

/// One turn as the epoch call sees it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct EpochTurn {
    pub turn: u32,
    pub importance: Importance,
    pub has_user_instruction: bool,
    pub has_user_correction: bool,
    pub has_tool_use: bool,
    pub has_decision: bool,
    /// The turn's digest; empty when the turn has none (the mechanical marker).
    pub digest: String,
    /// The start of the turn's collapsed view, as one line.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub excerpt: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<String>,
}

/// What an epoch call is asked about: the turns the epoch covers, oldest first.
#[derive(Clone, Debug, PartialEq)]
pub struct EpochRequest {
    pub task_id: String,
    pub turns: Vec<EpochTurn>,
}

impl EpochRequest {
    /// The first turn the epoch covers.
    pub fn first_turn(&self) -> u32 {
        self.turns.first().map_or(0, |t| t.turn)
    }

    /// The last turn the epoch covers.
    pub fn last_turn(&self) -> u32 {
        self.turns.last().map_or(0, |t| t.turn)
    }

    fn carries(&self, turn: u32) -> bool {
        self.turns.iter().any(|t| t.turn == turn)
    }
}

/// An epoch as the model gave it, before [`settle_epoch`] checks it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EpochDraft {
    pub summary: String,
    pub key_turns: Vec<u32>,
    pub recurring_patterns: Vec<RecurringPattern>,
    pub preference_signals: Vec<PreferenceSignal>,
    pub correction_drift: Vec<CorrectionDrift>,
}

/// What an epoch says, checked: everything but its id, its range and its time.
#[derive(Clone, Debug, PartialEq)]
pub struct EpochBody {
    pub summary: String,
    pub key_turns: Vec<u32>,
    pub recurring_patterns: Vec<RecurringPattern>,
    pub preference_signals: Vec<PreferenceSignal>,
    pub correction_drift: Vec<CorrectionDrift>,
}

/// An epoch call that gave no answer: the kind of failure, never the provider's detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochGeneratorError(pub String);

impl std::fmt::Display for EpochGeneratorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EpochGeneratorError {}

/// The model call of an L3 epoch (PRD §11.3.3: "一次轻量 LLM 调用"). Production wires a
/// gateway adapter that asks as the agent, on its own route; cap-memory has no model
/// dependency.
#[async_trait::async_trait]
pub trait EpochGenerator: Send + Sync {
    async fn generate(&self, request: &EpochRequest) -> Result<EpochDraft, EpochGeneratorError>;
}

/// The index entries the next epoch covers, oldest first, when one is due at `now`; `None`
/// when none is (see the module doc).
pub fn due_epoch_turns(index: &TurnIndex, now: SystemTime) -> Option<Vec<&TurnEntry>> {
    let mut indexed: Vec<&TurnEntry> = index.turns.iter().collect();
    indexed.sort_by_key(|t| t.turn);
    indexed.dedup_by_key(|t| t.turn);
    let newest = &indexed[indexed.len().saturating_sub(EPOCH_BACKLOG_TURNS)..];
    let waiting: Vec<&TurnEntry> = newest
        .iter()
        .copied()
        .filter(|t| t.turn > index.meta.last_epoch_turn)
        .collect();
    let count = u32::try_from(waiting.len()).unwrap_or(u32::MAX);
    let since = if index.meta.last_epoch_at.trim().is_empty() {
        indexed.first().map(|t| t.timestamp.as_str())
    } else {
        Some(index.meta.last_epoch_at.as_str())
    };
    let elapsed = since
        .and_then(parse_time)
        .and_then(|since| now.duration_since(since).ok())
        .unwrap_or(Duration::ZERO);
    if !TurnIndex::should_trigger_epoch(count, elapsed) {
        return None;
    }
    if count < EPOCH_TURN_THRESHOLD && waiting.len() < EPOCH_MIN_TURNS_BY_TIME {
        return None;
    }
    Some(
        waiting
            .into_iter()
            .take(EPOCH_TURN_THRESHOLD as usize)
            .collect(),
    )
}

/// An RFC 3339 time, as Step 7 writes them.
fn parse_time(text: &str) -> Option<SystemTime> {
    advance_shared_types::chrono::DateTime::parse_from_rfc3339(text.trim())
        .ok()
        .map(SystemTime::from)
}

/// The request for an epoch over `turns`. Each turn gets an equal share of
/// [`EPOCH_INPUT_BYTES`], which its digest takes first, then the start of its collapsed view,
/// then its identifiers.
pub fn epoch_request(task_id: &str, turns: &[&TurnEntry]) -> EpochRequest {
    let share = EPOCH_INPUT_BYTES / turns.len().max(1);
    let turns = turns
        .iter()
        .map(|t| {
            let mut left = share;
            let digest = if t.digest == MECHANICAL_TURN_DIGEST {
                String::new()
            } else {
                line_within(&t.digest, left)
            };
            left = left.saturating_sub(digest.len());
            let excerpt = line_within(&t.collapsed_view, left.min(EPOCH_EXCERPT_BYTES));
            left = left.saturating_sub(excerpt.len());
            let mut identifiers = Vec::new();
            for id in t
                .content_identifiers
                .iter()
                .take(EPOCH_IDENTIFIERS_PER_TURN)
            {
                let id = line_within(id, EPOCH_IDENTIFIER_BYTES);
                if id.is_empty() || id.len() > left {
                    continue;
                }
                left -= id.len();
                identifiers.push(id);
            }
            EpochTurn {
                turn: t.turn,
                importance: t.importance,
                has_user_instruction: t.has_user_instruction,
                has_user_correction: t.has_user_correction,
                has_tool_use: t.has_tool_use,
                has_decision: t.has_decision,
                digest,
                excerpt,
                identifiers,
            }
        })
        .collect();
    EpochRequest {
        task_id: task_id.to_string(),
        turns,
    }
}

/// `text` within `max` bytes: cut at a character boundary and marked `…` when it is longer.
fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mark = '…'.len_utf8();
    if max <= mark {
        return String::new();
    }
    let mut end = max - mark;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let kept = text[..end].trim_end();
    if kept.is_empty() {
        return String::new();
    }
    format!("{kept}…")
}

/// `raw` as one line ([`single_line`]) within `max` bytes, a cut marked `…` ([`cut`]).
fn line_within(raw: &str, max: usize) -> String {
    cut(&single_line(raw, raw.len()), max)
}

/// `draft` checked against `request`, or `None` when its summary is empty. The summary is made
/// one line within [`MAX_EPOCH_SUMMARY_BYTES`]. A listed turn — a key turn, a pattern's
/// occurrence, a signal's or a drift's turns — must be one the request carried; each is kept
/// once, the ones the model listed first while there is room, then in order. A text item is made
/// one line within [`MAX_EPOCH_SIGNAL_BYTES`] and must not be empty, an item must name a turn,
/// and a signal's confidence must be a number (it is held to 0..=1). What fails a check is left
/// out. At most [`MAX_EPOCH_KEY_TURNS`] key turns and [`MAX_EPOCH_SIGNALS`] items of each list
/// are kept.
pub fn settle_epoch(draft: EpochDraft, request: &EpochRequest) -> Option<EpochBody> {
    let summary = line_within(&draft.summary, MAX_EPOCH_SUMMARY_BYTES);
    if summary.is_empty() {
        return None;
    }
    let turns = |list: Vec<u32>, max: usize| -> Vec<u32> {
        let mut kept: Vec<u32> = Vec::new();
        for turn in list {
            if kept.len() >= max {
                break;
            }
            if request.carries(turn) && !kept.contains(&turn) {
                kept.push(turn);
            }
        }
        kept.sort_unstable();
        kept
    };
    let all = request.turns.len();
    let text = |raw: &str| line_within(raw, MAX_EPOCH_SIGNAL_BYTES);
    let key_turns = turns(draft.key_turns, MAX_EPOCH_KEY_TURNS);
    let recurring_patterns = draft
        .recurring_patterns
        .into_iter()
        .filter_map(|p| {
            let pattern = text(&p.pattern);
            let occurrences = turns(p.occurrences, all);
            (!pattern.is_empty() && !occurrences.is_empty()).then_some(RecurringPattern {
                pattern,
                occurrences,
            })
        })
        .take(MAX_EPOCH_SIGNALS)
        .collect();
    let preference_signals = draft
        .preference_signals
        .into_iter()
        .filter_map(|s| {
            let signal = text(&s.signal);
            let related_turns = turns(s.related_turns, all);
            let confidence = s
                .confidence
                .is_finite()
                .then(|| s.confidence.clamp(0.0, 1.0))?;
            (!signal.is_empty() && !related_turns.is_empty()).then_some(PreferenceSignal {
                signal,
                related_turns,
                confidence,
            })
        })
        .take(MAX_EPOCH_SIGNALS)
        .collect();
    let correction_drift = draft
        .correction_drift
        .into_iter()
        .filter_map(|d| {
            let (from, to) = (text(&d.from), text(&d.to));
            let drift_turns = turns(d.drift_turns, all);
            (!from.is_empty() && !to.is_empty() && !drift_turns.is_empty()).then_some(
                CorrectionDrift {
                    from,
                    to,
                    drift_turns,
                },
            )
        })
        .take(MAX_EPOCH_SIGNALS)
        .collect();
    Some(EpochBody {
        summary,
        key_turns,
        recurring_patterns,
        preference_signals,
        correction_drift,
    })
}

/// The epoch made without a model: under the range it covers, the turns' digests, oldest
/// first, as many as [`MAX_MECHANICAL_EPOCH_BYTES`] holds; as key turns, the weightiest of them
/// (critical, then notable, then those with a correction or a decision; the oldest first among
/// equals). It has no task-local signals.
pub fn mechanical_epoch(request: &EpochRequest) -> EpochBody {
    let (first, last) = (request.first_turn(), request.last_turn());
    let digests: Vec<String> = request
        .turns
        .iter()
        .filter(|t| !t.digest.trim().is_empty())
        .map(|t| format!("{}: {}", t.turn, t.digest))
        .collect();
    let summary = if digests.is_empty() {
        format!("Turns {first}–{last}: no digest of them is at hand.")
    } else {
        format!(
            "Turns {first}–{last}, by their digests — {}",
            digests.join("; ")
        )
    };
    let weight = |t: &EpochTurn| match t.importance {
        Importance::Critical => 3u8,
        Importance::Notable => 2,
        Importance::Normal => u8::from(t.has_user_correction || t.has_decision),
    };
    let mut ranked: Vec<&EpochTurn> = request.turns.iter().filter(|t| weight(t) > 0).collect();
    ranked.sort_by_key(|t| std::cmp::Reverse(weight(t)));
    let mut key_turns: Vec<u32> = ranked
        .into_iter()
        .take(MAX_EPOCH_KEY_TURNS)
        .map(|t| t.turn)
        .collect();
    key_turns.sort_unstable();
    EpochBody {
        summary: line_within(&summary, MAX_MECHANICAL_EPOCH_BYTES),
        key_turns,
        recurring_patterns: Vec::new(),
        preference_signals: Vec::new(),
        correction_drift: Vec::new(),
    }
}

/// Add the epoch `body` over `request`'s turns to `index`, made at `generated_at`, and move the
/// cursor (`_meta.last_epoch_turn` / `last_epoch_at`) past it. Its id is `epoch-NNN`, one past
/// the highest the index holds. [`hold_epochs`], which Step 7 runs next, keeps the epochs within
/// their caps.
pub fn add_epoch(
    index: &mut TurnIndex,
    request: &EpochRequest,
    body: EpochBody,
    generated_at: String,
) {
    let next = index
        .epochs
        .iter()
        .filter_map(|e| e.id.strip_prefix("epoch-")?.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let tokens = advance_shared_types::token_estimate::tokens_from_bytes_u32(body.summary.len());
    index.epochs.push(Epoch {
        id: format!("epoch-{next:03}"),
        turns: (request.first_turn(), request.last_turn()),
        generated_at: generated_at.clone(),
        summary: body.summary,
        key_turns: body.key_turns,
        tokens,
        recurring_patterns: body.recurring_patterns,
        preference_signals: body.preference_signals,
        correction_drift: body.correction_drift,
    });
    index.meta.last_epoch_turn = request.last_turn();
    index.meta.last_epoch_at = generated_at;
}

/// Step 7 moves `_meta.last_epoch_turn` only to the last turn of an epoch it makes, and turns are
/// numbered on from the newest entry, so a cursor past the newest indexed turn was written
/// elsewhere: left so, no turn would wait for an epoch again. It is set back to the last turn
/// that the newest epoch ending at or before the newest indexed turn covers (0 when none);
/// returns whether it was.
pub fn mend_epoch_cursor(index: &mut TurnIndex) -> bool {
    let Some(newest) = index.turns.iter().map(|t| t.turn).max() else {
        return false;
    };
    if index.meta.last_epoch_turn <= newest {
        return false;
    }
    index.meta.last_epoch_turn = index
        .epochs
        .iter()
        .map(|epoch| epoch.turns.1)
        .filter(|last| *last <= newest)
        .max()
        .unwrap_or(0);
    true
}

/// Step 7 makes epochs only over indexed turns, and turns move out from the oldest end, so an
/// epoch that ends past the newest indexed turn was written elsewhere: kept, it would load as the
/// task's newest stretch at every turn and, once real turns took its numbers, stand for them.
/// Such epochs are dropped; returns how many. An index with no turns is left alone.
pub fn drop_epochs_past_turns(index: &mut TurnIndex) -> usize {
    let Some(newest) = index.turns.iter().map(|t| t.turn).max() else {
        return 0;
    };
    let before = index.epochs.len();
    index.epochs.retain(|epoch| epoch.turns.1 <= newest);
    before - index.epochs.len()
}

/// Hold `index`'s epochs to the newest [`MAX_EPOCHS_KEPT`] and to [`MAX_EPOCHS_YAML_BYTES`] as
/// YAML, dropping the oldest (by the turns they cover) first; returns how many were dropped. Step 7 runs it at every turn
/// end, after it adds an epoch, so an index written elsewhere with more is brought within both.
pub fn hold_epochs(index: &mut TurnIndex) -> usize {
    // Oldest by the turns they cover, as the reader and the assembler read them: Step 7 appends
    // in that order, and an index written elsewhere is put in it.
    index.epochs.sort_by_key(|epoch| epoch.turns);
    let over_count = index.epochs.len().saturating_sub(MAX_EPOCHS_KEPT);
    index.epochs.drain(..over_count);
    if yaml_bytes(&index.epochs) <= MAX_EPOCHS_YAML_BYTES {
        return over_count;
    }
    let sizes: Vec<usize> = index
        .epochs
        .iter()
        .map(|epoch| yaml_bytes(std::slice::from_ref(epoch)))
        .collect();
    let mut total: usize = sizes.iter().sum();
    let mut over_bytes = 0;
    while total > MAX_EPOCHS_YAML_BYTES && over_bytes < sizes.len() {
        total -= sizes[over_bytes];
        over_bytes += 1;
    }
    index.epochs.drain(..over_bytes);
    over_count + over_bytes
}

/// The bytes `epochs` take as YAML, as Step 7 writes them (0 should they not serialize: the
/// write that follows fails then).
fn yaml_bytes(epochs: &[Epoch]) -> usize {
    serde_yml::to_string(epochs).map_or(0, |yaml| yaml.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::turn_index::{LogOffset, TurnIndexMeta};

    const T0: &str = "2026-12-01T08:00:00+00:00";

    fn at(offset_secs: u64) -> SystemTime {
        parse_time(T0).unwrap() + Duration::from_secs(offset_secs)
    }

    fn entry(turn: u32, secs: u64) -> TurnEntry {
        let timestamp: advance_shared_types::chrono::DateTime<advance_shared_types::chrono::Utc> =
            at(secs).into();
        TurnEntry {
            turn,
            timestamp: timestamp.to_rfc3339(),
            agent_id: "root".into(),
            task_id: "task-1".into(),
            log_offset: LogOffset {
                start_line: 0,
                end_line: 0,
            },
            has_user_instruction: true,
            has_user_correction: false,
            has_tool_use: false,
            has_decision: false,
            importance: Importance::Normal,
            digest: format!("Digest of turn {turn}."),
            collapsed_view: format!("[user] asked {turn}\n[assistant] answered {turn}"),
            git_commit: String::new(),
            git_diff_summary: String::new(),
            git_checkpoints: Vec::new(),
            reference_count: 0,
            content_identifiers: vec![format!("notes/{turn}.md")],
            read_file_versions: Vec::new(),
            tokens_digest: 5,
            tokens_collapse_excerpt: 0,
            tokens_l0_processed: 0,
            ..Default::default()
        }
    }

    fn index(turns: impl IntoIterator<Item = u32>) -> TurnIndex {
        TurnIndex {
            meta: TurnIndexMeta {
                last_epoch_turn: 0,
                last_epoch_at: String::new(),
            },
            turns: turns
                .into_iter()
                .map(|t| entry(t, u64::from(t) * 60))
                .collect(),
            epochs: Vec::new(),
        }
    }

    fn numbers(turns: &[&TurnEntry]) -> Vec<u32> {
        turns.iter().map(|t| t.turn).collect()
    }

    #[test]
    fn an_epoch_is_due_at_the_twentieth_waiting_turn_and_covers_twenty() {
        let ix = index(1..=19);
        assert!(due_epoch_turns(&ix, at(20 * 60)).is_none());
        let ix = index(1..=20);
        let due = due_epoch_turns(&ix, at(20 * 60)).unwrap();
        assert_eq!(numbers(&due), (1..=20).collect::<Vec<_>>());
        // A backlog: the oldest twenty waiting turns, then the next twenty at the next turn end.
        let mut ix = index(1..=47);
        assert_eq!(
            numbers(&due_epoch_turns(&ix, at(47 * 60)).unwrap()),
            (1..=20).collect::<Vec<_>>()
        );
        ix.meta.last_epoch_turn = 20;
        ix.meta.last_epoch_at = T0.into();
        assert_eq!(
            numbers(&due_epoch_turns(&ix, at(47 * 60)).unwrap()),
            (21..=40).collect::<Vec<_>>()
        );
        ix.meta.last_epoch_turn = 40;
        assert!(
            due_epoch_turns(&ix, at(47 * 60)).is_none(),
            "7 waiting turns, under two hours"
        );
    }

    #[test]
    fn a_failed_turn_has_no_entry_and_counts_for_nothing() {
        // Turns 5 and 9 failed: 20 entries reach turn 22.
        let ix = index((1..=22).filter(|t| *t != 5 && *t != 9));
        let due = due_epoch_turns(&ix, at(22 * 60)).unwrap();
        assert_eq!(due.len(), 20);
        assert_eq!(due.last().unwrap().turn, 22);
        let ix = index((1..=21).filter(|t| *t != 5 && *t != 9));
        assert!(due_epoch_turns(&ix, at(21 * 60)).is_none());
    }

    #[test]
    fn two_hours_with_five_waiting_turns_make_an_epoch_due() {
        // No epoch yet: the clock counts from the task's first indexed turn (at 60 s).
        let ix = index(1..=5);
        assert!(due_epoch_turns(&ix, at(60 + 2 * 3600 - 1)).is_none());
        assert_eq!(
            numbers(&due_epoch_turns(&ix, at(60 + 2 * 3600)).unwrap()),
            vec![1, 2, 3, 4, 5]
        );
        // Four waiting turns are not enough, however long ago.
        let ix = index(1..=4);
        assert!(due_epoch_turns(&ix, at(10 * 3600)).is_none());
        // After an epoch, the clock counts from it.
        let mut ix = index(1..=30);
        ix.meta.last_epoch_turn = 20;
        ix.meta.last_epoch_at = "2026-12-01T09:00:00Z".into();
        assert!(due_epoch_turns(&ix, at(3600 + 2 * 3600 - 1)).is_none());
        assert_eq!(
            numbers(&due_epoch_turns(&ix, at(3600 + 2 * 3600)).unwrap()),
            (21..=30).collect::<Vec<_>>()
        );
        // A time that does not parse starts no clock.
        ix.meta.last_epoch_at = "yesterday".into();
        assert!(due_epoch_turns(&ix, at(100 * 3600)).is_none());
    }

    #[test]
    fn only_the_newest_two_hundred_turns_are_covered() {
        let ix = index(1..=250);
        let due = due_epoch_turns(&ix, at(250 * 60)).unwrap();
        assert_eq!(numbers(&due), (51..=70).collect::<Vec<_>>());
    }

    #[test]
    fn the_request_holds_each_turn_within_its_share() {
        let mut long = entry(1, 60);
        long.digest = "d".repeat(500);
        long.collapsed_view = "v".repeat(2000);
        long.content_identifiers = (0..20).map(|i| format!("file-{i}.md")).collect();
        let mut mechanical = entry(2, 120);
        mechanical.digest = MECHANICAL_TURN_DIGEST.into();
        let turns: Vec<TurnEntry> = std::iter::once(long)
            .chain(std::iter::once(mechanical))
            .chain((3..=20).map(|t| entry(t, u64::from(t) * 60)))
            .collect();
        let refs: Vec<&TurnEntry> = turns.iter().collect();
        let request = epoch_request("task-1", &refs);
        assert_eq!((request.first_turn(), request.last_turn()), (1, 20));
        let share = EPOCH_INPUT_BYTES / 20;
        for t in &request.turns {
            let bytes = t.digest.len()
                + t.excerpt.len()
                + t.identifiers.iter().map(String::len).sum::<usize>();
            assert!(bytes <= share, "turn {} takes {bytes} of {share}", t.turn);
            assert!(!t.excerpt.contains('\n'));
            assert!(t.identifiers.len() <= EPOCH_IDENTIFIERS_PER_TURN);
        }
        assert_eq!(
            request.turns[0].digest.len(),
            share,
            "a long digest takes the share"
        );
        assert!(request.turns[0].excerpt.is_empty() && request.turns[0].identifiers.is_empty());
        assert!(
            request.turns[1].digest.is_empty(),
            "the mechanical marker is no digest"
        );
        assert_eq!(request.turns[2].identifiers, vec!["notes/3.md".to_string()]);
    }

    fn request() -> EpochRequest {
        let turns: Vec<TurnEntry> = (21..=40)
            .filter(|t| *t != 30)
            .map(|t| entry(t, 60))
            .collect();
        let refs: Vec<&TurnEntry> = turns.iter().collect();
        epoch_request("task-1", &refs)
    }

    #[test]
    fn a_draft_is_held_to_the_turns_it_was_asked_about() {
        let draft = EpochDraft {
            summary: "  Planned the trip.\nBooked the train;\tchose the hotel.  ".into(),
            key_turns: vec![40, 22, 22, 99, 30, 21, 25, 33, 35],
            recurring_patterns: vec![
                RecurringPattern {
                    pattern: "search → write".into(),
                    occurrences: vec![23, 23, 5, 31],
                },
                RecurringPattern {
                    pattern: "   ".into(),
                    occurrences: vec![23],
                },
                RecurringPattern {
                    pattern: "only out of range".into(),
                    occurrences: vec![1, 2],
                },
            ],
            preference_signals: vec![
                PreferenceSignal {
                    signal: "outline first".into(),
                    related_turns: vec![24],
                    confidence: 7.0,
                },
                PreferenceSignal {
                    signal: "no number".into(),
                    related_turns: vec![24],
                    confidence: f64::NAN,
                },
            ],
            correction_drift: vec![CorrectionDrift {
                from: "markdown".into(),
                to: "".into(),
                drift_turns: vec![26],
            }],
        };
        let body = settle_epoch(draft, &request()).unwrap();
        assert_eq!(
            body.summary,
            "Planned the trip. Booked the train; chose the hotel."
        );
        assert_eq!(
            body.key_turns,
            vec![21, 22, 25, 33, 40],
            "carried, once, the first five the model named, by turn"
        );
        assert_eq!(body.recurring_patterns.len(), 1);
        assert_eq!(body.recurring_patterns[0].occurrences, vec![23, 31]);
        assert_eq!(body.preference_signals.len(), 1);
        assert_eq!(body.preference_signals[0].confidence, 1.0);
        assert!(body.correction_drift.is_empty());
        let empty = EpochDraft {
            summary: " \n\t ".into(),
            ..EpochDraft::default()
        };
        assert!(settle_epoch(empty, &request()).is_none());
        let long = EpochDraft {
            summary: "x".repeat(5000),
            ..EpochDraft::default()
        };
        let summary = settle_epoch(long, &request()).unwrap().summary;
        assert_eq!(
            summary.len(),
            MAX_EPOCH_SUMMARY_BYTES,
            "held to its bytes, the mark in"
        );
        assert!(summary.ends_with('…'));
        let signal = settle_epoch(
            EpochDraft {
                summary: "s".into(),
                recurring_patterns: vec![RecurringPattern {
                    pattern: "é".repeat(400),
                    occurrences: vec![23],
                }],
                ..EpochDraft::default()
            },
            &request(),
        )
        .unwrap();
        assert!(signal.recurring_patterns[0].pattern.len() <= MAX_EPOCH_SIGNAL_BYTES);
    }

    #[test]
    fn a_cursor_past_the_newest_turn_is_set_back_and_the_epochs_go_on() {
        let mut ix = index(1..=45);
        for (id, turns) in [("epoch-001", (1, 20)), ("epoch-009", (900, 920))] {
            ix.epochs.push(Epoch {
                id: id.into(),
                turns,
                generated_at: T0.into(),
                summary: "A stretch.".into(),
                key_turns: vec![],
                tokens: 1,
                recurring_patterns: vec![],
                preference_signals: vec![],
                correction_drift: vec![],
            });
        }
        ix.meta.last_epoch_turn = u32::MAX;
        assert!(
            due_epoch_turns(&ix, at(45 * 60)).is_none(),
            "no turn waits past such a cursor"
        );
        assert!(mend_epoch_cursor(&mut ix));
        assert_eq!(
            ix.meta.last_epoch_turn, 20,
            "the newest epoch ending at or before turn 45"
        );
        assert_eq!(
            drop_epochs_past_turns(&mut ix),
            1,
            "the epoch past turn 45 goes"
        );
        assert_eq!(ix.epochs.len(), 1);
        assert_eq!(ix.epochs[0].id, "epoch-001");
        assert_eq!(drop_epochs_past_turns(&mut ix), 0, "set right already");
        let mut no_turns = index(0..0);
        no_turns.epochs = ix.epochs.clone();
        assert_eq!(drop_epochs_past_turns(&mut no_turns), 0);
        assert_eq!(
            no_turns.epochs.len(),
            1,
            "an index with no turns is left alone"
        );
        let due = due_epoch_turns(&ix, at(45 * 60)).expect("an epoch is due again");
        assert_eq!(numbers(&due), (21..=40).collect::<Vec<_>>());
        assert!(
            !mend_epoch_cursor(&mut ix),
            "a cursor within the turns is left alone"
        );
        ix.epochs.clear();
        ix.meta.last_epoch_turn = 46;
        assert!(mend_epoch_cursor(&mut ix));
        assert_eq!(ix.meta.last_epoch_turn, 0);
    }

    #[test]
    fn the_epochs_are_held_to_the_newest_hundred_and_a_quarter_of_the_file() {
        let epoch = |n: u32, summary: String| Epoch {
            id: format!("epoch-{n:03}"),
            turns: (n * 20 - 19, n * 20),
            generated_at: T0.into(),
            summary,
            key_turns: vec![],
            tokens: 1,
            recurring_patterns: vec![],
            preference_signals: vec![],
            correction_drift: vec![],
        };
        let mut ix = index(0..0);
        ix.epochs = (1..=150).map(|n| epoch(n, "Short.".into())).collect();
        assert_eq!(hold_epochs(&mut ix), 50);
        assert_eq!(ix.epochs.len(), MAX_EPOCHS_KEPT);
        assert_eq!(ix.epochs[0].id, "epoch-051", "the oldest went first");
        assert_eq!(hold_epochs(&mut ix), 0, "held already");
        // Oldest by the turns they cover, whatever the file's order.
        ix.epochs = (1..=120).rev().map(|n| epoch(n, "Short.".into())).collect();
        assert_eq!(hold_epochs(&mut ix), 20);
        assert_eq!(ix.epochs[0].id, "epoch-021");
        assert_eq!(ix.epochs.last().unwrap().id, "epoch-120");

        ix.epochs = (1..=60)
            .map(|n| epoch(n, format!("Stretch {n}. {}", "y".repeat(6_000))))
            .collect();
        let dropped = hold_epochs(&mut ix);
        assert_eq!(ix.epochs.len() + dropped, 60);
        assert!(serde_yml::to_string(&ix.epochs).unwrap().len() <= MAX_EPOCHS_YAML_BYTES);
        assert_eq!(ix.epochs.last().unwrap().id, "epoch-060", "the newest stay");
        assert!(
            (40..=43).contains(&ix.epochs.len()),
            "only as many go as must: {}",
            ix.epochs.len()
        );
    }

    #[test]
    fn a_mechanical_epoch_is_the_digests_and_the_weightiest_turns() {
        let mut request = request();
        request.turns[3].importance = Importance::Critical; // turn 24
        request.turns[1].importance = Importance::Notable; // turn 22
        request.turns[6].has_decision = true; // turn 27
        request.turns[0].digest = String::new(); // turn 21 has none
        let body = mechanical_epoch(&request);
        assert!(body
            .summary
            .starts_with("Turns 21–40, by their digests — 22: Digest of turn 22."));
        assert!(!body.summary.contains("21: "));
        assert_eq!(body.key_turns, vec![22, 24, 27]);
        assert!(body.recurring_patterns.is_empty() && body.preference_signals.is_empty());
        for t in request.turns.iter_mut() {
            t.digest.clear();
        }
        assert_eq!(
            mechanical_epoch(&request).summary,
            "Turns 21–40: no digest of them is at hand."
        );
    }

    #[test]
    fn an_added_epoch_moves_the_cursor_and_the_oldest_go_past_the_cap() {
        let mut ix = index(21..=40);
        ix.epochs.push(Epoch {
            id: "epoch-007".into(),
            turns: (1, 20),
            generated_at: T0.into(),
            summary: "Earlier.".into(),
            key_turns: vec![],
            tokens: 2,
            recurring_patterns: vec![],
            preference_signals: vec![],
            correction_drift: vec![],
        });
        let request = request();
        let body = settle_epoch(
            EpochDraft {
                summary: "Later.".into(),
                ..EpochDraft::default()
            },
            &request,
        )
        .unwrap();
        add_epoch(
            &mut ix,
            &request,
            body.clone(),
            "2026-12-01T10:00:00+00:00".into(),
        );
        let added = ix.epochs.last().unwrap();
        assert_eq!(added.id, "epoch-008");
        assert_eq!(added.turns, (21, 40));
        assert_eq!(added.tokens, 2);
        assert_eq!(ix.meta.last_epoch_turn, 40);
        assert_eq!(ix.meta.last_epoch_at, "2026-12-01T10:00:00+00:00");
        for _ in 0..MAX_EPOCHS_KEPT {
            add_epoch(&mut ix, &request, body.clone(), T0.into());
        }
        assert_eq!(hold_epochs(&mut ix), 2);
        assert_eq!(ix.epochs.len(), MAX_EPOCHS_KEPT);
        assert_eq!(ix.epochs[0].id, "epoch-009", "the oldest went first");
    }
}

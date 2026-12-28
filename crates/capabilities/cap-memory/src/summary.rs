//! `summary.yaml` L4 task-summary schema — MODULE-011 §1.3.3.
//!
//! Captures the per-task brief + key_decisions + findings +
//! open_questions + current_state + errors_and_corrections + workflow,
//! with a `_meta` block tracking per-frequency update cursors. Slice A
//! scaffolds the schema only; per-frequency update gating (AC-28) is
//! deferred to a later slice.
//!
//! A key this build does not know is ignored wherever it appears, so a summary a later
//! build wrote with a field added still reads; the next write leaves the key out.

use serde::{Deserialize, Serialize};

use crate::turn_index::{Importance, MECHANICAL_TURN_DIGEST};

/// Maximum character count for a topic title containing CJK characters (target 4–12, cap 16).
pub const MAX_TOPIC_TITLE_CJK_CHARS: usize = 16;

/// Maximum character count for a pure ASCII/Latin topic title (target 2–5 words, cap 36).
pub const MAX_TOPIC_TITLE_ASCII_CHARS: usize = 36;

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// Provenance of [`SummaryMeta::title`] (CONTRACT-263 / ADR 2026-12-18 D3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TitleSource {
    /// Automatically generated and evolved every 3 turns (or on Notable/Critical turns).
    #[default]
    Auto,
    /// Explicitly renamed by the user; locked against automatic 3-turn overwrites.
    User,
}

impl TitleSource {
    pub fn is_auto(&self) -> bool {
        matches!(self, Self::Auto)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::User => "user",
        }
    }

    pub fn from_wire(raw: &str) -> Self {
        match raw.trim() {
            "user" => Self::User,
            _ => Self::Auto,
        }
    }
}

/// Whether `text` contains any CJK / Kana / Hangul characters.
pub fn has_cjk_char(text: &str) -> bool {
    text.chars().any(|c| {
        matches!(
            c,
            '\u{3040}'..='\u{30ff}'
                | '\u{3400}'..='\u{4dbf}'
                | '\u{4e00}'..='\u{9fff}'
                | '\u{ac00}'..='\u{d7af}'
                | '\u{f900}'..='\u{faff}'
        )
    })
}

/// Whether `title` is empty, a mechanical fallback digest, or a raw `Task <task_id>` placeholder.
pub fn is_placeholder_task_title(title: &str, task_id: &str) -> bool {
    let trimmed = title.trim();
    trimmed.is_empty()
        || trimmed == task_id
        || (!task_id.is_empty() && trimmed == format!("Task {task_id}"))
        || trimmed.starts_with("Task task-")
        || trimmed.starts_with("Task _agent-")
        || trimmed.starts_with("_agent-")
        || trimmed == MECHANICAL_TURN_DIGEST
        || trimmed.starts_with("Turn processed without an LLM-derived digest")
}

fn looks_like_raw_task_id(s: &str) -> bool {
    if s.starts_with("_agent-") {
        return true;
    }
    if let Some(rest) = s.strip_prefix("task-") {
        return !rest.contains(char::is_whitespace)
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    }
    false
}

fn strip_title_decorations(mut s: &str) -> &str {
    const WRAPPERS: &[char] = &[
        '"', '\'', '`', '“', '”', '‘', '’', '《', '》', '「', '」', '【', '】',
    ];
    const TRAILING_PUNCT: &[char] = &[
        '.', '。', '!', '！', '?', '？', ';', '；', ':', '：', ',', '，', '…', '-',
    ];
    loop {
        let before = s;
        s = s.trim();
        s = s.trim_matches(WRAPPERS);
        for prefix in [
            "topic:",
            "title:",
            "Topic:",
            "Title:",
            "TOPIC:",
            "TITLE:",
            "话题:",
            "话题：",
            "标题:",
            "标题：",
        ] {
            if let Some(rest) = s.strip_prefix(prefix) {
                s = rest.trim();
            }
        }
        s = s.trim_matches(WRAPPERS);
        s = s.trim_end_matches(TRAILING_PUNCT).trim();
        if s == before {
            break;
        }
    }
    s
}

/// Sanitize and bound a semantic topic title candidate (CONTRACT-263 / MODULE-011-AC-47):
/// single-line, stripped of surrounding quotes and trailing punctuation, rejecting raw task IDs
/// and mechanical digests, and capped at `<= 16` chars when CJK is present or `<= 36` chars
/// for pure ASCII/Latin.
pub fn sanitize_topic_title(raw: &str) -> Option<String> {
    let mut collapsed = String::with_capacity(raw.len().min(256));
    let mut prev_space = false;
    for ch in raw.chars().take(256) {
        let c = if ch.is_control() || ch == '\u{feff}' || ch == '\u{2028}' || ch == '\u{2029}' {
            ' '
        } else {
            ch
        };
        if c.is_whitespace() {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(c);
            prev_space = false;
        }
    }
    let cleaned = strip_title_decorations(&collapsed);
    if cleaned.is_empty()
        || cleaned.eq_ignore_ascii_case("task")
        || is_placeholder_task_title(cleaned, "")
        || looks_like_raw_task_id(cleaned)
    {
        return None;
    }
    let cjk = has_cjk_char(cleaned);
    let cap = if cjk {
        MAX_TOPIC_TITLE_CJK_CHARS
    } else {
        MAX_TOPIC_TITLE_ASCII_CHARS
    };
    let char_count = cleaned.chars().count();
    let bounded = if char_count <= cap {
        cleaned.to_string()
    } else if cjk {
        cleaned.chars().take(cap).collect::<String>()
    } else {
        let head: String = cleaned.chars().take(cap).collect();
        match head.rfind(' ') {
            Some(idx) if head[..idx].chars().count() >= cap / 2 => head[..idx].to_string(),
            _ => head,
        }
    };
    let final_title = strip_title_decorations(&bounded).to_string();
    if final_title.is_empty()
        || is_placeholder_task_title(&final_title, "")
        || looks_like_raw_task_id(&final_title)
    {
        None
    } else {
        Some(final_title)
    }
}

/// Deterministic condensed fallback title when the LLM extractor did not supply `topic_title`
/// (e.g. cooldown / mechanical fallback). Never returns `"Task <task_id>"` or
/// [`MECHANICAL_TURN_DIGEST`].
pub fn fallback_topic_title(task_id: &str, brief: &str, first_prompt: &str) -> String {
    let prompt_sentence = advance_shared_types::turn_log::first_sentence(first_prompt);
    if task_id.starts_with("_agent-") {
        return sanitize_topic_title(&prompt_sentence)
            .or_else(|| sanitize_topic_title(first_prompt))
            .or_else(|| sanitize_topic_title(brief))
            .unwrap_or_else(|| "日常对话".to_string());
    }
    sanitize_topic_title(brief)
        .or_else(|| sanitize_topic_title(&prompt_sentence))
        .or_else(|| sanitize_topic_title(first_prompt))
        .unwrap_or_else(|| "未命名话题".to_string())
}

/// `_meta` block of [`Summary`]. Carries per-frequency update cursors
/// (`last_brief_update`, `last_decisions_update`, `last_state_update`)
/// per MODULE-011 §1.3.3.
///
/// Slice A retains `status` and `profile` as `String` rather than typed
/// enums — PRD §11.1.2 enumerates allowed status / profile values, but
/// enum tightening is deferred to a future slice per Risk Assessment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SummaryMeta {
    pub task_id: String,
    pub agent_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "TitleSource::is_auto")]
    pub title_source: TitleSource,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub last_title_update: u32,
    pub status: String,
    pub profile: String,
    pub turns_total: u32,
    /// ISO-8601 UTC timestamp string.
    pub last_updated: String,
    pub last_turn_at: String,
    pub last_brief_update: u32,
    pub last_decisions_update: u32,
    pub last_state_update: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
}

/// Confidence level for a [`Finding`]. Matches MODULE-011 §1.3.3
/// example. Slice A's serde-rename rule is `lowercase` so the wire form
/// is `high` / `medium` / `low`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// A noteworthy decision recorded at a specific turn. MODULE-011 §1.3.3
/// `key_decisions[]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct KeyDecision {
    pub turn: u32,
    pub content: String,
}

/// A research / analysis finding linked to its origin turn. MODULE-011
/// §1.3.3 `findings[]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub content: String,
    pub confidence: Confidence,
    pub turn: u32,
}

/// An error + correction event. MODULE-011 §1.3.3
/// `errors_and_corrections[]`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Correction {
    pub turn: u32,
    pub content: String,
}

/// Per-task L4 summary stored at `.agent/tasks/active/{task_id}/summary.yaml` (PRD §11.2).
/// 7 top-level fields + `_meta` block matching MODULE-011 §1.3.3.
///
/// **Bounded-input responsibility**: every `Vec<T>` and `String` field
/// is uncapped by serde alone; consumers reading `Summary` from
/// untrusted YAML (tampered workspace file, future host-fn payload)
/// MUST apply an input-size cap **before** deserialization (e.g.,
/// `io::Read::take(MAX_BYTES)` on the underlying reader, or validate
/// on-disk file size first). Same DoS-class concern as
/// [`crate::knowledge::MemoryEntry`]; bounds are not normatively
/// pinned by PRD §11.2 in this slice. Future I/O-wiring slices SHOULD
/// impose per-field caps consistent with their threat model.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    #[serde(rename = "_meta")]
    pub meta: SummaryMeta,
    pub brief: String,
    pub key_decisions: Vec<KeyDecision>,
    pub findings: Vec<Finding>,
    pub open_questions: Vec<String>,
    pub current_state: String,
    pub errors_and_corrections: Vec<Correction>,
    pub workflow: String,
}

/// MODULE-011 §1.4 AC-28 (REQ-229): per-cadence brief update threshold.
/// §1.3.3 line 164: "brief: every 3 turns or notable turn".
pub const BRIEF_UPDATE_THRESHOLD: u32 = 3;

/// MODULE-011 §1.4 AC-28 (REQ-229): per-cadence decisions-group update threshold.
/// §1.3.3 line 165: "key_decisions/findings/open_questions: every 5 turns or
/// critical turn". §1.4 AC-28's `key_progress every 5 turns` label aliases this
/// cadence tier.
pub const DECISIONS_UPDATE_THRESHOLD: u32 = 5;

/// MODULE-011 §1.4 AC-28 (REQ-229): per-cadence state-group update threshold.
/// §1.3.3 line 166: "current_state/errors/workflow: every 10 turns or direction
/// change". §1.4 AC-28's `key_findings every 10 turns` label aliases this
/// cadence tier.
pub const STATE_UPDATE_THRESHOLD: u32 = 10;

/// The most `key_decisions` a summary keeps (PRD §11.2); past it the oldest goes.
pub const MAX_KEY_DECISIONS: usize = 15;

/// The most `findings` a summary keeps (PRD §11.2); past it the oldest goes.
pub const MAX_FINDINGS: usize = 20;

/// The longest a decision or a finding the post-processor adds may be, in characters; a
/// longer one is cut, so the summary stays near the size its full form is read at (PRD
/// §11.3.2 ⑭, about 3–5K tokens).
pub const MAX_SUMMARY_ITEM_CHARS: usize = 1024;

/// `content` trimmed and cut to [`MAX_SUMMARY_ITEM_CHARS`] characters, or `None` when
/// nothing is left.
fn summary_item(content: &str) -> Option<String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(match trimmed.char_indices().nth(MAX_SUMMARY_ITEM_CHARS) {
        Some((cut, _)) => format!("{}…", trimmed[..cut].trim_end()),
        None => trimmed.to_string(),
    })
}

/// The form two items are compared in: whitespace runs read as one space.
fn same_item(a: &str, b: &str) -> bool {
    a.split_whitespace().eq(b.split_whitespace())
}

impl Summary {
    /// Add a decision the turn `turn` settled (PRD §11.4 step 6). An empty one, or one the
    /// summary already holds, is skipped; past [`MAX_KEY_DECISIONS`] the oldest goes.
    /// Returns whether it was added.
    pub fn add_key_decision(&mut self, turn: u32, content: &str) -> bool {
        let Some(content) = summary_item(content) else {
            return false;
        };
        if self
            .key_decisions
            .iter()
            .any(|d| same_item(&d.content, &content))
        {
            return false;
        }
        self.key_decisions.push(KeyDecision { turn, content });
        if self.key_decisions.len() > MAX_KEY_DECISIONS {
            let excess = self.key_decisions.len() - MAX_KEY_DECISIONS;
            self.key_decisions.drain(..excess);
        }
        true
    }

    /// Add a finding of the turn `turn` (PRD §11.4 step 6: what the extraction classed
    /// `task_specific`). An empty one, or one the summary already holds, is skipped; past
    /// [`MAX_FINDINGS`] the oldest goes. Returns whether it was added.
    pub fn add_finding(&mut self, turn: u32, content: &str, confidence: Confidence) -> bool {
        let Some(content) = summary_item(content) else {
            return false;
        };
        if self
            .findings
            .iter()
            .any(|f| same_item(&f.content, &content))
        {
            return false;
        }
        self.findings.push(Finding {
            content,
            confidence,
            turn,
        });
        if self.findings.len() > MAX_FINDINGS {
            let excess = self.findings.len() - MAX_FINDINGS;
            self.findings.drain(..excess);
        }
        true
    }

    /// MODULE-011 §1.4 AC-28 (REQ-229): should the `brief` field be refreshed
    /// on the current turn?
    ///
    /// Returns `true` iff EITHER:
    /// - `current_turn - meta.last_brief_update >= 3` (cadence threshold; `>=`
    ///   inclusive at the boundary), OR
    /// - `importance ∈ {Notable, Critical}` (§1.3.3 line 164 "or notable turn"
    ///   override; `Critical` strictly dominates `Notable` per the natural
    ///   `Normal < Notable < Critical` precedence ordering).
    ///
    /// Saturating arithmetic: a malformed cursor where `meta.last_brief_update
    /// > current_turn` (tampered YAML, counter-wrap, etc.) clamps the delta to
    /// `0`. This avoids panic; the override path still fires on `Notable` or
    /// `Critical` if applicable.
    ///
    /// §1.4 AC-28 cross-walk: `brief` label maps to this cursor directly.
    pub fn should_update_brief(&self, current_turn: u32, importance: Importance) -> bool {
        let delta = current_turn.saturating_sub(self.meta.last_brief_update);
        delta >= BRIEF_UPDATE_THRESHOLD
            || matches!(importance, Importance::Notable | Importance::Critical)
    }

    /// CONTRACT-263 / MODULE-011-AC-47: should an `auto` topic title evolve on `current_turn`?
    /// Mirrors [`Self::should_update_brief`] (`>= 3` turns since `meta.last_title_update`, or
    /// `importance` in `{Notable, Critical}`), and is strictly disabled when
    /// `meta.title_source == TitleSource::User`.
    pub fn should_update_auto_title(&self, current_turn: u32, importance: Importance) -> bool {
        if self.meta.title_source != TitleSource::Auto {
            return false;
        }
        let delta = current_turn.saturating_sub(self.meta.last_title_update);
        delta >= BRIEF_UPDATE_THRESHOLD
            || matches!(importance, Importance::Notable | Importance::Critical)
    }

    /// MODULE-011 §1.4 AC-28 (REQ-229): should the `key_decisions` / `findings`
    /// / `open_questions` cadence group be refreshed on the current turn?
    ///
    /// Returns `true` iff EITHER:
    /// - `current_turn - meta.last_decisions_update >= 5`, OR
    /// - `importance == Critical` (§1.3.3 line 165 "or critical turn").
    ///
    /// §1.4 AC-28 cross-walk: AC-28's `key_progress every 5 turns` label
    /// aliases this cadence group; the cursor `meta.last_decisions_update`
    /// embodies the tier per §1.3.3's concrete field membership
    /// (`key_decisions` + `findings` + `open_questions`).
    ///
    /// Saturating arithmetic: same as `should_update_brief`.
    pub fn should_update_decisions(&self, current_turn: u32, importance: Importance) -> bool {
        let delta = current_turn.saturating_sub(self.meta.last_decisions_update);
        delta >= DECISIONS_UPDATE_THRESHOLD || matches!(importance, Importance::Critical)
    }

    /// MODULE-011 §1.4 AC-28 (REQ-229): should the `current_state` /
    /// `errors_and_corrections` / `workflow` cadence group be refreshed on the
    /// current turn?
    ///
    /// Returns `true` iff ANY of:
    /// - `current_turn - meta.last_state_update >= 10`,
    /// - `importance == Critical`,
    /// - `direction_changed == true`.
    ///
    /// `direction_changed: bool` is a separate input axis because §1.3.3 line
    /// 166's "or direction change" override has no representation in the
    /// `Importance` enum (`Normal`/`Notable`/`Critical` only). Passing the
    /// override as an explicit boolean argument faithfully encodes the §1.3.3
    /// + §1.4 cross-walk without overloading `Importance`; a future direction-
    /// change detector (M010 or M014 wiring) supplies the boolean from its own
    /// signal.
    ///
    /// §1.4 AC-28 cross-walk: AC-28's `key_findings every 10 turns` label
    /// aliases this cadence group; the cursor `meta.last_state_update`
    /// embodies the tier per §1.3.3's concrete field membership
    /// (`current_state` + `errors_and_corrections` + `workflow`).
    ///
    /// Saturating arithmetic: same as `should_update_brief`.
    pub fn should_update_state(
        &self,
        current_turn: u32,
        importance: Importance,
        direction_changed: bool,
    ) -> bool {
        let delta = current_turn.saturating_sub(self.meta.last_state_update);
        delta >= STATE_UPDATE_THRESHOLD
            || matches!(importance, Importance::Critical)
            || direction_changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example_summary() -> Summary {
        Summary {
            meta: SummaryMeta {
                task_id: "task-001".into(),
                agent_id: "research".into(),
                title: "Q3 竞品定价分析".into(),
                status: "active".into(),
                profile: "research".into(),
                turns_total: 62,
                last_updated: "2026-03-23T10:00:00Z".into(),
                last_turn_at: "2026-03-23T10:00:00Z".into(),
                last_brief_update: 60,
                last_decisions_update: 55,
                last_state_update: 50,
                completed_at: None,
                ..Default::default()
            },
            brief: "分析5家竞品Q3定价。A涨价15%因AI功能。".into(),
            key_decisions: vec![KeyDecision {
                turn: 5,
                content: "确定分析范围为 5 家竞品的 SaaS 定价".into(),
            }],
            findings: vec![Finding {
                content: "竞品A涨价原因是新增AI功能模块".into(),
                confidence: Confidence::High,
                turn: 28,
            }],
            open_questions: vec!["ROI分析维度的具体指标待确认".into()],
            current_state: "已完成5家竞品数据收集".into(),
            errors_and_corrections: vec![Correction {
                turn: 18,
                content: "最初用了过期的竞品C价格，用户纠正后重新采集".into(),
            }],
            workflow: "数据收集 → 清洗 → 横向对比 → 趋势分析 → ROI估算".into(),
        }
    }

    #[test]
    fn summary_roundtrip_full_schema() {
        let summary = example_summary();
        let yaml = serde_yml::to_string(&summary).expect("serialize");
        let parsed: Summary = serde_yml::from_str(&yaml).expect("deserialize");
        assert_eq!(summary, parsed);
        assert!(yaml.contains("_meta:"));
        assert!(yaml.contains("last_brief_update:"));
        assert!(yaml.contains("last_decisions_update:"));
        assert!(yaml.contains("last_state_update:"));
    }

    /// Fixture-based test against the MODULE-011 §1.3.3 example YAML.
    #[test]
    fn summary_deserialize_from_module_doc_example() {
        let fixture = r#"_meta:
  task_id: task-001
  agent_id: research
  title: "Q3 竞品定价分析"
  status: active
  profile: research
  turns_total: 62
  last_updated: "2026-03-23T10:00:00Z"
  last_turn_at: "2026-03-23T10:00:00Z"
  last_brief_update: 60
  last_decisions_update: 55
  last_state_update: 50

brief: "分析5家竞品Q3定价。A涨价15%因AI功能。"

key_decisions:
  - turn: 5
    content: "确定分析范围为 5 家竞品的 SaaS 定价"
  - turn: 55
    content: "对竞品E采用等效月费估算方法"

findings:
  - content: "竞品A涨价原因是新增AI功能模块"
    confidence: high
    turn: 28

open_questions:
  - "ROI分析维度的具体指标待确认"

current_state: "已完成5家竞品数据收集"
errors_and_corrections:
  - turn: 18
    content: "最初用了过期的竞品C价格，用户纠正后重新采集"
workflow: "数据收集 → 清洗 → 横向对比 → 趋势分析 → ROI估算"
"#;
        let parsed: Summary = serde_yml::from_str(fixture).expect("parse fixture");
        assert_eq!(parsed.meta.task_id, "task-001");
        assert_eq!(parsed.meta.turns_total, 62);
        assert_eq!(parsed.meta.last_brief_update, 60);
        assert_eq!(parsed.key_decisions.len(), 2);
        assert_eq!(parsed.findings[0].confidence, Confidence::High);
    }

    #[test]
    fn summary_meta_cursors_present() {
        let meta = SummaryMeta::default();
        assert_eq!(meta.last_brief_update, 0);
        assert_eq!(meta.last_decisions_update, 0);
        assert_eq!(meta.last_state_update, 0);
    }

    #[test]
    fn summary_key_decisions_shape() {
        let mut summary = example_summary();
        summary.key_decisions = vec![];
        let yaml = serde_yml::to_string(&summary).expect("serialize");
        let parsed: Summary = serde_yml::from_str(&yaml).expect("deserialize");
        assert_eq!(parsed.key_decisions, Vec::<KeyDecision>::new());

        let multi = vec![
            KeyDecision {
                turn: 5,
                content: "a".into(),
            },
            KeyDecision {
                turn: 12,
                content: "b".into(),
            },
        ];
        let yaml = serde_yml::to_string(&multi).unwrap();
        let parsed: Vec<KeyDecision> = serde_yml::from_str(&yaml).unwrap();
        assert_eq!(parsed, multi);
    }

    #[test]
    fn summary_findings_confidence() {
        let valid = r#"
content: "x"
confidence: high
turn: 1
"#;
        let parsed: Finding = serde_yml::from_str(valid).expect("high accepted");
        assert_eq!(parsed.confidence, Confidence::High);

        let invalid = r#"
content: "x"
confidence: foo
turn: 1
"#;
        let result: Result<Finding, _> = serde_yml::from_str(invalid);
        assert!(result.is_err(), "expected reject of invalid confidence");
    }

    // ─────────────────────────── AC-28 (REQ-229) ───────────────────────────
    //
    // L4 update frequencies per-field. §1.3.3 lines 163-166:
    //   - brief: every 3 turns or notable turn
    //   - key_decisions/findings/open_questions: every 5 turns or critical turn
    //   - current_state/errors/workflow: every 10 turns or direction change
    //
    // §1.4 AC-28 cross-walk: `brief` / `key_progress` / `key_findings` labels
    // alias the 3 cadence tiers; cursors `last_brief_update` /
    // `last_decisions_update` / `last_state_update` embody them.

    fn summary_with_cursors(brief: u32, decisions: u32, state: u32) -> Summary {
        Summary {
            meta: SummaryMeta {
                task_id: "task-test".into(),
                agent_id: "agent".into(),
                title: "test".into(),
                status: "active".into(),
                profile: "research".into(),
                turns_total: 0,
                last_updated: "2026-03-23T10:00:00Z".into(),
                last_turn_at: "2026-03-23T10:00:00Z".into(),
                last_brief_update: brief,
                last_decisions_update: decisions,
                last_state_update: state,
                completed_at: None,
                ..Default::default()
            },
            brief: String::new(),
            key_decisions: vec![],
            findings: vec![],
            open_questions: vec![],
            current_state: String::new(),
            errors_and_corrections: vec![],
            workflow: String::new(),
        }
    }

    // ── should_update_brief ──

    #[test]
    fn should_update_brief_fires_at_exactly_3_turns_normal() {
        let s = summary_with_cursors(10, 0, 0);
        // delta = 13 - 10 = 3 (inclusive threshold) → true.
        assert!(s.should_update_brief(13, Importance::Normal));
    }

    #[test]
    fn should_update_brief_no_fire_at_2_turn_delta_normal() {
        let s = summary_with_cursors(10, 0, 0);
        assert!(!s.should_update_brief(12, Importance::Normal));
    }

    #[test]
    fn should_update_brief_fires_on_notable_below_threshold() {
        // delta = 11 - 10 = 1 (< 3); Notable triggers override.
        let s = summary_with_cursors(10, 0, 0);
        assert!(s.should_update_brief(11, Importance::Notable));
    }

    #[test]
    fn should_update_brief_fires_on_critical_below_threshold() {
        // Critical strictly dominates Notable per natural ordering.
        let s = summary_with_cursors(10, 0, 0);
        assert!(s.should_update_brief(11, Importance::Critical));
    }

    #[test]
    fn should_update_brief_saturating_sub_against_malformed_cursor() {
        // Tampered cursor where last_brief_update > current_turn. delta
        // clamps to 0; no panic; under-trigger unless override fires.
        let s = summary_with_cursors(1000, 0, 0);
        assert!(!s.should_update_brief(5, Importance::Normal));
        assert!(s.should_update_brief(5, Importance::Notable));
    }

    // ── should_update_decisions ──

    #[test]
    fn should_update_decisions_fires_at_exactly_5_turns_normal() {
        let s = summary_with_cursors(0, 20, 0);
        assert!(s.should_update_decisions(25, Importance::Normal));
    }

    #[test]
    fn should_update_decisions_no_fire_at_4_turn_delta_normal() {
        let s = summary_with_cursors(0, 20, 0);
        assert!(!s.should_update_decisions(24, Importance::Normal));
    }

    #[test]
    fn should_update_decisions_notable_does_not_override() {
        // §1.3.3 line 165 says "or critical turn" — Notable is NOT enough
        // for the decisions tier (only Critical overrides).
        let s = summary_with_cursors(0, 20, 0);
        assert!(!s.should_update_decisions(21, Importance::Notable));
    }

    #[test]
    fn should_update_decisions_fires_on_critical_below_threshold() {
        let s = summary_with_cursors(0, 20, 0);
        assert!(s.should_update_decisions(21, Importance::Critical));
    }

    #[test]
    fn should_update_decisions_saturating_sub_against_malformed_cursor() {
        let s = summary_with_cursors(0, 1000, 0);
        assert!(!s.should_update_decisions(5, Importance::Normal));
        assert!(s.should_update_decisions(5, Importance::Critical));
    }

    // ── should_update_state ──

    #[test]
    fn should_update_state_fires_at_exactly_10_turns_normal() {
        let s = summary_with_cursors(0, 0, 30);
        assert!(s.should_update_state(40, Importance::Normal, false));
    }

    #[test]
    fn should_update_state_no_fire_at_9_turn_delta_normal() {
        let s = summary_with_cursors(0, 0, 30);
        assert!(!s.should_update_state(39, Importance::Normal, false));
    }

    #[test]
    fn should_update_state_notable_does_not_override() {
        // §1.3.3 line 166: "or direction change" — Notable is NOT enough.
        let s = summary_with_cursors(0, 0, 30);
        assert!(!s.should_update_state(31, Importance::Notable, false));
    }

    #[test]
    fn should_update_state_fires_on_critical_below_threshold() {
        let s = summary_with_cursors(0, 0, 30);
        assert!(s.should_update_state(31, Importance::Critical, false));
    }

    #[test]
    fn should_update_state_fires_on_direction_changed_below_threshold() {
        // direction_changed: bool is a separate axis from Importance — fires
        // even when importance is Normal.
        let s = summary_with_cursors(0, 0, 30);
        assert!(s.should_update_state(31, Importance::Normal, true));
    }

    #[test]
    fn should_update_state_saturating_sub_against_malformed_cursor() {
        let s = summary_with_cursors(0, 0, 1000);
        assert!(!s.should_update_state(5, Importance::Normal, false));
        assert!(s.should_update_state(5, Importance::Normal, true));
        assert!(s.should_update_state(5, Importance::Critical, false));
    }

    #[test]
    fn should_update_critical_fires_all_three_cursors_simultaneously() {
        // Critical importance fires brief AND decisions AND state on the same
        // turn — Critical universally dominates per natural ordering. delta
        // = 30 - 0 = 30 (> all thresholds) but the assertion holds even at
        // smaller deltas because Critical overrides every cursor.
        let s = summary_with_cursors(0, 0, 0);
        let turn = 1; // smaller than every cadence threshold
        assert!(s.should_update_brief(turn, Importance::Critical));
        assert!(s.should_update_decisions(turn, Importance::Critical));
        assert!(s.should_update_state(turn, Importance::Critical, false));
    }

    #[test]
    fn add_key_decision_skips_empty_and_repeated_and_keeps_the_newest() {
        let mut s = summary_with_cursors(0, 0, 0);
        s.key_decisions.clear();
        assert!(
            !s.add_key_decision(1, "   "),
            "an empty decision is skipped"
        );
        assert!(s.add_key_decision(1, " Use YAML "));
        assert_eq!(
            s.key_decisions,
            vec![KeyDecision {
                turn: 1,
                content: "Use YAML".into()
            }]
        );
        assert!(
            !s.add_key_decision(2, "Use\tYAML"),
            "the same words again are skipped"
        );
        let last = MAX_KEY_DECISIONS as u32 + 1;
        for turn in 2..=last {
            assert!(s.add_key_decision(turn, &format!("decision {turn}")));
        }
        assert_eq!(s.key_decisions.len(), MAX_KEY_DECISIONS);
        assert_eq!(s.key_decisions[0].content, "decision 2", "the oldest went");
        assert_eq!(s.key_decisions.last().unwrap().turn, last);
    }

    #[test]
    fn add_finding_cuts_a_long_one_and_keeps_the_newest() {
        let mut s = summary_with_cursors(0, 0, 0);
        s.findings.clear();
        let long = "é".repeat(MAX_SUMMARY_ITEM_CHARS + 5);
        assert!(s.add_finding(1, &long, Confidence::Medium));
        let kept = &s.findings[0].content;
        assert_eq!(
            kept.chars().count(),
            MAX_SUMMARY_ITEM_CHARS + 1,
            "cut at the cap, then marked"
        );
        assert!(kept.ends_with('…'), "{kept}");
        assert!(
            !s.add_finding(2, &long, Confidence::High),
            "the same finding again is skipped"
        );
        let last = MAX_FINDINGS as u32 + 1;
        for turn in 2..=last {
            assert!(s.add_finding(turn, &format!("finding {turn}"), Confidence::Low));
        }
        assert_eq!(s.findings.len(), MAX_FINDINGS);
        assert_eq!(s.findings[0].content, "finding 2", "the oldest went");
    }

    #[test]
    fn sanitize_topic_title_enforces_cjk_and_ascii_caps_and_rejects_placeholders() {
        assert_eq!(
            sanitize_topic_title(" \"Q3 竞品定价分析。\" \n"),
            Some("Q3 竞品定价分析".to_string())
        );
        let cjk_long = "关于重构后底层会话架构与客户端话题筛选体验的完整技术方案探讨";
        let cjk_out = sanitize_topic_title(cjk_long).expect("cjk title");
        assert!(cjk_out.chars().count() <= MAX_TOPIC_TITLE_CJK_CHARS);

        let ascii_long =
            "Topic: Refactoring agent conversation history persistence and topic filtering UI.";
        let ascii_out = sanitize_topic_title(ascii_long).expect("ascii title");
        assert!(ascii_out.chars().count() <= MAX_TOPIC_TITLE_ASCII_CHARS);
        assert!(!ascii_out.starts_with("Topic:"));

        assert_eq!(sanitize_topic_title("Task task-20261218-a1b2c3d4"), None);
        assert_eq!(sanitize_topic_title("task-20261218-a1b2c3d4"), None);
        assert_eq!(sanitize_topic_title("_agent-root"), None);
        assert_eq!(sanitize_topic_title(MECHANICAL_TURN_DIGEST), None);

        assert_eq!(
            fallback_topic_title(
                "task-20261218-a1b2c3d4",
                MECHANICAL_TURN_DIGEST,
                "帮我排查 Along 客户端重启后看不到历史对话的问题。"
            ),
            "帮我排查 Along 客户端重启"
        );
    }

    #[test]
    fn should_update_auto_title_respects_user_lock_and_3_turn_cadence() {
        let mut s = summary_with_cursors(0, 0, 0);
        s.meta.last_title_update = 1;
        assert!(!s.should_update_auto_title(2, Importance::Normal));
        assert!(!s.should_update_auto_title(3, Importance::Normal));
        assert!(s.should_update_auto_title(4, Importance::Normal));
        assert!(s.should_update_auto_title(2, Importance::Notable));

        s.meta.title_source = TitleSource::User;
        assert!(!s.should_update_auto_title(4, Importance::Critical));
    }
}

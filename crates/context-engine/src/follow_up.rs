//! PRD §11.3.1 step 3 — a message no task matches may follow up the agent's previous turn.
//!
//! Routing finds no task whose brief the message matches. When the agent has a current task
//! (the task of its latest turn that ran in a task), the message stays in it as a follow-up:
//! - at once, when it is short ([`is_short_message`]), or opens with a follow-up phrase
//!   ([`opens_with_follow_up`]) and is not long ([`PHRASE_MESSAGE_WEIGHT`]): a follow-up with
//!   no subject of its own ("why?", "继续") matches no brief, and these need no model call;
//! - else when the light model, shown the previous turn ([`previous_turn_excerpt`]), judges
//!   that it follows it up.
//!
//! Any other such message starts a new task, as does one when the agent has no current task.
//! The two mistakes cost unlike: a follow-up split off into a task of its own loses the turn
//! it follows, which its answer shows at once; a new topic kept in the current task is a whole
//! request on its own, and costs a task summary that mixes two topics.

use crate::ports::RecentTurn;

/// The most weight a short message has. A CJK character (Han, kana, Hangul) weighs 2, any
/// other letter or digit 1, the rest (spaces, punctuation, symbols, emoji) nothing: about six
/// Chinese characters or twelve Latin letters, so "why?", "继续", "再详细一点" and
/// "what about B?" are short.
pub const SHORT_MESSAGE_WEIGHT: usize = 12;

/// The most weight (as [`SHORT_MESSAGE_WEIGHT`] weighs) a message that opens with a follow-up
/// phrase has to stay with no model call: about sixteen Chinese characters or thirty-two
/// Latin letters, one clause. A longer one carries a request of its own as often as not
/// ("Also, can you plan a ten-day trip to Japan next month?", "也许你可以帮我规划一下下个月去
/// 日本的行程"), which the light model judges.
pub const PHRASE_MESSAGE_WEIGHT: usize = 32;

/// Phrases a follow-up opens with, matched at the start of the message (after any spaces and
/// punctuation), case aside. A phrase that ends in a Latin letter ends at a word's end:
/// "next" would not open "nextjs". Bare question words ("why", "为什么") are not here: a short
/// one is a short message, and a long one asks a question of its own as often as not, which the
/// light model judges.
pub const FOLLOW_UP_OPENINGS: &[&str] = &[
    // English.
    "continue",
    "go on",
    "keep going",
    "carry on",
    "go ahead",
    "tell me more",
    "more detail",
    "elaborate",
    "expand on",
    "and then",
    "then what",
    "what else",
    "what about",
    "how about",
    "why not",
    "try again",
    "do it again",
    "one more",
    "same for",
    "also",
    "and also",
    // Chinese.
    "继续",
    "接着",
    "然后",
    "还有",
    "再",
    "详细",
    "具体",
    "展开",
    "那",
    "换一",
    "换个",
    "换成",
    "下一",
    "刚才",
    "上面",
    "前面",
    "另外",
    "也",
];

/// The characters of the previous turn's request, from its start, that the judgement reads.
pub const PREVIOUS_REQUEST_CHARS: usize = 500;
/// The characters of the previous turn's answer, from its end, that the judgement reads: the
/// end of an answer is what a follow-up most often takes up ("shall I go on?").
pub const PREVIOUS_ANSWER_CHARS: usize = 500;
/// The characters of a turn's digest the judgement reads when the turn's log holds neither
/// its request nor its answer.
pub const PREVIOUS_DIGEST_CHARS: usize = 1000;
/// The characters of the new message, from its start, that the judgement reads.
pub const JUDGED_MESSAGE_CHARS: usize = 1000;

/// What a character weighs in [`is_short_message`].
fn weight(c: char) -> usize {
    if is_cjk(c) {
        2
    } else if c.is_alphanumeric() {
        1
    } else {
        0
    }
}

/// Han (with its extensions and compatibility forms), kana and Hangul syllables.
fn is_cjk(c: char) -> bool {
    matches!(
        c as u32,
        0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF | 0xF900..=0xFAFF
            | 0x2_0000..=0x3_FFFF
    )
}

/// Whether `text` weighs at most [`SHORT_MESSAGE_WEIGHT`].
pub fn is_short_message(text: &str) -> bool {
    weighs_at_most(text, SHORT_MESSAGE_WEIGHT)
}

/// Whether `text` weighs at most `max` (see [`SHORT_MESSAGE_WEIGHT`]).
fn weighs_at_most(text: &str, max: usize) -> bool {
    let mut total = 0usize;
    for c in text.chars() {
        total += weight(c);
        if total > max {
            return false;
        }
    }
    true
}

/// Whether `text` opens with one of [`FOLLOW_UP_OPENINGS`].
pub fn opens_with_follow_up(text: &str) -> bool {
    let start = text.trim_start_matches(|c: char| !c.is_alphanumeric());
    // The longest phrase has 12 characters; a little more covers the word's end.
    let head: String = start
        .chars()
        .take(16)
        .flat_map(char::to_lowercase)
        .collect();
    FOLLOW_UP_OPENINGS.iter().any(|phrase| {
        head.strip_prefix(phrase).is_some_and(|rest| {
            let ends_in_latin = phrase
                .chars()
                .last()
                .is_some_and(|c| c.is_ascii_alphabetic());
            !ends_in_latin || !rest.chars().next().is_some_and(char::is_alphanumeric)
        })
    })
}

/// Whether `text` follows up the previous turn on its face, with no model call: it is short,
/// or it opens with a follow-up phrase and weighs at most [`PHRASE_MESSAGE_WEIGHT`].
pub fn is_plain_follow_up(text: &str) -> bool {
    is_short_message(text)
        || (opens_with_follow_up(text) && weighs_at_most(text, PHRASE_MESSAGE_WEIGHT))
}

/// The previous turn as the follow-up judgement reads it: its request's first
/// [`PREVIOUS_REQUEST_CHARS`] characters and its answer's last [`PREVIOUS_ANSWER_CHARS`]; its
/// digest's first [`PREVIOUS_DIGEST_CHARS`] when its log holds neither; `None` when it has no
/// text at all.
pub fn previous_turn_excerpt(turn: &RecentTurn) -> Option<String> {
    /// What `role` said in `turn`, in order, each message trimmed; blank ones left out.
    fn said<'a>(turn: &'a RecentTurn, role: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        turn.messages
            .iter()
            .filter(move |m| m.role == role && !m.content.trim().is_empty())
            .map(|m| m.content.trim())
    }
    let request = said(turn, "user")
        .next()
        .map(|t| head(t, PREVIOUS_REQUEST_CHARS));
    let answer = said(turn, "assistant")
        .last()
        .map(|t| tail(t, PREVIOUS_ANSWER_CHARS));
    let mut excerpt = String::new();
    if let Some(request) = request {
        excerpt.push_str("Request: ");
        excerpt.push_str(&request);
    }
    if let Some(answer) = answer {
        if !excerpt.is_empty() {
            excerpt.push('\n');
        }
        excerpt.push_str("Answer: ");
        excerpt.push_str(&answer);
    }
    if excerpt.is_empty() {
        let digest = turn.digest.trim();
        if digest.is_empty() {
            return None;
        }
        excerpt.push_str("Summary: ");
        excerpt.push_str(&head(digest, PREVIOUS_DIGEST_CHARS));
    }
    Some(excerpt)
}

/// The first `max` characters of `text`, and `…` when it goes on.
pub fn head(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_string(),
    }
}

/// `…` and the last `max` characters of `text` when it is longer.
fn tail(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_string();
    }
    let (cut, _) = text.char_indices().nth(count - max).expect("count > max");
    format!("…{}", &text[cut..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use advance_shared_types::turn_log::{L0Mark, TranscriptMessage};

    #[test]
    fn short_messages_weigh_cjk_double() {
        for short in [
            "why?",
            "continue",
            "tell me more",
            "what about B?",
            "继续",
            "为什么？",
            "再详细一点",
            "那明天呢",
            "👍",
            "",
            // Twelve letters, and six Chinese characters.
            "abcdefghijkl",
            "一二三四五六",
        ] {
            assert!(is_short_message(short), "{short:?}");
        }
        for long in [
            "abcdefghijklm",
            "一二三四五六七",
            "为什么天空是蓝色的",
            "what is the capital of France",
        ] {
            assert!(!is_short_message(long), "{long:?}");
        }
    }

    #[test]
    fn a_follow_up_phrase_opens_the_message() {
        for opens in [
            "Continue with the third section, please",
            "  ...what about the second option and its cost?",
            "Tell me more about the risks you listed",
            "继续写第三部分，把例子补上",
            "那第二个方案的成本是多少呢",
            "刚才那个函数还能再快一点吗",
            "Also add a test for the empty case",
        ] {
            assert!(opens_with_follow_up(opens), "{opens:?}");
        }
        for not in [
            // A Latin phrase ends at a word's end.
            "Continued fractions: explain how they converge",
            "Alsoran is a word I saw; what does it mean?",
            "Why is the sky blue on a clear day?",
            "为什么天空是蓝色的",
            "Plan the launch of the new product line",
            "帮我写一封邮件给团队",
        ] {
            assert!(!opens_with_follow_up(not), "{not:?}");
        }
    }

    #[test]
    fn a_long_message_that_opens_with_a_follow_up_phrase_is_no_plain_follow_up() {
        for plain in [
            "Continue with the third section, please",
            "那第二个方案的成本是多少呢",
            "why?",
        ] {
            assert!(is_plain_follow_up(plain), "{plain:?}");
        }
        for judged in [
            "Also, can you plan a ten-day trip to Japan for next month?",
            "也许你可以帮我规划一下下个月去日本的行程",
            "Write a report on the quarterly sales of the northern region",
        ] {
            assert!(!is_plain_follow_up(judged), "{judged:?}");
        }
        // 32 is plain, 33 is not.
        assert!(is_plain_follow_up(&format!("also {}", "x".repeat(28))));
        assert!(!is_plain_follow_up(&format!("also {}", "x".repeat(29))));
    }

    fn turn(messages: Vec<TranscriptMessage>, digest: &str) -> RecentTurn {
        let marks = vec![L0Mark::Keep; messages.len()];
        RecentTurn {
            turn_id: 1,
            timestamp: "2026-11-22T10:00:00Z".into(),
            digest: digest.into(),
            messages,
            marks,
            ..RecentTurn::default()
        }
    }

    #[test]
    fn the_excerpt_holds_the_requests_start_and_the_answers_end() {
        let request = format!("plan {}", "r".repeat(600));
        let answer = format!("{} shall I go on?", "a".repeat(600));
        let t = turn(
            vec![
                TranscriptMessage::new("user", &request),
                TranscriptMessage::new("assistant", "reading the notes"),
                TranscriptMessage::new("tool", "the notes"),
                TranscriptMessage::new("assistant", &answer),
            ],
            "the digest",
        );
        let excerpt = previous_turn_excerpt(&t).unwrap();
        let (req, ans) = excerpt.split_once('\n').unwrap();
        assert!(req.starts_with("Request: plan rrr"), "{req}");
        assert!(req.ends_with('…'));
        assert_eq!(
            req.chars().count(),
            "Request: ".len() + PREVIOUS_REQUEST_CHARS + 1
        );
        assert!(ans.starts_with("Answer: …aaa"), "{ans}");
        assert!(ans.ends_with("shall I go on?"));
        assert_eq!(
            ans.chars().count(),
            "Answer: ".len() + 1 + PREVIOUS_ANSWER_CHARS
        );
    }

    #[test]
    fn without_its_messages_the_excerpt_is_the_digest() {
        let t = turn(Vec::new(), "  the user planned the launch  ");
        assert_eq!(
            previous_turn_excerpt(&t).as_deref(),
            Some("Summary: the user planned the launch")
        );
        assert_eq!(previous_turn_excerpt(&turn(Vec::new(), " ")), None);
        // Blank messages hold no text either.
        let blank = turn(vec![TranscriptMessage::new("user", "  ")], "");
        assert_eq!(previous_turn_excerpt(&blank), None);
    }

    #[test]
    fn head_and_tail_cut_on_characters() {
        assert_eq!(head("继续写", 2), "继续…");
        assert_eq!(head("继续", 2), "继续");
        assert_eq!(tail("继续写", 2), "…续写");
        assert_eq!(tail("ab", 2), "ab");
    }
}

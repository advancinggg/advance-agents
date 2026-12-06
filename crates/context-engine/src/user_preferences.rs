//! Tier 1b ⑧ (PRD §11.3.2, §11.5.2): the user preferences the agent learnt — its active
//! `user-preference` knowledge entries — read at each assembly and listed newest first. A
//! preference is never superseded (§11.5.2): the list shows how the user's preferences
//! changed; a newer one weighs more, and the model judges which fits the case. The USER
//! section of AGENTS.md stays in ① (Tier 1a): the two sit side by side. Two whose lines would
//! say the same (each run of whitespace read as one space, the text as sanitized and cut) are
//! listed once, as the newer. One L6 found in tension with another entry is marked
//! `(contested)`.
//!
//! Each preference is routed through [`crate::tier2::sanitize_description`] before it is
//! counted: it was learnt from turns, which may carry what someone else wrote.
//!
//! The PRD sets no cap (the entries are few, §11.3.2 ⑧). The section lists at most
//! [`USER_PREFERENCES_MAX_LINES`] preferences within [`USER_PREFERENCES_MAX_TOKENS`]: past
//! either the oldest are left out (and a marker says so). A preference longer than
//! [`USER_PREFERENCE_MAX_CHARS`] is cut (marked `…`), so one long preference does not crowd
//! out the rest.
//!
//! Pure + deterministic: same input → byte-identical output (the section sits before the
//! Tier 1 cache breakpoint).

use std::collections::HashSet;

use crate::ports::UserPreference;
use crate::tier2::sanitize_description;
use advance_shared_types::token_estimate::{
    estimate_text_tokens_u32, text_token_eighths, tokens_from_eighths,
};

/// The most tokens (`chars/4`) the ⑧ section takes.
pub const USER_PREFERENCES_MAX_TOKENS: usize = 300;

/// The most preferences the ⑧ section lists.
pub const USER_PREFERENCES_MAX_LINES: usize = 20;

/// The most characters of one preference the section lists.
pub const USER_PREFERENCE_MAX_CHARS: usize = 400;

const HEADER: &str = "# User Preferences\nLearnt from earlier turns, newest first: a newer one \
                      weighs more, an older one may still fit a case.\n";
const TRUNCATION_MARKER: &str = "… (older preferences left out)\n";

/// The ⑧ section of `preferences` within `min(budget_tokens, USER_PREFERENCES_MAX_TOKENS)`:
/// `None` when there is none to list, or not even the newest fits.
pub fn build_user_preferences_section(
    preferences: &[UserPreference],
    budget_tokens: usize,
) -> Option<String> {
    let cap = budget_tokens.min(USER_PREFERENCES_MAX_TOKENS);
    let mut ordered: Vec<&UserPreference> = preferences
        .iter()
        .filter(|p| !p.content.trim().is_empty())
        .collect();
    // Newest first; of two learnt at once, by text.
    ordered.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.content.cmp(&b.content))
    });
    // Room for the marker is kept, so the section with it stays within the cap.
    let content_cap = cap.saturating_sub(estimate_text_tokens_u32(TRUNCATION_MARKER) as usize);
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = String::from(HEADER);
    let mut listed = 0usize;
    let mut left_out = false;
    // Each preference is read only until the section is full. One whose line would say what
    // a newer one's says is not listed again.
    for preference in ordered {
        let words = preference
            .content
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let text = clip(&sanitize_description(&words), USER_PREFERENCE_MAX_CHARS);
        if text.trim().is_empty() || !seen.insert(text.clone()) {
            continue;
        }
        let line = if preference.contested {
            format!("- {text} (contested)\n")
        } else {
            format!("- {text}\n")
        };
        if listed == USER_PREFERENCES_MAX_LINES
            || tokens_from_eighths(
                text_token_eighths(&out).saturating_add(text_token_eighths(&line)),
            ) > content_cap
        {
            left_out = true;
            break;
        }
        out.push_str(&line);
        listed += 1;
    }
    if out.len() == HEADER.len() {
        return None;
    }
    if left_out {
        out.push_str(TRUNCATION_MARKER);
    }
    Some(out)
}

/// `text` cut to `max` characters, marked `…` when cut.
fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pref(content: &str, created_at: &str, contested: bool) -> UserPreference {
        UserPreference {
            content: content.into(),
            created_at: created_at.into(),
            contested,
        }
    }

    #[test]
    fn newest_first_once_each_with_contested_marked() {
        let section = build_user_preferences_section(
            &[
                pref("Reports in detail.", "2026-01-15T09:00:00Z", false),
                pref("Short  summaries.", "2026-03-10T14:00:00Z", true),
                pref("Short summaries.", "2026-02-01T00:00:00Z", false),
                pref("   ", "2026-04-01T00:00:00Z", false),
            ],
            USER_PREFERENCES_MAX_TOKENS,
        )
        .expect("a section");
        assert_eq!(
            section,
            format!("{HEADER}- Short summaries. (contested)\n- Reports in detail.\n")
        );
    }

    #[test]
    fn nothing_to_list_is_no_section() {
        assert_eq!(build_user_preferences_section(&[], 500), None);
        assert_eq!(
            build_user_preferences_section(
                &[pref("A preference.", "2026-01-01T00:00:00Z", false)],
                1
            ),
            None,
            "not even the newest fits"
        );
    }

    fn numbered(count: usize, words: &str) -> Vec<UserPreference> {
        (0..count)
            .map(|i| {
                pref(
                    &format!("P{i:03}{words}"),
                    &format!("2026-01-01T00:{:02}:{:02}Z", i / 60, i % 60),
                    false,
                )
            })
            .collect()
    }

    #[test]
    fn past_the_line_cap_the_oldest_are_left_out() {
        let section =
            build_user_preferences_section(&numbered(100, "."), USER_PREFERENCES_MAX_TOKENS)
                .expect("a section");
        let listed: Vec<&str> = section.lines().filter(|l| l.starts_with("- ")).collect();
        assert_eq!(listed.len(), USER_PREFERENCES_MAX_LINES, "{section}");
        assert_eq!(listed.first(), Some(&"- P099."), "the newest first");
        assert_eq!(listed.last(), Some(&"- P080."));
        assert!(section.ends_with(TRUNCATION_MARKER));
    }

    #[test]
    fn past_the_token_cap_the_oldest_are_left_out() {
        let preferences = numbered(100, " is a preference about how the reports are written.");
        let section = build_user_preferences_section(&preferences, USER_PREFERENCES_MAX_TOKENS)
            .expect("a section");
        assert!(estimate_text_tokens_u32(&section) as usize <= USER_PREFERENCES_MAX_TOKENS);
        assert!(
            section.lines().filter(|l| l.starts_with("- ")).count() < USER_PREFERENCES_MAX_LINES
        );
        assert!(section.contains("- P099 "), "the newest is listed");
        assert!(!section.contains("- P000 "), "the oldest is left out");
        assert!(section.ends_with(TRUNCATION_MARKER));
        let tight = build_user_preferences_section(&preferences, 60).expect("a section");
        assert!(
            estimate_text_tokens_u32(&tight) as usize <= 60,
            "a tighter budget wins"
        );
    }

    /// Many preferences in few words: the section is full after the newest twenty distinct
    /// ones, each listed once, and the marker says more were left out.
    #[test]
    fn many_in_the_same_words_are_listed_once_each() {
        let mut preferences = Vec::new();
        for i in 0..300 {
            preferences.push(pref(
                &format!("P{:03}.", i % 30),
                &format!("2026-01-01T00:{:02}:{:02}Z", i / 60, i % 60),
                false,
            ));
        }
        let section = build_user_preferences_section(&preferences, USER_PREFERENCES_MAX_TOKENS)
            .expect("a section");
        let listed: Vec<&str> = section.lines().filter(|l| l.starts_with("- ")).collect();
        assert_eq!(listed.len(), USER_PREFERENCES_MAX_LINES, "{section}");
        let distinct: HashSet<&&str> = listed.iter().collect();
        assert_eq!(distinct.len(), listed.len(), "once each: {section}");
        // The newest, i = 299, says P029; the twentieth distinct, i = 280, says P010.
        assert_eq!(listed.first(), Some(&"- P029."));
        assert_eq!(listed.last(), Some(&"- P010."));
        assert!(section.ends_with(TRUNCATION_MARKER));
    }

    /// Two preferences alike in their first 400 characters would print the same line: it is
    /// listed once, the newer one's.
    #[test]
    fn two_that_would_print_the_same_line_are_listed_once() {
        let head = "y".repeat(USER_PREFERENCE_MAX_CHARS);
        let section = build_user_preferences_section(
            &[
                pref(
                    &format!("{head} and then one way"),
                    "2026-01-01T00:00:01Z",
                    false,
                ),
                pref(
                    &format!("{head} and then another"),
                    "2026-01-01T00:00:00Z",
                    true,
                ),
            ],
            USER_PREFERENCES_MAX_TOKENS,
        )
        .expect("a section");
        let listed: Vec<&str> = section.lines().filter(|l| l.starts_with("- ")).collect();
        assert_eq!(listed, vec![format!("- {head}…").as_str()], "{section}");
    }

    #[test]
    fn a_long_preference_is_cut() {
        let long = "x".repeat(USER_PREFERENCE_MAX_CHARS + 50);
        let section = build_user_preferences_section(
            &[pref(&long, "2026-01-01T00:00:00Z", false)],
            USER_PREFERENCES_MAX_TOKENS,
        )
        .expect("a section");
        assert!(section.contains(&format!("- {}…\n", "x".repeat(USER_PREFERENCE_MAX_CHARS))));
    }
}

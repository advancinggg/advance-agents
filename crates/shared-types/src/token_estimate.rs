//! Shared ceil token estimate used across the workspace.
//!
//! Forward rule (integer ceil of `bytes / 4`):
//!
//! ```text
//! tokens = (bytes saturating+ 3) / 4
//! ```
//!
//! The inverse is offset-aware and exact on the non-saturating domain
//! (`bytes <= usize::MAX - 3`):
//!
//! ```text
//! offset = (bytes saturating+ 3) % 4          # 0..=3
//! bytes  = 4 * tokens + offset - 3            # checked; None if unrepresentable
//! ```
//!
//! On `bytes ∈ {usize::MAX-2, usize::MAX-1, usize::MAX}` the forward
//! estimator saturates (`saturating_add(3)` clamps to `usize::MAX`), so
//! the inverse recovers `usize::MAX - 3`, not the original length. That
//! matches existing `chars_to_tokens` saturating-add behavior.
//!
//! **REJECT:** grok's floor / loose inverse (would silently widen
//! documented caps by 3–7 bytes). Truncation budgets at call sites
//! (`4T-3`, `4T-7`, `T*4` clip) stay local and are not retuned here.

/// Ceil estimate: `(bytes saturating+ 3) / 4`.
pub fn tokens_from_bytes(bytes: usize) -> usize {
    bytes.saturating_add(3) / 4
}

/// Residue of the ceil formula: `(bytes saturating+ 3) % 4`, in `0..=3`.
pub fn offset_from_bytes(bytes: usize) -> u8 {
    (bytes.saturating_add(3) % 4) as u8
}

/// [`tokens_from_bytes`] saturating at `u32::MAX`.
///
/// Byte-identical to `advance_context_engine::assembler::chars_to_tokens`
/// (`.min(u32::MAX as usize) as u32`, not a wrapping `as u32`).
pub fn tokens_from_bytes_u32(bytes: usize) -> u32 {
    tokens_from_bytes(bytes).min(u32::MAX as usize) as u32
}

/// Exact inverse of [`tokens_from_bytes`] + [`offset_from_bytes`].
///
/// Returns `None` when `offset > 3`, when `(tokens, offset) = (0, off ≠ 3)`
/// (would be a negative length), or when `4 * tokens + offset - 3` is not
/// representable as `usize`.
pub fn bytes_from_tokens_offset(tokens: usize, offset: u8) -> Option<usize> {
    if offset > 3 {
        return None;
    }
    if tokens == 0 {
        return if offset == 3 { Some(0) } else { None };
    }
    tokens
        .checked_mul(4)?
        .checked_add(usize::from(offset))?
        .checked_sub(3)
}

/// Whether `c` belongs to a CJK ideographic, kana, Hangul, CJK punctuation, or
/// fullwidth block where BPE tokenizers spend roughly 1.5 tokens per character
/// rather than 0.25 tokens per UTF-8 byte.
pub fn is_cjk_char(c: char) -> bool {
    matches!(
        c as u32,
        0x1100..=0x11FF
            | 0x3000..=0x303F
            | 0x3040..=0x309F
            | 0x30A0..=0x30FF
            | 0x3130..=0x318F
            | 0x31F0..=0x31FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0xFF00..=0xFFEF
            | 0x20000..=0x2EBEF
    )
}

/// Eighth-token weight of `text`: CJK characters weigh 12 eighths (1.5 tokens
/// per character); every other character weighs `2 * len_utf8()` eighths (0.25
/// tokens per UTF-8 byte, so non-CJK strings match [`tokens_from_bytes`]
/// identically: `floor((2 * b + 7) / 8) == floor((b + 3) / 4)`).
pub fn text_token_eighths(text: &str) -> usize {
    if text.is_ascii() {
        return text.len().saturating_mul(2);
    }
    text.chars().fold(0usize, |acc, c| {
        let w = if is_cjk_char(c) { 12 } else { c.len_utf8() * 2 };
        acc.saturating_add(w)
    })
}

/// Ceil token count from accumulated eighth-token units.
pub fn tokens_from_eighths(eighths: usize) -> usize {
    eighths.saturating_add(7) / 8
}

/// [`tokens_from_eighths`] saturating at `u32::MAX`.
pub fn tokens_from_eighths_u32(eighths: usize) -> u32 {
    tokens_from_eighths(eighths).min(u32::MAX as usize) as u32
}

/// Character-aware token estimate for `text`: matches [`tokens_from_bytes`]
/// identically on ASCII and non-CJK text while weighting CJK characters at 1.5
/// tokens per character so CJK-heavy prompts and histories stay inside model
/// context windows.
pub fn estimate_text_tokens(text: &str) -> usize {
    if text.is_ascii() {
        return tokens_from_bytes(text.len());
    }
    tokens_from_eighths(text_token_eighths(text))
}

/// [`estimate_text_tokens`] saturating at `u32::MAX`.
pub fn estimate_text_tokens_u32(text: &str) -> u32 {
    estimate_text_tokens(text).min(u32::MAX as usize) as u32
}

/// Character-aware token estimate for a `(role, content)` pair, summing their
/// eighth-token weights before ceiling division so non-CJK pairs match
/// `tokens_from_bytes_u32(role.len() + content.len())` identically.
pub fn estimate_pair_tokens_u32(role: &str, content: &str) -> u32 {
    tokens_from_eighths_u32(text_token_eighths(role).saturating_add(text_token_eighths(content)))
}

/// Longest UTF-8 prefix of `text` whose [`estimate_text_tokens`] is at most
/// `max_tokens`.
pub fn truncate_text_to_tokens(text: &str, max_tokens: usize) -> &str {
    if max_tokens == 0 {
        return "";
    }
    if estimate_text_tokens(text) <= max_tokens {
        return text;
    }
    let max_eighths = max_tokens.saturating_mul(8);
    let mut used = 0usize;
    let mut end = 0usize;
    for (idx, c) in text.char_indices() {
        let w = if is_cjk_char(c) { 12 } else { c.len_utf8() * 2 };
        let next = used.saturating_add(w);
        if tokens_from_eighths(next) > max_tokens || next > max_eighths {
            break;
        }
        used = next;
        end = idx + c.len_utf8();
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_zero_and_inverts() {
        assert_eq!(tokens_from_bytes(0), 0);
        assert_eq!(offset_from_bytes(0), 3);
        assert_eq!(bytes_from_tokens_offset(0, 3), Some(0));
    }

    #[test]
    fn non_aligned_lengths_match_ceil_div4() {
        for n in 1usize..=8 {
            assert_eq!(tokens_from_bytes(n), (n + 3) / 4, "n={n}");
        }
        assert_eq!(tokens_from_bytes(1), 1);
        assert_eq!(tokens_from_bytes(4), 1);
        assert_eq!(tokens_from_bytes(5), 2);
    }

    #[test]
    fn every_offset_round_trips_for_small_t() {
        for t in 1usize..=32 {
            for off in 0u8..=3 {
                let b = bytes_from_tokens_offset(t, off).expect("small t fits");
                assert_eq!(tokens_from_bytes(b), t);
                assert_eq!(offset_from_bytes(b), off);
            }
        }
    }

    #[test]
    fn identity_over_small_and_last_nonsaturating() {
        for b in 0usize..=32 {
            let recovered =
                bytes_from_tokens_offset(tokens_from_bytes(b), offset_from_bytes(b)).unwrap();
            assert_eq!(recovered, b, "identity at {b}");
        }
        let last = usize::MAX - 3;
        let recovered =
            bytes_from_tokens_offset(tokens_from_bytes(last), offset_from_bytes(last)).unwrap();
        assert_eq!(recovered, last);
    }

    #[test]
    fn saturating_forward_path_is_not_identity() {
        for b in [usize::MAX - 2, usize::MAX - 1, usize::MAX] {
            let recovered =
                bytes_from_tokens_offset(tokens_from_bytes(b), offset_from_bytes(b)).unwrap();
            assert_eq!(recovered, usize::MAX - 3, "saturating path at {b}");
            assert_ne!(recovered, b);
        }
    }

    #[test]
    fn inverse_rejects_invalid_pairs() {
        assert_eq!(bytes_from_tokens_offset(0, 0), None);
        assert_eq!(bytes_from_tokens_offset(0, 1), None);
        assert_eq!(bytes_from_tokens_offset(0, 2), None);
        assert_eq!(bytes_from_tokens_offset(1, 4), None);
        let overflowing_t = usize::MAX / 4 + 1;
        assert_eq!(bytes_from_tokens_offset(overflowing_t, 0), None);
    }

    #[test]
    fn u32_form_matches_cap_skills_pins() {
        assert_eq!(tokens_from_bytes_u32(0), 0);
        assert_eq!(tokens_from_bytes_u32(1), 1);
        assert_eq!(tokens_from_bytes_u32(4), 1);
        assert_eq!(tokens_from_bytes_u32(5), 2);
        assert_eq!(tokens_from_bytes_u32(397), 100);
        assert_eq!(tokens_from_bytes_u32(398), 100);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn u32_form_saturates_not_wraps() {
        let bytes = 4 * (u32::MAX as usize) + 1;
        assert_eq!(tokens_from_bytes(bytes), u32::MAX as usize + 1);
        assert_eq!(tokens_from_bytes_u32(bytes), u32::MAX);
    }

    #[test]
    fn cjk_text_estimates_at_one_and_a_half_tokens_per_char_while_non_cjk_matches_bytes() {
        assert_eq!(estimate_text_tokens(""), 0);
        // 4 CJK chars = 4 * 12 = 48 eighths = 6 tokens (bytes/4 would say 3).
        assert_eq!(estimate_text_tokens("你好世界"), 6);
        // Mixed CJK + ASCII: 2 CJK (24 eighths) + 4 ASCII (8 eighths) = 32 eighths = 4 tokens.
        assert_eq!(estimate_text_tokens("你好test"), 4);

        for sample in [
            "hello world",
            "- st-1 — Design schema [in-progress]",
            "path/to/file.rs… (truncated)",
            "café · naïve – dash",
        ] {
            assert_eq!(
                estimate_text_tokens(sample),
                tokens_from_bytes(sample.len()),
                "non-CJK sample must match tokens_from_bytes: {sample:?}"
            );
            assert_eq!(
                estimate_pair_tokens_u32("system", sample),
                tokens_from_bytes_u32("system".len() + sample.len())
            );
        }
    }

    #[test]
    fn truncate_text_to_tokens_respects_cjk_and_utf8_boundaries() {
        let cjk = "上下文组装引擎测试文本"; // 11 CJK chars -> 17 tokens
        let cut = truncate_text_to_tokens(cjk, 6);
        assert_eq!(cut, "上下文组"); // 4 CJK chars = 6 tokens
        assert!(estimate_text_tokens(cut) <= 6);
        assert_eq!(truncate_text_to_tokens(cjk, 0), "");
        assert_eq!(truncate_text_to_tokens("short", 10), "short");
    }
}

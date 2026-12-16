//! Deterministic anti-thundering-herd jitter helper (`compute_jitter`).

use std::time::Duration;

/// FNV-1a 64-bit deterministic hash. Non-cryptographic; chosen for
/// supply-chain reasons (no extra crate needed) and adequate diffusion
/// for cron-window-spreading purposes.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

/// Compute a deterministic anti-thundering-herd jitter offset.
///
/// - `id` and `schedule` together identify the scheduled execution.
/// - `period_ms` is the period in milliseconds.
/// - `ratio` is the maximum jitter as a fraction of `period_ms`
///   (typical: 0.1, capped to the canonical 900 000 ms ceiling per
///   MODULE-014 §1.4.2 pseudocode).
///
/// **Defensive semantics**:
/// 1. `ratio.is_nan()` short-circuits to `Duration::ZERO` BEFORE the
///    `clamp()` chain.
/// 2. Negative ratios clamp to 0.0 → zero jitter.
/// 3. Ratios > 1.0 clamp to 1.0.
/// 4. The 900 000 ms (15-minute) ceiling matches §1.4.2 pseudocode.
pub fn compute_jitter(id: &str, schedule: &str, period_ms: u64, ratio: f64) -> Duration {
    if ratio.is_nan() {
        return Duration::ZERO;
    }
    let ratio = ratio.clamp(0.0, 1.0);
    let max_jitter_ms = ((period_ms as f64) * ratio).min(900_000.0) as u64;
    if max_jitter_ms == 0 {
        return Duration::ZERO;
    }
    let mut buf = id.as_bytes().to_vec();
    buf.push(0);
    buf.extend_from_slice(schedule.as_bytes());
    let h = fnv1a64(&buf);
    Duration::from_millis(h % max_jitter_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn determinism_same_input_same_output() {
        let a = compute_jitter("cron-a", "*/5 * * * *", 300_000, 0.1);
        let b = compute_jitter("cron-a", "*/5 * * * *", 300_000, 0.1);
        assert_eq!(a, b);
    }

    #[test]
    fn differentiation_distinct_ids() {
        let mut seen = HashSet::new();
        for i in 0..100 {
            let id = format!("cron-{i}");
            seen.insert(compute_jitter(&id, "*/5 * * * *", 300_000, 0.1));
        }
        assert!(
            seen.len() >= 95,
            "expected >= 95 distinct jitter values, got {}",
            seen.len()
        );
    }

    #[test]
    fn bound_below_ceiling() {
        for i in 0..1_000 {
            let id = format!("cron-{i}");
            let j = compute_jitter(&id, "* * * * *", u64::MAX / 2, 1.0);
            assert!(
                j < Duration::from_millis(900_000),
                "jitter {j:?} exceeds 15-min ceiling"
            );
        }
    }

    #[test]
    fn nan_ratio_returns_zero() {
        let j = compute_jitter("cron-x", "*/5 * * * *", 300_000, f64::NAN);
        assert_eq!(j, Duration::ZERO);
    }

    #[test]
    fn negative_ratio_clamps_to_zero() {
        let j = compute_jitter("cron-x", "*/5 * * * *", 300_000, -0.5);
        assert_eq!(j, Duration::ZERO);
    }

    #[test]
    fn ratio_above_one_clamps_to_one() {
        let j_one = compute_jitter("cron-x", "*/5 * * * *", 60_000, 1.0);
        let j_huge = compute_jitter("cron-x", "*/5 * * * *", 60_000, 5.0);
        assert_eq!(j_one, j_huge);
    }
}

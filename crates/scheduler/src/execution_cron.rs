//! Real 5-field standard Cron + IANA Timezone DST-safe evaluator (`CONTRACT-260`).
//!
//! Supports standard 5-field POSIX cron expressions (`minute hour day_of_month month day_of_week`)
//! as well as standard shorthand macros (`@hourly`, `@daily`, `@midnight`, `@weekly`, `@monthly`,
//! `@yearly`, `@annually`), evaluated in any valid IANA timezone (`chrono_tz::Tz`).
//!
//! ## DST Policy
//! - **Spring-Forward Gap** (`MappedLocalTime::None`, e.g. `02:30` local skipped when clocks jump
//!   `02:00 -> 03:00`): resolves via gap-forward policy to the first valid minute at/after the gap
//!   boundary (`03:00` local) so daily jobs fire once rather than skipping an entire day.
//! - **Fall-Back Ambiguity** (`MappedLocalTime::Ambiguous(earliest, _latest)`, e.g. `01:30` local
//!   repeats twice): binds strictly to `earliest` so jobs fire once and never double-fire when
//!   clocks fall back.

use chrono::{Datelike, MappedLocalTime, NaiveDate, TimeZone};
use chrono_tz::Tz;

/// Parsed, validated 5-field cron schedule bound to an IANA timezone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCron {
    minutes: u64, // bits 0..=59
    hours: u32,   // bits 0..=23
    dom: u32,     // bits 1..=31
    months: u16,  // bits 1..=12
    dow: u8,      // bits 0..=6 (0 = Sunday .. 6 = Saturday)
    dom_any: bool,
    dow_any: bool,
    tz: Tz,
}

impl ParsedCron {
    /// Parse and validate a 5-field cron expression (or `@daily` macro) and an IANA timezone.
    pub fn parse(expr: &str, timezone: &str) -> Result<Self, String> {
        let tz: Tz = timezone
            .trim()
            .parse()
            .map_err(|_| format!("invalid IANA timezone {timezone:?}"))?;

        let trimmed = expr.trim();
        let expanded = match trimmed.to_ascii_lowercase().as_str() {
            "@hourly" => "0 * * * *",
            "@daily" | "@midnight" => "0 0 * * *",
            "@weekly" => "0 0 * * 0",
            "@monthly" => "0 0 1 * *",
            "@yearly" | "@annually" => "0 0 1 1 *",
            _ => trimmed,
        };

        let fields: Vec<&str> = expanded.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(format!(
                "cron expression must have exactly 5 fields (minute hour dom month dow), got {}: {expr:?}",
                fields.len()
            ));
        }

        let (minutes, _) = parse_field_u64(fields[0], 0, 59, None)?;
        let (hours_u64, _) = parse_field_u64(fields[1], 0, 23, None)?;
        let (dom_u64, dom_any) = parse_field_u64(fields[2], 1, 31, None)?;
        let (months_u64, _) = parse_field_u64(fields[3], 1, 12, Some(parse_month_name))?;
        let (dow_raw, dow_any) = parse_field_u64(fields[4], 0, 7, Some(parse_dow_name))?;

        // Fold day-of-week bit 7 (Sunday) onto bit 0 (Sunday).
        let mut dow = (dow_raw & 0b0111_1111) as u8;
        if (dow_raw & (1 << 7)) != 0 {
            dow |= 1 << 0;
        }

        if minutes == 0 || hours_u64 == 0 || dom_u64 == 0 || months_u64 == 0 || dow == 0 {
            return Err(format!(
                "cron expression has empty field match set: {expr:?}"
            ));
        }

        Ok(Self {
            minutes,
            hours: hours_u64 as u32,
            dom: dom_u64 as u32,
            months: months_u64 as u16,
            dow,
            dom_any,
            dow_any,
            tz,
        })
    }

    pub fn timezone(&self) -> Tz {
        self.tz
    }

    /// Compute the earliest scheduled fire timestamp strictly greater than `after_unix_ms`.
    /// Searches up to 8 years ahead (covering Feb 29 leap-year cycles) and returns `None` if
    /// impossible (e.g. `0 0 31 2 *` Feb 31).
    pub fn next_fire_after_ms(&self, after_unix_ms: i64) -> Option<i64> {
        // Start scanning from 2 hours before `after_unix_ms` in local date coordinates so DST
        // transitions near midnight or gap-forward slots resolving > `after_unix_ms` are never missed.
        let probe_ms = after_unix_ms.saturating_sub(2 * 3_600_000);
        let start_dt = self.tz.timestamp_millis_opt(probe_ms).earliest()?;
        let start_year = start_dt.year();
        let max_year = start_year + 8;

        let mut year = start_year;
        let mut start_month = start_dt.month();
        let mut start_day = start_dt.day();

        while year <= max_year {
            for month in start_month..=12 {
                if (self.months & (1u16 << month)) == 0 {
                    start_day = 1;
                    continue;
                }
                let max_day = days_in_month(year, month);
                for day in start_day..=max_day {
                    let Some(date) = NaiveDate::from_ymd_opt(year, month, day) else {
                        continue;
                    };
                    if !self.day_matches(day, date.weekday().num_days_from_sunday() as u8) {
                        continue;
                    }
                    let mut best_for_day: Option<i64> = None;
                    for hour in 0..=23u32 {
                        if (self.hours & (1u32 << hour)) == 0 {
                            continue;
                        }
                        for minute in 0..=59u32 {
                            if (self.minutes & (1u64 << minute)) == 0 {
                                continue;
                            }
                            if let Some(ts_ms) = self.resolve_local_slot(date, hour, minute) {
                                if ts_ms > after_unix_ms {
                                    best_for_day = Some(match best_for_day {
                                        Some(cur) => cur.min(ts_ms),
                                        None => ts_ms,
                                    });
                                }
                            }
                        }
                    }
                    if let Some(found) = best_for_day {
                        return Some(found);
                    }
                }
                start_day = 1;
            }
            year += 1;
            start_month = 1;
            start_day = 1;
        }
        None
    }

    fn day_matches(&self, day: u32, dow_sun0: u8) -> bool {
        let dom_ok = (self.dom & (1u32 << day)) != 0;
        let dow_ok = (self.dow & (1u8 << dow_sun0)) != 0;
        if !self.dom_any && !self.dow_any {
            // Standard Vixie/POSIX cron OR semantics when both DOM and DOW are explicitly constrained.
            dom_ok || dow_ok
        } else {
            dom_ok && dow_ok
        }
    }

    fn resolve_local_slot(&self, date: NaiveDate, hour: u32, minute: u32) -> Option<i64> {
        let naive = date.and_hms_opt(hour, minute, 0)?;
        match self.tz.from_local_datetime(&naive) {
            MappedLocalTime::Single(dt) => Some(dt.timestamp_millis()),
            // Fall-Back ambiguity: always bind to the FIRST (earliest) occurrence so a repeated
            // local wall-clock hour never double-fires.
            MappedLocalTime::Ambiguous(earliest, _latest) => Some(earliest.timestamp_millis()),
            // Spring-Forward gap: advance minute-by-minute (up to 3h) to the first valid local
            // instant at the gap boundary (e.g. 02:30 -> 03:00).
            MappedLocalTime::None => {
                for offset_min in 1..=180i64 {
                    let shifted = naive + chrono::Duration::minutes(offset_min);
                    match self.tz.from_local_datetime(&shifted) {
                        MappedLocalTime::Single(dt) => return Some(dt.timestamp_millis()),
                        MappedLocalTime::Ambiguous(earliest, _) => {
                            return Some(earliest.timestamp_millis())
                        }
                        MappedLocalTime::None => continue,
                    }
                }
                None
            }
        }
    }
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let (next_y, next_m) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    NaiveDate::from_ymd_opt(next_y, next_m, 1)
        .and_then(|d| d.pred_opt())
        .map(|d| d.day())
        .unwrap_or(28)
}

fn parse_month_name(token: &str) -> Option<u32> {
    match token.to_ascii_uppercase().as_str() {
        "JAN" => Some(1),
        "FEB" => Some(2),
        "MAR" => Some(3),
        "APR" => Some(4),
        "MAY" => Some(5),
        "JUN" => Some(6),
        "JUL" => Some(7),
        "AUG" => Some(8),
        "SEP" => Some(9),
        "OCT" => Some(10),
        "NOV" => Some(11),
        "DEC" => Some(12),
        _ => None,
    }
}

fn parse_dow_name(token: &str) -> Option<u32> {
    match token.to_ascii_uppercase().as_str() {
        "SUN" => Some(0),
        "MON" => Some(1),
        "TUE" => Some(2),
        "WED" => Some(3),
        "THU" => Some(4),
        "FRI" => Some(5),
        "SAT" => Some(6),
        _ => None,
    }
}

fn parse_atom(
    token: &str,
    min: u32,
    max: u32,
    named: Option<fn(&str) -> Option<u32>>,
) -> Result<u32, String> {
    if let Some(f) = named {
        if let Some(v) = f(token) {
            if v >= min && v <= max {
                return Ok(v);
            }
        }
    }
    let v: u32 = token
        .parse()
        .map_err(|_| format!("invalid cron token {token:?} (expected {min}..={max})"))?;
    if v < min || v > max {
        return Err(format!("cron value {v} out of bounds ({min}..={max})"));
    }
    Ok(v)
}

fn parse_field_u64(
    field: &str,
    min: u32,
    max: u32,
    named: Option<fn(&str) -> Option<u32>>,
) -> Result<(u64, bool), String> {
    if field == "*" {
        let mut mask = 0u64;
        for v in min..=max {
            mask |= 1u64 << v;
        }
        return Ok((mask, true));
    }

    let mut mask = 0u64;
    for part in field.split(',') {
        if part.is_empty() {
            return Err(format!("empty list item in cron field {field:?}"));
        }
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => {
                let st: u32 = s
                    .parse()
                    .map_err(|_| format!("invalid cron step {s:?} in {field:?}"))?;
                if st == 0 {
                    return Err(format!("cron step must be >= 1 in {field:?}"));
                }
                (r, st)
            }
            None => (part, 1),
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let s = parse_atom(a, min, max, named)?;
            let e = parse_atom(b, min, max, named)?;
            if s > e {
                return Err(format!("inverted cron range {a}-{b} in {field:?}"));
            }
            (s, e)
        } else {
            let v = parse_atom(range_part, min, max, named)?;
            if part.contains('/') {
                (v, max)
            } else {
                (v, v)
            }
        };

        let mut cur = start;
        while cur <= end {
            mask |= 1u64 << cur;
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }

    Ok((mask, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn parses_five_field_and_rejects_six_field_or_bad_tz() {
        assert!(ParsedCron::parse("*/15 9-17 * * MON-FRI", "America/Los_Angeles").is_ok());
        assert!(ParsedCron::parse("@daily", "UTC").is_ok());
        assert!(
            ParsedCron::parse("0 0 * * * *", "UTC").is_err(),
            "6-field must reject"
        );
        assert!(
            ParsedCron::parse("60 0 * * *", "UTC").is_err(),
            "minute 60 must reject"
        );
        assert!(ParsedCron::parse("0 0 * * *", "Mars/Olympus_Mons").is_err());
    }

    #[test]
    fn dst_spring_forward_gap_fires_once_at_gap_boundary() {
        // US Eastern 2026 DST Spring-Forward: Sunday 2026-03-08 02:00 EST -> 03:00 EDT.
        // A daily 02:30 job must fire once at 2026-03-08 03:00:00 EDT (07:00:00 UTC).
        let cron = ParsedCron::parse("30 2 * * *", "America/New_York").unwrap();
        let before_gap = chrono::Utc
            .with_ymd_and_hms(2026, 3, 8, 6, 0, 0) // 01:00 EST
            .unwrap()
            .timestamp_millis();
        let expected_gap_fire = chrono::Utc
            .with_ymd_and_hms(2026, 3, 8, 7, 0, 0) // 03:00 EDT
            .unwrap()
            .timestamp_millis();
        let next = cron.next_fire_after_ms(before_gap).unwrap();
        assert_eq!(next, expected_gap_fire);

        // Next fire after 03:00 EDT must be Monday 2026-03-09 02:30 EDT (06:30 UTC).
        let next_day = cron.next_fire_after_ms(next).unwrap();
        let expected_next_day = chrono::Utc
            .with_ymd_and_hms(2026, 3, 9, 6, 30, 0)
            .unwrap()
            .timestamp_millis();
        assert_eq!(next_day, expected_next_day);
    }

    #[test]
    fn dst_fall_back_ambiguity_fires_once_on_earliest_offset() {
        // US Eastern 2026 DST Fall-Back: Sunday 2026-11-01 01:30 occurs twice:
        //   1st (EDT, UTC-4): 05:30 UTC
        //   2nd (EST, UTC-5): 06:30 UTC
        let cron = ParsedCron::parse("30 1 * * *", "America/New_York").unwrap();
        let before = chrono::Utc
            .with_ymd_and_hms(2026, 11, 1, 4, 0, 0)
            .unwrap()
            .timestamp_millis();
        let first_0130 = chrono::Utc
            .with_ymd_and_hms(2026, 11, 1, 5, 30, 0)
            .unwrap()
            .timestamp_millis();
        let fired = cron.next_fire_after_ms(before).unwrap();
        assert_eq!(fired, first_0130);

        // Advancing from `first_0130` MUST NOT double-fire at 06:30 UTC; it must advance to
        // Monday 2026-11-02 01:30 EST (06:30 UTC on Nov 2).
        let after_first = cron.next_fire_after_ms(fired).unwrap();
        let expected_nov2 = chrono::Utc
            .with_ymd_and_hms(2026, 11, 2, 6, 30, 0)
            .unwrap()
            .timestamp_millis();
        assert_eq!(after_first, expected_nov2);
    }
}

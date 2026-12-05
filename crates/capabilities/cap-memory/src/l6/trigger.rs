//! L6 hot-path trigger evaluation (AC-12; PRD §11.3.3 L6 stage 1), read by post-processor
//! Step 9 at every turn end. MODULE-011 §1.3.6 "Hot-path evaluation".
//!
//! The evaluation reads the agent's cursor (`_knowledge_cursor.yaml`, kept on disk, so a
//! restart neither loses nor repeats it). Any-of over the three conditions, cheapest first:
//! the completed tasks (a counter compare), the time since the last run (a subtraction),
//! then the new knowledge rows (a count of the rows created since the last run, asked for
//! only when the first two do not fire). The cursor's retry state comes before them: a
//! cursor whose `next_attempt_at` is ahead is not due, and one with a batch pending (a run
//! whose commit failed) is due once that wait is over. `TriggerOutcome.evaluated` records
//! what was checked, in order, stopping at the first that fires — the AC-12 short-circuit
//! witness.

use std::time::{Duration, SystemTime};

use advance_shared_types::memory::L6Cursor;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerCond {
    /// A run whose commit failed waits for its retry.
    RetryPending,
    /// Condition 3: completed tasks since the last run.
    CompletedTasks,
    /// Condition 1: hours since the last run.
    HoursSinceLast,
    /// Condition 2: knowledge rows since the last run.
    NewEntries,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggerOutcome {
    pub fired: bool,
    pub evaluated: Vec<TriggerCond>,
}

#[derive(Clone, Copy, Debug)]
pub struct L6TriggerThresholds {
    pub hours_since_last: u64,
    pub new_entries_threshold: u32,
    pub completed_tasks_delta: u32,
}

impl Default for L6TriggerThresholds {
    fn default() -> Self {
        Self {
            hours_since_last: 24,
            new_entries_threshold: 20,
            completed_tasks_delta: 3,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct L6TriggerEvaluator {
    thresholds: L6TriggerThresholds,
}

impl L6TriggerEvaluator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_thresholds(thresholds: L6TriggerThresholds) -> Self {
        Self { thresholds }
    }

    /// Whether L6 is due at `now` for an agent whose cursor is `cursor`, which has
    /// completed `completed_tasks` tasks in all, and whose knowledge rows since the cursor's
    /// `last_l6_at` `new_rows` counts (called only when the cheaper conditions do not fire).
    pub fn evaluate(
        &self,
        now: SystemTime,
        cursor: &L6Cursor,
        completed_tasks: u64,
        new_rows: impl FnOnce() -> u64,
    ) -> TriggerOutcome {
        let mut evaluated = Vec::with_capacity(4);
        let fired = |evaluated: Vec<TriggerCond>| TriggerOutcome {
            fired: true,
            evaluated,
        };
        // A wait after a failed run: nothing is checked.
        if cursor.next_attempt_at.is_some_and(|t| now < t) {
            return TriggerOutcome {
                fired: false,
                evaluated,
            };
        }
        evaluated.push(TriggerCond::RetryPending);
        if cursor.pending_batch_id.is_some() {
            return fired(evaluated);
        }
        evaluated.push(TriggerCond::CompletedTasks);
        let completed = completed_tasks.saturating_sub(cursor.last_l6_completed_tasks);
        if completed >= u64::from(self.thresholds.completed_tasks_delta) {
            return fired(evaluated);
        }
        evaluated.push(TriggerCond::HoursSinceLast);
        // A clock that went back does not fire (a negative elapsed time).
        let hours = Duration::from_secs(self.thresholds.hours_since_last.saturating_mul(3600));
        if now
            .duration_since(cursor.last_l6_at)
            .is_ok_and(|elapsed| elapsed >= hours)
        {
            return fired(evaluated);
        }
        evaluated.push(TriggerCond::NewEntries);
        TriggerOutcome {
            fired: new_rows() >= u64::from(self.thresholds.new_entries_threshold),
            evaluated,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn ran_at(secs: u64) -> L6Cursor {
        L6Cursor {
            last_l6_at: at(secs),
            ..L6Cursor::initial()
        }
    }

    fn never_counted() -> u64 {
        panic!("the row count is not asked for when a cheaper condition fires")
    }

    #[test]
    fn completed_tasks_fires_first() {
        let ev = L6TriggerEvaluator::new();
        let mut c = ran_at(1_000_000);
        c.last_l6_completed_tasks = 4;
        let out = ev.evaluate(at(1_000_000 + 48 * 3600), &c, 7, never_counted);
        assert!(out.fired);
        assert_eq!(
            out.evaluated,
            vec![TriggerCond::RetryPending, TriggerCond::CompletedTasks]
        );
        // 2 more than at the last run: not enough.
        let out = ev.evaluate(at(1_000_000), &c, 6, || 0);
        assert!(!out.fired);
    }

    #[test]
    fn hours_since_last_fires_before_the_rows_are_counted() {
        let ev = L6TriggerEvaluator::new();
        let out = ev.evaluate(
            at(1_000_000 + 24 * 3600),
            &ran_at(1_000_000),
            0,
            never_counted,
        );
        assert!(out.fired);
        assert_eq!(out.evaluated.last(), Some(&TriggerCond::HoursSinceLast));
        // The initial cursor (epoch) is due at once.
        let out = ev.evaluate(at(1_000_000), &L6Cursor::initial(), 0, never_counted);
        assert!(out.fired);
    }

    #[test]
    fn new_rows_fire_at_twenty() {
        let ev = L6TriggerEvaluator::new();
        let c = ran_at(1_000_000);
        let now = at(1_000_000 + 3600);
        let out = ev.evaluate(now, &c, 0, || 20);
        assert!(out.fired);
        assert_eq!(
            out.evaluated,
            vec![
                TriggerCond::RetryPending,
                TriggerCond::CompletedTasks,
                TriggerCond::HoursSinceLast,
                TriggerCond::NewEntries
            ]
        );
        assert!(!ev.evaluate(now, &c, 0, || 19).fired);
    }

    #[test]
    fn a_wait_holds_everything_and_a_pending_batch_fires_after_it() {
        let ev = L6TriggerEvaluator::new();
        let mut c = L6Cursor::initial();
        c.pending_batch_id = Some("b-1".into());
        c.next_attempt_at = Some(at(2_000));
        let out = ev.evaluate(at(1_999), &c, 99, never_counted);
        assert!(!out.fired);
        assert!(out.evaluated.is_empty());
        let out = ev.evaluate(at(2_000), &c, 0, never_counted);
        assert!(out.fired);
        assert_eq!(out.evaluated, vec![TriggerCond::RetryPending]);
    }

    #[test]
    fn a_clock_that_went_back_does_not_fire() {
        let ev = L6TriggerEvaluator::new();
        let out = ev.evaluate(at(1_000), &ran_at(1_000_000), 0, || 0);
        assert!(!out.fired);
    }
}

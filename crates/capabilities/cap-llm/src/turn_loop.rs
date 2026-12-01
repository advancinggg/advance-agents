//! The bounds of one turn's tool loop (MODULE-009): the model calls the turn makes, and the
//! streaks of identical tool calls and of failed tool calls in it.
//!
//! The gateway keeps one [`TurnLoop`] beside each turn transcript and asks it before every
//! guest call of the turn that goes on with the transcript ([`TurnLoop::before_call`]):
//! - The call that reaches the turn's limit of model calls (`run-budget.model-calls-per-turn`)
//!   goes without tools, and ends with a note that asks the model to answer from the results it
//!   has, say what is left, and that the user can reply "continue". So does the call after
//!   [`STREAK_STOP`] tool calls in a row with one name and the same arguments, or that failed,
//!   and every later call of the turn: the loop is closed. The note of a loop the limit closed
//!   gives the turn's count and limit at its call; below a limit raised since, it says the loop
//!   closed at its limit.
//! - A call past the limit is not made once the loop is closed: the guest gets
//!   `budget-exceeded`, and no provider is asked. So the turn's loop makes at most the limit's
//!   calls, whatever its guest does. A limit lowered below the calls the turn has made closes
//!   the loop at its next call instead, which goes without tools, and refuses the calls after
//!   it. A call in `fresh` mode, or one outside a turn, is no part of the loop (below): it is
//!   neither counted nor refused.
//! - After [`STREAK_NUDGE`] such calls in a row, the next call ends with a note that says so,
//!   once a streak.
//!
//! The calls counted are the guest's: the one resend of a request a provider refused as too
//! long (MODULE-010 §2.8) is the same call. The tool calls counted are those the model asked
//! for in the turn's transcript, in the order the model asked for them, and the results
//! counted are theirs: a call in `fresh` mode, and its tool calls, are no part of the loop.
//! The gateway keeps one loop per agent, as it keeps one transcript: an agent runs one turn
//! at a time.
//!
//! A note goes on the one request, after the transcript, as a user message. It is not
//! recorded: the turn log holds what the model and the tools said. The response to a call of a
//! closed loop carries no tool calls (the gateway drops any its provider returns), so a guest
//! that loops while it gets tool calls stops there.

use std::collections::HashSet;

use serde_json::Value;

use crate::gateway::ToolCall;

/// Tool calls in a row, alike or failed, after which the next call carries a note.
pub const STREAK_NUDGE: u32 = 3;
/// Tool calls in a row, alike or failed, after which the loop closes.
pub const STREAK_STOP: u32 = 5;
/// The most characters of a tool name a note repeats.
const NOTE_NAME_CHARS: usize = 64;
/// What every closing note ends with.
const ANSWER_NOW: &str = "Answer now from the results above. If the task is not finished, \
                          say what is done and what is left, and that the user can reply \
                          \"continue\" to go on.";

/// One turn's tool loop, as the gateway sees it through the turn's transcript.
#[derive(Debug, Default)]
pub(crate) struct TurnLoop {
    /// The model calls the turn made, the one being planned included.
    calls: u32,
    /// The ids of the tool calls the model asked for whose results have not come yet: only
    /// their results count toward the failed streak.
    awaited: HashSet<String>,
    /// The last tool call's name and arguments, and the calls in a row that made it.
    last_call: Option<(String, Value)>,
    same_calls: u32,
    same_noted: bool,
    /// Tool calls in a row that failed.
    failed_calls: u32,
    failed_noted: bool,
    /// Why the loop closed, if it did: every later call goes without tools, with a note.
    closing: Option<Closing>,
}

/// Why a turn's loop closed.
#[derive(Debug)]
enum Closing {
    /// The turn's calls reached its limit: each later call's note gives the count and the limit
    /// at that call.
    Limit,
    /// A streak of tool calls: the note, which holds for the rest of the turn, as a closed loop
    /// asks for no more tool calls.
    Streak(String),
}

/// What the turn's next model call carries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CallPlan {
    /// The call goes without tools.
    pub tools_off: bool,
    /// The note the call's messages end with.
    pub note: Option<String>,
    /// The call is past the turn's limit: it is not made.
    pub refused: bool,
}

impl TurnLoop {
    /// The model's reply asked for `calls`, in order.
    pub(crate) fn observe_calls(&mut self, calls: &[ToolCall]) {
        for call in calls {
            self.awaited.insert(call.id.clone());
            // Arguments compare as JSON, so spacing and key order do not tell calls apart.
            let args = serde_json::from_str::<Value>(&call.arguments)
                .unwrap_or_else(|_| Value::String(call.arguments.clone()));
            let same = self
                .last_call
                .as_ref()
                .is_some_and(|(name, last)| *name == call.name && *last == args);
            if same {
                self.same_calls = self.same_calls.saturating_add(1);
            } else {
                self.last_call = Some((call.name.clone(), args));
                self.same_calls = 1;
                self.same_noted = false;
            }
        }
    }

    /// The tool call `call_id` ended; `failed`: the dispatcher refused it or it ended in an
    /// error. Only the result of a call the model asked for in the turn's transcript counts,
    /// once.
    pub(crate) fn observe_result(&mut self, call_id: &str, failed: bool) {
        if !self.awaited.remove(call_id) {
            return;
        }
        if failed {
            self.failed_calls = self.failed_calls.saturating_add(1);
        } else {
            self.failed_calls = 0;
            self.failed_noted = false;
        }
    }

    /// Whether the loop is closed: the turn's calls go without tools.
    pub(crate) fn closed(&self) -> bool {
        self.closing.is_some()
    }

    /// Plan the turn's next model call, of at most `limit` calls. A call past the limit is not
    /// made once the loop is closed; before that (a limit lowered below the calls the turn has
    /// made), it closes the loop, so the model still answers from what it has.
    pub(crate) fn before_call(&mut self, limit: u32) -> CallPlan {
        self.calls = self.calls.saturating_add(1);
        if self.calls > limit && self.closing.is_some() {
            return CallPlan {
                refused: true,
                ..CallPlan::default()
            };
        }
        if self.closing.is_none() {
            self.closing = if self.calls >= limit {
                Some(Closing::Limit)
            } else if self.same_calls >= STREAK_STOP {
                Some(Closing::Streak(format!(
                    "The last {} tool calls were {} with the same arguments, so this reply has \
                     no tools.",
                    self.same_calls,
                    self.last_name()
                )))
            } else if self.failed_calls >= STREAK_STOP {
                Some(Closing::Streak(format!(
                    "The last {} tool calls failed, so this reply has no tools.",
                    self.failed_calls
                )))
            } else {
                None
            };
        }
        if let Some(closing) = &self.closing {
            let why = match closing {
                Closing::Limit => self.limit_note(limit),
                Closing::Streak(why) => why.clone(),
            };
            return CallPlan {
                tools_off: true,
                note: Some(format!("[runtime] {why} {ANSWER_NOW}")),
                refused: false,
            };
        }
        let mut notes = Vec::new();
        if self.same_calls >= STREAK_NUDGE && !self.same_noted {
            self.same_noted = true;
            notes.push(format!(
                "[runtime] The last {} tool calls were {} with the same arguments. Calling it \
                 again with them is unlikely to help: use the results you have, or try \
                 something else.",
                self.same_calls,
                self.last_name()
            ));
        }
        if self.failed_calls >= STREAK_NUDGE && !self.failed_noted {
            self.failed_noted = true;
            notes.push(format!(
                "[runtime] The last {} tool calls failed. Check each call's arguments against \
                 the tool's description, or try another way.",
                self.failed_calls
            ));
        }
        CallPlan {
            tools_off: false,
            note: (!notes.is_empty()).then(|| notes.join("\n")),
            refused: false,
        }
    }

    /// The note of a call of a loop its limit closed, with the turn's count and limit at that
    /// call; below a limit raised since the loop closed, it says the loop closed at its limit.
    fn limit_note(&self, limit: u32) -> String {
        let made = self.calls;
        if made < limit {
            return "This turn's tool loop closed at its limit of model calls, so this reply has \
                    no tools."
                .to_string();
        }
        let calls = if made == 1 { "call" } else { "calls" };
        let limit_is = if made == limit {
            ", its limit".to_string()
        } else {
            format!(", more than its limit of {limit}")
        };
        format!("This turn has made {made} model {calls}{limit_is}, so this reply has no tools.")
    }

    fn last_name(&self) -> String {
        let name = self
            .last_call
            .as_ref()
            .map_or("", |(name, _)| name.as_str());
        name.chars().take(NOTE_NAME_CHARS).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(name: &str, arguments: &str) -> ToolCall {
        call_id("c", name, arguments)
    }

    fn call_id(id: &str, name: &str, arguments: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            name: name.into(),
            arguments: arguments.into(),
        }
    }

    /// The model asks for `id`, and its result comes.
    fn answered(turn: &mut TurnLoop, id: &str, failed: bool) {
        turn.observe_calls(&[call_id(id, "read", &format!(r#"{{"path":"{id}.md"}}"#))]);
        turn.observe_result(id, failed);
    }

    #[test]
    fn the_call_that_reaches_the_limit_goes_without_tools_and_a_later_one_is_not_made() {
        let mut turn = TurnLoop::default();
        for i in 0..3 {
            assert_eq!(turn.before_call(4), CallPlan::default());
            turn.observe_calls(&[call_id(&format!("l{i}"), "list", r#"{"path":"."}"#)]);
            answered(&mut turn, &format!("r{i}"), false);
        }
        let closing = turn.before_call(4);
        assert!(closing.tools_off);
        assert!(!closing.refused);
        let note = closing.note.clone().unwrap();
        assert!(note.starts_with("[runtime] This turn has made 4 model calls, its limit"));
        assert!(note.contains("reply \"continue\""), "{note}");
        assert!(turn.closed());
        // Past the limit, no call is made, whatever the guest does.
        for _ in 0..2 {
            let past = turn.before_call(4);
            assert!(past.refused);
            assert_eq!((past.tools_off, past.note), (false, None));
        }
        // A limit raised in the meantime finds the loop closed: it stays so, and its note gives
        // no count or limit that no longer holds.
        let later = turn.before_call(10);
        assert!(
            later.tools_off && !later.refused,
            "a closed loop stays closed"
        );
        assert_eq!(
            later.note.as_deref(),
            Some(
                format!(
                    "[runtime] This turn's tool loop closed at its limit of model calls, so this \
                     reply has no tools. {ANSWER_NOW}"
                )
                .as_str()
            )
        );
    }

    #[test]
    fn a_limit_lowered_below_the_calls_made_closes_the_loop_at_the_next_call() {
        let mut turn = TurnLoop::default();
        for i in 0..5 {
            assert_eq!(turn.before_call(200), CallPlan::default());
            answered(&mut turn, &format!("r{i}"), false);
        }
        // The limit drops to 3: the next call goes without tools, so the model answers.
        let closing = turn.before_call(3);
        assert!(closing.tools_off && !closing.refused);
        let note = closing.note.unwrap();
        assert!(
            note.starts_with(
                "[runtime] This turn has made 6 model calls, more than its limit of 3, so this \
                 reply has no tools."
            ),
            "{note}"
        );
        // The call after it is not made.
        assert!(turn.before_call(3).refused);
        // A limit raised again finds the loop closed; its note gives the count and the limit as
        // they are at each call.
        let at = turn.before_call(8).note.unwrap();
        assert!(
            at.starts_with(
                "[runtime] This turn has made 8 model calls, its limit, so this reply has no \
                 tools."
            ),
            "{at}"
        );
        let below = turn.before_call(200).note.unwrap();
        assert!(
            below.starts_with("[runtime] This turn's tool loop closed at its limit of model calls"),
            "{below}"
        );
    }

    #[test]
    fn alike_calls_in_a_row_get_a_note_at_three_and_close_the_loop_at_five() {
        let mut turn = TurnLoop::default();
        turn.before_call(200);
        // Spacing and key order do not tell calls apart.
        for args in [
            r#"{"path":"a.md","offset":1}"#,
            r#"{ "offset": 1, "path": "a.md" }"#,
            r#"{"offset":1,"path":"a.md"}"#,
        ] {
            turn.observe_calls(&[call("read", args)]);
            turn.observe_result("c", false);
        }
        let nudge = turn.before_call(200);
        assert!(!nudge.tools_off);
        assert_eq!(
            nudge.note.as_deref(),
            Some(
                "[runtime] The last 3 tool calls were read with the same arguments. Calling \
                 it again with them is unlikely to help: use the results you have, or try \
                 something else."
            )
        );
        turn.observe_calls(&[call("read", r#"{"path":"a.md","offset":1}"#)]);
        assert_eq!(
            turn.before_call(200),
            CallPlan::default(),
            "one note a streak"
        );
        turn.observe_calls(&[call("read", r#"{"path":"a.md","offset":1}"#)]);
        let closing = turn.before_call(200);
        assert!(closing.tools_off);
        assert!(closing
            .note
            .unwrap()
            .starts_with("[runtime] The last 5 tool calls were read with the same arguments"));
    }

    #[test]
    fn another_call_breaks_the_streak_and_a_new_streak_gets_its_own_note() {
        let mut turn = TurnLoop::default();
        let read = call("read", r#"{"path":"a.md"}"#);
        turn.observe_calls(&[read.clone(), read.clone(), read.clone()]);
        assert!(turn.before_call(200).note.is_some());
        turn.observe_calls(&[call("read", r#"{"path":"b.md"}"#)]);
        turn.observe_calls(&[read.clone(), read.clone()]);
        assert_eq!(turn.before_call(200), CallPlan::default());
        turn.observe_calls(&[read]);
        assert!(
            turn.before_call(200).note.is_some(),
            "a new streak of three"
        );
        assert!(!turn.closed());
    }

    #[test]
    fn failed_calls_in_a_row_get_a_note_at_three_and_close_the_loop_at_five() {
        let mut turn = TurnLoop::default();
        for i in 0..3 {
            answered(&mut turn, &format!("f{i}"), true);
        }
        let nudge = turn.before_call(200);
        assert!(nudge
            .note
            .unwrap()
            .starts_with("[runtime] The last 3 tool calls failed."));
        // A call that works ends the streak.
        answered(&mut turn, "works", false);
        for i in 3..7 {
            answered(&mut turn, &format!("f{i}"), true);
        }
        let nudge = turn.before_call(200);
        assert!(!nudge.tools_off);
        assert!(nudge
            .note
            .unwrap()
            .starts_with("[runtime] The last 4 tool calls failed."));
        answered(&mut turn, "f7", true);
        let closing = turn.before_call(200);
        assert!(closing.tools_off);
        assert!(closing
            .note
            .unwrap()
            .starts_with("[runtime] The last 5 tool calls failed, so this reply has no tools."));
    }

    #[test]
    fn a_limit_of_one_closes_the_first_call() {
        let mut turn = TurnLoop::default();
        assert!(turn.before_call(1).tools_off);
        assert!(turn.before_call(1).refused);
    }

    /// The results that count are those of the tool calls the model asked for in the turn's
    /// transcript, each once: a `fresh` call's tool calls are not observed.
    #[test]
    fn only_the_results_of_the_calls_the_model_asked_for_count_once() {
        let mut turn = TurnLoop::default();
        turn.observe_calls(&[call_id("asked", "read", "{}")]);
        for _ in 0..5 {
            turn.observe_result("fresh", true);
        }
        turn.observe_result("asked", true);
        turn.observe_result("asked", true);
        assert_eq!(turn.before_call(200), CallPlan::default());
        assert!(!turn.closed());
    }

    #[test]
    fn a_long_tool_name_is_cut_in_the_note() {
        let mut turn = TurnLoop::default();
        let name = "n".repeat(300);
        let c = call(&name, "{}");
        turn.observe_calls(&[c.clone(), c.clone(), c]);
        let note = turn.before_call(200).note.unwrap();
        assert!(note.contains(&format!(" were {} with", "n".repeat(NOTE_NAME_CHARS))));
        assert!(!note.contains(&"n".repeat(NOTE_NAME_CHARS + 1)));
    }
}

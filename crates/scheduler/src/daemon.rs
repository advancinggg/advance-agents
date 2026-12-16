//! Restart-policy truth table (`restart_decision`) for serving loops and persistent supervision.

use crate::types::RestartPolicy;

/// Restart-decision outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartDecision {
    Stop,
    Restart,
}

/// Pure restart-policy truth table per MODULE-014 §1.4.2b.
///
/// | policy     | succeeded | decision |
/// |------------|-----------|----------|
/// | Never      | true      | Stop     |
/// | Never      | false     | Stop     |
/// | OnFailure  | true      | Stop     |
/// | OnFailure  | false     | Restart  |
/// | Always     | true      | Restart  |
/// | Always     | false     | Restart  |
pub fn restart_decision(policy: RestartPolicy, succeeded: bool) -> RestartDecision {
    use RestartPolicy::*;
    match (policy, succeeded) {
        (Never, _) => RestartDecision::Stop,
        (OnFailure, true) => RestartDecision::Stop,
        (OnFailure, false) => RestartDecision::Restart,
        (Always, _) => RestartDecision::Restart,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_stops_on_success() {
        assert_eq!(
            restart_decision(RestartPolicy::Never, true),
            RestartDecision::Stop
        );
    }

    #[test]
    fn never_stops_on_failure() {
        assert_eq!(
            restart_decision(RestartPolicy::Never, false),
            RestartDecision::Stop
        );
    }

    #[test]
    fn on_failure_stops_on_success() {
        assert_eq!(
            restart_decision(RestartPolicy::OnFailure, true),
            RestartDecision::Stop
        );
    }

    #[test]
    fn on_failure_restarts_on_failure() {
        assert_eq!(
            restart_decision(RestartPolicy::OnFailure, false),
            RestartDecision::Restart
        );
    }

    #[test]
    fn always_restarts_on_success() {
        assert_eq!(
            restart_decision(RestartPolicy::Always, true),
            RestartDecision::Restart
        );
    }

    #[test]
    fn always_restarts_on_failure() {
        assert_eq!(
            restart_decision(RestartPolicy::Always, false),
            RestartDecision::Restart
        );
    }
}

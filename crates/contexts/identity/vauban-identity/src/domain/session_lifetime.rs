use std::time::Duration;

/// How long a session lives: until it idles past one limit or ages past the other (SAD §4.6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLifetime {
    pub idle: Duration,
    pub absolute: Duration,
}

/// How long a session pending its second factor waits for it (SAD §4.6.7).
pub const PENDING_SESSION_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// How long a passkey ceremony may take, from its options to its answer.
pub const PASSKEY_CEREMONY_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// How long a sign-in through the identity provider may take, from leaving to returning.
pub const PROVIDER_SIGN_IN_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// How long after its second step a session counts as a fresh proof of the second factor.
pub const SECOND_STEP_FRESHNESS: Duration = Duration::from_secs(5 * 60);

const HOUR: Duration = Duration::from_secs(60 * 60);

/// Use within this of the last extension leaves a session's idle limit where it is.
const EXTENSION_INTERVAL: Duration = Duration::from_secs(60);

impl Default for SessionLifetime {
    fn default() -> Self {
        Self {
            idle: 8 * HOUR,
            absolute: 7 * 24 * HOUR,
        }
    }
}

impl SessionLifetime {
    pub fn is_live(&self, age: Duration, idle: Duration) -> bool {
        age < self.absolute && idle < self.idle
    }

    pub fn is_due_for_extension(&self, idle: Duration) -> bool {
        idle >= EXTENSION_INTERVAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn by_default_a_session_idles_out_after_eight_hours() {
        let lifetime = SessionLifetime::default();
        assert!(lifetime.is_live(8 * HOUR - MINUTE, 8 * HOUR - MINUTE));
        assert!(!lifetime.is_live(8 * HOUR, 8 * HOUR));
    }

    #[test]
    fn by_default_a_session_in_use_ends_after_seven_days() {
        let lifetime = SessionLifetime::default();
        assert!(lifetime.is_live(7 * 24 * HOUR - MINUTE, MINUTE));
        assert!(!lifetime.is_live(7 * 24 * HOUR, MINUTE));
    }

    #[test]
    fn a_session_is_extended_at_most_once_a_minute() {
        let lifetime = SessionLifetime::default();
        assert!(!lifetime.is_due_for_extension(MINUTE - Duration::from_secs(1)));
        assert!(lifetime.is_due_for_extension(MINUTE));
    }
}

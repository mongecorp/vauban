use std::time::Duration;

/// How long a request waits for review before it is forgotten (VADR-030).
pub const SIGN_UP_REQUEST_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How many requests may wait at once; past it, sign-up answers that it is closed (VADR-030).
pub const PENDING_SIGN_UP_CEILING: u32 = 1000;

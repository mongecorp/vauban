use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The outbox topic of [`WaiverExpiryReached`].
pub const WAIVER_EXPIRY_REACHED: &str = "waiver.expiry_reached";

/// The expiry a waiver was granted until has come: due then, never before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaiverExpiryReached {
    pub waiver: Uuid,
}

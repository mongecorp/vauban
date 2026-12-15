use serde::{Deserialize, Serialize};

/// The outbox topic of [`FindingsRebuilt`].
pub const FINDINGS_REBUILT: &str = "findings.rebuilt";

/// Every finding was matched again at once, and every artefact's findings revision moved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingsRebuilt {}

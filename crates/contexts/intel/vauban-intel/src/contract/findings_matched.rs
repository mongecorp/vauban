use serde::{Deserialize, Serialize};

/// The outbox topic of [`FindingsMatched`].
pub const FINDINGS_MATCHED: &str = "findings.matched";

/// Matching wrote the findings of these artefacts again, changed or not: verdicts keyed on what
/// they were matched against no longer apply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingsMatched {
    pub artefacts: Vec<String>,
}

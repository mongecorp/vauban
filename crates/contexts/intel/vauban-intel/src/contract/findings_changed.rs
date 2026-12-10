use serde::{Deserialize, Serialize};

/// The outbox topic of [`FindingsChanged`].
pub const FINDINGS_CHANGED: &str = "findings.changed";

/// Matching found new findings in these artefacts, or no longer finds some it found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingsChanged {
    pub artefacts: Vec<String>,
}

/// The composition facts version each artefact's findings were matched against, as verdicts are
/// keyed on it.
pub trait MatchedFactsVersions: Send + Sync {
    /// One version per digest, in the order asked; 0 for an artefact never matched.
    fn matched_facts_versions(
        &self,
        digests: &[String],
    ) -> impl std::future::Future<Output = Result<Vec<i64>, super::FindingsUnavailable>> + Send;
}

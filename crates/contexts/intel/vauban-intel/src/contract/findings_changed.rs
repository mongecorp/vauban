use serde::{Deserialize, Serialize};

/// The outbox topic of [`FindingsChanged`].
pub const FINDINGS_CHANGED: &str = "findings.changed";

/// Matching found new findings in these artefacts, or no longer finds some it found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingsChanged {
    pub artefacts: Vec<String>,
}

/// Each artefact's findings revision, which moves whenever a matching changes its findings, as
/// verdicts are keyed on it.
pub trait MatchedFactsVersions: Send + Sync {
    /// One revision per digest, in the order asked; 0 for an artefact whose findings never changed.
    fn matched_facts_versions(
        &self,
        digests: &[String],
    ) -> impl std::future::Future<Output = Result<Vec<i64>, super::FindingsUnavailable>> + Send;
}

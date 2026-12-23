use std::future::Future;

use super::{FindingsUnavailable, PublishedFinding};

/// The findings the claims of an SBOM would have, matched when asked and kept nowhere.
pub trait ClaimedFindings: Send + Sync {
    /// The findings matching would record for components with these `purls`, against the advisory
    /// set in force, and the purls it could not compare with any advisory.
    fn findings_claimed(
        &self,
        purls: &[String],
    ) -> impl Future<Output = Result<FindingsOfClaims, FindingsUnavailable>> + Send;
}

/// What claims are found to hold, and the advisory set that was read to find it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsOfClaims {
    pub advisory_set: i64,
    pub findings: Vec<PublishedFinding>,
    /// What names no package and version, or a package of a type no ecosystem orders; and a
    /// distribution's package whose source is not stated, compared under its own name only.
    pub uncompared: Vec<String>,
}

use std::future::Future;

/// A finding as other contexts read it: which advisory affects which component, where, how badly
/// the feed says, and what fixes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedFinding {
    pub advisory: String,
    pub feed: String,
    pub component: String,
    pub path: String,
    /// As the feed states it (`HIGH`, `MODERATE`), never inferred.
    pub severity: Option<String>,
    pub fixed_version: Option<String>,
}

/// The findings matching keeps for an artefact, by manifest digest.
pub trait ArtefactFindings: Send + Sync {
    fn of(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<Vec<PublishedFinding>, FindingsUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the findings are unavailable: {0}")]
pub struct FindingsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// How many advisories are found in at least one artefact: the Findings screen's rows.
pub trait FindingsCount: Send + Sync {
    fn advisories_found(&self) -> impl Future<Output = Result<u64, FindingsUnavailable>> + Send;
}

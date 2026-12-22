use std::collections::HashMap;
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

    /// The findings of each of a page of digests, each in `of`'s order; a digest absent from
    /// the answer has none.
    fn of_among(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<HashMap<String, Vec<PublishedFinding>>, FindingsUnavailable>> + Send;

    /// Whether the artefact's recorded composition is still to be matched, so that `of` may not
    /// answer all its findings yet. Asked before `of`, no matching in between is missed.
    fn is_matching_awaited(
        &self,
        digest: &str,
    ) -> impl Future<Output = Result<bool, FindingsUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the findings are unavailable: {0}")]
pub struct FindingsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// How many advisories are found in at least one artefact: the Findings screen's rows.
pub trait FindingsCount: Send + Sync {
    fn advisories_found(&self) -> impl Future<Output = Result<u64, FindingsUnavailable>> + Send;
}

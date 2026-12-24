use std::future::Future;

use super::FindingsUnavailable;

/// The records an advisory id names, by the ids findings are kept under: its own record in each
/// feed, and every record that aliases it or comes from it.
pub trait AdvisoryRecords: Send + Sync {
    /// None for an id no feed knows.
    fn named(
        &self,
        id: &str,
    ) -> impl Future<Output = Result<Vec<NamedRecord>, FindingsUnavailable>> + Send;

    /// The records kept under `ids`, the advisories of findings.
    fn recorded(
        &self,
        ids: &[String],
    ) -> impl Future<Output = Result<Vec<NamedRecord>, FindingsUnavailable>> + Send;
}

/// A record an advisory id names, every other id it stands for, and those it comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedRecord {
    pub id: String,
    pub aliases: Vec<String>,
    pub upstream: Vec<String>,
}

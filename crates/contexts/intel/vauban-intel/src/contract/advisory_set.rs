use std::future::Future;

/// The advisory set findings are matched against now, as other contexts read it (D-25).
pub trait CurrentAdvisorySet: Send + Sync {
    /// The last committed advisory set: 0 before the first.
    fn version(&self) -> impl Future<Output = Result<i64, AdvisorySetUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the advisory set is unavailable: {0}")]
pub struct AdvisorySetUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

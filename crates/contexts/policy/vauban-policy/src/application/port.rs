use std::future::Future;

use crate::domain::{Verdict, VerdictKey};

/// Where verdicts are cached under their key: safe to be absent, since a miss computes.
pub trait VerdictCache: Send + Sync {
    fn find(
        &self,
        key: &VerdictKey,
    ) -> impl Future<Output = Result<Option<Verdict>, VerdictCacheError>> + Send;

    /// Keeping a verdict already kept changes nothing.
    fn keep(&self, verdict: &Verdict)
    -> impl Future<Output = Result<(), VerdictCacheError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum VerdictCacheError {
    #[error("the verdict cache is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

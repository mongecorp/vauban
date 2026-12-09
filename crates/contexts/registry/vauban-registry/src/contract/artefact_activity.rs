use std::future::Future;

use time::OffsetDateTime;
use vauban_storage::contract::Digest;

/// Which of a repository's manifests were pulled since a moment: kept to the hour, and short of
/// what a serve pod held when it stopped uncleanly.
pub trait ArtefactActivity: Send + Sync {
    fn pulled_since(
        &self,
        repository: &str,
        digests: &[Digest],
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<Vec<Digest>, ActivityError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the pull activity is unavailable: {0}")]
pub struct ActivityError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

use std::future::Future;

use time::OffsetDateTime;

/// How many artefacts the install took in since a moment, pushed or pulled through.
pub trait IngestActivity: Send + Sync {
    fn artefacts_ingested_since(
        &self,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, IngestActivityUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the registry's ingest activity is unavailable: {0}")]
pub struct IngestActivityUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

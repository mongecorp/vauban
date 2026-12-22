use std::future::Future;

use vauban_storage::contract::Digest;

/// What the registry's repositories reference, whatever the counts kept of it say.
pub trait ReferencedBlobs: Send + Sync {
    /// The repositories something of which references the blob, none if nothing does.
    fn holders(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<String>, ReferencedBlobsError>> + Send;

    /// Raises every count lower than what references its blob, and answers those raised. One too
    /// high is left alone: it only keeps a blob longer.
    fn raise_low_counts(
        &self,
    ) -> impl Future<Output = Result<Vec<Digest>, ReferencedBlobsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("what references blobs cannot be read: {0}")]
pub struct ReferencedBlobsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

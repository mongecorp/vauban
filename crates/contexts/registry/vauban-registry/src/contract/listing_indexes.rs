use std::future::Future;

use vauban_storage::contract::Digest;

use super::PlacementsError;

/// Which indexes list an image, and what an index lists, whoever asks: for a context judging
/// them, never for an answer to a caller.
pub trait ListingIndexes: Send + Sync {
    /// For each repository and digest asked, in the order asked, the digest of each index that
    /// repository holds listing it, in lexical order.
    fn listing(
        &self,
        asked: &[(String, String)],
    ) -> impl Future<Output = Result<Vec<Vec<Digest>>, PlacementsError>> + Send;

    /// What `index` lists wherever it is held, each digest once, in lexical order.
    fn listed_by(
        &self,
        index: &Digest,
    ) -> impl Future<Output = Result<Vec<Digest>, PlacementsError>> + Send;
}

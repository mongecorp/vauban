use std::future::Future;

use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

use super::PlacementsError;

/// The artefact a tag points at, as far as a caller may read.
pub trait ArtefactTags: Send + Sync {
    /// The digest `tag` points at in `repository`; none alike for an unknown tag and one in a
    /// repository the caller may not read.
    fn tagged(
        &self,
        caller: &Caller,
        repository: &str,
        tag: &str,
    ) -> impl Future<Output = Result<Option<Digest>, PlacementsError>> + Send;
}

/// The tags a manifest has been pushed or moved under, whoever asks.
pub trait ManifestTags: Send + Sync {
    /// Every tag that has pointed at `digest` in `repository`, whether it still does or not.
    fn tags_ever_at(
        &self,
        repository: &str,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<String>, PlacementsError>> + Send;
}

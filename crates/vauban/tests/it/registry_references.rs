//! The registry's references as collection asks for them, wired as the composition root does.

use vauban_registry::contract::ReferencedBlobs;
use vauban_registry::infrastructure::postgres::PostgresReferencedBlobs;
use vauban_storage::application::port::{BlobReferences, BlobReferencesError};
use vauban_storage::contract::Digest;

pub struct RegistryReferences(pub PostgresReferencedBlobs);

impl BlobReferences for RegistryReferences {
    async fn holders(&self, digest: &Digest) -> Result<Vec<String>, BlobReferencesError> {
        let holders = self.0.holders(digest).await;
        holders.map_err(|error| BlobReferencesError(Box::new(error)))
    }
}

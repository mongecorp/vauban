use std::future::Future;

use time::OffsetDateTime;
use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

/// Where an artefact is held, as far as a caller may read: what every read addressed by digest
/// asks first, so none tells one caller about a repository it may not read.
pub trait ArtefactPlacements: Send + Sync {
    /// The placements of `digest` in repositories the caller may read; none alike when it may
    /// read none of them and when no repository holds it.
    fn readable(
        &self,
        caller: &Caller,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<Placement>, PlacementsError>> + Send;
}

/// What an artefact is held as, whoever asks: for a context deciding about it, never for an answer
/// to a caller.
pub trait HeldMediaTypes: Send + Sync {
    /// Each media type `digest` is held as, once; none when no repository holds it.
    fn media_types_of(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<String>, PlacementsError>> + Send;
}

/// One repository holding an artefact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    pub repository: String,
    /// The declared repository whose grants decide who may read it.
    pub authority: uuid::Uuid,
    pub media_type: String,
    /// Its tags in that repository, in lexical order.
    pub tags: Vec<String>,
    /// Held by a repository declared `immutable`.
    pub is_released: bool,
    pub pushed_at: OffsetDateTime,
    /// The package version it is held as; none for an image.
    pub package: Option<HeldPackage>,
}

/// A package's version, as the ecosystem names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldPackage {
    pub name: String,
    pub version: String,
}

impl Placement {
    /// Held as an OCI manifest, the only artefact a promotion moves.
    pub fn is_manifest(&self) -> bool {
        super::OCI_MANIFEST_TYPES.contains(&self.media_type.as_str())
    }

    /// Held as an OCI or Docker index, which lists images rather than being one.
    pub fn is_index(&self) -> bool {
        super::OCI_INDEX_TYPES.contains(&self.media_type.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("where artefacts are held cannot be read: {0}")]
pub struct PlacementsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

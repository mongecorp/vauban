use std::future::Future;

/// The artefacts held under declared repositories: for a context counting them, never for an
/// answer to a caller.
pub trait HeldUnder: Send + Sync {
    /// Each artefact held under one of `authorities`, or anywhere when none are named, once,
    /// without what is attached to an image where it is held, nor an index that only lists images:
    /// each of those counts where it is held.
    fn held_under(
        &self,
        authorities: Option<&[uuid::Uuid]>,
    ) -> impl Future<Output = Result<Vec<HeldArtefact>, HeldArtefactsUnavailable>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldArtefact {
    pub digest: String,
    /// Held by a repository declared `immutable`, among those asked about.
    pub is_released: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("the registry's held artefacts are unavailable: {0}")]
pub struct HeldArtefactsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

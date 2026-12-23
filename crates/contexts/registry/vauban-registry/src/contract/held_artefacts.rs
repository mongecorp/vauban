use std::future::Future;

/// The artefacts held under declared repositories: for a context counting them, never for an
/// answer to a caller.
pub trait HeldUnder: Send + Sync {
    /// Each artefact held under one of `authorities`, or under any repository without them,
    /// once, by digest; what is attached to an image is not counted.
    fn held_under(
        &self,
        authorities: Option<&[uuid::Uuid]>,
    ) -> impl Future<Output = Result<Vec<String>, HeldArtefactsUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the registry's held artefacts are unavailable: {0}")]
pub struct HeldArtefactsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

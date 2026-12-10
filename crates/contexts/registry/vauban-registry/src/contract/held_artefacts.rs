use std::future::Future;

/// How many artefacts the registry holds, each counted once however many repositories hold it.
pub trait HeldArtefacts: Send + Sync {
    fn held_artefacts(&self) -> impl Future<Output = Result<u64, HeldArtefactsUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the registry's held artefacts are unavailable: {0}")]
pub struct HeldArtefactsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

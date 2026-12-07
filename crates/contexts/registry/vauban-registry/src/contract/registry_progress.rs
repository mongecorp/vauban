use std::future::Future;

/// How far an install has come: what Get started ticks from the registry's real state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub has_declared_repository: bool,
    pub has_held_artefact: bool,
    pub has_enforcing_repository: bool,
}

/// The registry's part in how far an install has come.
pub trait RegistryProgress: Send + Sync {
    fn progress(&self) -> impl Future<Output = Result<Progress, ProgressUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the registry's progress is unavailable: {0}")]
pub struct ProgressUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

use std::future::Future;

/// An artefact held in one repository, by the repository's name and the artefact's digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldArtefact {
    pub repository: String,
    /// The declared repository whose trust the artefact is judged by there.
    pub authority: uuid::Uuid,
    pub digest: String,
}

/// Where an artefact's verdict in a repository stands as every input is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictState {
    Compliant,
    NonCompliant,
    Unevaluable,
    /// Not judged under the inputs as they are now: never to be read as compliant.
    Pending,
    /// Signatures or attestations served beside their image, and not judged: never to be read as
    /// compliant.
    Attached,
}

/// The verdict states of many held artefacts at once, from verdicts already judged.
pub trait VerdictStates: Send + Sync {
    /// One state per artefact, in the order asked.
    fn of(
        &self,
        held: &[HeldArtefact],
    ) -> impl Future<Output = Result<Vec<VerdictState>, VerdictStatesUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the verdict states are unavailable: {0}")]
pub struct VerdictStatesUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

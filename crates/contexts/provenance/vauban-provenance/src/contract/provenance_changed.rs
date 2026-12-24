use std::future::Future;

use serde::{Deserialize, Serialize};

use super::ReadModelError;

/// The outbox topic of [`ProvenanceChanged`].
pub const PROVENANCE_CHANGED: &str = "provenance.changed";

/// Something was kept of this artefact's provenance: its revision moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceChanged {
    pub artefact: String,
    /// The revision it moved to; 0 where a release before this one announced it.
    #[serde(default)]
    pub revision: i64,
}

/// An artefact as a repository holds it, under the declared repository whose trust it is judged by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldUnder {
    pub artefact: String,
    pub authority: uuid::Uuid,
}

/// Each artefact's provenance revision where it is held, which moves whenever something is kept of
/// its provenance or its authority declares whom it trusts anew, as verdicts are keyed on it.
pub trait ProvenanceRevisions: Send + Sync {
    /// One revision per artefact held, in the order asked; 0 for an artefact nothing is kept of.
    fn provenance_revisions(
        &self,
        held: &[HeldUnder],
    ) -> impl Future<Output = Result<Vec<i64>, ReadModelError>> + Send;
}

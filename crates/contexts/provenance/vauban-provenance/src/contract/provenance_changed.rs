use std::future::Future;

use serde::{Deserialize, Serialize};

use super::ReadModelError;

/// The outbox topic of [`ProvenanceChanged`].
pub const PROVENANCE_CHANGED: &str = "provenance.changed";

/// Something was kept of this artefact's provenance: its revision moved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceChanged {
    pub artefact: String,
}

/// Each artefact's provenance revision, which moves whenever something is kept of its provenance,
/// as verdicts are keyed on it.
pub trait ProvenanceRevisions: Send + Sync {
    /// One revision per digest, in the order asked; 0 for an artefact nothing is kept of.
    fn provenance_revisions(
        &self,
        digests: &[String],
    ) -> impl Future<Output = Result<Vec<i64>, ReadModelError>> + Send;
}

use serde::{Deserialize, Serialize};

/// The outbox topic of [`ArtefactIngested`].
pub const ARTEFACT_INGESTED: &str = "artefact.ingested";

/// A manifest was pushed and is durable: analysis may begin (VADR-013).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtefactIngested {
    pub repository: String,
    pub digest: String,
    pub media_type: String,
}

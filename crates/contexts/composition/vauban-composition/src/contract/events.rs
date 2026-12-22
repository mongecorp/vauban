use serde::{Deserialize, Serialize};

use super::CompositionQuality;

/// The outbox topic of [`ComponentsExtracted`].
pub const COMPONENTS_EXTRACTED: &str = "components.extracted";

/// The outbox topic of [`CompositionRecorded`].
pub const COMPOSITION_RECORDED: &str = "composition.recorded";

/// The outbox topic of [`CompositionUndetermined`].
pub const COMPOSITION_UNDETERMINED: &str = "composition.undetermined";

/// An artefact's components are recorded, its composition complete or partial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentsExtracted {
    pub repository: String,
    pub digest: String,
    pub facts_version: i64,
}

/// An artefact's composition is partial or unknown: a fact, not an absence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositionUndetermined {
    pub repository: String,
    pub digest: String,
    pub facts_version: i64,
    pub quality: CompositionQuality,
}

/// An artefact's composition is recorded, whatever its quality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositionRecorded {
    pub repository: String,
    pub digest: String,
    pub facts_version: i64,
    /// The media type the artefact was ingested as; empty in an event recorded before it was named.
    #[serde(default)]
    pub media_type: String,
}

use serde::{Deserialize, Serialize};

/// The outbox topic of [`ArtefactsUnjudged`].
pub const ARTEFACTS_UNJUDGED: &str = "artefacts.unjudged";

/// Judging these held artefacts again could not read what they are judged by: they are left to be
/// judged later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtefactsUnjudged {
    pub artefacts: Vec<String>,
}

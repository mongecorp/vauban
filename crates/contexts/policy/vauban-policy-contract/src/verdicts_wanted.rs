use serde::{Deserialize, Serialize};

/// The outbox topic of [`VerdictsWanted`].
pub const VERDICTS_WANTED: &str = "verdicts.wanted";

/// A page read these held artefacts' verdicts as pending: they are to be judged as every input
/// stands when the delivery runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictsWanted {
    pub artefacts: Vec<WantedVerdict>,
}

/// An artefact whose verdict in a repository is wanted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WantedVerdict {
    pub repository: String,
    pub digest: String,
}

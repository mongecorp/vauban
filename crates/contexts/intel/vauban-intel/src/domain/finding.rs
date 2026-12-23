use crate::contract::Scoring;

/// One advisory affecting one component at one path of an artefact: a projection, safe to drop
/// and rebuild.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub artefact_digest: String,
    pub component_purl: String,
    pub path: String,
    pub feed: String,
    pub advisory_id: String,
    pub severity: Option<String>,
    pub scoring: Scoring,
    pub fixed_version: Option<String>,
    /// False where the component's version or the advisory's bounds could not be ordered: the
    /// advisory may affect it.
    pub is_version_compared: bool,
}

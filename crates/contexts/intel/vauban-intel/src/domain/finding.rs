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

impl Finding {
    /// Whether both name the same advisory at the same component and path, which one finding
    /// stands for.
    pub fn is_same_finding_as(&self, other: &Finding) -> bool {
        (&self.artefact_digest, &self.component_purl, &self.path)
            == (&other.artefact_digest, &other.component_purl, &other.path)
            && (&self.feed, &self.advisory_id) == (&other.feed, &other.advisory_id)
    }
}

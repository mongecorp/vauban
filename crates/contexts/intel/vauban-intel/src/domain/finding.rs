/// One advisory affecting one component at one path of an artefact: a projection, safe to drop
/// and rebuild (VADR-003).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub artefact_digest: String,
    pub component_purl: String,
    pub path: String,
    pub feed: String,
    pub advisory_id: String,
    pub severity: Option<String>,
    pub fixed_version: Option<String>,
}

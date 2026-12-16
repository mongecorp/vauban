use serde::{Deserialize, Serialize};

/// The outbox topic of [`RepositoryExposurePage`].
pub const REPOSITORY_EXPOSURE_PAGE: &str = "exposure.repository_page";

/// The next page of refreshing what a repository's artefacts count toward, once it became, or
/// stopped being, immutable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryExposurePage {
    pub repository: String,
    /// The last artefact refreshed, by digest; none on the first page.
    pub after: Option<String>,
}

/// The outbox topic of [`ExposureRebuildRequested`].
pub const EXPOSURE_REBUILD_REQUESTED: &str = "exposure.rebuild_requested";

/// The next page of refreshing what every held artefact counts toward.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureRebuildRequested {
    /// The last holding refreshed; none on the first page.
    pub after: Option<RebuiltUpTo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebuiltUpTo {
    pub repository: String,
    pub digest: String,
}

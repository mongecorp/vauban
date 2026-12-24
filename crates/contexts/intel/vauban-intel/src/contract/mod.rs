mod addresses;
mod advisory_records;
mod advisory_set;
mod claimed_findings;
mod compared_components;
mod exposure_pages;
mod findings;
mod findings_changed;
mod findings_matched;
mod findings_rebuilt;

pub use addresses::findings_of;
pub use advisory_records::{AdvisoryRecords, NamedRecord};
pub use advisory_set::{
    AdvisorySetChanges, AdvisorySetUnavailable, CHANGED_ADVISORIES_LISTED, ChangedAdvisory,
    CurrentAdvisorySet, SetChanges,
};
pub use claimed_findings::{ClaimedFindings, FindingsOfClaims};
pub use compared_components::{ComparedComponents, Comparison};
pub use exposure_pages::{
    EXPOSURE_REBUILD_REQUESTED, ExposureRebuildRequested, REPOSITORY_EXPOSURE_PAGE, RebuiltUpTo,
    RepositoryExposurePage,
};
pub use findings::{
    ArtefactFindings, BaseScore, FindingsCount, FindingsUnavailable, Matching, PublishedFinding,
    Scoring,
};
pub use findings_changed::{FINDINGS_CHANGED, FindingsChanged, MatchedFactsVersions};
pub use findings_matched::{FINDINGS_MATCHED, FindingsMatched};
pub use findings_rebuilt::{FINDINGS_REBUILT, FindingsRebuilt};
pub use vauban_intel_contract::{
    AffectedRange, AffectedUpTo, AskedPackage, PackageAdvisories, PackageAdvisoriesUnavailable,
    PackageAdvisory, UncomparedComponents, UncomparedUnavailable,
};

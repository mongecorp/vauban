//! Advisory intelligence kept in PostgreSQL.

mod advisory_ranges;
mod advisory_resolution;
mod advisory_scoring;
mod advisory_sets;
mod exposure_pages;
mod exposures;
mod filed_advisories;
mod findings;
mod findings_rebuilds;
mod matching_turns;

pub use advisory_ranges::PostgresAdvisoryRanges;
pub use advisory_resolution::PostgresAdvisoryResolution;
pub use advisory_scoring::PostgresAdvisoryScoring;
pub use advisory_sets::PostgresAdvisorySets;
pub use exposure_pages::PostgresExposurePages;
pub use exposures::PostgresExposures;
pub use filed_advisories::PostgresFiledAdvisories;
pub use findings::PostgresFindings;
pub use findings_rebuilds::PostgresFindingsRebuilds;
pub use matching_turns::PostgresMatchingTurns;

//! Advisory intelligence kept in PostgreSQL.

use crate::contract::{BaseScore, Scoring};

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

/// A scoring as kept: whether the advisory was read for its score, and what it states.
fn scoring_kept(is_scored: bool, score: Option<f64>) -> Scoring {
    if !is_scored {
        return Scoring::NotScoredYet;
    }
    Scoring::read(score.and_then(BaseScore::new))
}

fn is_scored(scoring: Scoring) -> bool {
    scoring != Scoring::NotScoredYet
}

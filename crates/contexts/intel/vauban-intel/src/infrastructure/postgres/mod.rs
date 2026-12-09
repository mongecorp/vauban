//! Advisory intelligence kept in PostgreSQL.

mod advisory_ranges;
mod advisory_sets;
mod findings;
mod findings_rebuilds;
mod matching_turns;

pub use advisory_ranges::PostgresAdvisoryRanges;
pub use advisory_sets::PostgresAdvisorySets;
pub use findings::PostgresFindings;
pub use findings_rebuilds::PostgresFindingsRebuilds;
pub use matching_turns::PostgresMatchingTurns;

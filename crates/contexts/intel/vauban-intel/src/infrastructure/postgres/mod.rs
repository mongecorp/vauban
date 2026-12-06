//! Advisory intelligence kept in PostgreSQL.

mod advisory_ranges;
mod advisory_sets;
mod findings;

pub use advisory_ranges::PostgresAdvisoryRanges;
pub use advisory_sets::PostgresAdvisorySets;
pub use findings::PostgresFindings;

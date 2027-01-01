//! Advisory intelligence kept in PostgreSQL.

use sqlx::PgPool;

use crate::application::port::RegisterScope;
use crate::contract::{BaseScore, FindingsUnavailable, Scoring};

mod advisory_ranges;
mod advisory_resolution;
mod advisory_scoring;
mod advisory_sets;
mod exposure_pages;
mod exposures;
mod filed_advisories;
mod findings;
mod findings_rebuilds;
mod known_advisories;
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
pub use known_advisories::PostgresKnownAdvisories;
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

fn findings_unavailable(error: sqlx::Error) -> FindingsUnavailable {
    FindingsUnavailable(Box::new(error))
}

/// The authorities a scope is confined to; none when it is the install.
fn authorities_of(scope: &RegisterScope) -> Option<&[uuid::Uuid]> {
    match scope {
        RegisterScope::Install => None,
        RegisterScope::Authorities(authorities) => Some(authorities),
    }
}

/// A transaction whose every statement is planned for the parameters it is given, and run without
/// compiling it, which takes longer than reading a page.
async fn planned_for_its_parameters(
    pool: &PgPool,
) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, FindingsUnavailable> {
    let mut transaction = pool.begin().await.map_err(findings_unavailable)?;
    sqlx::query!("SET LOCAL plan_cache_mode = force_custom_plan")
        .execute(&mut *transaction)
        .await
        .map_err(findings_unavailable)?;
    sqlx::query!("SET LOCAL jit = off")
        .execute(&mut *transaction)
        .await
        .map_err(findings_unavailable)?;
    Ok(transaction)
}

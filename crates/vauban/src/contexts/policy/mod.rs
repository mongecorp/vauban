//! Policy: how an artefact is judged, for every entry point that asks.

use sqlx::PgPool;
use vauban_composition::infrastructure::{PostgresCompositionRecords, StoredAwaitedCompositions};
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::application::{ArtefactJudging, CurrentVerdictKeys, ReleasedReevaluation};
use vauban_policy::infrastructure::StandingSignatures;
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresReevaluations, PostgresVerdictCache, PostgresVersionsInForce,
    PostgresWaivers,
};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::infrastructure::postgres::{PostgresArtefactHoldings, PostgresPlacements};

use crate::contexts::storage::InstalledManifests;

pub mod deliveries;
pub mod screens;
pub mod upkeep;

pub type VerdictKeys = CurrentVerdictKeys<
    PostgresCompositionRecords,
    PostgresFindings,
    PostgresProvenance,
    PostgresAdvisorySets,
    PostgresVersionsInForce,
>;

pub fn verdict_keys(pool: &PgPool) -> VerdictKeys {
    CurrentVerdictKeys::new(
        PostgresCompositionRecords::new(pool.clone()),
        PostgresFindings::new(pool.clone()),
        PostgresProvenance::new(pool.clone()),
        PostgresAdvisorySets::new(pool.clone()),
        PostgresVersionsInForce::new(pool.clone()),
    )
}

pub type Judging = ArtefactJudging<
    VerdictKeys,
    PostgresVerdictCache,
    PostgresCompositionRecords,
    StoredAwaitedCompositions<PostgresPlacements, InstalledManifests, PostgresCompositionRecords>,
    PostgresFindings,
    PostgresAdvisorySets,
    PostgresPolicies,
    PostgresWaivers,
    StandingSignatures<PostgresProvenance>,
>;

/// An artefact judged against its repository's policy as every input stands now.
pub fn artefact_judging(pool: PgPool, manifests: InstalledManifests) -> Judging {
    ArtefactJudging {
        keys: verdict_keys(&pool),
        cache: PostgresVerdictCache::new(pool.clone()),
        compositions: PostgresCompositionRecords::new(pool.clone()),
        awaited: StoredAwaitedCompositions::new(
            PostgresPlacements::new(pool.clone()),
            manifests,
            PostgresCompositionRecords::new(pool.clone()),
        ),
        findings: PostgresFindings::new(pool.clone()),
        advisory_set: PostgresAdvisorySets::new(pool.clone()),
        policies: PostgresPolicies::new(pool.clone()),
        waivers: PostgresWaivers::new(pool.clone()),
        provenance: StandingSignatures(PostgresProvenance::new(pool.clone())),
    }
}

/// The released holdings of artefacts whose findings changed, judged at once.
pub fn released_reevaluation<U>(
    pool: PgPool,
    manifests: InstalledManifests,
    unjudged: U,
) -> ReleasedReevaluation<PostgresArtefactHoldings, Judging, U, PostgresReevaluations> {
    ReleasedReevaluation {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool.clone(), manifests.clone()),
        unjudged,
        reevaluations: PostgresReevaluations::new(pool),
    }
}

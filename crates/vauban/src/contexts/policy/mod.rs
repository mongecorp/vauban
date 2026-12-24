//! Policy: how an artefact is judged, for every entry point that asks.

use sqlx::PgPool;
use vauban_composition::infrastructure::{
    PostgresCompositionRecords, RememberedSbomSubjects, StoredAwaitedCompositions,
};
use vauban_intel::application::ClaimsMatching;
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisorySets, PostgresFindings,
};
use vauban_policy::application::{
    ArtefactJudging, CurrentVerdictKeys, PoliciesUnderNames, ReleasedReevaluation, TrustedSupply,
};
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresReevaluations, PostgresVerdictCache, PostgresVersionsInForce,
    PostgresWaivers,
};
use vauban_policy::infrastructure::{ReadAttachments, StandingEvidence};
use vauban_provenance::application::{ProvenancesUnderTrust, StandingsUnderTrust};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::infrastructure::postgres::{
    PostgresArtefactHoldings, PostgresPlacements, PostgresRepositories,
};

use crate::contexts::registry::directory::DeclaredRepositories;
use crate::contexts::storage::InstalledManifests;

pub mod deliveries;
pub mod screens;
pub mod upkeep;

pub type VerdictKeys = CurrentVerdictKeys<
    PostgresCompositionRecords,
    PostgresFindings,
    PostgresProvenance,
    PostgresPlacements,
    PostgresAdvisorySets,
    PostgresVersionsInForce,
>;

pub fn verdict_keys(pool: &PgPool) -> VerdictKeys {
    CurrentVerdictKeys::new(
        PostgresCompositionRecords::new(pool.clone()),
        PostgresFindings::new(pool.clone()),
        PostgresProvenance::new(pool.clone()),
        PostgresPlacements::new(pool.clone()),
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
    PoliciesUnderNames<PostgresPolicies, DeclaredRepositories>,
    PostgresWaivers,
    StandingEvidence<
        StandingsUnderTrust<PostgresProvenance, DeclaredRepositories>,
        ProvenancesUnderTrust<PostgresProvenance, PostgresPlacements>,
        PostgresPlacements,
        PostgresPlacements,
        PostgresProvenance,
        PostgresCompositionRecords,
    >,
    Supply,
>;

/// The signed SBOMs supplied for an artefact Vauban could not read, the trust of its repository,
/// and what their claims hold.
pub type Supply = TrustedSupply<
    PostgresCompositionRecords,
    StandingsUnderTrust<PostgresProvenance, DeclaredRepositories>,
    ClaimsMatching<PostgresAdvisoryRanges>,
>;

pub fn signed_supply(pool: &PgPool) -> Supply {
    TrustedSupply {
        supplied: PostgresCompositionRecords::new(pool.clone()),
        standings: StandingsUnderTrust {
            kept: PostgresProvenance::new(pool.clone()),
            names: DeclaredRepositories(PostgresRepositories::new(pool.clone())),
        },
        claims: ClaimsMatching::new(PostgresAdvisoryRanges::new(pool.clone())),
    }
}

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
        policies: PoliciesUnderNames {
            policies: PostgresPolicies::new(pool.clone()),
            names: DeclaredRepositories(PostgresRepositories::new(pool.clone())),
        },
        waivers: PostgresWaivers::new(pool.clone()),
        provenance: StandingEvidence {
            signatures: StandingsUnderTrust {
                kept: PostgresProvenance::new(pool.clone()),
                names: DeclaredRepositories(PostgresRepositories::new(pool.clone())),
            },
            provenances: ProvenancesUnderTrust {
                kept: PostgresProvenance::new(pool.clone()),
                held: PostgresPlacements::new(pool.clone()),
            },
            indexes: PostgresPlacements::new(pool.clone()),
            attachments: PostgresPlacements::new(pool.clone()),
            reading: PostgresProvenance::new(pool.clone()),
            supply: PostgresCompositionRecords::new(pool.clone()),
        },
        supply: signed_supply(&pool),
    }
}

/// What provenance read as attached to an image, the image an SBOM pushed as a referrer is about,
/// and where the registry holds that image.
pub fn read_attachments(
    pool: &PgPool,
    manifests: InstalledManifests,
) -> ReadAttachments<
    PostgresProvenance,
    PostgresArtefactHoldings,
    PostgresPlacements,
    RememberedSbomSubjects<InstalledManifests, PostgresCompositionRecords>,
> {
    ReadAttachments::new(
        PostgresProvenance::new(pool.clone()),
        PostgresArtefactHoldings::new(pool.clone()),
        PostgresPlacements::new(pool.clone()),
        RememberedSbomSubjects::new(manifests, PostgresCompositionRecords::new(pool.clone())),
    )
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

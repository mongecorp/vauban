//! The registry's screens.

use axum::Router;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::infrastructure::postgres::PostgresAuditNames;
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::application::{
    AttachedStates, EnforcementPreview, NamedRefusals, PageVerdicts, PendingAskedFor,
};
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresVerdictCache, PostgresVerdictRequests, PostgresWaivers,
};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::application::{IndexedImages, ListFacts, ListedImages};
use vauban_registry::infrastructure::audit_trail::AuditedTrail;
use vauban_registry::infrastructure::http as oci;
use vauban_registry::infrastructure::http::{RepositoriesApi, repositories_router};
use vauban_registry::infrastructure::postgres::{
    PostgresArtefactHoldings, PostgresManifests, PostgresPlacements, PostgresPullLog,
    PostgresRepositories,
};

use crate::contexts::Screens;
use crate::contexts::intel::component_comparison;
use crate::contexts::policy::{artefact_judging, read_attachments};
use crate::signed_artefacts::SignaturesKept;

pub fn screens(screens: &Screens) -> Router {
    repositories(screens).merge(artefacts(screens))
}

fn repositories(screens: &Screens) -> Router {
    let pool = &screens.pool;
    repositories_router(RepositoriesApi::new(
        PostgresRepositories::new(pool.clone()),
        screens.reading(),
        screens.reading(),
        PostgresManifests::new(pool.clone()),
        screens.caller(),
    ))
    .merge(oci::repository_enforcement_router(
        oci::EnforcementApi::new(
            PostgresRepositories::new(pool.clone()),
            screens.reading(),
            screens.reading(),
            EnforcementPreview {
                holdings: PostgresArtefactHoldings::new(pool.clone()),
                pulls: PostgresPullLog::new(pool.clone()),
                judging: artefact_judging(pool.clone(), screens.manifests.clone()),
                advisory_sets: PostgresAdvisorySets::new(pool.clone()),
                attachments: read_attachments(pool, screens.manifests.clone()),
            },
            AuditedTrail::new(screens.authorisation(), screens.audit.clone()),
            screens.caller(),
        ),
    ))
}

fn artefacts(screens: &Screens) -> Router {
    let (pool, reads) = (&screens.pool, &screens.reads);
    oci::artefact_promotion_router(oci::ArtefactPromotionApi::new(
        screens.placements(),
        PostgresRepositories::new(pool.clone()),
        screens.reading(),
        ListedImages {
            manifests: PostgresManifests::new(pool.clone()),
            documents: screens.manifests.clone(),
        },
        NamedRefusals::new(
            artefact_judging(pool.clone(), screens.manifests.clone()),
            PostgresAuditNames::new(pool.clone()),
        ),
        screens.caller(),
    ))
    .merge(oci::indexed_images_router(oci::IndexedImagesApi::new(
        IndexedImages {
            placements: screens.placements(),
            holders: PostgresPlacements::new(pool.clone()),
            documents: screens.manifests.clone(),
        },
        screens.caller(),
    )))
    .merge(oci::artefacts_router(oci::ArtefactsApi::new(
        screens.placements_through(reads),
        ListFacts {
            verdicts: PendingAskedFor {
                states: AttachedStates {
                    states: PageVerdicts::new(
                        PostgresCompositionRecords::new(reads.clone()),
                        PostgresFindings::new(reads.clone()),
                        PostgresProvenance::new(reads.clone()),
                        PostgresPlacements::new(reads.clone()),
                        PostgresAdvisorySets::new(reads.clone()),
                        PostgresPolicies::new(reads.clone()),
                        PostgresWaivers::new(reads.clone()),
                        PostgresVerdictCache::new(reads.clone()),
                    ),
                    attachments: read_attachments(reads, screens.manifests.clone()),
                },
                requests: PostgresVerdictRequests::new(pool.clone()),
            },
            compositions: PostgresCompositionRecords::new(reads.clone()),
            signatures: SignaturesKept(PostgresProvenance::new(reads.clone())),
            comparisons: component_comparison(reads),
        },
        vauban_composition::contract::composition_of,
        vauban_intel::contract::findings_of,
        vauban_provenance::contract::provenance_of,
        vauban_provenance::contract::signatures_of,
        screens.caller(),
    )))
}

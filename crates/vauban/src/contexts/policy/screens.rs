//! The policy context's screens.

use axum::Router;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::infrastructure::postgres::PostgresAuditNames;
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::application::{
    DraftPreview, KeptOrForeseen, PageVerdicts, PendingAskedFor, PoliciesUnderNames,
};
use vauban_policy::infrastructure::http::{
    AdvisorySetChangesApi, DenialsApi, InheritedRulesApi, PolicyApi, PolicyPreviewsApi, WaiversApi,
    advisory_set_changes_router, denials_router, inherited_rules_router, policy_previews_router,
    policy_router, waivers_router,
};
use vauban_policy::infrastructure::postgres::{
    PostgresDenials, PostgresPolicies, PostgresPolicyPreviews, PostgresReevaluations,
    PostgresVerdictCache, PostgresVerdictRequests, PostgresWaivers,
};
use vauban_policy::infrastructure::{
    AuthorisedDenialAccess, AuthorisedWaiverAccess, http as policy_http,
};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::application::{IndexedImages, PromotionPreviews};
use vauban_registry::infrastructure::postgres::{PostgresPlacements, PostgresRepositories};

use crate::contexts::Screens;
use crate::contexts::identity::Bearers;
use crate::contexts::intel::component_comparison;
use crate::contexts::policy::{artefact_judging, read_attachments, verdict_keys};

pub fn screens(screens: &Screens, bearers: Bearers) -> Router {
    verdicts(screens, bearers)
        .merge(waivers(screens))
        .merge(policies(screens))
}

/// What artefacts are judged, where, and what was refused.
fn verdicts(screens: &Screens, bearers: Bearers) -> Router {
    let (pool, reads) = (&screens.pool, &screens.reads);
    let judging = || artefact_judging(pool.clone(), screens.manifests.clone());
    let promotions = || PromotionPreviews {
        placements: screens.placements(),
        repositories: PostgresRepositories::new(pool.clone()),
        promoting: screens.reading(),
        images: (),
        preview: (),
    };
    denials_router(DenialsApi::new(
        PostgresDenials::new(pool.clone()),
        AuthorisedDenialAccess::new(screens.authorisation()),
        KeptOrForeseen {
            keys: verdict_keys(pool),
            cache: PostgresVerdictCache::new(pool.clone()),
            placements: screens.placements(),
            judging: judging(),
        },
        screens.caller(),
        PostgresAuditNames::new(pool.clone()),
    ))
    .merge(policy_http::artefact_verdicts_router(
        policy_http::ArtefactVerdictsApi::new(
            screens.placements_through(reads),
            artefact_judging(reads.clone(), screens.manifests.clone()),
            read_attachments(reads, screens.manifests.clone()),
            AuthorisedWaiverAccess::new(screens.authorisation()),
            promotions(),
            component_comparison(reads),
            screens.caller(),
        ),
    ))
    .merge(policy_http::verdict_by_reference_router(
        policy_http::VerdictByReferenceApi::new(
            screens.placements(),
            judging(),
            read_attachments(pool, screens.manifests.clone()),
            AuthorisedWaiverAccess::new(screens.authorisation()),
            promotions(),
            component_comparison(pool),
            IndexedImages {
                placements: screens.placements(),
                holders: PostgresPlacements::new(pool.clone()),
                documents: screens.manifests.clone(),
            },
            PendingAskedFor {
                states: PageVerdicts::new(
                    PostgresCompositionRecords::new(pool.clone()),
                    PostgresFindings::new(pool.clone()),
                    PostgresProvenance::new(pool.clone()),
                    PostgresPlacements::new(pool.clone()),
                    PostgresAdvisorySets::new(pool.clone()),
                    PostgresPolicies::new(pool.clone()),
                    PostgresWaivers::new(pool.clone()),
                    PostgresVerdictCache::new(pool.clone()),
                ),
                requests: PostgresVerdictRequests::new(pool.clone()),
            },
            screens.caller(),
            bearers,
        ),
    ))
    .merge(advisory_set_changes_router(AdvisorySetChangesApi::new(
        PostgresAdvisorySets::new(reads.clone()),
        PostgresReevaluations::new(reads.clone()),
        PostgresDenials::new(reads.clone()),
        AuthorisedDenialAccess::new(screens.authorisation()),
        screens.caller(),
    )))
}

fn waivers(screens: &Screens) -> Router {
    let pool = &screens.pool;
    policy_http::artefact_waivers_router(policy_http::ArtefactWaiversApi::new(
        screens.placements(),
        PostgresFindings::new(pool.clone()),
        PostgresWaivers::new(pool.clone()),
        screens.caller(),
    ))
    .merge(waivers_router(WaiversApi::new(
        PostgresWaivers::new(pool.clone()),
        AuthorisedWaiverAccess::new(screens.authorisation()),
        screens.directory(),
        PostgresFindings::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
        screens.caller(),
    )))
}

/// The policy in force, and what a draft of another would change.
fn policies(screens: &Screens) -> Router {
    let pool = &screens.pool;
    policy_router(PolicyApi::new(
        PostgresPolicies::new(pool.clone()),
        screens.authorisation(),
        screens.audit.clone(),
        screens.caller(),
        PostgresAuditNames::new(pool.clone()),
        screens.directory(),
    ))
    .merge(inherited_rules_router(InheritedRulesApi {
        policies: PoliciesUnderNames {
            policies: PostgresPolicies::new(pool.clone()),
            names: screens.directory(),
        },
        repositories: screens.directory(),
        sessions: screens.caller(),
        names: PostgresAuditNames::new(pool.clone()),
    }))
    .merge(policy_previews_router(PolicyPreviewsApi::new(
        DraftPreview {
            authorisation: screens.authorisation(),
            advisory_sets: PostgresAdvisorySets::new(pool.clone()),
            policies: PostgresPolicies::new(pool.clone()),
            previews: PostgresPolicyPreviews::new(pool.clone()),
        },
        screens.caller(),
        PostgresAuditNames::new(pool.clone()),
        screens.directory(),
        AuthorisedWaiverAccess::new(screens.authorisation()),
    )))
}

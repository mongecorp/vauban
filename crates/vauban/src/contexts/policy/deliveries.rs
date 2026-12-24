//! What policy reacts to: whatever a verdict rests on changing, judged again.

use sqlx::PgPool;
use vauban_composition::contract::COMPOSITION_UNDETERMINED;
use vauban_identity::application::LocalAuthorisation;
use vauban_identity::infrastructure::audit::PostgresAudit;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_intel::contract::{FINDINGS_CHANGED, FINDINGS_MATCHED, FINDINGS_REBUILT};
use vauban_outbox::Worker;
use vauban_policy::application::{
    HeldRejudging, NewlyEnforcedJudging, PreviewPages, RebuiltReleasedJudging, WaiverLapsing,
    WhereEnforcedJudging,
};
use vauban_policy::infrastructure::postgres::{
    PostgresEnforcedRepositoryPages, PostgresKeptRefusals, PostgresPolicies,
    PostgresPolicyPreviews, PostgresReevaluations, PostgresRejudgingPages,
    PostgresReleasedJudgingPages, PostgresUnjudgedArtefacts, PostgresVerdictRequests,
    PostgresWaivers,
};
use vauban_policy::infrastructure::{
    ArtefactsUnjudgedHandler, CompositionUndeterminedHandler, EnforcedRepositoryJudgingHandler,
    EnforcementEnabledHandler, FindingsChangedHandler, FindingsMatchedHandler,
    FindingsRebuiltHandler, LeftToTheDelivery, PolicyPreviewPageHandler, ProvenanceChangedHandler,
    PushedAgainHandler, ReleasedJudgingHandler, RepositoryDeclaredItselfHandler,
    RepositoryTrustChangedHandler, VerdictInputsChangedHandler, VerdictsWantedHandler,
    WaiverExpiryReachedHandler,
};
use vauban_policy_contract::{
    ARTEFACTS_UNJUDGED, COMPONENTS_KNOWN_JUDGING, ENFORCED_REPOSITORY_JUDGING, JUDGING_UPGRADED,
    POLICY_PREVIEW_PAGE, RELEASED_JUDGING, VERDICT_INPUTS_CHANGED, VERDICTS_WANTED,
    WAIVER_EXPIRY_REACHED,
};
use vauban_provenance::contract::{PROVENANCE_CHANGED, REPOSITORY_TRUST_CHANGED};
use vauban_registry::contract::{
    ENFORCEMENT_ENABLED, HOLDINGS_CHANGED, REPOSITORY_DECLARED_ITSELF,
};
use vauban_registry::infrastructure::postgres::{
    PostgresArtefactHoldings, PostgresPlacements, PostgresPullLog, PostgresRepositories,
};

use crate::contexts::policy::{Judging, artefact_judging, read_attachments, released_reevaluation};
use crate::contexts::registry::directory::DeclaredRepositories;
use crate::contexts::storage::InstalledManifests;

/// The contexts that subscribe to outbox topics, by name: an event leaves once each has it.
pub const POLICY: &str = "policy";

pub const SUBSCRIPTION: (&str, &[&str]) = (
    POLICY,
    &[
        HOLDINGS_CHANGED,
        ARTEFACTS_UNJUDGED,
        COMPOSITION_UNDETERMINED,
        ENFORCED_REPOSITORY_JUDGING,
        FINDINGS_CHANGED,
        FINDINGS_MATCHED,
        FINDINGS_REBUILT,
        COMPONENTS_KNOWN_JUDGING,
        JUDGING_UPGRADED,
        POLICY_PREVIEW_PAGE,
        PROVENANCE_CHANGED,
        RELEASED_JUDGING,
        REPOSITORY_DECLARED_ITSELF,
        ENFORCEMENT_ENABLED,
        REPOSITORY_TRUST_CHANGED,
        VERDICT_INPUTS_CHANGED,
        VERDICTS_WANTED,
        WAIVER_EXPIRY_REACHED,
    ],
);

pub fn subscribed(
    worker: Worker,
    pool: &PgPool,
    manifests: &InstalledManifests,
    audit: PostgresAudit,
) -> Worker {
    let worker = judging_what_changed(worker, pool, manifests);
    judging_whole_repositories(worker, pool, manifests).subscribe(
        WAIVER_EXPIRY_REACHED,
        POLICY,
        WaiverExpiryReachedHandler::new(WaiverLapsing {
            authorisation: LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
            audit,
            waivers: PostgresWaivers::new(pool.clone()),
        }),
    )
}

/// The events that name the artefacts to judge.
fn judging_what_changed(worker: Worker, pool: &PgPool, manifests: &InstalledManifests) -> Worker {
    let unjudged = || PostgresUnjudgedArtefacts::new(pool.clone());
    let where_enforced = || where_enforced_judging(pool.clone(), manifests.clone(), unjudged());
    worker
        .subscribe(
            FINDINGS_CHANGED,
            POLICY,
            FindingsChangedHandler::new(
                where_enforced(),
                released_reevaluation(pool.clone(), manifests.clone(), unjudged()),
            ),
        )
        .subscribe(
            ARTEFACTS_UNJUDGED,
            POLICY,
            ArtefactsUnjudgedHandler::new(
                where_enforced_judging(pool.clone(), manifests.clone(), LeftToTheDelivery),
                released_reevaluation(pool.clone(), manifests.clone(), LeftToTheDelivery),
            ),
        )
        .subscribe(
            FINDINGS_MATCHED,
            POLICY,
            FindingsMatchedHandler::new(where_enforced()),
        )
        .subscribe(
            PROVENANCE_CHANGED,
            POLICY,
            ProvenanceChangedHandler::new(where_enforced(), PostgresPlacements::new(pool.clone())),
        )
        .subscribe(
            COMPOSITION_UNDETERMINED,
            POLICY,
            CompositionUndeterminedHandler::new(where_enforced()),
        )
        .subscribe(
            VERDICTS_WANTED,
            POLICY,
            VerdictsWantedHandler::new(
                PostgresArtefactHoldings::new(pool.clone()),
                artefact_judging(pool.clone(), manifests.clone()),
                PostgresVerdictRequests::new(pool.clone()),
            ),
        )
        .subscribe(
            HOLDINGS_CHANGED,
            POLICY,
            PushedAgainHandler::new(
                PostgresArtefactHoldings::new(pool.clone()),
                PostgresKeptRefusals::new(pool.clone()),
            ),
        )
}

/// The events that have everything a repository, or the install, holds judged, a page at a time.
fn judging_whole_repositories(
    worker: Worker,
    pool: &PgPool,
    manifests: &InstalledManifests,
) -> Worker {
    let newly_enforced = || newly_enforced_judging(pool.clone(), manifests.clone());
    worker
        .subscribe(
            FINDINGS_REBUILT,
            POLICY,
            FindingsRebuiltHandler::new(
                held_rejudging(pool, manifests, VERDICT_INPUTS_CHANGED),
                PostgresPolicies::new(pool.clone()),
                rebuilt_released_judging(pool.clone(), manifests.clone()),
            ),
        )
        .subscribe(
            VERDICT_INPUTS_CHANGED,
            POLICY,
            VerdictInputsChangedHandler::new(held_rejudging(
                pool,
                manifests,
                VERDICT_INPUTS_CHANGED,
            )),
        )
        .subscribe(
            JUDGING_UPGRADED,
            POLICY,
            VerdictInputsChangedHandler::new(held_rejudging(pool, manifests, JUDGING_UPGRADED)),
        )
        .subscribe(
            COMPONENTS_KNOWN_JUDGING,
            POLICY,
            VerdictInputsChangedHandler::new(held_rejudging(
                pool,
                manifests,
                COMPONENTS_KNOWN_JUDGING,
            )),
        )
        .subscribe(
            POLICY_PREVIEW_PAGE,
            POLICY,
            PolicyPreviewPageHandler::new(PreviewPages {
                names: DeclaredRepositories(PostgresRepositories::new(pool.clone())),
                holdings: PostgresArtefactHoldings::new(pool.clone()),
                pulls: PostgresPullLog::new(pool.clone()),
                judging: artefact_judging(pool.clone(), manifests.clone()),
                policies: PostgresPolicies::new(pool.clone()),
                previews: PostgresPolicyPreviews::new(pool.clone()),
                attachments: read_attachments(pool, manifests.clone()),
            }),
        )
        .subscribe(
            RELEASED_JUDGING,
            POLICY,
            ReleasedJudgingHandler::new(rebuilt_released_judging(pool.clone(), manifests.clone())),
        )
        .subscribe(
            ENFORCEMENT_ENABLED,
            POLICY,
            EnforcementEnabledHandler::new(newly_enforced()),
        )
        .subscribe(
            REPOSITORY_DECLARED_ITSELF,
            POLICY,
            RepositoryDeclaredItselfHandler::new(PostgresWaivers::new(pool.clone())),
        )
        .subscribe(
            REPOSITORY_TRUST_CHANGED,
            POLICY,
            RepositoryTrustChangedHandler::new(newly_enforced()),
        )
        .subscribe(
            ENFORCED_REPOSITORY_JUDGING,
            POLICY,
            EnforcedRepositoryJudgingHandler::new(newly_enforced()),
        )
}

type HeldAgain = HeldRejudging<
    PostgresArtefactHoldings,
    Judging,
    PostgresUnjudgedArtefacts,
    PostgresRejudgingPages,
>;

/// What repositories that enforce policy hold, judged again, each page asking for the next under
/// `topic`.
fn held_rejudging(pool: &PgPool, manifests: &InstalledManifests, topic: &'static str) -> HeldAgain {
    HeldRejudging {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool.clone(), manifests.clone()),
        unjudged: PostgresUnjudgedArtefacts::new(pool.clone()),
        pages: PostgresRejudgingPages::new(pool.clone(), topic),
    }
}

type RebuiltReleased = RebuiltReleasedJudging<
    PostgresArtefactHoldings,
    Judging,
    PostgresUnjudgedArtefacts,
    PostgresReevaluations,
    PostgresReleasedJudgingPages,
>;

/// Every released artefact judged again after the findings were rebuilt, a page at a time.
fn rebuilt_released_judging(pool: PgPool, manifests: InstalledManifests) -> RebuiltReleased {
    RebuiltReleasedJudging {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool.clone(), manifests.clone()),
        unjudged: PostgresUnjudgedArtefacts::new(pool.clone()),
        reevaluations: PostgresReevaluations::new(pool.clone()),
        pages: PostgresReleasedJudgingPages::new(pool),
    }
}

/// Artefacts judged again in each repository that enforces policy and holds them.
fn where_enforced_judging<U>(
    pool: PgPool,
    manifests: InstalledManifests,
    unjudged: U,
) -> WhereEnforcedJudging<PostgresArtefactHoldings, Judging, U> {
    WhereEnforcedJudging {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool, manifests),
        unjudged,
    }
}

type NewlyEnforced = NewlyEnforcedJudging<
    PostgresArtefactHoldings,
    Judging,
    PostgresUnjudgedArtefacts,
    PostgresEnforcedRepositoryPages,
>;

/// What a repository that began enforcing policy already holds, judged a page at a time.
fn newly_enforced_judging(pool: PgPool, manifests: InstalledManifests) -> NewlyEnforced {
    NewlyEnforcedJudging {
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        judging: artefact_judging(pool.clone(), manifests.clone()),
        unjudged: PostgresUnjudgedArtefacts::new(pool.clone()),
        pages: PostgresEnforcedRepositoryPages::new(pool),
    }
}

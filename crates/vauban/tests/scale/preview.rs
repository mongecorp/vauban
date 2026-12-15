//! A draft policy previewed across everything the declared repository holds in the generated
//! corpus, within the bound a preview is answered under.

use std::time::Instant;

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::application::port::{
    Policies, PreviewDraft, RepositoryNames, RepositoryNamesError,
};
use vauban_policy::application::{ArtefactJudging, CurrentVerdictKeys, DraftPreview};
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::NothingVerified;
use vauban_policy::infrastructure::http::PREVIEW_TIME_BOUND;
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresVerdictCache, PostgresWaivers,
};
use vauban_registry::infrastructure::postgres::{PostgresArtefactHoldings, PostgresPullLog};

use crate::corpus::generated;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const DECLARED: &str = "scale/released";

fn setting(variable: &str, default: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

async fn connected(url: String) -> PgPool {
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The corpus's one declared repository.
struct Declared(Vec<(Uuid, String)>);

impl RepositoryNames for Declared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        Ok(self.0.clone())
    }
}

async fn declared(app: &PgPool) -> Declared {
    let id: Uuid = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(DECLARED)
        .fetch_one(app)
        .await
        .expect("the corpus declares its repository");
    Declared(vec![(id, DECLARED.to_owned())])
}

/// Someone granted setting the install's policy.
async fn a_policy_setter(app: &PgPool) -> Caller {
    let principal = PrincipalId::from_uuid(Uuid::now_v7());
    let grant = Grant::new(principal, Action::SetPolicy, Resource::install())
        .expect("setting the install's policy can be granted");
    PostgresGrants::new(app.clone())
        .give(&grant)
        .await
        .expect("the grant is kept");
    Caller::unscoped(principal)
}

/// The policy in force with one more rule, refusing any finding of high severity or worse.
async fn a_draft(app: &PgPool) -> String {
    let (_, in_force) = PostgresPolicies::new(app.clone())
        .current()
        .await
        .expect("the policy in force is readable");
    let mut rules = in_force.rules().to_vec();
    rules.push(AuthoredRule {
        id: format!("no-high-{}", Uuid::now_v7().simple()),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SeverityThreshold {
            minimum: Severity::High,
        },
    });
    Policy::new(rules)
        .expect("the new rule's identifier is its own")
        .to_text()
}

fn draft_preview(app: &PgPool, declared: Declared) -> impl PreviewDraft + use<> {
    DraftPreview {
        authorisation: LocalAuthorisation::new(PostgresGrants::new(app.clone())),
        names: declared,
        holdings: PostgresArtefactHoldings::new(app.clone()),
        pulls: PostgresPullLog::new(app.clone()),
        judging: ArtefactJudging {
            keys: CurrentVerdictKeys::new(
                PostgresCompositionRecords::new(app.clone()),
                PostgresFindings::new(app.clone()),
                PostgresAdvisorySets::new(app.clone()),
                PostgresPolicies::new(app.clone()),
                PostgresWaivers::new(app.clone()),
            ),
            cache: PostgresVerdictCache::new(app.clone()),
            compositions: PostgresCompositionRecords::new(app.clone()),
            findings: PostgresFindings::new(app.clone()),
            advisory_set: PostgresAdvisorySets::new(app.clone()),
            policies: PostgresPolicies::new(app.clone()),
            waivers: PostgresWaivers::new(app.clone()),
            provenance: NothingVerified,
        },
        advisory_sets: PostgresAdvisorySets::new(app.clone()),
        policies: PostgresPolicies::new(app.clone()),
    }
}

#[tokio::test]
async fn a_draft_is_previewed_across_what_the_declared_repository_holds_within_the_preview_bound() {
    let migration = connected(setting("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION)).await;
    generated(&migration).await;
    let app = connected(setting("DATABASE_URL", APP)).await;
    let preview = draft_preview(&app, declared(&app).await);
    let (caller, draft) = (a_policy_setter(&app).await, a_draft(&app).await);

    let started = Instant::now();
    let previewed = preview
        .of(&caller, &draft, OffsetDateTime::now_utc())
        .await
        .expect("the draft is previewed");
    let took = started.elapsed();

    eprintln!(
        "previewed a draft over {} held artefacts ({} refused) in {took:?}",
        previewed.impact.judged, previewed.impact.refused
    );
    assert!(took < PREVIEW_TIME_BOUND, "the preview took {took:?}");
}

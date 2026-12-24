//! A page of a draft policy's preview judged over the real stores, in a repository holding 1,000
//! composed artefacts, within its budget.

use std::time::{Duration, Instant};

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::contract::{AwaitedCompositions, ReadModelError, Uncomposed};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_identity::application::{Grants, LocalAuthorisation};
use vauban_identity::domain::Grant;
use vauban_identity::infrastructure::postgres::PostgresGrants;
use vauban_identity_contract::{Action, Caller, PrincipalId, Resource};
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::application::port::{
    JudgePreviewPage, Policies, PolicyPreviews, PreviewDraft, RepositoryNames, RepositoryNamesError,
};
use vauban_policy::application::{
    ArtefactJudging, CurrentVerdictKeys, DraftPreview, PREVIEW_PAGE, PoliciesUnderNames,
    PreviewPages, PreviewProgress,
};
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresPolicyPreviews, PostgresVerdictCache, PostgresVersionsInForce,
    PostgresWaivers,
};
use vauban_policy::infrastructure::{NothingVerified, ReadAttachments};
use vauban_policy_contract::{JudgedUpTo, PolicyPreviewPage};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::contract::HoldingCursor;
use vauban_registry::infrastructure::postgres::{
    PostgresArtefactHoldings, PostgresPlacements, PostgresPullLog,
};

use crate::percentile::{SAMPLES, p95};
use vauban_policy::infrastructure::NothingSupplied;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const PREVIEW_BUDGET: Duration = Duration::from_secs(1);
const HELD: i64 = 1_000;
const REPOSITORY: &str = "budget/draft-preview";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// [`HELD`] artefacts, each fully composed of its own MIT component, in one repository; kept
/// once, so every run after the first finds them.
async fn a_repository_holding_many(pool: &PgPool) -> (Uuid, String) {
    let kept: Option<Uuid> = sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(REPOSITORY)
        .fetch_optional(pool)
        .await
        .expect("the repositories are readable");
    if let Some(id) = kept {
        return (id, REPOSITORY.to_owned());
    }
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem) VALUES ($1, $2, 'local', 'oci')",
    )
    .bind(id)
    .bind(REPOSITORY)
    .execute(pool)
    .await
    .expect("the repository is kept");
    for statement in [
        "INSERT INTO artefact (id, digest, facts_version)
         SELECT gen_random_uuid(), format('sha256:%s', md5('budget-preview-' || n) || md5(n::text)), 1
         FROM generate_series(1, $1) AS n",
        "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
         SELECT format('sha256:%s', md5('budget-preview-' || n) || md5(n::text)), 'complete', '[]'
         FROM generate_series(1, $1) AS n",
        "INSERT INTO component (purl, purl_type, name, version, licence)
         SELECT format('pkg:npm/budget-preview-%s@1.0.0', n), 'npm', format('budget-preview-%s', n),
                '1.0.0', '{\"state\":\"expression\",\"expression\":\"MIT\"}'
         FROM generate_series(1, $1) AS n",
        "INSERT INTO artefact_component (artefact_digest, component_id, path, layer_digest)
         SELECT format('sha256:%s', md5('budget-preview-' || n) || md5(n::text)), c.id,
                '/app/node_modules/budget-preview/package.json', repeat('1', 64)
         FROM generate_series(1, $1) AS n
         JOIN component c ON c.purl = format('pkg:npm/budget-preview-%s@1.0.0', n)",
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         SELECT $2, a.id, 'application/vnd.oci.image.manifest.v1+json'
         FROM generate_series(1, $1) AS n
         JOIN artefact a ON a.digest = format('sha256:%s', md5('budget-preview-' || n) || md5(n::text))",
    ] {
        sqlx::query(statement)
            .bind(HELD)
            .bind(id)
            .execute(pool)
            .await
            .expect("the held artefacts are kept");
    }
    (id, REPOSITORY.to_owned())
}

pub struct Declared(pub Vec<(Uuid, String)>);

impl RepositoryNames for Declared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        Ok(self.0.clone())
    }
}

async fn a_policy_setter(pool: &PgPool) -> Caller {
    let principal = PrincipalId::from_uuid(Uuid::now_v7());
    let grant = Grant::new(principal, Action::SetPolicy, Resource::install())
        .expect("setting the install's policy can be granted");
    PostgresGrants::new(pool.clone())
        .give(&grant)
        .await
        .expect("the grant is kept");
    Caller::unscoped(principal)
}

/// The policy in force with one more rule, refusing an MIT licence: every held artefact.
async fn a_draft_refusing_mit(pool: &PgPool) -> String {
    let (_, in_force) = PostgresPolicies::new(pool.clone())
        .current()
        .await
        .expect("the policy in force is readable");
    let mut rules = in_force.rules().to_vec();
    rules.push(AuthoredRule {
        id: format!("no-mit-{}", Uuid::now_v7().simple()),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::LicenceDeny {
            licences: vec!["MIT".to_owned()],
        },
    });
    Policy::new(rules)
        .expect("the new rule's identifier is its own")
        .to_text()
}

fn draft_preview(pool: &PgPool) -> impl PreviewDraft + use<> {
    DraftPreview {
        authorisation: LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        advisory_sets: PostgresAdvisorySets::new(pool.clone()),
        policies: PostgresPolicies::new(pool.clone()),
        previews: PostgresPolicyPreviews::new(pool.clone()),
    }
}

/// Every artefact here is composed or decided under a draft, so none is awaited.
struct NoneAwaited;

impl AwaitedCompositions for NoneAwaited {
    async fn why_uncomposed(
        &self,
        _: &vauban_storage::contract::Digest,
    ) -> Result<Uncomposed, ReadModelError> {
        Ok(Uncomposed::Never)
    }
}

fn preview_pages(pool: &PgPool, declared: (Uuid, String)) -> impl JudgePreviewPage + use<> {
    PreviewPages {
        names: Declared(vec![declared]),
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        pulls: PostgresPullLog::new(pool.clone()),
        judging: ArtefactJudging {
            keys: CurrentVerdictKeys::new(
                PostgresCompositionRecords::new(pool.clone()),
                PostgresFindings::new(pool.clone()),
                PostgresProvenance::new(pool.clone()),
                PostgresPlacements::new(pool.clone()),
                PostgresAdvisorySets::new(pool.clone()),
                PostgresVersionsInForce::new(pool.clone()),
            ),
            cache: PostgresVerdictCache::new(pool.clone()),
            compositions: PostgresCompositionRecords::new(pool.clone()),
            awaited: NoneAwaited,
            findings: PostgresFindings::new(pool.clone()),
            advisory_set: PostgresAdvisorySets::new(pool.clone()),
            policies: PoliciesUnderNames {
                policies: PostgresPolicies::new(pool.clone()),
                names: Declared(Vec::new()),
            },
            waivers: PostgresWaivers::new(pool.clone()),
            provenance: NothingVerified,
            supply: NothingSupplied,
        },
        policies: PostgresPolicies::new(pool.clone()),
        previews: PostgresPolicyPreviews::new(pool.clone()),
        attachments: ReadAttachments::new(
            PostgresProvenance::new(pool.clone()),
            PostgresArtefactHoldings::new(pool.clone()),
            PostgresPlacements::new(pool.clone()),
            NoSbom,
        ),
    }
}

/// A preview of `draft` started, standing just before the budget's repository.
async fn a_preview_at_the_repository(
    pool: &PgPool,
    caller: &Caller,
    draft: &str,
) -> PolicyPreviewPage {
    let started = draft_preview(pool)
        .start(caller, draft, OffsetDateTime::now_utc())
        .await
        .expect("the draft is previewed");
    let just_before = HoldingCursor {
        repository: REPOSITORY[..REPOSITORY.len() - 1].to_owned(),
        digest: String::new(),
    };
    let positioned = PreviewProgress {
        after: Some(just_before.clone()),
        ..started.preview
    };
    PostgresPolicyPreviews::new(pool.clone())
        .record(None, &positioned)
        .await
        .expect("the preview stands before the repository");
    PolicyPreviewPage {
        preview: positioned.id,
        after: Some(JudgedUpTo {
            repository: just_before.repository,
            digest: just_before.digest,
        }),
    }
}

/// Leaves no page of `page`'s preview for a `work` that later budgets start.
async fn completed(pool: &PgPool, page: &PolicyPreviewPage) {
    sqlx::query("UPDATE policy_preview SET is_complete = true WHERE id = $1")
        .bind(page.preview)
        .execute(pool)
        .await
        .expect("the preview is kept complete");
}

async fn refused_in_repository(pool: &PgPool, page: &PolicyPreviewPage) -> u64 {
    PostgresPolicyPreviews::new(pool.clone())
        .find(page.preview)
        .await
        .expect("the previews are readable")
        .expect("the preview is kept")
        .counted
        .refused_by_repository
        .get(REPOSITORY)
        .copied()
        .unwrap_or_default()
}

#[tokio::test]
async fn a_page_of_a_draft_s_preview_is_judged_within_its_budget() {
    let pool = pool().await;
    let declared = a_repository_holding_many(&pool).await;
    let pages = preview_pages(&pool, declared);
    let (caller, draft) = (
        a_policy_setter(&pool).await,
        a_draft_refusing_mit(&pool).await,
    );
    let mut took = Vec::new();
    let mut refused = Vec::new();
    for _ in 0..SAMPLES {
        let page = a_preview_at_the_repository(&pool, &caller, &draft).await;
        let started = Instant::now();
        pages
            .judge(&page, OffsetDateTime::now_utc())
            .await
            .expect("the page is judged");
        took.push(started.elapsed());
        refused.push(refused_in_repository(&pool, &page).await);
        completed(&pool, &page).await;
    }
    let p95 = p95(took);
    assert!(
        refused.iter().all(|count| *count == PREVIEW_PAGE as u64),
        "{refused:?}"
    );
    assert!(p95 < PREVIEW_BUDGET, "p95 {p95:?}");
}

/// No manifest is an SBOM pushed as a referrer.
struct NoSbom;

impl vauban_composition::contract::SuppliedSbomSubjects for NoSbom {
    async fn subject_of(
        &self,
        _: &vauban_storage::contract::Digest,
    ) -> Result<
        Option<vauban_storage::contract::Digest>,
        vauban_composition::contract::ReadModelError,
    > {
        Ok(None)
    }
}

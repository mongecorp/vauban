//! Previewing a draft policy over the real stores: its pages judge what a declared repository
//! holds under the draft, keeping no verdict and putting no policy in force.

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
    ArtefactJudging, CurrentVerdictKeys, DraftPreview, PoliciesUnderNames, PreviewPages,
    PreviewProgress,
};
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::NothingSupplied;
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresPolicyPreviews, PostgresVerdictCache, PostgresVersionsInForce,
    PostgresWaivers,
};
use vauban_policy::infrastructure::{NothingVerified, ReadAttachments};
use vauban_policy_contract::{JudgedUpTo, PolicyPreviewPage};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::contract::RepositoryHoldings;
use vauban_registry::infrastructure::postgres::{
    PostgresArtefactHoldings, PostgresPlacements, PostgresPullLog,
};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const HELD: usize = 2;

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The one repository the registry declares here.
pub struct Declared(pub Vec<(Uuid, String)>);

impl RepositoryNames for Declared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        Ok(self.0.clone())
    }
}

/// A repository of its own holding [`HELD`] artefacts, each fully composed of one MIT component.
async fn a_repository_holding_mit_artefacts(pool: &PgPool) -> (Uuid, String) {
    let (id, name) = (
        Uuid::now_v7(),
        format!("draft-preview/{}", Uuid::now_v7().simple()),
    );
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem) VALUES ($1, $2, 'local', 'oci')",
    )
    .bind(id)
    .bind(&name)
    .execute(pool)
    .await
    .expect("the repository is kept");
    let component: i64 = sqlx::query_scalar(
        "INSERT INTO component (purl, purl_type, name, version, licence)
         VALUES ($1, 'npm', 'draft-preview', '1.0.0', '{\"state\":\"expression\",\"expression\":\"MIT\"}')
         RETURNING id",
    )
    .bind(format!("pkg:npm/draft-preview-{}@1.0.0", Uuid::now_v7().simple()))
    .fetch_one(pool)
    .await
    .expect("the component is kept");
    for _ in 0..HELD {
        let (artefact, digest) = (
            Uuid::now_v7(),
            format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string()),
        );
        for statement in [
            "INSERT INTO artefact (id, digest, facts_version) VALUES ($1, $2, 1)",
            "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
             VALUES ($2, 'complete', '[]')",
            "INSERT INTO artefact_facts (digest, facts_version) VALUES ($2, 1)",
            "INSERT INTO artefact_component (artefact_digest, component_id, path, layer_digest)
             VALUES ($2, $3, '/app/node_modules/draft-preview/package.json', $2)",
            "INSERT INTO manifest (repository_id, artefact_id, media_type)
             VALUES ($4, $1, 'application/vnd.oci.image.manifest.v1+json')",
        ] {
            sqlx::query(statement)
                .bind(artefact)
                .bind(&digest)
                .bind(component)
                .bind(id)
                .execute(pool)
                .await
                .expect("the artefact is kept");
        }
    }
    (id, name)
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

/// Judging as `serve` assembles it.
type Judging = ArtefactJudging<
    CurrentVerdictKeys<
        PostgresCompositionRecords,
        PostgresFindings,
        PostgresProvenance,
        PostgresPlacements,
        PostgresAdvisorySets,
        PostgresVersionsInForce,
    >,
    PostgresVerdictCache,
    PostgresCompositionRecords,
    NoneAwaited,
    PostgresFindings,
    PostgresAdvisorySets,
    PoliciesUnderNames<PostgresPolicies, Declared>,
    PostgresWaivers,
    NothingVerified,
    NothingSupplied,
>;

fn artefact_judging(pool: &PgPool) -> Judging {
    ArtefactJudging {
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
    }
}

/// Every holding judged under the policy in force, its verdict kept as a pull would keep it.
async fn judged_in_force(pool: &PgPool, repository: &str) {
    let judging = artefact_judging(pool);
    let now = OffsetDateTime::now_utc();
    for holding in PostgresArtefactHoldings::new(pool.clone())
        .held_under(repository)
        .await
        .expect("the holdings are readable")
    {
        judging
            .judge(
                &holding.repository,
                holding.authority,
                &holding.digest,
                holding.aged_from,
                now,
            )
            .await
            .expect("the holding is judged");
    }
}

/// Someone granted setting the install's policy.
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

/// The policy in force with one more rule, named `rule`, refusing an MIT licence.
async fn a_draft_refusing_mit(pool: &PgPool, rule: &str) -> String {
    let (_, in_force) = PostgresPolicies::new(pool.clone())
        .current()
        .await
        .expect("the policy in force is readable");
    let mut rules = in_force.rules().to_vec();
    rules.push(AuthoredRule {
        id: rule.to_owned(),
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

/// Every verdict and denial kept for `repository`, as text, in a stable order.
async fn kept_for(pool: &PgPool, repository: &str) -> (String, String) {
    let verdicts = sqlx::query_scalar(
        "SELECT coalesce(string_agg(row_to_json(verdict)::text, ',' ORDER BY verdict::text), '')
         FROM verdict WHERE repository = $1",
    )
    .bind(repository)
    .fetch_one(pool)
    .await
    .expect("the verdicts are readable");
    let denials = sqlx::query_scalar(
        "SELECT coalesce(string_agg(row_to_json(denial)::text, ',' ORDER BY denial::text), '')
         FROM denial WHERE repository = $1",
    )
    .bind(repository)
    .fetch_one(pool)
    .await
    .expect("the denials are readable");
    (verdicts, denials)
}

async fn is_kept_anywhere(pool: &PgPool, rule: &str) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM policy WHERE text LIKE '%' || $1 || '%')")
        .bind(rule)
        .fetch_one(pool)
        .await
        .expect("the policies are readable")
}

fn draft_preview(pool: &PgPool) -> impl PreviewDraft + use<> {
    DraftPreview {
        authorisation: LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        advisory_sets: PostgresAdvisorySets::new(pool.clone()),
        policies: PostgresPolicies::new(pool.clone()),
        previews: PostgresPolicyPreviews::new(pool.clone()),
    }
}

fn preview_pages(pool: &PgPool, declared: (Uuid, String)) -> impl JudgePreviewPage + use<> {
    PreviewPages {
        names: Declared(vec![declared]),
        holdings: PostgresArtefactHoldings::new(pool.clone()),
        pulls: PostgresPullLog::new(pool.clone()),
        judging: artefact_judging(pool),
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

/// Judges the page the preview stands at, whoever else judges it too, until it is complete.
async fn judged_to_the_end(
    pool: &PgPool,
    pages: &impl JudgePreviewPage,
    id: Uuid,
) -> PreviewProgress {
    let previews = PostgresPolicyPreviews::new(pool.clone());
    loop {
        let preview = previews
            .find(id)
            .await
            .expect("the previews are readable")
            .expect("the preview is kept");
        if preview.is_complete {
            return preview;
        }
        let page = PolicyPreviewPage {
            preview: id,
            after: preview.after.map(|after| JudgedUpTo {
                repository: after.repository,
                digest: after.digest,
            }),
        };
        pages
            .judge(&page, OffsetDateTime::now_utc())
            .await
            .expect("the page is judged");
    }
}

#[tokio::test]
async fn a_draft_previewed_over_the_real_stores_changes_no_verdict_and_no_policy_version() {
    let pool = pool().await;
    let declared = a_repository_holding_mit_artefacts(&pool).await;
    judged_in_force(&pool, &declared.1).await;
    let caller = a_policy_setter(&pool).await;
    let rule = format!("no-mit-{}", Uuid::now_v7().simple());
    let draft = a_draft_refusing_mit(&pool, &rule).await;
    let policies = PostgresPolicies::new(pool.clone());
    let version_before = policies.current_version().await.expect("a version");
    let kept_before = kept_for(&pool, &declared.1).await;

    let started = draft_preview(&pool)
        .start(&caller, &draft, OffsetDateTime::now_utc())
        .await
        .expect("the draft is previewed");
    let previewed = judged_to_the_end(
        &pool,
        &preview_pages(&pool, declared.clone()),
        started.preview.id,
    )
    .await;

    assert_eq!(
        (
            previewed
                .counted
                .refused_by_repository
                .get(&declared.1)
                .copied(),
            policies.current_version().await.expect("a version"),
            is_kept_anywhere(&pool, &rule).await,
            kept_for(&pool, &declared.1).await,
        ),
        (Some(HELD as u64), version_before, false, kept_before)
    );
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

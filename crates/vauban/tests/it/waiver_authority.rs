//! Verdicts judged before waivers were bound to the authority that granted them are not served,
//! where a live waiver reached beyond that authority.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;
use vauban_policy::application::port::{VerdictCache, VerdictKeys};
use vauban_policy::application::{CurrentVerdictKeys, PullEnforcement};
use vauban_policy::domain::Verdict;
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresVerdictCache, PostgresWaivers,
};
use vauban_policy_contract::{Enforcement, PullDecision};
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const BOUND_TO_THEIR_AUTHORITY: &str =
    include_str!("../../../../migrations/20261215100000_waivers_bound_to_their_authority.sql");

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url).await.expect("the migrated database")
}

fn keys(pool: &PgPool) -> impl VerdictKeys + use<> {
    CurrentVerdictKeys::new(
        PostgresCompositionRecords::new(pool.clone()),
        PostgresAdvisorySets::new(pool.clone()),
        PostgresPolicies::new(pool.clone()),
        PostgresWaivers::new(pool.clone()),
    )
}

async fn an_artefact(pool: &PgPool) -> Digest {
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(Uuid::now_v7())
        .bind(&digest)
        .execute(pool)
        .await
        .expect("an artefact is kept");
    digest.parse().expect("a well-formed digest")
}

async fn compliant_now(pool: &PgPool, repository: &str, digest: &Digest) {
    let key = keys(pool)
        .current(repository, digest)
        .await
        .expect("every input is readable");
    PostgresVerdictCache::new(pool.clone())
        .keep(&Verdict::Compliant { key })
        .await
        .expect("the verdict is kept");
}

/// A live component waiver, which covered the component under every authority.
async fn a_component_waiver(pool: &PgPool) {
    sqlx::query(
        "INSERT INTO waiver (id, advisory, scope, component, authority, justification,
                             granted_by, granted_at, expires_at)
         VALUES ($1, 'CVE-2026-1234', 'component', $2, $3, 'Not reachable', $3,
                 now() - interval '1 day', now() + interval '7 days')",
    )
    .bind(Uuid::now_v7())
    .bind(format!("pkg:npm/waived-{}@1.0.0", Uuid::now_v7().simple()))
    .bind(Uuid::now_v7())
    .execute(pool)
    .await
    .expect("the waiver is kept");
}

async fn waiver_set_version(transaction: &mut sqlx::PgConnection) -> i64 {
    sqlx::query_scalar("SELECT coalesce(max(version), 0) FROM waiver_set")
        .fetch_one(transaction)
        .await
        .expect("the waiver set is readable")
}

#[tokio::test]
async fn a_verdict_judged_before_waivers_were_bound_to_their_authority_is_not_served() {
    let pool = pool().await;
    let digest = an_artefact(&pool).await;
    a_component_waiver(&pool).await;
    compliant_now(&pool, "team/app", &digest).await;
    sqlx::raw_sql(BOUND_TO_THEIR_AUTHORITY)
        .execute(&pool)
        .await
        .expect("the migration applies again");
    let enforcement = PullEnforcement::new(keys(&pool), PostgresVerdictCache::new(pool.clone()));
    let decision = enforcement.on_pull("team/app", &digest).await;
    assert_eq!(decision, PullDecision::ServeUnevaluated);
}

#[tokio::test]
async fn verdicts_stay_served_when_no_live_waiver_reached_beyond_its_authority() {
    let pool = pool().await;
    let mut transaction = pool.begin().await.expect("a transaction opens");
    sqlx::query(
        "UPDATE waiver SET revoked_at = now()
         WHERE revoked_at IS NULL AND lapsed_at IS NULL AND expires_at > now()",
    )
    .execute(&mut *transaction)
    .await
    .expect("every waiver is out of force here");
    let before = waiver_set_version(&mut transaction).await;
    sqlx::raw_sql(BOUND_TO_THEIR_AUTHORITY)
        .execute(&mut *transaction)
        .await
        .expect("the migration applies again");
    assert_eq!(waiver_set_version(&mut transaction).await, before);
}

//! Verdicts judged before waivers were bound to the authority that granted them are not served.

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

#[tokio::test]
async fn a_verdict_judged_before_waivers_were_bound_to_their_authority_is_not_served() {
    let pool = pool().await;
    let digest = an_artefact(&pool).await;
    compliant_now(&pool, "team/app", &digest).await;
    sqlx::raw_sql(BOUND_TO_THEIR_AUTHORITY)
        .execute(&pool)
        .await
        .expect("the migration applies again");
    let enforcement = PullEnforcement::new(keys(&pool), PostgresVerdictCache::new(pool.clone()));
    let decision = enforcement.on_pull("team/app", &digest).await;
    assert_eq!(decision, PullDecision::ServeUnevaluated);
}

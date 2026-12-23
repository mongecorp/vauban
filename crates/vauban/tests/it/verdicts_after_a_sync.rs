//! A verdict is keyed on the findings it was judged on: an advisory sync whose re-match changes an
//! artefact's findings leaves its verdict behind, whenever that verdict was judged.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::application::port::{AdvisoryReference, FindingsByAdvisory};
use vauban_intel::contract::Scoring;
use vauban_intel::domain::Finding;
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::application::CurrentVerdictKeys;
use vauban_policy::application::port::{VerdictCache, VerdictKeys};
use vauban_policy::domain::Verdict;
use vauban_policy::infrastructure::postgres::{PostgresVerdictCache, PostgresVersionsInForce};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::infrastructure::postgres::PostgresPlacements;
use vauban_storage::contract::Digest;

/// The authority these specs judge under: none of them declares a trust policy.
const NO_TRUST_DECLARED: uuid::Uuid = uuid::Uuid::nil();

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const REPOSITORY: &str = "synced/app";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

type Keys = CurrentVerdictKeys<
    PostgresCompositionRecords,
    PostgresFindings,
    PostgresProvenance,
    PostgresPlacements,
    PostgresAdvisorySets,
    PostgresVersionsInForce,
>;

fn keys(pool: &PgPool) -> Keys {
    CurrentVerdictKeys::new(
        PostgresCompositionRecords::new(pool.clone()),
        PostgresFindings::new(pool.clone()),
        PostgresProvenance::new(pool.clone()),
        PostgresPlacements::new(pool.clone()),
        PostgresAdvisorySets::new(pool.clone()),
        PostgresVersionsInForce::new(pool.clone()),
    )
}

/// An artefact of its own, known to the verdict store.
async fn an_artefact(pool: &PgPool) -> Digest {
    let id = Uuid::now_v7();
    let digest = format!("sha256:{:0>64}", id.simple().to_string());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("the artefact is kept");
    digest.parse().expect("a digest")
}

fn finding(digest: &Digest, advisory_id: &str) -> Finding {
    Finding {
        artefact_digest: digest.to_string(),
        component_purl: "pkg:npm/left-pad@1.0.0".to_owned(),
        path: "/app/node_modules/left-pad/package.json".to_owned(),
        feed: "npm".to_owned(),
        advisory_id: advisory_id.to_owned(),
        severity: Some("CRITICAL".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: Some("1.0.1".to_owned()),
        is_version_compared: true,
    }
}

#[tokio::test]
async fn a_compliant_verdict_is_not_served_once_a_sync_finds_the_artefact_affected() {
    let pool = pool().await;
    let (keys, cache) = (keys(&pool), PostgresVerdictCache::new(pool.clone()));
    let digest = an_artefact(&pool).await;
    let judged_on = keys
        .current(REPOSITORY, NO_TRUST_DECLARED, &digest)
        .await
        .expect("the key is readable");
    cache
        .keep(&Verdict::Compliant { key: judged_on }, None)
        .await
        .expect("the verdict is kept");
    let advisory_id = format!("GHSA-synced-{}", Uuid::now_v7().simple());

    PostgresFindings::new(pool.clone())
        .replace_advisories(
            &[AdvisoryReference {
                feed: "npm".to_owned(),
                id: advisory_id.clone(),
            }],
            &[finding(&digest, &advisory_id)],
        )
        .await
        .expect("the re-match is kept");

    let now = keys
        .current(REPOSITORY, NO_TRUST_DECLARED, &digest)
        .await
        .expect("the key is readable");
    assert_eq!(cache.find(&now).await.expect("the cache answers"), None);
}

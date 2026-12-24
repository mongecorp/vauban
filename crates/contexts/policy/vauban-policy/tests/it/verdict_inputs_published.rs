//! Each change to the waiver set publishes that verdict inputs changed, in its transaction.

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::PrincipalId;
use vauban_policy::application::port::{WaiverSet, Waivers};
use vauban_policy::domain::{Waiver, WaiverRequest, WaiverScope};
use vauban_policy::infrastructure::postgres::PostgresWaivers;
use vauban_policy_contract::VERDICT_INPUTS_CHANGED;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

pub async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// Whether the outbox holds that `input` changed to `version`.
pub async fn is_published(pool: &PgPool, input: &str, version: i64) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM outbox WHERE topic = $1
                          AND payload->>'input' = $2 AND (payload->>'version')::bigint = $3
                          AND payload->'after' = 'null'::jsonb)",
    )
    .bind(VERDICT_INPUTS_CHANGED)
    .bind(input)
    .bind(version)
    .fetch_one(pool)
    .await
    .expect("the outbox is readable")
}

async fn granted(waivers: &PostgresWaivers) -> (Uuid, i64) {
    let now = OffsetDateTime::now_utc();
    let waiver = Waiver::grant(
        WaiverRequest {
            advisory: format!("CVE-2026-{}", Uuid::now_v7().simple()),
            scope: WaiverScope::Component {
                component: "pkg:npm/published@1.0.0".to_owned(),
            },
            authority: Uuid::now_v7(),
            justification: "Not reachable from the service".to_owned(),
            expires_at: now + Duration::days(7),
        },
        now,
    )
    .expect("a justified waiver within the cap");
    let version = waivers
        .keep(&waiver, PrincipalId::from_uuid(Uuid::now_v7()))
        .await
        .expect("the waiver is kept");
    (waiver.id, version)
}

#[tokio::test]
async fn renewing_the_waiver_set_publishes_that_it_changed() {
    let pool = pool().await;
    let version = PostgresWaivers::new(pool.clone())
        .renew()
        .await
        .expect("the waiver set is renewed");
    assert!(is_published(&pool, "waiver_set", version).await);
}

#[tokio::test]
async fn granting_a_waiver_publishes_that_the_waiver_set_changed() {
    let pool = pool().await;
    let (_, version) = granted(&PostgresWaivers::new(pool.clone())).await;
    assert!(is_published(&pool, "waiver_set", version).await);
}

#[tokio::test]
async fn revoking_a_waiver_publishes_that_the_waiver_set_changed() {
    let pool = pool().await;
    let waivers = PostgresWaivers::new(pool.clone());
    let (waiver, _) = granted(&waivers).await;
    let version = waivers
        .revoke(
            waiver,
            PrincipalId::from_uuid(Uuid::now_v7()),
            OffsetDateTime::now_utc(),
        )
        .await
        .expect("the waiver is revoked");
    assert!(is_published(&pool, "waiver_set", version).await);
}

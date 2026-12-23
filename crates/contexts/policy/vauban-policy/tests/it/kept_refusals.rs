//! Which refusals a push outdates.

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_policy::application::port::{KeptRefusals, VerdictCache};
use vauban_policy::domain::{Denial, Verdict, VerdictKey};
use vauban_policy::infrastructure::postgres::{PostgresKeptRefusals, PostgresVerdictCache};
use vauban_registry::contract::Holding;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// A new artefact refused just now in `team/app`: the key its refusal is kept under.
async fn refused_now(pool: &PgPool) -> VerdictKey {
    let id = Uuid::now_v7();
    let digest = format!("sha256:{:0>64}", id.simple().to_string());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("an artefact is kept");
    let key = VerdictKey {
        repository: "team/app".to_owned(),
        artefact_digest: digest,
        artefact_facts_version: 1,
        matched_facts_version: 1,
        provenance_revision: 0,
        policy_version: 1,
        advisory_set_version: 1,
        waiver_set_version: 1,
        signing_indexes: String::new(),
    };
    let now = OffsetDateTime::now_utc();
    let refusal = Verdict::NonCompliant {
        key: key.clone(),
        denial: Box::new(Denial::mint("recent".to_owned(), "alice".to_owned(), now)),
    };
    let cache = PostgresVerdictCache::new(pool.clone());
    cache.keep(&refusal, None).await.expect("it is kept");
    key
}

fn held_since(key: &VerdictKey, pushed_at: OffsetDateTime) -> Holding {
    Holding {
        digest: key.artefact_digest.parse().expect("a digest"),
        repository: key.repository.clone(),
        authority: Uuid::from_u128(1),
        is_released: false,
        aged_from: pushed_at,
    }
}

#[tokio::test]
async fn a_push_ends_the_refusal_recorded_before_it_once() {
    let pool = pool().await;
    let key = refused_now(&pool).await;
    let pushed_again = held_since(&key, OffsetDateTime::now_utc() + Duration::minutes(1));
    let refusals = PostgresKeptRefusals::new(pool.clone());

    let mut ended = Vec::new();
    for _ in 0..2 {
        let holdings = std::slice::from_ref(&pushed_again);
        ended.push(refusals.end_those_before_the_push(holdings).await.unwrap());
    }

    let found = PostgresVerdictCache::new(pool).find(&key).await.unwrap();
    assert_eq!((ended, found), (vec![1, 0], None));
}

#[tokio::test]
async fn a_refusal_recorded_after_the_push_holds() {
    let pool = pool().await;
    let key = refused_now(&pool).await;
    let pushed_before = held_since(&key, OffsetDateTime::now_utc() - Duration::days(31));

    let refusals = PostgresKeptRefusals::new(pool.clone());
    let ended = refusals.end_those_before_the_push(&[pushed_before]).await;

    let found = PostgresVerdictCache::new(pool).find(&key).await.unwrap();
    assert_eq!((ended.unwrap(), found.is_some()), (0, true));
}

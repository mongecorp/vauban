//! A verdict asked for is announced once while it is asked, across every replica, and asked for
//! again once answered or given up on.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_policy::application::port::VerdictRequests;
use vauban_policy::infrastructure::postgres::PostgresVerdictRequests;
use vauban_policy_contract::{HeldArtefact, VERDICTS_WANTED, WantedVerdict};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn held() -> HeldArtefact {
    HeldArtefact {
        repository: "team/app".to_owned(),
        authority: Uuid::nil(),
        digest: format!("sha256:{}", Uuid::now_v7().simple()),
    }
}

/// How many times the outbox was asked to judge `held`.
async fn announced(pool: &PgPool, held: &HeldArtefact) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox, jsonb_array_elements(payload->'artefacts') AS wanted
          WHERE topic = $1 AND wanted->>'repository' = $2 AND wanted->>'digest' = $3",
    )
    .bind(VERDICTS_WANTED)
    .bind(&held.repository)
    .bind(&held.digest)
    .fetch_one(pool)
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn a_verdict_asked_for_twice_is_announced_once() {
    let pool = pool().await;
    let requests = PostgresVerdictRequests::new(pool.clone());
    let held = held();

    for _ in 0..2 {
        requests
            .want(std::slice::from_ref(&held))
            .await
            .expect("the verdict is asked for");
    }

    assert_eq!(announced(&pool, &held).await, 1);
}

#[tokio::test]
async fn a_verdict_asked_for_on_two_replicas_at_once_is_announced_once() {
    let pool = pool().await;
    let (first, second) = (
        PostgresVerdictRequests::new(pool.clone()),
        PostgresVerdictRequests::new(pool.clone()),
    );
    let held = held();

    let (asked_first, asked_second) = tokio::join!(
        first.want(std::slice::from_ref(&held)),
        second.want(std::slice::from_ref(&held))
    );

    asked_first
        .and(asked_second)
        .expect("the verdict is asked for");
    assert_eq!(announced(&pool, &held).await, 1);
}

#[tokio::test]
async fn a_verdict_answered_is_asked_for_again() {
    let pool = pool().await;
    let requests = PostgresVerdictRequests::new(pool.clone());
    let held = held();

    requests
        .want(std::slice::from_ref(&held))
        .await
        .expect("the verdict is asked for");
    requests
        .forget(&[WantedVerdict {
            repository: held.repository.clone(),
            digest: held.digest.clone(),
        }])
        .await
        .expect("the request is forgotten");
    requests
        .want(std::slice::from_ref(&held))
        .await
        .expect("the verdict is asked for again");

    assert_eq!(announced(&pool, &held).await, 2);
}

#[tokio::test]
async fn a_verdict_given_up_on_is_asked_for_again() {
    let pool = pool().await;
    let requests = PostgresVerdictRequests::new(pool.clone());
    let held = held();
    requests
        .want(std::slice::from_ref(&held))
        .await
        .expect("the verdict is asked for");
    sqlx::query(
        "UPDATE verdict_wanted SET asked_at = now() - interval '1 hour'
          WHERE repository = $1 AND artefact_digest = $2",
    )
    .bind(&held.repository)
    .bind(&held.digest)
    .execute(&pool)
    .await
    .expect("the request is an hour old");

    requests
        .want(std::slice::from_ref(&held))
        .await
        .expect("the verdict is asked for again");

    assert_eq!(announced(&pool, &held).await, 2);
}

#[tokio::test]
async fn a_page_naming_an_artefact_twice_asks_for_its_verdict_once() {
    let pool = pool().await;
    let requests = PostgresVerdictRequests::new(pool.clone());
    let held = held();

    requests
        .want(&[held.clone(), held.clone()])
        .await
        .expect("the verdict is asked for");

    assert_eq!(announced(&pool, &held).await, 1);
}

//! Where the next page of a re-judging is asked for in PostgreSQL: on the topic of the judging it
//! continues, so only the release that takes that topic judges it.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_policy::application::port::RejudgingPages;
use vauban_policy::infrastructure::postgres::PostgresRejudgingPages;
use vauban_policy_contract::{ChangedInput, JUDGING_UPGRADED, JudgedUpTo, VerdictInputsChanged};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The next page after a repository of this test's own.
fn next_page() -> VerdictInputsChanged {
    VerdictInputsChanged {
        input: ChangedInput::Policy,
        version: 1,
        after: Some(JudgedUpTo {
            repository: format!("paged/{}", Uuid::now_v7().simple()),
            digest: "sha256:last".to_owned(),
        }),
    }
}

async fn topics_asked(pool: &PgPool, next: &VerdictInputsChanged) -> Vec<String> {
    sqlx::query_scalar("SELECT topic FROM outbox WHERE payload = $1")
        .bind(sqlx::types::Json(next))
        .fetch_all(pool)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn the_next_page_of_an_upgrade_s_judging_is_asked_for_on_the_upgrade_s_topic() {
    let pool = pool().await;
    let next = next_page();

    PostgresRejudgingPages::new(pool.clone(), JUDGING_UPGRADED)
        .continue_after(&next)
        .await
        .expect("the next page is asked for");

    assert_eq!(topics_asked(&pool, &next).await, [JUDGING_UPGRADED]);
}

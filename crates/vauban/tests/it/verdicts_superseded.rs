//! `vauban maintain` removes the verdicts that can no longer be current.

use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

async fn a_new_artefact(pool: &PgPool) -> String {
    let artefact_id = Uuid::now_v7();
    let digest = format!("sha256:{:0>64}", artefact_id.simple().to_string());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("an artefact is kept");
    digest
}

async fn judged_under_policy(pool: &PgPool, digest: &str, policy_version: i64, age: &str) {
    sqlx::query(
        "INSERT INTO verdict
           (repository, artefact_digest, artefact_facts_version, matched_facts_version,
            policy_version, waiver_set_version, advisory_set_version, state, kept_at)
         VALUES ('releases/app', $1, 1, 1, $2, 1, 1, 'compliant', now() - $3::interval)",
    )
    .bind(digest)
    .bind(policy_version)
    .bind(age)
    .execute(pool)
    .await
    .expect("a verdict is kept");
}

async fn policies_judged_under(pool: &PgPool, digest: &str) -> Vec<i64> {
    sqlx::query_scalar(
        "SELECT policy_version FROM verdict WHERE artefact_digest = $1 ORDER BY policy_version",
    )
    .bind(digest)
    .fetch_all(pool)
    .await
    .expect("the verdicts are readable")
}

#[tokio::test]
async fn maintain_removes_a_verdict_superseded_for_more_than_a_day() {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    let digest = a_new_artefact(&pool).await;
    judged_under_policy(&pool, &digest, 1, "3 days").await;
    judged_under_policy(&pool, &digest, 2, "2 days").await;

    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .stdout(shown_on_failure())
        .stderr(shown_on_failure())
        .status()
        .expect("vauban maintain runs");

    assert!(status.success());
    assert_eq!(policies_judged_under(&pool, &digest).await, [2]);
}

/// The artefacts `maintain` left `work` to judge again.
async fn left_to_judge(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT jsonb_array_elements_text(payload -> 'artefacts') FROM outbox
          WHERE topic = 'artefacts.unjudged'",
    )
    .fetch_all(pool)
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn maintain_judges_again_an_ended_verdict_an_older_one_no_longer_hides() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let digest = a_new_artefact(&pool).await;
    sqlx::query(
        "INSERT INTO verdict
           (repository, artefact_digest, artefact_facts_version, policy_version,
            waiver_set_version, advisory_set_version, state, valid_until, kept_at)
         VALUES ('releases/app', $1, 1, 0, 0, 1, 'compliant', NULL, now() - interval '3 days'),
                ('releases/app', $1, 2, 0, 0, 1, 'compliant', now() - interval '1 hour',
                 now() - interval '2 days')",
    )
    .bind(&digest)
    .execute(&pool)
    .await
    .expect("the verdicts are kept");

    for _ in 0..2 {
        let status = database
            .vauban("maintain")
            .stdout(shown_on_failure())
            .stderr(shown_on_failure())
            .status();
        assert!(status.expect("vauban maintain runs").success());
    }

    let kept: Vec<i64> = sqlx::query_scalar("SELECT artefact_facts_version FROM verdict")
        .fetch_all(&pool)
        .await
        .expect("the verdicts are readable");
    assert_eq!(kept, [2]);
    assert_eq!(left_to_judge(&pool).await, [digest]);
}

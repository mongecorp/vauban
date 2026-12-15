//! After the upgrade that keys verdicts on findings revisions, no verdict judged before it is found
//! again, and what repositories that enforce policy hold is judged again. Each test applies the
//! migration to verdicts of its own, in a transaction it never commits.

use sqlx::{PgConnection, PgPool};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const JUDGED_AGAIN: &str =
    include_str!("../../../../migrations/20261224100100_verdicts_judged_again.sql");

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url).await.expect("the migrated database")
}

/// Verdicts, findings revisions and an outbox of this transaction's own: one artefact matched at
/// a revision the sequence already gave and judged on it, and one never matched, judged at
/// revision 0.
async fn verdicts_of_its_own(transaction: &mut PgConnection) {
    sqlx::raw_sql(
        "CREATE TEMPORARY TABLE verdict (LIKE verdict INCLUDING ALL) ON COMMIT DROP;
         CREATE TEMPORARY TABLE findings_matched (LIKE findings_matched INCLUDING ALL)
             ON COMMIT DROP;
         CREATE TEMPORARY TABLE outbox (LIKE outbox INCLUDING ALL) ON COMMIT DROP;
         INSERT INTO findings_matched (artefact_digest, facts_version)
         VALUES ('sha256:matched', nextval('findings_revision'));
         INSERT INTO verdict (repository, artefact_digest, artefact_facts_version,
                              matched_facts_version, policy_version, advisory_set_version,
                              waiver_set_version, state)
         SELECT 'team/app', 'sha256:matched', 1, facts_version, 1, 1, 1, 'compliant'
           FROM findings_matched
         UNION ALL
         SELECT 'team/app', 'sha256:never-matched', 1, 0, 1, 1, 1, 'compliant';",
    )
    .execute(transaction)
    .await
    .expect("this test's own verdicts");
}

async fn judged_again(transaction: &mut PgConnection) {
    sqlx::raw_sql(JUDGED_AGAIN)
        .execute(transaction)
        .await
        .expect("the migration applies again");
}

#[tokio::test]
async fn no_verdict_judged_before_the_upgrade_is_found_again() {
    let pool = pool().await;
    let mut transaction = pool.begin().await.expect("a transaction opens");
    verdicts_of_its_own(&mut transaction).await;

    judged_again(&mut transaction).await;

    let still_found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM verdict v
          WHERE v.matched_facts_version = coalesce(
                    (SELECT m.facts_version FROM findings_matched m
                      WHERE m.artefact_digest = v.artefact_digest), 0)",
    )
    .fetch_one(&mut *transaction)
    .await
    .expect("the verdicts are readable");
    assert_eq!(still_found, 0);
}

#[tokio::test]
async fn existing_enforcing_repositories_are_judged_after_upgrade() {
    let pool = pool().await;
    let mut transaction = pool.begin().await.expect("a transaction opens");
    verdicts_of_its_own(&mut transaction).await;

    judged_again(&mut transaction).await;

    let queued: Vec<(String, String, bool)> =
        sqlx::query_as("SELECT topic, payload->>'input', payload ? 'after' FROM outbox")
            .fetch_all(&mut *transaction)
            .await
            .expect("the outbox is readable");
    assert_eq!(
        queued,
        [(
            "verdict_inputs.changed".to_owned(),
            "policy".to_owned(),
            false
        )]
    );
}

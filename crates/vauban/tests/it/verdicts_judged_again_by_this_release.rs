//! After an upgrade whose previous release took the judging it asked for, no verdict kept so far is
//! found again, and only this release judges again what repositories that enforce policy hold. Each
//! test applies the migration to verdicts of its own, in a transaction it never commits.

use sqlx::{PgConnection, PgPool};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const JUDGED_AGAIN: &str =
    include_str!("../../../../migrations/20261228100000_verdicts_judged_again_by_this_release.sql");
/// Every topic the previous release's `work` subscribes to.
const PREVIOUS_RELEASE_TOPICS: [&str; 10] = [
    "artefact.ingested",
    "composition.recorded",
    "components.extracted",
    "composition.undetermined",
    "enforced_repository.judging",
    "findings.changed",
    "findings.matched",
    "policy_preview.page",
    "repository.enforcement_enabled",
    "verdict_inputs.changed",
];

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

async fn queued(transaction: &mut PgConnection) -> Vec<(String, String, bool)> {
    sqlx::query_as("SELECT topic, payload->>'input', payload ? 'after' FROM outbox")
        .fetch_all(transaction)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn no_verdict_kept_before_this_release_is_found_again() {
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
async fn this_release_is_asked_to_judge_again_what_enforcing_repositories_hold() {
    let pool = pool().await;
    let mut transaction = pool.begin().await.expect("a transaction opens");
    verdicts_of_its_own(&mut transaction).await;

    judged_again(&mut transaction).await;

    assert_eq!(
        queued(&mut transaction).await,
        [("judging.upgraded".to_owned(), "policy".to_owned(), false)]
    );
}

#[tokio::test]
async fn the_previous_release_takes_none_of_the_judging_this_release_is_asked_for() {
    let pool = pool().await;
    let mut transaction = pool.begin().await.expect("a transaction opens");
    verdicts_of_its_own(&mut transaction).await;

    judged_again(&mut transaction).await;

    let taken_by_the_previous_release: Vec<String> = queued(&mut transaction)
        .await
        .into_iter()
        .map(|(topic, _, _)| topic)
        .filter(|topic| PREVIOUS_RELEASE_TOPICS.contains(&topic.as_str()))
        .collect();
    assert_eq!(taken_by_the_previous_release, Vec::<String>::new());
}

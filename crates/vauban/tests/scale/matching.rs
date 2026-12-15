//! The findings the corpus is generated with are those matching finds, so every budget starts from
//! an install as matching would have left it.

use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::application::ArtefactMatching;
use vauban_intel::application::port::{AdvisorySetDeltas, MatchArtefact};
use vauban_intel::contract::{FINDINGS_CHANGED, FINDINGS_MATCHED};
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisorySets, PostgresFindings, PostgresMatchingTurns,
};

use crate::corpus::{artefacts, generated};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";

async fn connected(variable: &str, default: &str) -> PgPool {
    PgPool::connect(&std::env::var(variable).unwrap_or_else(|_| default.to_owned()))
        .await
        .expect("the migrated database `just up` starts")
}

/// The artefact halfway through the corpus.
fn halfway() -> String {
    format!("sha256:{:064x}", artefacts() / 2)
}

type Found = (
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);

async fn findings_of(app: &PgPool, digest: &str) -> Vec<Found> {
    sqlx::query_as(
        "SELECT component_purl, path, feed, advisory_id, severity, fixed_version FROM finding
         WHERE artefact_digest = $1 ORDER BY component_purl, path, feed, advisory_id",
    )
    .bind(digest)
    .fetch_all(app)
    .await
    .expect("the findings are readable")
}

async fn matched_again(app: &PgPool, digest: &str) {
    ArtefactMatching {
        compositions: PostgresCompositionRecords::new(app.clone()),
        ranges: PostgresAdvisoryRanges::new(app.clone()),
        findings: PostgresFindings::new(app.clone()),
        turns: PostgresMatchingTurns::new(app.clone()),
    }
    .match_artefact(digest, 1)
    .await
    .expect("the artefact is matched");
}

async fn database_now(migration: &PgPool) -> OffsetDateTime {
    sqlx::query_scalar("SELECT now()")
        .fetch_one(migration)
        .await
        .expect("the database tells the time")
}

/// Takes out the events matching published since `since`, so no later budget delivers them.
async fn events_taken_out(migration: &PgPool, since: OffsetDateTime) {
    sqlx::query("DELETE FROM outbox WHERE topic IN ($1, $2) AND enqueued_at >= $3")
        .bind(FINDINGS_CHANGED)
        .bind(FINDINGS_MATCHED)
        .bind(since)
        .execute(migration)
        .await
        .expect("the events are taken out");
}

#[tokio::test]
async fn matching_a_generated_artefact_again_changes_none_of_its_findings() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    generated(&migration).await;
    let app = connected("DATABASE_URL", APP).await;
    let (digest, since) = (halfway(), database_now(&migration).await);
    let generated_findings = findings_of(&app, &digest).await;
    assert!(
        !generated_findings.is_empty(),
        "the artefact is generated with findings"
    );

    matched_again(&app, &digest).await;
    events_taken_out(&migration, since).await;

    assert_eq!(findings_of(&app, &digest).await, generated_findings);
}

#[tokio::test]
async fn no_advisory_set_is_left_to_match_once_the_corpus_is_generated() {
    let migration = connected("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await;
    generated(&migration).await;
    let app = connected("DATABASE_URL", APP).await;

    let unmatched = PostgresAdvisorySets::new(app)
        .unmatched()
        .await
        .expect("the advisory sets are readable");

    assert_eq!(unmatched, Vec::<i64>::new());
}

//! A change to an artefact's findings publishes that its findings changed, in its transaction;
//! a matching that finds what was already found publishes nothing changed. Every matching of an
//! artefact publishes that it was matched, found anything or not.

use crate::THE_ADVISORY_SET;
use vauban_intel::contract::Scoring;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{AdvisoryReference, Findings, FindingsByAdvisory};
use vauban_intel::contract::{FINDINGS_CHANGED, FINDINGS_MATCHED};
use vauban_intel::domain::Finding;
use vauban_intel::infrastructure::postgres::PostgresFindings;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique_digest() -> String {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
}

fn finding(digest: &str, advisory_id: &str) -> Finding {
    Finding {
        artefact_digest: digest.to_owned(),
        component_purl: "pkg:npm/left-pad@1.0.0".to_owned(),
        path: "/app/node_modules/left-pad/package.json".to_owned(),
        feed: "npm".to_owned(),
        advisory_id: advisory_id.to_owned(),
        severity: Some("HIGH".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: Some("1.0.1".to_owned()),
        is_version_compared: true,
    }
}

/// How many times the outbox holds that the findings of `digest` changed.
async fn times_published(pool: &PgPool, digest: &str) -> i64 {
    times_on(pool, FINDINGS_CHANGED, digest).await
}

/// How many times the outbox holds that `digest` was matched.
async fn times_matched(pool: &PgPool, digest: &str) -> i64 {
    times_on(pool, FINDINGS_MATCHED, digest).await
}

async fn times_on(pool: &PgPool, topic: &str, digest: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM outbox WHERE topic = $1 AND payload->'artefacts' ? $2")
        .bind(topic)
        .bind(digest)
        .fetch_one(pool)
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn finding_an_advisory_in_an_artefact_publishes_that_its_findings_changed() {
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let digest = unique_digest();

    findings
        .replace(&digest, 1, &[finding(&digest, "GHSA-published-1")])
        .await
        .expect("the findings are kept");

    assert_eq!(times_published(&pool, &digest).await, 1);
}

#[tokio::test]
async fn finding_again_what_was_found_publishes_nothing() {
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let digest = unique_digest();
    let found = [finding(&digest, "GHSA-published-2")];
    findings
        .replace(&digest, 1, &found)
        .await
        .expect("the findings are kept");

    findings
        .replace(&digest, 1, &found)
        .await
        .expect("the findings are kept");

    assert_eq!(times_published(&pool, &digest).await, 1);
}

#[tokio::test]
async fn an_artefact_left_without_findings_publishes_that_its_findings_changed() {
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let digest = unique_digest();
    findings
        .replace(&digest, 1, &[finding(&digest, "GHSA-published-3")])
        .await
        .expect("the findings are kept");

    findings
        .replace(&digest, 1, &[])
        .await
        .expect("the findings are kept");

    assert_eq!(times_published(&pool, &digest).await, 2);
}

#[tokio::test]
async fn rematching_an_advisory_publishes_only_the_artefacts_whose_findings_changed() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let advisory_id = format!("GHSA-rematched-{}", Uuid::now_v7().simple());
    let (kept, gained) = (unique_digest(), unique_digest());
    findings
        .replace(&kept, 1, &[finding(&kept, &advisory_id)])
        .await
        .expect("the findings are kept");
    let advisory = AdvisoryReference {
        feed: "npm".to_owned(),
        id: advisory_id.clone(),
    };

    findings
        .replace_advisories(
            &[advisory],
            &[finding(&kept, &advisory_id), finding(&gained, &advisory_id)],
        )
        .await
        .expect("the findings are kept");

    assert_eq!(
        (
            times_published(&pool, &kept).await,
            times_published(&pool, &gained).await
        ),
        (1, 1)
    );
}

#[tokio::test]
async fn matching_an_artefact_that_has_no_findings_publishes_that_it_was_matched() {
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let digest = unique_digest();

    findings
        .replace(&digest, 1, &[])
        .await
        .expect("the findings are kept");

    assert_eq!(times_matched(&pool, &digest).await, 1);
}

#[tokio::test]
async fn matching_again_what_was_found_publishes_that_it_was_matched() {
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let digest = unique_digest();
    let found = [finding(&digest, "GHSA-matched-1")];
    findings
        .replace(&digest, 1, &found)
        .await
        .expect("the findings are kept");

    findings
        .replace(&digest, 2, &found)
        .await
        .expect("the findings are kept");

    assert_eq!(times_matched(&pool, &digest).await, 2);
}

#[tokio::test]
async fn re_matching_an_advisory_publishes_that_the_artefacts_whose_findings_changed_were_matched()
{
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let advisory_id = format!("GHSA-rematched-{}", Uuid::now_v7().simple());
    let (kept, gained) = (unique_digest(), unique_digest());
    findings
        .replace(&kept, 1, &[finding(&kept, &advisory_id)])
        .await
        .expect("the findings are kept");
    let advisory = AdvisoryReference {
        feed: "npm".to_owned(),
        id: advisory_id.clone(),
    };

    findings
        .replace_advisories(
            &[advisory],
            &[finding(&kept, &advisory_id), finding(&gained, &advisory_id)],
        )
        .await
        .expect("the findings are kept");

    assert_eq!(
        (
            times_matched(&pool, &kept).await,
            times_matched(&pool, &gained).await
        ),
        (1, 1)
    );
}

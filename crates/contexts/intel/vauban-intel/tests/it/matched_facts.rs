//! Each artefact's findings carry a revision that moves whenever a matching changes them, the
//! re-match after an advisory sync included, so a verdict judged on findings since changed is not
//! found again.

use crate::THE_ADVISORY_SET;
use vauban_intel::contract::Scoring;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{AdvisoryReference, Findings, FindingsByAdvisory};
use vauban_intel::contract::MatchedFactsVersions;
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

async fn revision(findings: &PostgresFindings, digest: &str) -> i64 {
    findings
        .matched_facts_versions(&[digest.to_owned()])
        .await
        .expect("the revisions are readable")[0]
}

#[tokio::test]
async fn a_matching_that_changes_an_artefacts_findings_moves_its_revision() {
    let findings = PostgresFindings::new(pool().await);
    let digest = unique_digest();
    let before = revision(&findings, &digest).await;

    findings
        .replace(&digest, 1, &[finding(&digest, "GHSA-revision-1")])
        .await
        .expect("the findings are kept");

    assert!(revision(&findings, &digest).await > before);
}

#[tokio::test]
async fn a_matching_that_finds_what_was_found_leaves_its_revision() {
    let findings = PostgresFindings::new(pool().await);
    let digest = unique_digest();
    let found = [finding(&digest, "GHSA-revision-2")];
    findings
        .replace(&digest, 1, &found)
        .await
        .expect("the findings are kept");
    let before = revision(&findings, &digest).await;

    findings
        .replace(&digest, 2, &found)
        .await
        .expect("the findings are kept");

    assert_eq!(revision(&findings, &digest).await, before);
}

#[tokio::test]
async fn an_artefact_never_matched_reads_as_revision_zero() {
    let findings = PostgresFindings::new(pool().await);

    assert_eq!(revision(&findings, &unique_digest()).await, 0);
}

#[tokio::test]
async fn re_matching_an_advisory_moves_the_revision_of_the_artefacts_whose_findings_it_changes() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let findings = PostgresFindings::new(pool().await);
    let advisory_id = format!("GHSA-revised-{}", Uuid::now_v7().simple());
    let (kept, gained) = (unique_digest(), unique_digest());
    findings
        .replace(&kept, 1, &[finding(&kept, &advisory_id)])
        .await
        .expect("the findings are kept");
    let (kept_before, gained_before) = (
        revision(&findings, &kept).await,
        revision(&findings, &gained).await,
    );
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
            revision(&findings, &kept).await == kept_before,
            revision(&findings, &gained).await > gained_before
        ),
        (true, true)
    );
}

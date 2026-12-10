//! Each artefact's findings name the composition facts they were matched against, so a verdict
//! judged before matching caught up is not the verdict after it.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::Findings;
use vauban_intel::contract::MatchedFactsVersions;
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

#[tokio::test]
async fn matching_records_the_facts_version_the_findings_were_matched_against() {
    let findings = PostgresFindings::new(pool().await);
    let digest = unique_digest();

    findings
        .replace(&digest, 7, &[])
        .await
        .expect("the findings are kept");

    assert_eq!(
        findings
            .matched_facts_versions(std::slice::from_ref(&digest))
            .await
            .expect("the versions are readable"),
        vec![7]
    );
}

#[tokio::test]
async fn matching_again_against_newer_facts_records_the_newer_version() {
    let findings = PostgresFindings::new(pool().await);
    let digest = unique_digest();
    findings
        .replace(&digest, 7, &[])
        .await
        .expect("the findings are kept");

    findings
        .replace(&digest, 8, &[])
        .await
        .expect("the findings are kept");

    assert_eq!(
        findings
            .matched_facts_versions(std::slice::from_ref(&digest))
            .await
            .expect("the versions are readable"),
        vec![8]
    );
}

#[tokio::test]
async fn an_artefact_never_matched_reads_as_matched_against_no_facts() {
    let findings = PostgresFindings::new(pool().await);
    let (matched, never) = (unique_digest(), unique_digest());
    findings
        .replace(&matched, 3, &[])
        .await
        .expect("the findings are kept");

    assert_eq!(
        findings
            .matched_facts_versions(&[never, matched])
            .await
            .expect("the versions are readable"),
        vec![0, 3]
    );
}

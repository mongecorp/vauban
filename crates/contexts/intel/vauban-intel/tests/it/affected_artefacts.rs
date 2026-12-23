//! The artefacts any of a set of advisories is found in, as the finding projection holds them.

use crate::THE_ADVISORY_SET;
use vauban_intel::contract::Scoring;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{
    AdvisoryReference, AffectedArtefacts, ArtefactFound, Findings,
};
use vauban_intel::domain::Finding;
use vauban_intel::infrastructure::postgres::PostgresFindings;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn findings() -> PostgresFindings {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    PostgresFindings::new(pool)
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

fn reference(feed: &str, id: &str) -> AdvisoryReference {
    AdvisoryReference {
        feed: feed.to_owned(),
        id: id.to_owned(),
    }
}

fn finding(digest: &str, advisory: &AdvisoryReference, component: &str) -> Finding {
    Finding {
        artefact_digest: digest.to_owned(),
        component_purl: format!("pkg:npm/{component}@1.0.0"),
        path: format!("/app/node_modules/{component}/package.json"),
        feed: advisory.feed.clone(),
        advisory_id: advisory.id.clone(),
        severity: None,
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
    }
}

async fn found(findings: &PostgresFindings, digest: &str, found: &[Finding]) {
    findings
        .replace(digest, 1, found)
        .await
        .expect("the findings are kept");
}

async fn found_in(
    findings: &PostgresFindings,
    advisories: &[AdvisoryReference],
) -> Vec<ArtefactFound> {
    let mut found = findings
        .affected(advisories)
        .await
        .expect("the findings are readable");
    found.sort_by(|a, b| a.digest.cmp(&b.digest));
    found
}

async fn affected(findings: &PostgresFindings, advisories: &[AdvisoryReference]) -> Vec<String> {
    found_in(findings, advisories)
        .await
        .into_iter()
        .map(|artefact| artefact.digest)
        .collect()
}

#[tokio::test]
async fn names_each_artefact_an_advisory_is_found_in() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let findings = findings().await;
    let advisory = reference("npm", &unique("GHSA"));
    let (app, base) = (unique("sha256:app"), unique("sha256:base"));
    found(&findings, &app, &[finding(&app, &advisory, "left-pad")]).await;
    found(&findings, &base, &[finding(&base, &advisory, "left-pad")]).await;

    let mut expected = vec![app, base];
    expected.sort();
    assert_eq!(affected(&findings, &[advisory]).await, expected);
}

#[tokio::test]
async fn names_an_artefact_once_however_many_of_the_advisories_are_found_in_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let findings = findings().await;
    let (github, osv) = (
        reference("github", &unique("GHSA")),
        reference("osv", &unique("OSV")),
    );
    let app = unique("sha256:app");
    found(
        &findings,
        &app,
        &[
            finding(&app, &github, "left-pad"),
            finding(&app, &osv, "left-pad"),
            finding(&app, &github, "right-pad"),
        ],
    )
    .await;

    assert_eq!(affected(&findings, &[github, osv]).await, vec![app]);
}

#[tokio::test]
async fn names_the_advisories_found_in_each_artefact() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let findings = findings().await;
    let (github, osv) = (
        reference("github", &unique("GHSA")),
        reference("osv", &unique("OSV")),
    );
    let app = unique("sha256:app");
    found(
        &findings,
        &app,
        &[
            finding(&app, &github, "left-pad"),
            finding(&app, &osv, "left-pad"),
        ],
    )
    .await;

    assert_eq!(
        found_in(&findings, &[osv.clone(), github.clone()]).await,
        vec![ArtefactFound {
            digest: app,
            advisories: vec![github, osv],
        }]
    );
}

#[tokio::test]
async fn names_no_artefact_an_advisory_is_not_found_in() {
    let findings = findings().await;

    assert_eq!(
        affected(&findings, &[reference("npm", &unique("GHSA"))]).await,
        Vec::<String>::new()
    );
}

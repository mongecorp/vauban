//! The advisory summary: how many artefacts each advisory is found in, kept in step with the
//! finding projection by every write to it.

use crate::THE_ADVISORY_SET;
use vauban_intel::contract::Scoring;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{AdvisoryReference, Findings, FindingsByAdvisory};
use vauban_intel::domain::Finding;
use vauban_intel::infrastructure::postgres::PostgresFindings;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const FEED: &str = "npm";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

fn finding(digest: &str, advisory_id: &str, component: &str) -> Finding {
    Finding {
        artefact_digest: digest.to_owned(),
        component_purl: component.to_owned(),
        path: format!("/app/node_modules/{component}/package.json"),
        feed: FEED.to_owned(),
        advisory_id: advisory_id.to_owned(),
        severity: Some("HIGH".to_owned()),
        scoring: Scoring::NotScoredYet,
        fixed_version: Some("1.0.1".to_owned()),
        is_version_compared: true,
    }
}

fn reference(id: &str) -> AdvisoryReference {
    AdvisoryReference {
        feed: FEED.to_owned(),
        id: id.to_owned(),
    }
}

/// What the summary holds for `advisories`, none where it holds no row.
async fn summarised(pool: &PgPool, advisories: &[&str]) -> Vec<Option<i64>> {
    let mut counts = Vec::new();
    for advisory in advisories {
        counts.push(
            sqlx::query_scalar(
                "SELECT affected FROM advisory_summary WHERE feed = $1 AND advisory_id = $2",
            )
            .bind(FEED)
            .bind(advisory)
            .fetch_optional(pool)
            .await
            .expect("the summary is readable"),
        );
    }
    counts
}

/// The artefacts the finding projection holds for `advisories`, counted afresh; none at zero.
async fn recounted(pool: &PgPool, advisories: &[&str]) -> Vec<Option<i64>> {
    let mut counts = Vec::new();
    for advisory in advisories {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(DISTINCT artefact_digest) FROM finding
             WHERE feed = $1 AND advisory_id = $2",
        )
        .bind(FEED)
        .bind(advisory)
        .fetch_one(pool)
        .await
        .expect("findings are readable");
        counts.push((count > 0).then_some(count));
    }
    counts
}

#[tokio::test]
async fn counts_each_artefact_an_advisory_is_found_in_once_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (advisory, app, base) = (unique("GHSA"), unique("sha256:app"), unique("sha256:base"));

    findings
        .replace(
            &app,
            1,
            &[
                finding(&app, &advisory, "left-pad"),
                finding(&app, &advisory, "right-pad"),
            ],
        )
        .await
        .unwrap();
    findings
        .replace(&base, 1, &[finding(&base, &advisory, "left-pad")])
        .await
        .unwrap();

    assert_eq!(summarised(&pool, &[&advisory]).await, vec![Some(2)]);
}

#[tokio::test]
async fn matching_an_artefact_again_changes_no_count() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (advisory, app) = (unique("GHSA"), unique("sha256:app"));
    let found = [finding(&app, &advisory, "left-pad")];
    findings.replace(&app, 1, &found).await.unwrap();

    findings.replace(&app, 1, &found).await.unwrap();

    assert_eq!(summarised(&pool, &[&advisory]).await, vec![Some(1)]);
}

#[tokio::test]
async fn an_artefact_matched_again_without_an_advisory_leaves_its_count() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (kept, gone, app) = (unique("GHSA"), unique("GHSA"), unique("sha256:app"));
    findings
        .replace(
            &app,
            1,
            &[
                finding(&app, &kept, "left-pad"),
                finding(&app, &gone, "left-pad"),
            ],
        )
        .await
        .unwrap();

    findings
        .replace(&app, 1, &[finding(&app, &kept, "left-pad")])
        .await
        .unwrap();

    assert_eq!(
        summarised(&pool, &[&kept, &gone]).await,
        vec![Some(1), None]
    );
}

#[tokio::test]
async fn a_sync_delta_leaves_the_summary_as_the_findings_count_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (changed, app, base) = (unique("GHSA"), unique("sha256:app"), unique("sha256:base"));
    findings
        .replace(&app, 1, &[finding(&app, &changed, "left-pad")])
        .await
        .unwrap();

    findings
        .replace_advisories(
            &[reference(&changed)],
            &[
                finding(&base, &changed, "left-pad"),
                finding(&base, &changed, "right-pad"),
            ],
        )
        .await
        .unwrap();

    assert_eq!(
        summarised(&pool, &[&changed]).await,
        recounted(&pool, &[&changed]).await
    );
}

#[tokio::test]
async fn a_sync_delta_that_takes_every_finding_away_leaves_no_count() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (withdrawn, app) = (unique("GHSA"), unique("sha256:app"));
    findings
        .replace(&app, 1, &[finding(&app, &withdrawn, "left-pad")])
        .await
        .unwrap();

    findings
        .replace_advisories(&[reference(&withdrawn)], &[])
        .await
        .unwrap();

    assert_eq!(summarised(&pool, &[&withdrawn]).await, vec![None]);
}

#[tokio::test]
async fn the_same_artefact_matched_twice_at_once_is_counted_once() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let advisories: Vec<String> = (0..20).map(|_| unique("GHSA")).collect();
    let mut matches = Vec::new();
    for advisory in &advisories {
        let app = unique("sha256:app");
        let found = vec![finding(&app, advisory, "left-pad")];
        for _ in 0..2 {
            let (findings, app, found) = (
                PostgresFindings::new(pool.clone()),
                app.clone(),
                found.clone(),
            );
            matches.push(tokio::spawn(async move {
                findings.replace(&app, 1, &found).await
            }));
        }
    }
    for matching in matches {
        matching
            .await
            .expect("the match ran")
            .expect("the match is kept");
    }
    let advisories: Vec<&str> = advisories.iter().map(String::as_str).collect();

    assert_eq!(
        summarised(&pool, &advisories).await,
        vec![Some(1); advisories.len()]
    );
}

#[tokio::test]
async fn artefacts_losing_the_same_advisories_at_once_are_all_counted_out() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let advisories: Vec<String> = (0..8).map(|_| unique("GHSA")).collect();
    let findings = PostgresFindings::new(pool.clone());
    let mut artefacts = Vec::new();
    for _ in 0..24 {
        let app = unique("sha256:app");
        let mut found: Vec<Finding> = advisories
            .iter()
            .map(|advisory| finding(&app, advisory, "left-pad"))
            .collect();
        if artefacts.len() % 2 == 1 {
            found.reverse();
        }
        findings.replace(&app, 1, &found).await.unwrap();
        artefacts.push(app);
    }
    let mut matches = Vec::new();
    for app in artefacts {
        let findings = PostgresFindings::new(pool.clone());
        matches.push(tokio::spawn(
            async move { findings.replace(&app, 1, &[]).await },
        ));
    }
    for matching in matches {
        matching
            .await
            .expect("the match ran")
            .expect("the match is kept");
    }
    let advisories: Vec<&str> = advisories.iter().map(String::as_str).collect();

    assert_eq!(
        summarised(&pool, &advisories).await,
        vec![None; advisories.len()]
    );
}

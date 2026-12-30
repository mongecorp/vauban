use crate::THE_ADVISORY_SET;
use vauban_intel::contract::Scoring;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{AdvisorySets, EcosystemsHeld, Findings, RangesByKey};
use vauban_intel::contract::{ArtefactFindings, BaseScore, FindingsCount, PublishedFinding};
use vauban_intel::domain::{Advisory, Finding};
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisorySets, PostgresFindings,
};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

fn advisory_on(package: &str) -> Advisory {
    let json = format!(
        r#"{{ "id": "GHSA-0000-0000-0001", "modified": "2026-11-30T10:00:00Z",
              "database_specific": {{ "severity": "HIGH" }},
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.1" }}] }}] }}] }}"#
    );
    Advisory::from_osv(json.as_bytes()).expect("an OSV record")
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

async fn findings_kept(pool: &PgPool, digest: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT advisory_id FROM finding WHERE artefact_digest = $1 ORDER BY advisory_id",
    )
    .bind(digest)
    .fetch_all(pool)
    .await
    .expect("findings are readable")
}

#[tokio::test]
async fn a_range_is_found_under_its_key_with_its_advisory_feed_and_severity() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let (feed, package) = (unique("test"), unique("pkg"));
    let set = sets.open().await.unwrap();
    sets.record(set, &feed, &[advisory_on(&package)])
        .await
        .unwrap();

    let filed = PostgresAdvisoryRanges::new(pool)
        .filed_under("npm", &package)
        .await
        .unwrap();

    assert_eq!(
        filed
            .iter()
            .map(|filed| (
                filed.feed.as_str(),
                filed.advisory_id.as_str(),
                filed.severity.as_deref()
            ))
            .collect::<Vec<_>>(),
        vec![(feed.as_str(), "GHSA-0000-0000-0001", Some("HIGH"))]
    );
}

#[tokio::test]
async fn a_range_is_found_under_its_key_with_the_score_its_advisory_states() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let package = unique("pkg");
    let mut record: serde_json::Value =
        serde_json::from_slice(&advisory_on(&package).document).expect("the record as built");
    record["severity"] = serde_json::json!([
        { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N" }
    ]);
    let scored = Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record");
    let set = sets.open().await.unwrap();
    sets.record(set, &unique("test"), &[scored]).await.unwrap();

    let filed = PostgresAdvisoryRanges::new(pool)
        .filed_under("npm", &package)
        .await
        .unwrap();

    assert_eq!(
        filed.iter().map(|filed| filed.scoring).collect::<Vec<_>>(),
        vec![Scoring::read(BaseScore::new(5.4))]
    );
}

#[tokio::test]
async fn a_range_of_an_advisory_stating_no_vector_is_found_scored_with_none_stated() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let package = unique("pkg");
    let set = sets.open().await.unwrap();
    sets.record(set, &unique("test"), &[advisory_on(&package)])
        .await
        .unwrap();

    let filed = PostgresAdvisoryRanges::new(pool)
        .filed_under("npm", &package)
        .await
        .unwrap();

    assert_eq!(
        filed.iter().map(|filed| filed.scoring).collect::<Vec<_>>(),
        vec![Scoring::NoneStated]
    );
}

#[tokio::test]
async fn an_advisory_the_release_before_writes_reads_as_not_scored_yet() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("test"), unique("pkg"));
    let set = PostgresAdvisorySets::new(pool.clone())
        .open()
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO advisory (feed, id, modified, aliases, document, changed_in_set, severity,
                               changed_at)
         VALUES ($1, 'GHSA-0000-0000-0001', now(), '{}', '{}', $2, 'HIGH', clock_timestamp())",
    )
    .bind(&feed)
    .bind(set)
    .execute(&pool)
    .await
    .expect("an advisory is written as the release before writes one");
    sqlx::query(
        "INSERT INTO advisory_range (feed, advisory_id, ecosystem, package, introduced)
         VALUES ($1, 'GHSA-0000-0000-0001', 'npm', $2, '0')",
    )
    .bind(&feed)
    .bind(&package)
    .execute(&pool)
    .await
    .expect("its range is written");

    let filed = PostgresAdvisoryRanges::new(pool)
        .filed_under("npm", &package)
        .await
        .unwrap();

    assert_eq!(
        filed.iter().map(|filed| filed.scoring).collect::<Vec<_>>(),
        vec![Scoring::NotScoredYet]
    );
}

#[tokio::test]
async fn a_finding_the_release_before_writes_reads_as_not_scored_yet() {
    let pool = pool().await;
    let digest = unique("sha256:before");
    sqlx::query(
        "INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id, severity,
                              fixed_version)
         VALUES ($1, 'pkg:npm/left-pad@1.0.0', '/app/package.json', 'npm', 'GHSA-1', 'HIGH',
                 NULL)",
    )
    .bind(&digest)
    .execute(&pool)
    .await
    .expect("a finding is written as the release before writes one");

    let found = ArtefactFindings::of(&PostgresFindings::new(pool), &digest)
        .await
        .unwrap();

    assert_eq!(
        found
            .iter()
            .map(|finding| finding.scoring)
            .collect::<Vec<_>>(),
        vec![Scoring::NotScoredYet]
    );
}

#[tokio::test]
async fn replacing_an_artefacts_findings_keeps_only_the_new_ones() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let digest = unique("sha256:test");
    findings
        .replace(&digest, 1, &[finding(&digest, "OLD")])
        .await
        .unwrap();
    findings
        .replace(&digest, 1, &[finding(&digest, "NEW")])
        .await
        .unwrap();
    assert_eq!(findings_kept(&pool, &digest).await, vec!["NEW".to_owned()]);
}

#[tokio::test]
async fn replacing_one_artefacts_findings_leaves_anothers() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool.clone());
    let (one, other) = (unique("sha256:one"), unique("sha256:other"));
    findings
        .replace(&other, 1, &[finding(&other, "KEPT")])
        .await
        .unwrap();
    findings.replace(&one, 1, &[]).await.unwrap();
    assert_eq!(findings_kept(&pool, &other).await, vec!["KEPT".to_owned()]);
}

#[tokio::test]
async fn an_artefacts_findings_are_published_as_matching_kept_them() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool);
    let digest = unique("sha256:published");
    findings
        .replace(&digest, 1, &[finding(&digest, "GHSA-0000-0000-0002")])
        .await
        .unwrap();
    assert_eq!(
        ArtefactFindings::of(&findings, &digest).await.unwrap(),
        vec![PublishedFinding {
            advisory: "GHSA-0000-0000-0002".to_owned(),
            feed: "npm".to_owned(),
            component: "pkg:npm/left-pad@1.0.0".to_owned(),
            path: "/app/node_modules/left-pad/package.json".to_owned(),
            severity: Some("HIGH".to_owned()),
            scoring: Scoring::NotScoredYet,
            fixed_version: Some("1.0.1".to_owned()),
            is_version_compared: true,
            is_informational: false,
        }]
    );
}

/// A crates.io record `id` standing for `alias` too, `informational` as RustSec says it.
fn crate_advisory(id: &str, alias: &str, informational: Option<&str>) -> Advisory {
    let record = serde_json::json!({
        "id": id, "modified": "2026-11-30T10:00:00Z", "aliases": [alias],
        "affected": [{
            "package": { "ecosystem": "crates.io", "name": "rsa" },
            "database_specific": { "informational": informational },
        }],
    });
    Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record")
}

/// What is published of an artefact found affected by `found`, once `advisories` are kept in the
/// feed they are found in.
async fn published(advisories: &[Advisory], found: &[&str]) -> Vec<PublishedFinding> {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let (feed, digest) = (unique("test"), unique("sha256:crates"));
    let set = sets.open().await.unwrap();
    sets.record(set, &feed, advisories).await.unwrap();
    let findings = PostgresFindings::new(pool);
    let found: Vec<Finding> = found
        .iter()
        .map(|id| Finding {
            feed: feed.clone(),
            ..finding(&digest, id)
        })
        .collect();
    findings.replace(&digest, 1, &found).await.unwrap();
    ArtefactFindings::of(&findings, &digest).await.unwrap()
}

fn advisories_of(published: &[PublishedFinding]) -> Vec<&str> {
    published
        .iter()
        .map(|finding| finding.advisory.as_str())
        .collect()
}

#[tokio::test]
async fn a_vulnerability_rustsec_and_github_both_file_is_published_once_as_github_files_it() {
    let published = published(
        &[
            crate_advisory("RUSTSEC-2023-0071", "GHSA-c38w-74pg-36hr", None),
            crate_advisory("GHSA-c38w-74pg-36hr", "RUSTSEC-2023-0071", None),
        ],
        &["RUSTSEC-2023-0071", "GHSA-c38w-74pg-36hr"],
    )
    .await;

    assert_eq!(advisories_of(&published), ["GHSA-c38w-74pg-36hr"]);
}

#[tokio::test]
async fn a_vulnerability_only_rustsec_finds_in_a_component_is_published_as_it_files_it() {
    let published = published(
        &[
            crate_advisory("RUSTSEC-2023-0071", "GHSA-c38w-74pg-36hr", None),
            crate_advisory("GHSA-c38w-74pg-36hr", "RUSTSEC-2023-0071", None),
        ],
        &["RUSTSEC-2023-0071"],
    )
    .await;

    assert_eq!(advisories_of(&published), ["RUSTSEC-2023-0071"]);
}

#[tokio::test]
async fn a_finding_is_published_as_informational_when_its_advisory_is() {
    let unmaintained = crate_advisory("RUSTSEC-2026-0543", "none", Some("unmaintained"));

    let published = published(&[unmaintained], &["RUSTSEC-2026-0543"]).await;

    assert!(published[0].is_informational);
}

#[tokio::test]
async fn many_artefacts_findings_are_published_as_each_is_alone() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let findings = PostgresFindings::new(pool);
    let (one, other, none) = (
        unique("sha256:one"),
        unique("sha256:other"),
        unique("sha256:none"),
    );
    findings
        .replace(&one, 1, &[finding(&one, "B"), finding(&one, "A")])
        .await
        .unwrap();
    findings
        .replace(&other, 1, &[finding(&other, "C")])
        .await
        .unwrap();
    let asked = [one.clone(), other.clone(), none.clone()];

    let together = findings.of_among(&asked).await.unwrap();

    let mut alone = std::collections::HashMap::new();
    for digest in [&one, &other] {
        alone.insert(
            digest.clone(),
            ArtefactFindings::of(&findings, digest).await.unwrap(),
        );
    }
    assert_eq!(together, alone);
}

#[tokio::test]
async fn counts_each_advisory_found_once_however_many_artefacts_it_is_found_in() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let findings = PostgresFindings::new(pool().await);
    let before = findings.advisories_found().await.unwrap();
    let (first, second) = (unique("sha256:counted"), unique("sha256:counted"));
    let (shared, alone) = (unique("GHSA-shared"), unique("GHSA-alone"));

    findings
        .replace(
            &first,
            1,
            &[finding(&first, &shared), finding(&first, &alone)],
        )
        .await
        .unwrap();
    findings
        .replace(&second, 1, &[finding(&second, &shared)])
        .await
        .unwrap();

    assert_eq!(findings.advisories_found().await.unwrap(), before + 2);
}

#[tokio::test]
async fn an_advisory_no_longer_found_anywhere_is_no_longer_counted() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let findings = PostgresFindings::new(pool().await);
    let before = findings.advisories_found().await.unwrap();
    let digest = unique("sha256:cleared");
    findings
        .replace(&digest, 1, &[finding(&digest, &unique("GHSA-cleared"))])
        .await
        .unwrap();

    findings.replace(&digest, 1, &[]).await.unwrap();

    assert_eq!(findings.advisories_found().await.unwrap(), before);
}

#[tokio::test]
async fn an_ecosystem_is_held_once_a_feed_synced_files_an_advisory_under_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.unwrap();
    let feed = unique("test");
    sets.record(set, &feed, &[advisory_on(&unique("pkg"))])
        .await
        .unwrap();
    sets.refreshed(&feed, time::OffsetDateTime::now_utc())
        .await
        .unwrap();

    let held = PostgresAdvisoryRanges::new(pool)
        .held_among(&["npm".to_owned(), unique("Ecosystem")])
        .await
        .unwrap();

    assert_eq!(held, ["npm"]);
}

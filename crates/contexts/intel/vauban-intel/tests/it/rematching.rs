//! On a feed-sync commit, the changed advisories alone are matched again across every recorded
//! artefact, and nothing else is enqueued.

use crate::THE_ADVISORY_SET;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{CompositionQuality, Licence};
use vauban_composition::domain::{Component, Composition, Occurrence, PackageType};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::application::port::{AdvisorySets, Findings};
use vauban_intel::application::rematch_advisories;
use vauban_intel::domain::{Advisory, Finding};
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_storage::contract::Digest;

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

fn digest() -> Digest {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
        .parse()
        .expect("a well-formed digest")
}

/// An artefact composition recorded holding `package` at version 1.0.0.
async fn recorded_holding(pool: &PgPool, package: &str) -> String {
    let artefact = digest();
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: vec![Occurrence {
            component: Component {
                package_type: PackageType::Npm,
                namespace: None,
                name: package.to_owned(),
                version: "1.0.0".to_owned(),
                architecture: None,
                distro: None,
                licence: Licence::Undetermined,
                source: None,
            },
            path: format!("/app/node_modules/{package}/package.json"),
            layer: digest(),
        }],
    };
    PostgresCompositionRecords::new(pool.clone())
        .record("team/app", &artefact, &composition)
        .await
        .expect("the composition is recorded");
    artefact.to_string()
}

/// `id` on `package`, affecting every version before `fixed`, as modified at `modified`.
fn advisory(id: &str, package: &str, fixed: &str, modified: &str) -> Advisory {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "{modified}",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "{fixed}" }}] }}] }}] }}"#
    );
    Advisory::from_osv(json.as_bytes()).expect("an OSV record")
}

/// Commits `advisories` from `feed` as one advisory set, and answers its version.
async fn committed(pool: &PgPool, feed: &str, advisories: &[Advisory]) -> i64 {
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(set, feed, advisories)
        .await
        .expect("advisories are kept");
    sets.commit(set).await.expect("the set commits")
}

async fn rematched(pool: &PgPool) -> Vec<(i64, Vec<String>)> {
    rematch_advisories(
        &PostgresAdvisorySets::new(pool.clone()),
        &PostgresCompositionRecords::new(pool.clone()),
        &PostgresFindings::new(pool.clone()),
    )
    .await
    .expect("every input is readable")
    .into_iter()
    .map(|rematched| (rematched.advisory_set, rematched.touched))
    .collect()
}

async fn findings_of(pool: &PgPool, artefact: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT advisory_id FROM finding WHERE artefact_digest = $1 ORDER BY advisory_id",
    )
    .bind(artefact)
    .fetch_all(pool)
    .await
    .expect("findings are readable")
}

#[tokio::test]
async fn a_new_advisory_finds_the_artefacts_already_recorded_with_its_package() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let artefact = recorded_holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn an_advisory_that_no_longer_affects_the_version_takes_its_finding_away() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let artefact = recorded_holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "0.9.0",
            "2026-12-02T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool).await;

    assert!(findings_of(&pool, &artefact).await.is_empty());
}

#[tokio::test]
async fn answers_the_artefacts_whose_findings_changed_under_each_set() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let artefact = recorded_holding(&pool, &package).await;
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    let answered = rematched(&pool).await;

    assert!(answered.contains(&(set, vec![artefact])));
}

#[tokio::test]
async fn leaves_the_findings_of_advisories_the_set_did_not_change_alone() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let artefact = recorded_holding(&pool, &package).await;
    let kept = Finding {
        artefact_digest: artefact.clone(),
        component_purl: format!("pkg:npm/{package}@1.0.0"),
        path: format!("/app/node_modules/{package}/package.json"),
        feed: unique("other-feed"),
        advisory_id: "GHSA-KEPT".to_owned(),
        severity: None,
        fixed_version: None,
    };
    PostgresFindings::new(pool.clone())
        .replace(&artefact, &[kept])
        .await
        .expect("the finding is kept");
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool).await;

    assert_eq!(
        findings_of(&pool, &artefact).await,
        vec!["GHSA-1", "GHSA-KEPT"]
    );
}

#[tokio::test]
async fn a_delta_run_again_after_a_crash_changes_nothing() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let artefact = recorded_holding(&pool, &package).await;
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool).await;
    sqlx::query("UPDATE advisory_set SET rematched_at = NULL WHERE version = $1")
        .bind(set)
        .execute(&pool)
        .await
        .expect("the delta is forgotten, as a crash before its mark would leave it");

    rematched(&pool).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn a_delta_already_run_is_not_run_again() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    recorded_holding(&pool, &package).await;
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool).await;

    let again = rematched(&pool).await;

    assert!(again.iter().all(|(version, _)| *version != set));
}

#[tokio::test]
async fn a_commit_whose_delta_never_ran_is_matched_by_the_next_run() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let artefact = recorded_holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    committed(
        &pool,
        &unique("feed"),
        &[advisory(
            "GHSA-2",
            &unique("pkg"),
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

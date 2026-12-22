//! The advisories filed against the packages an audit names, kept to those that affect a version
//! it asks about, as matching decides it.

use std::collections::HashMap;

use crate::THE_ADVISORY_SET;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::AdvisoriesAffecting;
use vauban_intel::application::port::AdvisorySets;
use vauban_intel::contract::{
    AffectedRange, AffectedUpTo, AskedPackage, PackageAdvisories, PackageAdvisory,
};
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFiledAdvisories};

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

fn osv(json: serde_json::Value) -> Advisory {
    Advisory::from_osv(json.to_string().as_bytes()).expect("an OSV record")
}

/// A record against `package` with `events` as its one range, and `rest` of its fields.
fn filed(id: &str, package: &str, events: serde_json::Value, rest: serde_json::Value) -> Advisory {
    let mut record = serde_json::json!({
        "id": id,
        "modified": "2026-12-01T00:00:00Z",
        "affected": [{
            "package": { "ecosystem": "npm", "name": package },
            "ranges": [{ "type": "SEMVER", "events": events }],
        }],
    });
    record
        .as_object_mut()
        .expect("a record is an object")
        .extend(rest.as_object().expect("the rest is an object").clone());
    osv(record)
}

fn below(fixed: &str) -> serde_json::Value {
    serde_json::json!([{ "introduced": "0" }, { "fixed": fixed }])
}

/// Keeps each feed's records in one committed advisory set.
async fn kept(pool: &PgPool, feeds: &[(&str, Vec<Advisory>)]) {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    for (feed, advisories) in feeds {
        sets.record(set, feed, advisories)
            .await
            .expect("the records are kept");
    }
    sets.commit(set).await.expect("the set commits");
}

async fn affecting(
    pool: &PgPool,
    asked: &[(&str, &[&str])],
) -> HashMap<String, Vec<PackageAdvisory>> {
    let asked: Vec<AskedPackage> = asked
        .iter()
        .map(|(name, versions)| AskedPackage {
            name: (*name).to_owned(),
            versions: versions
                .iter()
                .map(|version| (*version).to_owned())
                .collect(),
        })
        .collect();
    AdvisoriesAffecting::new(PostgresFiledAdvisories::new(pool.clone()))
        .affecting("npm", &asked)
        .await
        .expect("the advisories are readable")
}

async fn ids_affecting(pool: &PgPool, package: &str, versions: &[&str]) -> Vec<String> {
    let mut ids: Vec<String> = affecting(pool, &[(package, versions)])
        .await
        .remove(package)
        .unwrap_or_default()
        .into_iter()
        .map(|advisory| advisory.id)
        .collect();
    ids.sort();
    ids
}

fn range(introduced: &str, up_to: AffectedUpTo) -> AffectedRange {
    AffectedRange {
        introduced: introduced.to_owned(),
        up_to,
    }
}

#[tokio::test]
async fn lists_an_advisory_whose_range_holds_a_version_asked_as_its_feed_states_it() {
    let pool = pool().await;
    let package = unique("left-pad");
    let id = unique("GHSA");
    kept(
        &pool,
        &[(
            "osv",
            vec![filed(
                &id,
                &package,
                below("1.3.0"),
                serde_json::json!({
                    "summary": "left-pad pads too far",
                    "database_specific": { "severity": "MODERATE" },
                    "references": [
                        { "type": "WEB", "url": "https://example.test/web" },
                        { "type": "ADVISORY", "url": "https://example.test/advisory" },
                    ],
                }),
            )],
        )],
    )
    .await;

    let answer = affecting(&pool, &[(&package, &["1.2.0"])]).await;

    assert_eq!(
        answer.get(&package),
        Some(&vec![PackageAdvisory {
            id,
            title: "left-pad pads too far".to_owned(),
            severity: Some("MODERATE".to_owned()),
            url: Some("https://example.test/advisory".to_owned()),
            ranges: vec![range("0", AffectedUpTo::Fixed("1.3.0".to_owned()))],
        }])
    );
}

#[tokio::test]
async fn lists_nothing_for_a_package_whose_versions_asked_are_all_fixed() {
    let pool = pool().await;
    let package = unique("left-pad");
    kept(
        &pool,
        &[(
            "osv",
            vec![filed(
                &unique("GHSA"),
                &package,
                below("1.3.0"),
                serde_json::json!({}),
            )],
        )],
    )
    .await;

    let answer = affecting(&pool, &[(&package, &["1.3.0", "2.0.0"])]).await;

    assert_eq!(answer.get(&package), None);
}

#[tokio::test]
async fn holds_the_last_affected_version_affected_and_the_next_one_not() {
    let pool = pool().await;
    let package = unique("left-pad");
    let id = unique("GHSA");
    let events = serde_json::json!([{ "introduced": "1.0.0" }, { "last_affected": "1.2.0" }]);
    kept(
        &pool,
        &[(
            "osv",
            vec![filed(&id, &package, events, serde_json::json!({}))],
        )],
    )
    .await;

    assert_eq!(
        ids_affecting(&pool, &package, &["1.2.0"]).await,
        vec![id.clone()]
    );
    assert_eq!(
        ids_affecting(&pool, &package, &["1.2.1"]).await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn holds_every_version_from_an_open_range_introduced_affected() {
    let pool = pool().await;
    let package = unique("left-pad");
    let id = unique("GHSA");
    let events = serde_json::json!([{ "introduced": "2.0.0" }]);
    kept(
        &pool,
        &[(
            "osv",
            vec![filed(&id, &package, events, serde_json::json!({}))],
        )],
    )
    .await;

    assert_eq!(
        ids_affecting(&pool, &package, &["9.0.0"]).await,
        vec![id.clone()]
    );
    assert_eq!(
        ids_affecting(&pool, &package, &["1.9.9"]).await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn lists_every_range_an_advisory_holds_against_the_package() {
    let pool = pool().await;
    let package = unique("left-pad");
    let events = serde_json::json!([
        { "introduced": "0" }, { "fixed": "1.0.1" },
        { "introduced": "2.0.0" }, { "last_affected": "2.0.4" },
    ]);
    kept(
        &pool,
        &[(
            "osv",
            vec![filed(
                &unique("GHSA"),
                &package,
                events,
                serde_json::json!({}),
            )],
        )],
    )
    .await;

    let answer = affecting(&pool, &[(&package, &["2.0.0"])]).await;

    assert_eq!(
        answer[&package][0].ranges,
        vec![
            range("0", AffectedUpTo::Fixed("1.0.1".to_owned())),
            range("2.0.0", AffectedUpTo::LastAffected("2.0.4".to_owned())),
        ]
    );
}

#[tokio::test]
async fn titles_an_advisory_without_a_summary_by_its_id_and_points_at_its_first_reference() {
    let pool = pool().await;
    let package = unique("left-pad");
    let id = unique("GHSA");
    let rest = serde_json::json!({
        "references": [
            { "type": "WEB", "url": "https://example.test/first" },
            { "type": "PACKAGE", "url": "https://example.test/second" },
        ],
    });
    kept(
        &pool,
        &[("osv", vec![filed(&id, &package, below("1.3.0"), rest)])],
    )
    .await;

    let advisory = affecting(&pool, &[(&package, &["1.0.0"])]).await[&package][0].clone();

    assert_eq!(
        (advisory.title, advisory.severity, advisory.url),
        (id, None, Some("https://example.test/first".to_owned()))
    );
}

#[tokio::test]
async fn points_nowhere_for_an_advisory_without_references() {
    let pool = pool().await;
    let package = unique("left-pad");
    kept(
        &pool,
        &[(
            "osv",
            vec![filed(
                &unique("GHSA"),
                &package,
                below("1.3.0"),
                serde_json::json!({}),
            )],
        )],
    )
    .await;

    let answer = affecting(&pool, &[(&package, &["1.0.0"])]).await;

    assert_eq!(answer[&package][0].url, None);
}

#[tokio::test]
async fn answers_for_a_scoped_package_by_its_full_name() {
    let pool = pool().await;
    let package = format!("@{}/pad", unique("scope"));
    let id = unique("GHSA");
    kept(
        &pool,
        &[(
            "osv",
            vec![filed(&id, &package, below("1.3.0"), serde_json::json!({}))],
        )],
    )
    .await;

    assert_eq!(ids_affecting(&pool, &package, &["1.0.0"]).await, vec![id]);
}

#[tokio::test]
async fn answers_for_each_package_asked_at_once() {
    let pool = pool().await;
    let (first, second) = (unique("left-pad"), unique("right-pad"));
    let (first_id, second_id) = (unique("GHSA"), unique("GHSA"));
    kept(
        &pool,
        &[(
            "osv",
            vec![
                filed(&first_id, &first, below("1.3.0"), serde_json::json!({})),
                filed(&second_id, &second, below("1.3.0"), serde_json::json!({})),
            ],
        )],
    )
    .await;

    let answer = affecting(&pool, &[(&first, &["1.0.0"]), (&second, &["1.1.0"])]).await;

    assert_eq!(
        (answer[&first][0].id.clone(), answer[&second][0].id.clone()),
        (first_id, second_id)
    );
}

#[tokio::test]
async fn lists_an_advisory_two_feeds_keep_once() {
    let pool = pool().await;
    let package = unique("left-pad");
    let id = unique("GHSA");
    let record = || filed(&id, &package, below("1.3.0"), serde_json::json!({}));
    kept(&pool, &[("osv", vec![record()]), ("ghsa", vec![record()])]).await;

    assert_eq!(ids_affecting(&pool, &package, &["1.0.0"]).await, vec![id]);
}

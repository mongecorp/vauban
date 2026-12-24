//! The advisories an id names: its own record in each feed that keeps it, and every record that
//! aliases it, whatever case its prefix is typed in.

use std::collections::HashMap;

use crate::THE_ADVISORY_SET;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_intel::application::port::{
    AdvisoryReference, AdvisoryResolution, AdvisorySets, CveOfAdvisories, FeedListings,
    ResolvedAdvisory,
};
use vauban_intel::contract::{AdvisoryRecords, NamedRecord};
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::{PostgresAdvisoryResolution, PostgresAdvisorySets};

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

fn record(id: &str, aliases: &[&str]) -> Advisory {
    osv(serde_json::json!({
        "id": id,
        "modified": "2026-12-01T00:00:00Z",
        "aliases": aliases,
        "affected": [],
    }))
}

/// A record as a distribution writes it: it names the vulnerabilities it comes from as `upstream`.
fn coming_from(id: &str, upstream: &[&str]) -> Advisory {
    osv(serde_json::json!({
        "id": id,
        "modified": "2026-12-01T00:00:00Z",
        "upstream": upstream,
        "affected": [],
    }))
}

fn withdrawn(id: &str) -> Advisory {
    osv(serde_json::json!({
        "id": id,
        "modified": "2026-12-01T00:00:00Z",
        "withdrawn": "2026-12-02T00:00:00Z",
        "affected": [],
    }))
}

fn osv(json: serde_json::Value) -> Advisory {
    Advisory::from_osv(json.to_string().as_bytes()).expect("an OSV record")
}

/// Keeps each feed's records in one committed advisory set.
async fn kept(pool: &PgPool, feeds: &[(&str, Vec<Advisory>)]) {
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    for (feed, advisories) in feeds {
        sets.record(set, feed, advisories)
            .await
            .expect("the records are kept");
    }
    sets.commit(set).await.expect("the set commits");
}

fn reference(feed: &str, id: &str) -> ResolvedAdvisory {
    ResolvedAdvisory {
        advisory: AdvisoryReference {
            feed: feed.to_owned(),
            id: id.to_owned(),
        },
        is_withdrawn: false,
        is_no_longer_listed: false,
    }
}

/// Records that `feed` no longer lists `id`.
async fn no_longer_listed(pool: &PgPool, feed: &str, id: &str) {
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.no_longer_listed(set, feed, &[id.to_owned()])
        .await
        .expect("the unlisted advisories are recorded");
    sets.commit(set).await.expect("the set commits");
}

async fn resolved(pool: &PgPool, id: &str) -> Vec<ResolvedAdvisory> {
    let mut resolved = PostgresAdvisoryResolution::new(pool.clone())
        .resolve(id)
        .await
        .expect("the advisories are readable");
    resolved.sort_by(|a, b| {
        (&a.advisory.feed, &a.advisory.id).cmp(&(&b.advisory.feed, &b.advisory.id))
    });
    resolved
}

#[tokio::test]
async fn resolves_an_id_to_its_own_record() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, ghsa) = (unique("feed"), format!("GHSA-{}", Uuid::now_v7().simple()));
    kept(&pool, &[(&feed, vec![record(&ghsa, &[])])]).await;

    assert_eq!(resolved(&pool, &ghsa).await, vec![reference(&feed, &ghsa)]);
}

#[tokio::test]
async fn resolves_a_cve_to_every_record_that_aliases_it_across_feeds() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (github, debian) = (unique("feed-a"), unique("feed-b"));
    let cve = format!("CVE-2026-{}", Uuid::now_v7().as_u128() % 10_000_000);
    let (ghsa, dsa) = (unique("GHSA"), unique("DSA"));
    kept(
        &pool,
        &[
            (&github, vec![record(&ghsa, &[&cve])]),
            (&debian, vec![record(&dsa, &[&cve])]),
        ],
    )
    .await;

    assert_eq!(
        resolved(&pool, &cve).await,
        vec![reference(&github, &ghsa), reference(&debian, &dsa)]
    );
}

#[tokio::test]
async fn resolves_a_cve_to_every_record_that_comes_from_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (github, distribution) = (unique("feed-a"), unique("feed-b"));
    let cve = format!("CVE-2026-{}", Uuid::now_v7().as_u128() % 10_000_000);
    let (ghsa, alone, gathering) = (unique("GHSA"), unique("ALPINE"), unique("DSA"));
    kept(
        &pool,
        &[
            (&github, vec![record(&ghsa, &[&cve])]),
            (
                &distribution,
                vec![
                    coming_from(&alone, &[&cve]),
                    coming_from(&gathering, &["CVE-2020-1", &cve]),
                ],
            ),
        ],
    )
    .await;

    assert_eq!(
        resolved(&pool, &cve).await,
        vec![
            reference(&github, &ghsa),
            reference(&distribution, &alone),
            reference(&distribution, &gathering),
        ]
    );
}

#[tokio::test]
async fn finds_a_record_whatever_case_its_prefix_is_typed_in() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = unique("feed");
    let cve = format!("CVE-2026-{}", Uuid::now_v7().as_u128() % 10_000_000);
    let ghsa = format!("GHSA-{}", Uuid::now_v7().simple());
    kept(&pool, &[(&feed, vec![record(&ghsa, &[&cve])])]).await;

    assert_eq!(
        (
            resolved(&pool, &cve.to_lowercase()).await,
            resolved(&pool, &format!("ghsa-{}", &ghsa[5..])).await
        ),
        (vec![reference(&feed, &ghsa)], vec![reference(&feed, &ghsa)])
    );
}

#[tokio::test]
async fn resolves_nothing_for_an_id_no_feed_knows() {
    let pool = pool().await;

    assert_eq!(resolved(&pool, &unique("CVE")).await, vec![]);
}

#[tokio::test]
async fn marks_a_record_its_feed_withdrew() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, ghsa) = (unique("feed"), format!("GHSA-{}", Uuid::now_v7().simple()));
    kept(&pool, &[(&feed, vec![withdrawn(&ghsa)])]).await;

    assert_eq!(
        resolved(&pool, &ghsa).await,
        vec![ResolvedAdvisory {
            is_withdrawn: true,
            ..reference(&feed, &ghsa)
        }]
    );
}

#[tokio::test]
async fn marks_a_record_its_feed_no_longer_lists() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, ghsa) = (unique("feed"), format!("GHSA-{}", Uuid::now_v7().simple()));
    kept(&pool, &[(&feed, vec![record(&ghsa, &[])])]).await;
    no_longer_listed(&pool, &feed, &ghsa).await;

    assert_eq!(
        resolved(&pool, &ghsa).await,
        vec![ResolvedAdvisory {
            is_no_longer_listed: true,
            ..reference(&feed, &ghsa)
        }]
    );
}

#[tokio::test]
async fn keeps_listed_the_record_another_feed_still_lists() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (dropping, keeping) = (unique("feed"), unique("feed"));
    let ghsa = format!("GHSA-{}", Uuid::now_v7().simple());
    kept(
        &pool,
        &[
            (&dropping, vec![record(&ghsa, &[])]),
            (&keeping, vec![record(&ghsa, &[])]),
        ],
    )
    .await;
    no_longer_listed(&pool, &dropping, &ghsa).await;

    let mut expected = vec![
        ResolvedAdvisory {
            is_no_longer_listed: true,
            ..reference(&dropping, &ghsa)
        },
        reference(&keeping, &ghsa),
    ];
    expected.sort_by(|a, b| a.advisory.feed.cmp(&b.advisory.feed));
    assert_eq!(resolved(&pool, &ghsa).await, expected);
}

#[tokio::test]
async fn never_marks_a_record_whose_withdrawal_is_null_as_withdrawn() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, ghsa) = (unique("feed"), format!("GHSA-{}", Uuid::now_v7().simple()));
    let record = osv(serde_json::json!({
        "id": ghsa,
        "modified": "2026-12-01T00:00:00Z",
        "withdrawn": null,
        "affected": [],
    }));
    kept(&pool, &[(&feed, vec![record])]).await;

    assert_eq!(resolved(&pool, &ghsa).await, vec![reference(&feed, &ghsa)]);
}

#[tokio::test]
async fn reads_the_one_cve_an_advisory_comes_from_by_either_field() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = unique("feed");
    let (aliasing, coming, gathering) = (unique("GHSA"), unique("CGA"), unique("DSA"));
    let (listless, itself) = (unique("DLA"), "CVE-2026-1".to_owned());
    let without_a_list = osv(serde_json::json!({
        "id": listless, "modified": "2026-12-01T00:00:00Z", "upstream": null, "affected": [],
    }));
    kept(
        &pool,
        &[(
            &feed,
            vec![
                record(&aliasing, &["CVE-2026-1"]),
                coming_from(&coming, &["CVE-2026-2", "GHSA-7fh5-64p2-3v2j"]),
                coming_from(&gathering, &["CVE-2026-1", "CVE-2026-2"]),
                without_a_list,
                record(&itself, &[]),
            ],
        )],
    )
    .await;
    let kept_in_feed = |id: &String| reference(&feed, id).advisory;
    let asked = [&aliasing, &coming, &gathering, &listless, &itself].map(kept_in_feed);

    let cves = PostgresAdvisoryResolution::new(pool)
        .cve_of(&asked)
        .await
        .expect("the advisories are readable");

    assert_eq!(
        cves,
        HashMap::from([
            (kept_in_feed(&aliasing), "CVE-2026-1".to_owned()),
            (kept_in_feed(&coming), "CVE-2026-2".to_owned()),
        ])
    );
}

#[tokio::test]
async fn another_context_reads_the_records_a_cve_names_across_feeds() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (github, debian) = (unique("feed-a"), unique("feed-b"));
    let cve = format!("CVE-2026-{}", Uuid::now_v7().as_u128() % 10_000_000);
    let (ghsa, dsa) = (unique("GHSA"), unique("DSA"));
    kept(
        &pool,
        &[
            (&github, vec![record(&ghsa, &[&cve])]),
            (&debian, vec![record(&dsa, &[&cve])]),
        ],
    )
    .await;

    let named = PostgresAdvisoryResolution::new(pool)
        .named(&cve)
        .await
        .expect("the records are readable");

    let ids: Vec<String> = named.into_iter().map(|record| record.id).collect();
    assert_eq!(ids, vec![ghsa, dsa]);
}

#[tokio::test]
async fn a_record_named_by_one_cve_says_every_other_id_it_stands_for() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = unique("feed-a");
    let waived = format!("CVE-2026-{}", Uuid::now_v7().as_u128() % 10_000_000);
    let other = format!("CVE-2027-{}", Uuid::now_v7().as_u128() % 10_000_000);
    let ghsa = unique("GHSA");
    kept(&pool, &[(&feed, vec![record(&ghsa, &[&waived, &other])])]).await;

    let named = PostgresAdvisoryResolution::new(pool)
        .named(&waived)
        .await
        .expect("the records are readable");

    assert_eq!(
        named,
        vec![NamedRecord {
            id: ghsa,
            aliases: vec![waived, other],
            upstream: Vec::new(),
        }]
    );
}

#[tokio::test]
async fn another_context_reads_the_records_that_come_from_a_cve_and_all_they_come_from() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = unique("feed-a");
    let waived = format!("CVE-2026-{}", Uuid::now_v7().as_u128() % 10_000_000);
    let other = format!("CVE-2027-{}", Uuid::now_v7().as_u128() % 10_000_000);
    let dsa = unique("DSA");
    kept(
        &pool,
        &[(&feed, vec![coming_from(&dsa, &[&waived, &other])])],
    )
    .await;

    let named = PostgresAdvisoryResolution::new(pool)
        .named(&waived)
        .await
        .expect("the records are readable");

    assert_eq!(
        named,
        vec![NamedRecord {
            id: dsa,
            aliases: Vec::new(),
            upstream: vec![waived, other],
        }]
    );
}

#[tokio::test]
async fn another_context_reads_the_records_of_findings_by_their_ids_in_every_feed() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (first, second) = (unique("feed-a"), unique("feed-b"));
    let (alpine, debian) = (unique("ALPINE"), unique("DEBIAN"));
    kept(
        &pool,
        &[
            (&first, vec![coming_from(&alpine, &["CVE-2026-1"])]),
            (&second, vec![record(&debian, &["CVE-2026-2"])]),
        ],
    )
    .await;

    let mut recorded = PostgresAdvisoryResolution::new(pool)
        .recorded(&[debian.clone(), alpine.clone(), unique("ABSENT")])
        .await
        .expect("the records are readable");
    recorded.sort_by(|one, other| one.id.cmp(&other.id));

    assert_eq!(
        recorded,
        [
            NamedRecord {
                id: alpine,
                aliases: Vec::new(),
                upstream: vec!["CVE-2026-1".to_owned()],
            },
            NamedRecord {
                id: debian,
                aliases: vec!["CVE-2026-2".to_owned()],
                upstream: Vec::new(),
            },
        ]
    );
}

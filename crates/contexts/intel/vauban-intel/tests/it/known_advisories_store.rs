//! Every advisory kept, as PostgreSQL pages through them: the last modified first, by feed, by a
//! name given in full, and with the holdings each reaches among those asked for.

use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_intel::application::ExposureRefresh;
use vauban_intel::application::port::{
    AdvisorySets, Findings, KnownAdvisories, KnownAdvisory, KnownCursor, KnownFilter,
    RefreshExposure, RegisterScope,
};
use vauban_intel::contract::Scoring;
use vauban_intel::domain::{Advisory, Finding};
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisorySets, PostgresExposures, PostgresFindings, PostgresKnownAdvisories,
};
use vauban_registry::contract::{ArtefactHoldings, Holding, HoldingsError};
use vauban_storage::contract::Digest;

use crate::THE_ADVISORY_SET;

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

/// A record modified on the `day` of December 2026, with `more` members of its own.
fn modified_on(day: u8, id: &str, more: &str) -> Advisory {
    let record = format!(r#"{{ "id": "{id}", "modified": "2026-12-{day:02}T10:00:00Z"{more} }}"#);
    Advisory::from_osv(record.as_bytes()).expect("an OSV record")
}

fn affecting(package: &str) -> String {
    format!(
        r#", "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
             "ranges": [{{ "type": "SEMVER", "events": [{{ "introduced": "0" }}] }}] }}]"#
    )
}

async fn kept(pool: &PgPool, feed: &str, advisories: &[Advisory]) -> i64 {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set is open");
    sets.record(set, feed, advisories)
        .await
        .expect("the advisories are kept");
    sets.commit(set).await.expect("the set is committed")
}

fn from(feed: &str) -> KnownFilter {
    KnownFilter {
        feed: Some(feed.to_owned()),
        named: None,
    }
}

fn named(name: &str) -> KnownFilter {
    KnownFilter {
        named: Some(name.to_owned()),
        feed: None,
    }
}

async fn read(
    pool: &PgPool,
    filter: &KnownFilter,
    after: Option<&KnownCursor>,
    limit: usize,
) -> Vec<KnownAdvisory> {
    PostgresKnownAdvisories::new(pool.clone())
        .page(&RegisterScope::Install, filter, after, limit)
        .await
        .expect("the advisories are readable")
}

fn ids(advisories: &[KnownAdvisory]) -> Vec<&str> {
    advisories
        .iter()
        .map(|known| known.advisory.id.as_str())
        .collect()
}

#[tokio::test]
async fn reads_the_advisories_of_a_feed_the_last_modified_first() {
    let pool = pool().await;
    let feed = unique("feed");
    let records = [
        modified_on(2, "OSV-second", ""),
        modified_on(1, "OSV-first", ""),
        modified_on(3, "OSV-third", ""),
    ];
    kept(&pool, &feed, &records).await;

    let page = read(&pool, &from(&feed), None, 10).await;

    assert_eq!(ids(&page), ["OSV-third", "OSV-second", "OSV-first"]);
}

#[tokio::test]
async fn reads_on_after_a_page_even_among_advisories_modified_together() {
    let pool = pool().await;
    let feed = unique("feed");
    let records = ["OSV-1", "OSV-2", "OSV-3"].map(|id| modified_on(1, id, ""));
    kept(&pool, &feed, &records).await;

    let first = read(&pool, &from(&feed), None, 2).await;
    let after = first.last().map(KnownCursor::from);
    let second = read(&pool, &from(&feed), after.as_ref(), 2).await;

    assert_eq!(
        (ids(&first), ids(&second)),
        (vec!["OSV-3", "OSV-2"], vec!["OSV-1"])
    );
}

#[tokio::test]
async fn reads_every_feed_s_advisories_together_when_none_is_named() {
    let pool = pool().await;
    let (one, other) = (unique("feed"), unique("feed"));
    let far_ahead = |id: &str| {
        let record = format!(r#"{{ "id": "{id}", "modified": "2999-01-01T00:00:00Z" }}"#);
        Advisory::from_osv(record.as_bytes()).expect("an OSV record")
    };
    let (of_one, of_other) = (unique("OSV"), unique("OSV"));
    kept(&pool, &one, &[far_ahead(&of_one)]).await;
    kept(&pool, &other, &[far_ahead(&of_other)]).await;

    let page = read(&pool, &KnownFilter::default(), None, 1000).await;

    let ids = ids(&page);
    assert!(ids.contains(&of_one.as_str()) && ids.contains(&of_other.as_str()));
}

#[tokio::test]
async fn finds_an_advisory_by_its_id_however_its_prefix_is_typed() {
    let pool = pool().await;
    let id = unique("CVE-2026").to_uppercase();
    kept(&pool, &unique("feed"), &[modified_on(1, &id, "")]).await;

    let page = read(&pool, &named(&id.to_lowercase()), None, 10).await;

    assert_eq!(ids(&page), [id]);
}

#[tokio::test]
async fn finds_the_advisories_that_alias_a_cve_or_come_from_it() {
    let pool = pool().await;
    let cve = unique("CVE-2026").to_uppercase();
    let records = [
        modified_on(2, "OSV-aliasing", &format!(r#", "aliases": ["{cve}"]"#)),
        modified_on(1, "OSV-coming-from", &format!(r#", "upstream": ["{cve}"]"#)),
        modified_on(3, "OSV-other", ""),
    ];
    kept(&pool, &unique("feed"), &records).await;

    let page = read(&pool, &named(&cve), None, 10).await;

    assert_eq!(ids(&page), ["OSV-aliasing", "OSV-coming-from"]);
    assert!(page.iter().all(|known| known.cve.as_ref() == Some(&cve)));
}

#[tokio::test]
async fn finds_the_advisories_that_affect_a_package_once_each() {
    let pool = pool().await;
    let package = unique("left-pad");
    let records = [
        modified_on(1, "OSV-against", &affecting(&package)),
        modified_on(2, "OSV-other", &affecting(&unique("right-pad"))),
    ];
    kept(&pool, &unique("feed"), &records).await;

    let page = read(&pool, &named(&package), None, 10).await;

    assert_eq!(ids(&page), ["OSV-against"]);
}

#[tokio::test]
async fn reads_on_after_a_page_of_what_a_name_finds_within_one_feed() {
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("left-pad"));
    let records =
        [1, 2, 3].map(|day| modified_on(day, &format!("OSV-{day}"), &affecting(&package)));
    kept(&pool, &feed, &records).await;
    kept(&pool, &unique("feed"), &records).await;
    let filter = KnownFilter {
        feed: Some(feed),
        ..named(&package)
    };

    let first = read(&pool, &filter, None, 2).await;
    let after = first.last().map(KnownCursor::from);
    let second = read(&pool, &filter, after.as_ref(), 2).await;

    assert_eq!(
        (ids(&first), ids(&second)),
        (vec!["OSV-3", "OSV-2"], vec!["OSV-1"])
    );
}

#[tokio::test]
async fn counts_the_advisories_of_a_feed_and_those_a_name_finds() {
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("left-pad"));
    let records = [
        modified_on(1, "OSV-1", &affecting(&package)),
        modified_on(1, "OSV-2", ""),
    ];
    kept(&pool, &feed, &records).await;
    let known = PostgresKnownAdvisories::new(pool);

    let of_feed = known.total(&from(&feed)).await.expect("they are counted");
    let of_package = known
        .total(&named(&package))
        .await
        .expect("they are counted");

    assert_eq!((of_feed, of_package), (2, 1));
}

#[tokio::test]
async fn names_each_feed_an_advisory_is_kept_from() {
    let pool = pool().await;
    let feed = unique("feed");
    kept(&pool, &feed, &[modified_on(1, "OSV-1", "")]).await;

    let feeds = PostgresKnownAdvisories::new(pool)
        .feeds()
        .await
        .expect("the feeds are readable");

    assert_eq!(feeds.iter().filter(|each| **each == feed).count(), 1);
}

#[tokio::test]
async fn gives_what_the_record_states_and_whether_its_feed_withdrew_it() {
    let pool = pool().await;
    let feed = unique("feed");
    let stated = r#", "summary": "A flaw.", "withdrawn": "2026-12-05T10:00:00Z",
                     "database_specific": { "severity": "HIGH" }"#;
    kept(&pool, &feed, &[modified_on(4, "OSV-1", stated)]).await;

    let page = read(&pool, &from(&feed), None, 10).await;

    let known = page.first().expect("the advisory is read");
    assert_eq!(
        (
            known.summary.as_deref(),
            known.severity.as_deref(),
            known.scoring,
            known.modified,
            known.is_withdrawn,
            known.is_no_longer_listed,
        ),
        (
            Some("A flaw."),
            Some("HIGH"),
            Scoring::NoneStated,
            datetime!(2026-12-04 10:00 UTC),
            true,
            false,
        )
    );
}

#[tokio::test]
async fn gives_how_the_details_start_where_the_record_has_no_summary() {
    let pool = pool().await;
    let feed = unique("feed");
    let details = format!(r#", "details": "A flaw in openssl. {}""#, "x".repeat(1000));
    kept(&pool, &feed, &[modified_on(1, "OSV-1", &details)]).await;

    let page = read(&pool, &from(&feed), None, 10).await;

    let summary = page[0].summary.as_deref().unwrap_or_default();
    assert!(summary.starts_with("A flaw in openssl."), "{summary}");
    assert_eq!(summary.len(), 400);
}

/// The artefact is held twice under one authority, and once under another.
struct HeldUnder(Uuid, Uuid);

impl ArtefactHoldings for HeldUnder {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        let holding = |repository: &str, authority| Holding {
            digest: digests[0].clone(),
            repository: repository.to_owned(),
            authority,
            is_released: false,
            aged_from: OffsetDateTime::UNIX_EPOCH,
        };
        Ok(vec![
            holding("team/app", self.0),
            holding("team/mirror", self.0),
            holding("other/app", self.1),
        ])
    }
}

async fn found_in_an_artefact(pool: &PgPool, feed: &str, advisory: &str, held: HeldUnder) {
    let digest = format!(
        "sha256:{}{}",
        Uuid::now_v7().simple(),
        Uuid::now_v7().simple()
    );
    let finding = Finding {
        artefact_digest: digest.clone(),
        component_purl: "pkg:npm/left-pad@1.0.0".to_owned(),
        path: "/app/package.json".to_owned(),
        feed: feed.to_owned(),
        advisory_id: advisory.to_owned(),
        severity: None,
        scoring: Scoring::NoneStated,
        fixed_version: None,
        is_version_compared: true,
    };
    PostgresFindings::new(pool.clone())
        .replace(&digest, 1, &[finding])
        .await
        .expect("the finding is kept");
    ExposureRefresh {
        holdings: held,
        exposures: PostgresExposures::new(pool.clone()),
    }
    .refresh_exposure(&digest)
    .await
    .expect("what the artefact reaches is kept");
}

#[tokio::test]
async fn counts_the_holdings_an_advisory_reaches_among_those_asked_for_alone() {
    let pool = pool().await;
    let feed = unique("feed");
    let (readable, unreadable) = (Uuid::now_v7(), Uuid::now_v7());
    let records = [
        modified_on(2, "OSV-found", ""),
        modified_on(1, "OSV-not-found", ""),
    ];
    kept(&pool, &feed, &records).await;
    found_in_an_artefact(&pool, &feed, "OSV-found", HeldUnder(readable, unreadable)).await;
    let known = PostgresKnownAdvisories::new(pool);

    let mut reached = Vec::new();
    for scope in [
        RegisterScope::Install,
        RegisterScope::Authorities(vec![readable]),
        RegisterScope::Authorities(vec![]),
    ] {
        let page = known
            .page(&scope, &from(&feed), None, 10)
            .await
            .expect("the advisories are readable");
        reached.push(page.iter().map(|known| known.affected).collect::<Vec<_>>());
    }

    assert_eq!(reached, [[3, 0], [2, 0], [0, 0]]);
}

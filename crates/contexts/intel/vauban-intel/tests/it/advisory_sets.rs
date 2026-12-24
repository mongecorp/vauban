use crate::THE_ADVISORY_SET;

use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_intel::application::port::{AdvisorySets, FeedRefresh};
use vauban_intel::contract::{
    AdvisorySetChanges, CHANGED_ADVISORIES_LISTED, ChangedAdvisory, CurrentAdvisorySet, SetChanges,
};
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const REFRESHED_AT: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn new_feed() -> String {
    format!("test:{}", Uuid::now_v7().simple())
}

fn osv(id: &str, modified: &str, fixed: &str) -> Advisory {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "{modified}",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "left-pad" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "{fixed}" }}] }}] }}] }}"#
    );
    Advisory::from_osv(json.as_bytes()).expect("an OSV record")
}

async fn fixed_versions_kept(pool: &PgPool, feed: &str, id: &str) -> Vec<Option<String>> {
    sqlx::query_scalar("SELECT fixed FROM advisory_range WHERE feed = $1 AND advisory_id = $2")
        .bind(feed)
        .bind(id)
        .fetch_all(pool)
        .await
        .expect("ranges are readable")
}

#[tokio::test]
async fn a_sync_that_changes_advisories_commits_the_next_advisory_set() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let committed = sets.current().await.unwrap();
    let feed = new_feed();
    let set = sets.open().await.unwrap();
    sets.record(set, &feed, &[osv("OSV-1", "2026-11-30T10:00:00Z", "1.0.1")])
        .await
        .unwrap();
    assert_eq!(sets.commit(set).await.unwrap(), committed + 1);
}

#[tokio::test]
async fn a_sync_that_changes_nothing_keeps_the_advisory_set() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let feed = new_feed();
    let advisory = osv("OSV-1", "2026-11-30T10:00:00Z", "1.0.1");
    let first = sets.open().await.unwrap();
    sets.record(first, &feed, std::slice::from_ref(&advisory))
        .await
        .unwrap();
    let committed = sets.commit(first).await.unwrap();
    let second = sets.open().await.unwrap();
    sets.record(second, &feed, &[advisory]).await.unwrap();
    assert_eq!(sets.commit(second).await.unwrap(), committed);
}

#[tokio::test]
async fn an_advisory_the_feed_modified_since_replaces_its_ranges() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let feed = new_feed();
    let set = sets.open().await.unwrap();
    sets.record(set, &feed, &[osv("OSV-1", "2026-11-30T10:00:00Z", "1.0.1")])
        .await
        .unwrap();
    sets.record(set, &feed, &[osv("OSV-1", "2026-12-01T10:00:00Z", "1.0.2")])
        .await
        .unwrap();
    assert_eq!(
        fixed_versions_kept(&pool, &feed, "OSV-1").await,
        vec![Some("1.0.2".to_owned())]
    );
}

#[tokio::test]
async fn an_older_record_never_replaces_a_newer_one() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let feed = new_feed();
    let set = sets.open().await.unwrap();
    sets.record(set, &feed, &[osv("OSV-1", "2026-12-01T10:00:00Z", "1.0.2")])
        .await
        .unwrap();
    sets.record(set, &feed, &[osv("OSV-1", "2026-11-30T10:00:00Z", "1.0.1")])
        .await
        .unwrap();
    assert_eq!(
        fixed_versions_kept(&pool, &feed, "OSV-1").await,
        vec![Some("1.0.2".to_owned())]
    );
}

#[tokio::test]
async fn an_interrupted_sync_resumes_in_the_set_it_opened() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let feed = new_feed();
    let interrupted = sets.open().await.unwrap();
    sets.record(
        interrupted,
        &feed,
        &[osv("OSV-1", "2026-11-30T10:00:00Z", "1.0.1")],
    )
    .await
    .unwrap();
    let resumed = sets.open().await.unwrap();
    sets.commit(resumed).await.unwrap();
    assert_eq!(resumed, interrupted);
}

#[tokio::test]
async fn records_when_a_feed_was_last_refreshed() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let feed = new_feed();
    sets.refreshed(&feed, REFRESHED_AT).await.unwrap();
    assert_eq!(
        sets.last_refreshed(&feed).await.unwrap(),
        Some(REFRESHED_AT)
    );
}

#[tokio::test]
async fn the_least_recent_refresh_is_the_stalest_feeds() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let stalest = datetime!(1970-01-02 00:00 UTC);
    sets.refreshed(&new_feed(), stalest).await.unwrap();
    sets.refreshed(&new_feed(), REFRESHED_AT).await.unwrap();
    assert_eq!(sets.least_recent_refresh().await.unwrap(), Some(stalest));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn syncs_that_start_together_share_the_set_they_open() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let left_open = sets.open().await.unwrap();
    sets.record(
        left_open,
        &new_feed(),
        &[osv("OSV-1", "2026-11-30T10:00:00Z", "1.0.1")],
    )
    .await
    .unwrap();
    sets.commit(left_open).await.unwrap();

    let opening: Vec<_> = (0..20)
        .map(|_| {
            let sets = PostgresAdvisorySets::new(pool.clone());
            tokio::spawn(async move { sets.open().await.map_err(|error| error.to_string()) })
        })
        .collect();
    let mut opened = Vec::new();
    for opening in opening {
        opened.push(opening.await.expect("the task runs"));
    }

    assert_eq!(opened, vec![Ok(left_open + 1); 20]);
}

#[tokio::test]
async fn the_current_advisory_set_is_published_as_the_one_last_committed() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let set = sets.open().await.unwrap();
    sets.record(
        set,
        &new_feed(),
        &[osv("GHSA-0000-0000-0003", "2026-11-30T10:00:00Z", "1.0.1")],
    )
    .await
    .unwrap();
    let committed = sets.commit(set).await.unwrap();
    assert_eq!(CurrentAdvisorySet::version(&sets).await.unwrap(), committed);
}

#[tokio::test]
async fn when_the_stalest_feed_was_refreshed_is_published_as_kept() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    sets.refreshed(&new_feed(), datetime!(1970-01-02 00:00 UTC))
        .await
        .unwrap();
    assert_eq!(
        CurrentAdvisorySet::refreshed_at(&sets).await.unwrap(),
        sets.least_recent_refresh().await.unwrap()
    );
}

#[tokio::test]
async fn a_committed_set_s_changes_name_its_predecessor_and_the_advisories_it_changed() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let previous = CurrentAdvisorySet::version(&sets).await.unwrap();
    let feed = new_feed();
    let set = sets.open().await.unwrap();
    sets.record(
        set,
        &feed,
        &[osv("GHSA-0000-0000-0004", "2026-11-30T10:00:00Z", "1.0.1")],
    )
    .await
    .unwrap();
    let committed = sets.commit(set).await.unwrap();

    let changes = AdvisorySetChanges::of(&sets, committed).await.unwrap();

    assert_eq!(
        changes,
        Some(SetChanges {
            previous,
            changed: vec![ChangedAdvisory {
                feed,
                id: "GHSA-0000-0000-0004".to_owned(),
            }],
            changed_count: 1,
        })
    );
}

#[tokio::test]
async fn a_large_set_lists_its_first_advisories_by_feed_and_id_and_counts_them_all() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let feed = new_feed();
    let advisories: Vec<Advisory> = (0..150)
        .map(|n| osv(&format!("OSV-{n:03}"), "2026-11-30T10:00:00Z", "1.0.1"))
        .collect();
    let set = sets.open().await.unwrap();
    sets.record(set, &feed, &advisories).await.unwrap();
    let committed = sets.commit(set).await.unwrap();

    let changes = AdvisorySetChanges::of(&sets, committed)
        .await
        .unwrap()
        .expect("the set was committed");

    let listed: Vec<&str> = changes
        .changed
        .iter()
        .map(|changed| changed.id.as_str())
        .collect();
    let first_hundred: Vec<String> = (0..CHANGED_ADVISORIES_LISTED)
        .map(|n| format!("OSV-{n:03}"))
        .collect();
    assert_eq!(
        (listed, changes.changed_count),
        (first_hundred.iter().map(String::as_str).collect(), 150)
    );
}

#[tokio::test]
async fn a_set_never_committed_has_no_changes() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let beyond = CurrentAdvisorySet::version(&sets).await.unwrap() + 1_000;
    assert_eq!(AdvisorySetChanges::of(&sets, beyond).await.unwrap(), None);
}

#[tokio::test]
async fn lists_every_feed_with_when_it_last_refreshed() {
    let sets = PostgresAdvisorySets::new(pool().await);
    let feed = new_feed();
    sets.refreshed(&feed, REFRESHED_AT).await.unwrap();

    let refreshes = sets.refreshes().await.unwrap();

    assert!(refreshes.contains(&FeedRefresh {
        feed,
        last_refreshed_at: REFRESHED_AT,
    }));
}

#[tokio::test]
async fn the_current_advisory_set_is_named_with_when_it_was_committed() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let before = OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let set = sets.open().await.unwrap();
    sets.record(
        set,
        &new_feed(),
        &[osv("OSV-C", "2026-11-30T10:00:00Z", "1.0.1")],
    )
    .await
    .unwrap();
    sets.commit(set).await.unwrap();

    let committed_at = sets.current_committed_at().await.unwrap();

    assert!(committed_at.expect("a committed set") >= before);
}

//! A complete sync of a feed stops the advisories it no longer lists producing findings; a sync
//! that read the feed only in part, read nothing, or was refused by the limit stops none.

use crate::THE_ADVISORY_SET;

use std::io::Write;
use std::path::{Path, PathBuf};

use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_intel::application::{Dating, RefusedUnlisting, SyncError, SyncReport, sync_advisories};
use vauban_intel::domain::UnlistingLimit;
use vauban_intel::infrastructure::mirror::MirrorBundle;
use vauban_intel::infrastructure::postgres::PostgresAdvisorySets;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const NOW: OffsetDateTime = datetime!(2026-12-05 12:00 UTC);

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn osv(id: &str) -> String {
    format!(
        r#"{{ "id": "{id}", "modified": "2026-11-30T10:00:00Z",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "left-pad" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.1" }}] }}] }}] }}"#
    )
}

fn listing(ids: &[&str]) -> Vec<(String, String)> {
    ids.iter()
        .map(|id| (format!("{id}.json"), osv(id)))
        .collect()
}

fn new_feed() -> String {
    format!("test-{}", Uuid::now_v7().simple())
}

/// A bundle laid out as OSV publishes it, with one `all.zip` per feed named.
fn bundle_of(feeds: &[(&str, Vec<(String, String)>)]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("mirror-{}", Uuid::now_v7().simple()));
    for (feed, records) in feeds {
        std::fs::create_dir_all(root.join(feed)).expect("a writable temporary directory");
        let file = std::fs::File::create(root.join(feed).join("all.zip")).expect("a new archive");
        let mut archive = zip::ZipWriter::new(file);
        for (name, record) in records {
            archive
                .start_file(name.as_str(), zip::write::SimpleFileOptions::default())
                .expect("an entry");
            archive.write_all(record.as_bytes()).expect("a record");
        }
        archive.finish().expect("a finished archive");
    }
    root
}

async fn synced_with(
    pool: &PgPool,
    root: &Path,
    feeds: &[&str],
    limit: UnlistingLimit,
) -> Result<SyncReport, SyncError> {
    let sets = PostgresAdvisorySets::new(pool.clone());
    let feeds: Vec<String> = feeds.iter().map(|feed| (*feed).to_owned()).collect();
    sync_advisories(
        &sets,
        &sets,
        &MirrorBundle::new(root),
        &feeds,
        limit,
        Dating::Carried,
        NOW,
    )
    .await
}

async fn synced(pool: &PgPool, feeds: &[(&str, Vec<(String, String)>)]) -> SyncReport {
    let root = bundle_of(feeds);
    let names: Vec<&str> = feeds.iter().map(|(feed, _)| *feed).collect();
    synced_with(pool, &root, &names, UnlistingLimit::default())
        .await
        .expect("the bundle imports")
}

/// Whether `id` of `feed` still has the ranges it is matched by.
async fn is_matched(pool: &PgPool, feed: &str, id: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM advisory_range WHERE feed = $1 AND advisory_id = $2)",
    )
    .bind(feed)
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("the ranges are readable")
}

#[tokio::test]
async fn a_complete_sync_stops_an_advisory_its_feed_no_longer_lists_being_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    synced(&pool, &[(&feed, listing(&["OSV-A", "OSV-B"]))]).await;

    synced(&pool, &[(&feed, listing(&["OSV-A"]))]).await;

    assert_eq!(
        (
            is_matched(&pool, &feed, "OSV-A").await,
            is_matched(&pool, &feed, "OSV-B").await
        ),
        (true, false)
    );
}

#[tokio::test]
async fn an_advisory_no_longer_listed_is_marked_changed_in_the_set_the_sync_commits() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let first = synced(&pool, &[(&feed, listing(&["OSV-A", "OSV-B"]))]).await;

    let report = synced(&pool, &[(&feed, listing(&["OSV-A"]))]).await;

    assert!(report.advisory_set > first.advisory_set);
    let changed_in: i64 =
        sqlx::query_scalar("SELECT changed_in_set FROM advisory WHERE feed = $1 AND id = 'OSV-B'")
            .bind(&feed)
            .fetch_one(&pool)
            .await
            .expect("the advisory is kept");
    assert_eq!(changed_in, report.advisory_set);
}

#[tokio::test]
async fn a_sync_that_could_not_read_the_id_of_a_record_of_the_feed_stops_none_being_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    synced(&pool, &[(&feed, listing(&["OSV-A", "OSV-B"]))]).await;
    let mut partly_read = listing(&["OSV-A"]);
    partly_read.push(("broken.json".to_owned(), "not an OSV record".to_owned()));

    synced(&pool, &[(&feed, partly_read)]).await;

    assert!(is_matched(&pool, &feed, "OSV-B").await);
}

/// A record naming `id` whose rest cannot be read as an advisory.
fn unreadable_but_for_its_id(id: &str) -> (String, String) {
    (
        format!("{id}.json"),
        format!(r#"{{ "id": "{id}", "modified": "not a time" }}"#),
    )
}

#[tokio::test]
async fn a_sync_that_could_read_only_the_id_of_a_record_still_stops_what_the_feed_no_longer_lists()
{
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    synced(&pool, &[(&feed, listing(&["OSV-A", "OSV-B", "OSV-C"]))]).await;
    let mut partly_read = listing(&["OSV-A"]);
    partly_read.push(unreadable_but_for_its_id("OSV-B"));

    synced(&pool, &[(&feed, partly_read)]).await;

    assert!(!is_matched(&pool, &feed, "OSV-C").await);
}

#[tokio::test]
async fn an_advisory_whose_record_could_be_read_only_for_its_id_stays_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    synced(&pool, &[(&feed, listing(&["OSV-A", "OSV-B", "OSV-C"]))]).await;
    let mut partly_read = listing(&["OSV-A"]);
    partly_read.push(unreadable_but_for_its_id("OSV-B"));

    synced(&pool, &[(&feed, partly_read)]).await;

    assert!(is_matched(&pool, &feed, "OSV-B").await);
}

#[tokio::test]
async fn a_sync_of_a_feed_listing_nothing_stops_none_being_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    synced(&pool, &[(&feed, listing(&["OSV-A"]))]).await;

    synced(&pool, &[(&feed, vec![])]).await;

    assert!(is_matched(&pool, &feed, "OSV-A").await);
}

#[tokio::test]
async fn a_sync_that_could_not_read_the_feed_stops_none_being_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    synced(&pool, &[(&feed, listing(&["OSV-A"]))]).await;
    let without_the_feed = bundle_of(&[]);

    let refused = synced_with(
        &pool,
        &without_the_feed,
        &[&feed],
        UnlistingLimit::default(),
    )
    .await;

    assert!(refused.is_err());
    assert!(is_matched(&pool, &feed, "OSV-A").await);
}

#[tokio::test]
async fn a_feed_no_longer_configured_stops_none_of_its_advisories_being_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (dropped, kept) = (new_feed(), new_feed());
    synced(&pool, &[(&dropped, listing(&["OSV-A"]))]).await;

    synced(&pool, &[(&kept, listing(&["OSV-B"]))]).await;

    assert!(is_matched(&pool, &dropped, "OSV-A").await);
}

#[tokio::test]
async fn an_advisory_another_feed_still_lists_stays_matched_there() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (npm, maven) = (new_feed(), new_feed());
    synced(
        &pool,
        &[
            (&npm, listing(&["OSV-A", "OSV-SHARED"])),
            (&maven, listing(&["OSV-SHARED"])),
        ],
    )
    .await;

    synced(
        &pool,
        &[
            (&npm, listing(&["OSV-A"])),
            (&maven, listing(&["OSV-SHARED"])),
        ],
    )
    .await;

    assert_eq!(
        (
            is_matched(&pool, &npm, "OSV-SHARED").await,
            is_matched(&pool, &maven, "OSV-SHARED").await
        ),
        (false, true)
    );
}

#[tokio::test]
async fn an_advisory_listed_again_is_matched_again_though_unmodified() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    synced(&pool, &[(&feed, listing(&["OSV-A", "OSV-B"]))]).await;
    synced(&pool, &[(&feed, listing(&["OSV-A"]))]).await;

    synced(&pool, &[(&feed, listing(&["OSV-A", "OSV-B"]))]).await;

    assert!(is_matched(&pool, &feed, "OSV-B").await);
}

fn many(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("OSV-{index}")).collect()
}

#[tokio::test]
async fn a_sync_finding_more_unlisted_than_the_limit_allows_stops_none_being_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let ids = many(20);
    let all: Vec<&str> = ids.iter().map(String::as_str).collect();
    synced(&pool, &[(&feed, listing(&all))]).await;

    synced(&pool, &[(&feed, listing(&all[..5]))]).await;

    assert!(is_matched(&pool, &feed, all[19]).await);
}

#[tokio::test]
async fn a_refused_unlisting_names_the_feed_and_both_counts() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let ids = many(20);
    let all: Vec<&str> = ids.iter().map(String::as_str).collect();
    synced(&pool, &[(&feed, listing(&all))]).await;

    let report = synced(&pool, &[(&feed, listing(&all[..5]))]).await;

    assert_eq!(
        report.refused,
        vec![RefusedUnlisting {
            feed: feed.clone(),
            unlisted: 15,
            listed: 20,
        }]
    );
}

#[tokio::test]
async fn a_refused_feed_leaves_the_rest_of_the_sync_committed() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (refused, other) = (new_feed(), new_feed());
    let ids = many(20);
    let all: Vec<&str> = ids.iter().map(String::as_str).collect();
    synced(
        &pool,
        &[
            (&refused, listing(&all)),
            (&other, listing(&["OSV-A", "OSV-B"])),
        ],
    )
    .await;

    synced(
        &pool,
        &[
            (&refused, listing(&all[..5])),
            (&other, listing(&["OSV-A"])),
        ],
    )
    .await;

    assert!(!is_matched(&pool, &other, "OSV-B").await);
}

#[tokio::test]
async fn a_limit_raised_lets_a_large_unlisting_through() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let ids = many(20);
    let all: Vec<&str> = ids.iter().map(String::as_str).collect();
    synced(&pool, &[(&feed, listing(&all))]).await;
    let root = bundle_of(&[(&feed, listing(&all[..5]))]);

    synced_with(&pool, &root, &[&feed], UnlistingLimit::new(100))
        .await
        .expect("the bundle imports");

    assert!(!is_matched(&pool, &feed, all[19]).await);
}

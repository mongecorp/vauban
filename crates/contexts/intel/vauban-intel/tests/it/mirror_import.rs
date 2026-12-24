use crate::THE_ADVISORY_SET;

use std::io::Write;
use std::path::{Path, PathBuf};

use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_intel::application::port::{AdvisorySets, FeedSource};
use vauban_intel::application::sync_advisories;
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

/// A bundle laid out as OSV publishes it: `<ecosystem>/all.zip`, one record per entry.
fn bundle_with(feed: &str, records: &[(&str, String)]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("mirror-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(root.join(feed)).expect("a writable temporary directory");
    let file = std::fs::File::create(root.join(feed).join("all.zip")).expect("a new archive");
    let mut archive = zip::ZipWriter::new(file);
    for (name, record) in records {
        archive
            .start_file(*name, zip::write::SimpleFileOptions::default())
            .expect("an entry");
        archive.write_all(record.as_bytes()).expect("a record");
    }
    archive.finish().expect("a finished archive");
    root
}

fn new_feed() -> String {
    format!("test-{}", Uuid::now_v7().simple())
}

async fn advisories_kept(pool: &PgPool, feed: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM advisory WHERE feed = $1")
        .bind(feed)
        .fetch_one(pool)
        .await
        .expect("advisories are readable")
}

async fn import(pool: &PgPool, root: &Path, feed: &str) -> i64 {
    let sets = PostgresAdvisorySets::new(pool.clone());
    let report = sync_advisories(
        &sets,
        &sets,
        &MirrorBundle::new(root),
        &[feed.to_owned()],
        UnlistingLimit::default(),
        NOW,
    )
    .await;
    report.expect("the bundle imports").advisory_set
}

#[tokio::test]
async fn importing_a_mirror_bundle_keeps_every_advisory_in_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let root = bundle_with(&feed, &[("A.json", osv("OSV-A")), ("B.json", osv("OSV-B"))]);
    import(&pool, &root, &feed).await;
    assert_eq!(advisories_kept(&pool, &feed).await, 2);
}

#[tokio::test]
async fn importing_the_same_bundle_again_keeps_the_advisory_set() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let root = bundle_with(&feed, &[("A.json", osv("OSV-A"))]);
    let first = import(&pool, &root, &feed).await;
    assert_eq!(import(&pool, &root, &feed).await, first);
}

#[tokio::test]
async fn importing_a_bundle_records_when_its_feed_was_refreshed() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let root = bundle_with(&feed, &[("A.json", osv("OSV-A"))]);
    import(&pool, &root, &feed).await;
    let sets = PostgresAdvisorySets::new(pool);
    assert_eq!(sets.last_refreshed(&feed).await.unwrap(), Some(NOW));
}

#[tokio::test]
async fn a_record_that_is_not_osv_is_counted_rather_than_kept() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let root = bundle_with(
        &feed,
        &[("A.json", osv("OSV-A")), ("B.json", "{}".to_owned())],
    );
    let sets = PostgresAdvisorySets::new(pool.clone());
    let report = sync_advisories(
        &sets,
        &sets,
        &MirrorBundle::new(&root),
        std::slice::from_ref(&feed),
        UnlistingLimit::default(),
        NOW,
    )
    .await
    .unwrap();
    assert_eq!(
        (report.rejected, advisories_kept(&pool, &feed).await),
        (1, 1)
    );
}

#[tokio::test]
async fn a_feed_missing_from_the_bundle_fails_the_sync() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let root = bundle_with(&new_feed(), &[("A.json", osv("OSV-A"))]);
    let sets = PostgresAdvisorySets::new(pool);
    let report = sync_advisories(
        &sets,
        &sets,
        &MirrorBundle::new(&root),
        &[new_feed()],
        UnlistingLimit::default(),
        NOW,
    )
    .await;
    assert!(report.is_err());
}

/// How much the records of each batch read from `root` weigh together, in bytes.
fn batches_weighed(root: &Path, feed: &str) -> Vec<usize> {
    MirrorBundle::new(root)
        .records(feed)
        .expect("the bundle is readable")
        .map(|batch| batch.expect("each record is readable"))
        .map(|batch| batch.iter().map(Vec::len).sum())
        .collect()
}

/// A bundle of `count` records of a megabyte each.
fn bundle_of_megabytes(feed: &str, count: usize) -> PathBuf {
    let names: Vec<String> = (0..count).map(|n| format!("USN-{n}.json")).collect();
    let records: Vec<(&str, String)> = names
        .iter()
        .map(|name| (name.as_str(), " ".repeat(1_000_000)))
        .collect();
    bundle_with(feed, &records)
}

#[test]
fn large_records_are_read_a_few_at_a_time() {
    let feed = new_feed();
    let root = bundle_of_megabytes(&feed, 40);

    let weights = batches_weighed(&root, &feed);

    assert_eq!(weights.iter().sum::<usize>(), 40_000_000);
    assert!(
        weights.iter().all(|weight| *weight <= 9_000_000),
        "{weights:?}"
    );
}

/// `root`'s archive of `feed`, cut off where the index of its entries begins.
fn without_its_index(root: &Path, feed: &str) {
    let path = root.join(feed).join("all.zip");
    let archive = std::fs::File::open(&path).expect("the archive opens");
    let index = zip::ZipArchive::new(archive)
        .expect("a whole archive")
        .central_directory_start();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .and_then(|archive| archive.set_len(index))
        .expect("the archive is cut");
}

#[test]
fn records_are_read_without_holding_the_index_of_the_archive() {
    let feed = new_feed();
    let root = bundle_of_megabytes(&feed, 40);
    without_its_index(&root, &feed);

    let first = MirrorBundle::new(&root)
        .records(&feed)
        .map(|mut batches| batches.next().map(|batch| batch.is_ok()));

    assert!(matches!(first, Ok(Some(true))));
}

#[tokio::test]
async fn an_archive_cut_short_fails_the_sync() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let sets = PostgresAdvisorySets::new(pool().await);
    let feed = new_feed();
    let root = bundle_with(&feed, &[("A.json", osv("OSV-A"))]);
    without_its_index(&root, &feed);

    let report = sync_advisories(
        &sets,
        &sets,
        &MirrorBundle::new(&root),
        &[feed],
        UnlistingLimit::default(),
        NOW,
    )
    .await;

    assert!(report.is_err());
}

/// A bundle holding `records` in an archive written by streaming, which gives the size of each entry
/// only after it.
fn streamed_bundle(feed: &str, records: &[(&str, String)]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("mirror-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(root.join(feed)).expect("a writable temporary directory");
    let mut archive = zip::ZipWriter::new_stream(Vec::new());
    for (name, record) in records {
        archive
            .start_file(*name, zip::write::SimpleFileOptions::default())
            .expect("an entry");
        archive.write_all(record.as_bytes()).expect("a record");
    }
    let archive = archive.finish().expect("a finished archive").into_inner();
    std::fs::write(root.join(feed).join("all.zip"), archive).expect("a written archive");
    root
}

#[tokio::test]
async fn importing_a_bundle_repacked_by_streaming_keeps_every_advisory_in_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let feed = new_feed();
    let records = [("A.json", osv("OSV-A")), ("B.json", osv("OSV-B"))];
    let root = streamed_bundle(&feed, &records);

    import(&pool, &root, &feed).await;

    assert_eq!(advisories_kept(&pool, &feed).await, 2);
}

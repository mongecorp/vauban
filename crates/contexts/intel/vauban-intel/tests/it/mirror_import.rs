use crate::THE_ADVISORY_SET;

use std::io::Write;
use std::path::{Path, PathBuf};

use sqlx::PgPool;
use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_intel::application::port::AdvisorySets;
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

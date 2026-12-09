//! A sync of 200 changed advisories, and a full rebuild of the findings, each within its budget
//! on the generated corpus.

use std::io::Write;
use std::process::Command;
use std::time::{Duration, Instant};

use sqlx::PgPool;

use crate::corpus::{FEED, changed_record, generated};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const SYNC_BUDGET: Duration = Duration::from_secs(10 * 60);
const REBUILD_BUDGET: Duration = Duration::from_secs(15 * 60);

fn setting(variable: &str, default: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| default.to_owned())
}

async fn migration() -> PgPool {
    PgPool::connect(&setting("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION))
        .await
        .expect("the migrated database `just up` starts")
}

/// How long one `vauban maintain` run takes, with `settings` added to its environment.
fn maintained(settings: &[(&str, &str)]) -> Duration {
    let started = Instant::now();
    let status = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", setting("DATABASE_URL", APP))
        .env(
            "VAUBAN_MIGRATION_DATABASE_URL",
            setting("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION),
        )
        .envs(settings.iter().copied())
        .status()
        .expect("vauban maintain runs");
    assert!(status.success(), "vauban maintain succeeds");
    started.elapsed()
}

/// A bundle laid out as OSV publishes it, holding the first 200 advisories, changed.
fn two_hundred_changed() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(root.path().join(FEED)).expect("a feed directory");
    let file = std::fs::File::create(root.path().join(FEED).join("all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    for advisory in 0..200 {
        archive
            .start_file(
                format!("SCALE-{advisory}.json"),
                zip::write::SimpleFileOptions::default(),
            )
            .expect("an entry");
        archive
            .write_all(changed_record(advisory).as_bytes())
            .expect("a record");
    }
    archive.finish().expect("a finished archive");
    root
}

#[tokio::test]
async fn a_full_rebuild_of_the_findings_completes_within_its_budget() {
    let migration = migration().await;
    generated(&migration).await;
    sqlx::query("INSERT INTO findings_rebuild DEFAULT VALUES")
        .execute(&migration)
        .await
        .expect("a rebuild is requested");

    let took = maintained(&[]);

    assert!(took < REBUILD_BUDGET, "the rebuild took {took:?}");
}

#[tokio::test]
async fn a_sync_of_200_changed_advisories_is_matched_and_judged_within_its_budget() {
    let migration = migration().await;
    generated(&migration).await;
    let bundle = two_hundred_changed();

    let took = maintained(&[
        ("VAUBAN_ADVISORY_FEEDS", FEED),
        (
            "VAUBAN_ADVISORY_MIRROR",
            bundle.path().to_str().expect("a UTF-8 path"),
        ),
    ]);

    assert!(took < SYNC_BUDGET, "the sync took {took:?}");
}

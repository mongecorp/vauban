//! A sync of 200 changed advisories, and a full rebuild of the findings, each within its budget
//! on the generated corpus.

use std::io::Write;
use std::process::Command;
use std::time::Duration;

use sqlx::PgPool;

use crate::corpus::{FEED, changed_record, generated};
use crate::deadline::finished_within;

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

async fn app() -> PgPool {
    PgPool::connect(&setting("DATABASE_URL", APP))
        .await
        .expect("the migrated database `just up` starts")
}

/// How long one `vauban maintain` run takes, with `settings` added to its environment, or `None`
/// once it outlasts `budget`.
async fn maintained_within(
    budget: Duration,
    settings: &[(&str, &str)],
    migration: &PgPool,
) -> Option<Duration> {
    let mut maintain = Command::new(env!("CARGO_BIN_EXE_vauban"));
    maintain
        .arg("maintain")
        .env("DATABASE_URL", setting("DATABASE_URL", APP))
        .env(
            "VAUBAN_MIGRATION_DATABASE_URL",
            setting("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION),
        )
        .envs(settings.iter().copied());
    let (status, took) = finished_within(maintain, budget, &[&app().await, migration]).await?;
    assert!(status.success(), "vauban maintain succeeds");
    Some(took)
}

/// How long the requested rebuild takes, or `None` once it outlasts `budget`: the request and the
/// tables it began are then withdrawn, so no later `maintain` takes it up.
async fn rebuilt_within(budget: Duration, migration: &PgPool) -> Option<Duration> {
    let took = maintained_within(budget, &[], migration).await;
    if took.is_none() {
        sqlx::raw_sql(
            "DELETE FROM findings_rebuild WHERE rebuilt_at IS NULL;
             DROP TABLE IF EXISTS finding_next;
             DROP TABLE IF EXISTS advisory_summary_next;",
        )
        .execute(migration)
        .await
        .expect("the outlasted rebuild is withdrawn");
    }
    took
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

    let took = rebuilt_within(REBUILD_BUDGET, &migration).await;

    assert!(
        took.is_some(),
        "the rebuild outlasted its budget of {REBUILD_BUDGET:?}"
    );
}

#[tokio::test]
async fn a_sync_of_200_changed_advisories_is_matched_and_judged_within_its_budget() {
    let migration = migration().await;
    generated(&migration).await;
    let bundle = two_hundred_changed();

    let took = maintained_within(
        SYNC_BUDGET,
        &[
            ("VAUBAN_ADVISORY_FEEDS", FEED),
            (
                "VAUBAN_ADVISORY_MIRROR",
                bundle.path().to_str().expect("a UTF-8 path"),
            ),
        ],
        &migration,
    )
    .await;

    assert!(
        took.is_some(),
        "the sync outlasted its budget of {SYNC_BUDGET:?}"
    );
}

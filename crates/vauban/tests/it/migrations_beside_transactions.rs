//! A migration meets a transaction left open, such as a database backup's: reads go on meanwhile, and
//! the migration ends once the transaction does.

use std::process::{Child, Output, Stdio};
use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use vauban_intel::application::port::MatchingTurns;
use vauban_intel::infrastructure::postgres::PostgresMatchingTurns;

use crate::own_database::OwnDatabase;

/// A migration that alters a table, not applied yet.
const NOT_ALTERED_YET: &str = "
    ALTER TABLE vauban.upload_session DROP COLUMN touched_at;
    DELETE FROM vauban._sqlx_migrations WHERE version = 20270113110000;
";
/// The migration that builds an index outside a transaction, not applied yet.
const NOT_INDEXED_YET: &str = "
    DROP INDEX vauban.manifest_reference_by_blob;
    DELETE FROM vauban._sqlx_migrations WHERE version = 20270125090000;
";
/// Longer than a migration waits for a table before it lets the others go first.
const LONGER_THAN_ONE_TRY: Duration = Duration::from_secs(5);

async fn left(as_it_was: &str) -> OwnDatabase {
    let database = OwnDatabase::migrated().await;
    database.as_superuser(as_it_was).await;
    database
}

/// A transaction that has read `table` and stays open, as a backup's does.
async fn backup(pool: &PgPool, table: &'static str) -> Transaction<'static, Postgres> {
    let mut backup = pool.begin().await.expect("a transaction opens");
    sqlx::raw_sql(table)
        .execute(&mut *backup)
        .await
        .expect("the backup reads the table");
    backup
}

fn migrating(database: &OwnDatabase, patience_seconds: &str) -> Child {
    database
        .vauban("migrate")
        .args(["--patience-seconds", patience_seconds])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("vauban migrate starts")
}

fn ended(migrating: Child) -> Output {
    migrating.wait_with_output().expect("vauban migrate ends")
}

#[tokio::test]
async fn reads_go_on_and_the_migration_ends_once_the_transaction_does() {
    let database = left(NOT_ALTERED_YET).await;
    let pool = database.pool().await;
    let backup = backup(&pool, "SELECT upload_id FROM upload_session").await;

    let migrating = migrating(&database, "60");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let read = tokio::time::timeout(
        LONGER_THAN_ONE_TRY,
        sqlx::raw_sql("SELECT upload_id FROM upload_session").execute(&pool),
    )
    .await;
    backup.rollback().await.expect("the transaction ends");
    let migrated = ended(migrating);

    assert!(matches!(read, Ok(Ok(_))), "{read:?}");
    assert!(migrated.status.success(), "{migrated:?}");
}

#[tokio::test]
async fn a_migration_kept_waiting_too_long_says_what_for_and_changes_nothing() {
    let database = left(NOT_ALTERED_YET).await;
    let pool = database.pool().await;
    let backup = backup(&pool, "SELECT upload_id FROM upload_session").await;

    let refused = ended(migrating(&database, "1"));
    backup.rollback().await.expect("the transaction ends");
    let again = ended(migrating(&database, "60"));

    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && said.contains("20270113110000 upload session touched")
            && said.contains("a database backup"),
        "{said}"
    );
    assert!(again.status.success(), "{again:?}");
}

#[tokio::test]
async fn an_index_built_beside_a_transaction_waits_for_it_to_the_end() {
    let database = left(NOT_INDEXED_YET).await;
    let pool = database.pool().await;
    let push = backup(&pool, "LOCK TABLE manifest_reference IN ROW EXCLUSIVE MODE").await;

    let migrating = migrating(&database, "1");
    tokio::time::sleep(LONGER_THAN_ONE_TRY).await;
    push.rollback().await.expect("the transaction ends");
    let migrated = ended(migrating);

    assert!(migrated.status.success(), "{migrated:?}");
}

#[tokio::test]
async fn migrates_while_an_artefact_is_being_matched() {
    let database = left(NOT_INDEXED_YET).await;
    let matching = PostgresMatchingTurns::new(database.pool().await)
        .shared()
        .await
        .expect("a turn at matching");

    let mut migrating = migrating(&database, "60");
    tokio::time::sleep(LONGER_THAN_ONE_TRY).await;
    let ended_meanwhile = migrating.try_wait().expect("vauban migrate is asked");
    matching.rollback().await.expect("the matching ends");
    let migrated = ended(migrating);

    assert!(
        ended_meanwhile.is_some_and(|status| status.success()),
        "{migrated:?}"
    );
}

#[tokio::test]
async fn an_artefact_is_matched_while_a_migration_builds_an_index() {
    let database = left(NOT_INDEXED_YET).await;
    let pool = database.pool().await;
    let push = backup(&pool, "LOCK TABLE manifest_reference IN ROW EXCLUSIVE MODE").await;

    let migrating = migrating(&database, "60");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let turns = PostgresMatchingTurns::new(pool);
    let is_matched = tokio::time::timeout(Duration::from_secs(2), turns.shared())
        .await
        .is_ok_and(|turn| turn.is_ok());
    push.rollback().await.expect("the transaction ends");
    let migrated = ended(migrating);

    assert!(is_matched, "matching waited for the migration");
    assert!(migrated.status.success(), "{migrated:?}");
}

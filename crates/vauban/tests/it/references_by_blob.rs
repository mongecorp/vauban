//! The index on what references a blob is built while the previous release goes on taking pushes.

use std::process::{Child, Output, Stdio};
use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};

use crate::own_database::OwnDatabase;

const NOT_INDEXED_YET: &str = "
    DROP INDEX vauban.manifest_reference_by_blob;
    DELETE FROM vauban._sqlx_migrations WHERE version = 20270125090000;
";
/// What a build stopped halfway leaves: its index, unusable, and no migration applied.
const INTERRUPTED: &str = "
    UPDATE pg_index SET indisvalid = false
     WHERE indexrelid = 'vauban.manifest_reference_by_blob'::regclass;
    DELETE FROM vauban._sqlx_migrations WHERE version = 20270125090000;
";
/// What a build leaves that ended after its run was killed: its index, and no migration applied.
const OUTLIVED: &str = "DELETE FROM vauban._sqlx_migrations WHERE version = 20270125090000";
/// What rebuilding an index by hand leaves when it is stopped halfway: a second one, unusable.
const REBUILT_HALFWAY: &str = "
    CREATE INDEX manifest_pkey_ccnew ON vauban.manifest (repository_id, artefact_id);
    UPDATE pg_index SET indisvalid = false
     WHERE indexrelid = 'vauban.manifest_pkey_ccnew'::regclass;
";
const CLEARED: &str = "DROP INDEX CONCURRENTLY vauban.manifest_reference_by_blob";
/// Long enough for a run started to have reached what it waits for.
const A_WHILE: Duration = Duration::from_secs(2);

async fn left(as_it_was: &str) -> OwnDatabase {
    let database = OwnDatabase::migrated().await;
    database.as_superuser(as_it_was).await;
    database
}

/// A push under way: it holds what every push does until it commits.
async fn push(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut push = pool.begin().await?;
    sqlx::raw_sql(
        "SET LOCAL lock_timeout = '1s'; LOCK TABLE manifest_reference IN ROW EXCLUSIVE MODE",
    )
    .execute(&mut *push)
    .await?;
    Ok(push)
}

fn migrating(database: &OwnDatabase) -> Child {
    database
        .vauban("migrate")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("vauban migrate starts")
}

fn ended(migrating: Child) -> Output {
    migrating.wait_with_output().expect("vauban migrate ends")
}

#[tokio::test]
async fn pushes_go_on_while_it_is_built_and_only_delay_it() {
    let database = left(NOT_INDEXED_YET).await;
    let pool = database.pool().await;
    let under_way = push(&pool).await.expect("a push starts");

    let migrating = migrating(&database);
    tokio::time::sleep(A_WHILE).await;
    let another = push(&pool).await;

    assert!(another.is_ok(), "{another:?}");
    drop((under_way, another));
    pool.close().await;
    let migrated = ended(migrating);
    assert!(migrated.status.success(), "{migrated:?}");
}

#[tokio::test]
async fn two_runs_started_together_both_end() {
    let database = left(NOT_INDEXED_YET).await;
    let pool = database.pool().await;
    let under_way = push(&pool).await.expect("a push starts");

    let first = migrating(&database);
    tokio::time::sleep(A_WHILE).await;
    let second = migrating(&database);
    tokio::time::sleep(A_WHILE).await;
    drop(under_way);
    pool.close().await;

    let (first, second) = (ended(first), ended(second));
    assert!(
        first.status.success() && second.status.success(),
        "{first:?}\n{second:?}"
    );
}

#[tokio::test]
async fn a_build_interrupted_is_told_with_the_command_that_clears_it() {
    let database = left(INTERRUPTED).await;

    let refused = ended(migrating(&database));
    database.as_superuser(CLEARED).await;
    let migrated = ended(migrating(&database));

    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && said.contains(CLEARED),
        "{said}"
    );
    assert!(migrated.status.success(), "{migrated:?}");
}

#[tokio::test]
async fn a_build_that_outlived_its_run_is_taken_as_it_is() {
    let database = left(OUTLIVED).await;

    let migrated = ended(migrating(&database));

    assert!(migrated.status.success(), "{migrated:?}");
}

#[tokio::test]
async fn an_index_rebuilt_by_hand_never_stops_a_run() {
    let database = left(REBUILT_HALFWAY).await;

    let migrated = ended(migrating(&database));

    assert!(migrated.status.success(), "{migrated:?}");
}

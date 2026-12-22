//! The index on versions not yet published as what they are held as is built while the previous
//! release goes on taking publications.

use std::process::Stdio;
use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};

use crate::own_database::OwnDatabase;

const NOT_INDEXED_YET: &str = "
    DROP INDEX vauban.package_version_awaiting_held_as;
    DELETE FROM vauban._sqlx_migrations WHERE version = 20270126162000;
";
/// Long enough for a run started to have reached what it waits for.
const A_WHILE: Duration = Duration::from_secs(2);

/// A publication under way: it holds what every publication does until it commits.
async fn publication(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut publication = pool.begin().await?;
    sqlx::raw_sql(
        "SET LOCAL lock_timeout = '1s'; LOCK TABLE package_version IN ROW EXCLUSIVE MODE",
    )
    .execute(&mut *publication)
    .await?;
    Ok(publication)
}

#[tokio::test]
async fn publications_go_on_while_it_is_built_and_only_delay_it() {
    let database = OwnDatabase::migrated().await;
    database.as_superuser(NOT_INDEXED_YET).await;
    let pool = database.pool().await;
    let under_way = publication(&pool).await.expect("a publication starts");

    let migrating = database
        .vauban("migrate")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("vauban migrate starts");
    tokio::time::sleep(A_WHILE).await;
    let another = publication(&pool).await;

    assert!(another.is_ok(), "{another:?}");
    drop((under_way, another));
    pool.close().await;
    let migrated = migrating.wait_with_output().expect("vauban migrate ends");
    assert!(migrated.status.success(), "{migrated:?}");
}

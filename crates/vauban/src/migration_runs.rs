//! One `vauban migrate` at a time, none holding others up for long, and what one interrupted left
//! behind.

use std::time::Duration;

use sqlx::migrate::{MigrateError, Migrator};
use sqlx::{AssertSqlSafe, PgConnection};

/// Whoever migrates holds this advisory lock for as long as the connection it took it on.
const MIGRATING: i64 = 0x7661_7562_616e_0001;
const NEXT_LOOK: Duration = Duration::from_millis(500);
/// How long a migration waits for a table: every read of it that comes meanwhile waits behind.
const HOLDING_OTHERS_UP: Duration = Duration::from_secs(2);
/// How long the reads held up have to themselves before the next try.
const LETTING_OTHERS_GO: Duration = Duration::from_secs(5);
/// What PostgreSQL answers once a lock was waited for too long.
const LOCK_NOT_AVAILABLE: &str = "55P03";

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error(
        "{migration} was kept waiting, {waited} s in all, by transactions open on its tables, a \
         database backup for instance; what came before it is applied and it changed nothing: \
         migrate again once they end"
    )]
    KeptWaiting { migration: String, waited: u64 },
    #[error(transparent)]
    Migration(#[from] MigrateError),
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Lets the run go over a schema a later release migrated, and counts the migrations of that release;
/// one unknown among those this release knows is still refused.
pub fn accept_newer(migrator: &mut Migrator, applied: &[i64]) -> usize {
    let newest_known = migrator.iter().map(|migration| migration.version).max();
    let unknown: Vec<i64> = applied
        .iter()
        .copied()
        .filter(|version| !migrator.version_exists(*version))
        .collect();
    if unknown.iter().any(|version| Some(*version) < newest_known) {
        return 0;
    }
    migrator.set_ignore_missing(true);
    unknown.len()
}

/// Applies the migrations not in `applied`. One that waits for a table gives up soon and tries
/// again, for `patience` over the whole run; one outside a transaction holds nobody up, and waits.
pub async fn migrate(
    connection: &mut PgConnection,
    migrator: &Migrator,
    applied: &[i64],
    patience: Duration,
) -> Result<(), MigrationError> {
    let mut waited = Duration::ZERO;
    for migration in migrator.iter() {
        if applied.contains(&migration.version) {
            continue;
        }
        let waiting = if migration.no_tx {
            Duration::ZERO
        } else {
            HOLDING_OTHERS_UP
        };
        wait_for_a_table_at_most(connection, waiting).await?;
        while let Err(error) = migrator.run_to(migration.version, &mut *connection).await {
            if !is_kept_waiting(&error) {
                return Err(error.into());
            }
            waited += waiting;
            let migration = format!("{} {}", migration.version, migration.description);
            if waited >= patience {
                let waited = waited.as_secs();
                return Err(MigrationError::KeptWaiting { migration, waited });
            }
            println!(
                "vauban migrate: {migration} waits for a transaction open on its tables, a \
                 database backup for instance; trying again"
            );
            tokio::time::sleep(LETTING_OTHERS_GO).await;
            waited += LETTING_OTHERS_GO;
        }
    }
    wait_for_a_table_at_most(connection, HOLDING_OTHERS_UP).await?;
    Ok(migrator.run(&mut *connection).await?)
}

/// Zero waits to the end.
async fn wait_for_a_table_at_most(
    connection: &mut PgConnection,
    waiting: Duration,
) -> Result<(), sqlx::Error> {
    let limit = format!("SET lock_timeout = {}", waiting.as_millis());
    sqlx::raw_sql(AssertSqlSafe(limit))
        .execute(connection)
        .await?;
    Ok(())
}

fn is_kept_waiting(error: &MigrateError) -> bool {
    let (MigrateError::ExecuteMigration(error, _) | MigrateError::Execute(error)) = error else {
        return false;
    };
    error
        .as_database_error()
        .and_then(|error| error.code())
        .is_some_and(|code| code == LOCK_NOT_AVAILABLE)
}

/// Waits for every other run to end. It asks again and again rather than in one query left open: an
/// index built concurrently waits for the queries open before it, and would never end.
pub async fn wait_for_the_others(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    if is_alone(connection).await? {
        return Ok(());
    }
    println!("vauban migrate: waiting for another run to end");
    while !is_alone(connection).await? {
        tokio::time::sleep(NEXT_LOOK).await;
    }
    Ok(())
}

async fn is_alone(connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(MIGRATING)
        .fetch_one(connection)
        .await
}

/// The commands that clear the indexes whose build was interrupted, which nothing can use; not the
/// copies PostgreSQL makes to rebuild one.
pub async fn clearing_unfinished_indexes(
    connection: &mut PgConnection,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT format('DROP INDEX CONCURRENTLY %I.%I', current_schema(), pg_class.relname)
         FROM pg_index
         JOIN pg_class ON pg_class.oid = pg_index.indexrelid
         WHERE NOT pg_index.indisvalid
           AND pg_class.relnamespace = current_schema()::regnamespace
           AND pg_class.relname !~ '_cc(new|old)[0-9]*$'
         ORDER BY pg_class.relname",
    )
    .fetch_all(connection)
    .await
}

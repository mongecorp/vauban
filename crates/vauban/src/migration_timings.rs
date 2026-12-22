//! What `vauban migrate` says it applied, and how long each migration took.

use std::time::Duration;

use sqlx::PgConnection;

pub struct AppliedMigration {
    pub version: i64,
    pub description: String,
    pub execution_time: Duration,
}

/// The versions the database already holds, none before its first migration.
pub async fn applied_versions(connection: &mut PgConnection) -> Result<Vec<i64>, sqlx::Error> {
    let is_migrated: bool =
        sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&mut *connection)
            .await?;
    if !is_migrated {
        return Ok(Vec::new());
    }
    sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
        .fetch_all(connection)
        .await
}

/// The migrations applied since `before`, with the time sqlx recorded for each.
pub async fn applied_since(
    connection: &mut PgConnection,
    before: &[i64],
) -> Result<Vec<AppliedMigration>, sqlx::Error> {
    let rows: Vec<(i64, String, i64)> = sqlx::query_as(
        "SELECT version, description, execution_time FROM _sqlx_migrations \
         WHERE NOT version = ANY($1) ORDER BY version",
    )
    .bind(before)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(version, description, nanoseconds)| AppliedMigration {
            version,
            description,
            execution_time: Duration::from_nanos(u64::try_from(nanoseconds).unwrap_or_default()),
        })
        .collect())
}

/// One line per migration this run applied, then the run's total.
pub fn report(applied: &[AppliedMigration], total: Duration) -> Vec<String> {
    let each = applied.iter().map(|migration| {
        format!(
            "vauban migrate: applied {} {} in {:.3} s",
            migration.version,
            migration.description,
            migration.execution_time.as_secs_f64()
        )
    });
    let count = match applied.len() {
        1 => "1 migration".to_owned(),
        many => format!("{many} migrations"),
    };
    let summary = format!(
        "vauban migrate: applied {count} in {:.3} s; schema up to date",
        total.as_secs_f64()
    );
    each.chain([summary]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn applied(version: i64, description: &str, millis: u64) -> AppliedMigration {
        AppliedMigration {
            version,
            description: description.to_owned(),
            execution_time: Duration::from_millis(millis),
        }
    }

    #[test]
    fn names_each_applied_migration_with_its_version_and_time() {
        let lines = report(
            &[
                applied(20261201000000, "create findings", 1250),
                applied(20261202000000, "index findings", 30),
            ],
            Duration::from_millis(1400),
        );

        assert_eq!(
            lines[..2],
            [
                "vauban migrate: applied 20261201000000 create findings in 1.250 s",
                "vauban migrate: applied 20261202000000 index findings in 0.030 s",
            ]
        );
    }

    #[test]
    fn totals_the_run_after_the_migrations() {
        let lines = report(
            &[applied(20261201000000, "create findings", 1250)],
            Duration::from_millis(1400),
        );

        assert_eq!(
            lines.last().map(String::as_str),
            Some("vauban migrate: applied 1 migration in 1.400 s; schema up to date")
        );
    }

    #[test]
    fn says_nothing_was_left_to_apply() {
        let lines = report(&[], Duration::from_millis(80));

        assert_eq!(
            lines,
            ["vauban migrate: applied 0 migrations in 0.080 s; schema up to date"]
        );
    }
}

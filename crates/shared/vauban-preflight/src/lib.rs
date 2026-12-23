//! The install fails rather than degrades: every unmet prerequisite, named at once.

use std::fmt;

use sqlx::PgConnection;

/// The roles the migrations grant to, created by whoever administers the database.
pub const REQUIRED_ROLES: &[&str] = &["vauban_app", "vauban_audit_writer"];

/// One unmet prerequisite, and what the operator does about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gap {
    pub prerequisite: String,
    pub remedy: String,
}

/// Every unmet prerequisite of one run.
#[derive(Debug, thiserror::Error)]
pub struct Unmet(pub Vec<Gap>);

impl fmt::Display for Unmet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(formatter, "{} prerequisites are not met:", self.0.len())?;
        for gap in &self.0 {
            writeln!(formatter, "  - {}: {}", gap.prerequisite, gap.remedy)?;
        }
        Ok(())
    }
}

/// The gaps the database shows the migration role, in the order an operator fixes them.
pub async fn database_gaps(
    connection: &mut PgConnection,
    roles: &[&str],
    storage_capacity: Option<u64>,
) -> Result<Vec<Gap>, sqlx::Error> {
    let mut gaps = Vec::new();
    let version =
        sqlx::query_scalar!(r#"SELECT current_setting('server_version_num')::int AS "version!""#)
            .fetch_one(&mut *connection)
            .await?;
    gaps.extend(floor_gap(version));
    gaps.extend(schema_gap(connection).await?);
    gaps.extend(missing_roles(&mut *connection, roles).await?);
    if let Some(capacity) = storage_capacity {
        gaps.extend(headroom_gap(capacity, rebuild_sizes(connection).await?));
    }
    Ok(gaps)
}

async fn schema_gap(connection: &mut PgConnection) -> Result<Option<Gap>, sqlx::Error> {
    let schema = sqlx::query_scalar!(r#"SELECT current_schema() AS "schema""#)
        .fetch_one(&mut *connection)
        .await?;
    let Some(schema) = schema else {
        return Ok(Some(Gap {
            prerequisite: "a schema on the migration role's search_path".to_owned(),
            remedy: "ALTER ROLE vauban_migration SET search_path = vauban".to_owned(),
        }));
    };
    let may_create = sqlx::query_scalar!(
        r#"SELECT has_schema_privilege(current_schema(), 'CREATE') AS "may_create!""#
    )
    .fetch_one(&mut *connection)
    .await?;
    if may_create {
        return Ok(None);
    }
    Ok(Some(Gap {
        prerequisite: "the right to create in the schema".to_owned(),
        remedy: format!(
            "connect as the schema's owner: ALTER SCHEMA {schema} OWNER TO vauban_migration"
        ),
    }))
}

/// What the database holds, and what a full rebuild of the findings writes beside it at its peak:
/// the tables it replaces once more, the sort that counts them, and the write-ahead log, which goes
/// somewhat past its limit; in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebuildSizes {
    pub database: u64,
    pub rebuild: u64,
}

pub async fn rebuild_sizes(connection: &mut PgConnection) -> Result<RebuildSizes, sqlx::Error> {
    let sizes = sqlx::query!(
        r#"SELECT pg_database_size(current_database()) AS "database!",
                  COALESCE(pg_total_relation_size(to_regclass('finding'))
                           + pg_total_relation_size(to_regclass('advisory_summary'))
                           + pg_table_size(to_regclass('finding')), 0)
                  + pg_size_bytes(current_setting('max_wal_size')) * 5 / 4 AS "rebuild!""#
    )
    .fetch_one(connection)
    .await?;
    Ok(RebuildSizes {
        database: sizes.database.unsigned_abs(),
        rebuild: sizes.rebuild.unsigned_abs(),
    })
}

async fn missing_roles(
    connection: &mut PgConnection,
    roles: &[&str],
) -> Result<Vec<Gap>, sqlx::Error> {
    let wanted: Vec<String> = roles.iter().map(|role| (*role).to_owned()).collect();
    let present = sqlx::query_scalar!(
        r#"SELECT rolname AS "name!" FROM pg_roles WHERE rolname = ANY($1)"#,
        &wanted
    )
    .fetch_all(connection)
    .await?;
    Ok(roles
        .iter()
        .filter(|role| !present.iter().any(|name| name == *role))
        .map(|role| Gap {
            prerequisite: format!("the role {role}"),
            remedy: format!(
                "whoever administers the database runs CREATE ROLE {role} LOGIN PASSWORD '…' (README, Installing)"
            ),
        })
        .collect())
}

/// The oldest PostgreSQL Vauban runs on, as `server_version_num` counts a major version.
pub const POSTGRES_FLOOR: i32 = 14;

/// A gap when the server is older than the floor; `server_version_num` is e.g. 140011.
pub fn floor_gap(server_version_num: i32) -> Option<Gap> {
    let major = server_version_num / 10_000;
    if major >= POSTGRES_FLOOR {
        return None;
    }
    Some(Gap {
        prerequisite: format!("PostgreSQL {POSTGRES_FLOOR} or later"),
        remedy: format!("the server runs PostgreSQL {major}; upgrade it"),
    })
}

/// A gap when the declared storage cannot hold what a full rebuild writes beside the database.
pub fn headroom_gap(capacity: u64, sizes: RebuildSizes) -> Option<Gap> {
    let RebuildSizes { database, rebuild } = sizes;
    if database.saturating_add(rebuild) <= capacity {
        return None;
    }
    Some(Gap {
        prerequisite: "room for a second finding table".to_owned(),
        remedy: format!(
            "the database holds {database} of the {capacity} bytes declared in \
             VAUBAN_DATABASE_STORAGE_BYTES, and a rebuild needs {rebuild} more beside it: \
             grow the volume, or declare its real size"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sizes(database: u64, rebuild: u64) -> RebuildSizes {
        RebuildSizes { database, rebuild }
    }

    #[test]
    fn refuses_a_server_older_than_the_floor() {
        let gap = floor_gap(130_016).expect("13.16 is below the floor");

        assert_eq!(gap.prerequisite, "PostgreSQL 14 or later");
        assert!(gap.remedy.contains("13"), "{}", gap.remedy);
    }

    #[test]
    fn accepts_a_server_at_the_floor() {
        assert_eq!(floor_gap(140_000), None);
    }

    #[test]
    fn the_floor_is_the_one_ci_runs_postgresql_at() {
        let images = include_str!("../../../../deploy/ci/compose.yaml");

        assert!(
            images.contains(&format!("/postgres:{POSTGRES_FLOOR}-alpine@")),
            "the PostgreSQL in deploy/ci/compose.yaml and POSTGRES_FLOOR differ"
        );
    }

    #[test]
    fn names_too_little_room_for_a_second_finding_table() {
        let gap = headroom_gap(1_000, sizes(900, 200)).expect("100 bytes free cannot hold 200");

        assert_eq!(gap.prerequisite, "room for a second finding table");
        for number in ["1000", "900", "200"] {
            assert!(gap.remedy.contains(number), "{}", gap.remedy);
        }
    }

    #[test]
    fn accepts_room_for_exactly_what_a_rebuild_writes() {
        assert_eq!(headroom_gap(1_000, sizes(800, 200)), None);
    }

    #[test]
    fn names_a_database_already_larger_than_its_declared_storage() {
        assert!(headroom_gap(1_000, sizes(1_200, 0)).is_some());
    }
}

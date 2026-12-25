//! The install fails rather than degrades: every unmet prerequisite, named at once.

use std::fmt;

use sqlx::PgConnection;

/// The roles the migrations grant to, created by whoever administers the database.
pub const REQUIRED_ROLES: &[&str] = &["vauban_app", "vauban_audit_writer"];

const PREPARING_THE_DATABASE: &str =
    "https://monge.build/vauban/docs/get-started/prerequisites#prepare-the-database";

/// The schema the documentation creates for Vauban.
const SCHEMA: &str = "vauban";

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
    gaps.extend(schema_gaps(connection).await?);
    gaps.extend(missing_roles(&mut *connection, roles).await?);
    if let Some(capacity) = storage_capacity {
        gaps.extend(headroom_gap(capacity, rebuild_sizes(connection).await?));
    }
    Ok(gaps)
}

async fn schema_gaps(connection: &mut PgConnection) -> Result<Vec<Gap>, sqlx::Error> {
    let role = sqlx::query!(
        r#"SELECT current_setting('search_path') AS "search_path!",
                  COALESCE(has_schema_privilege(current_schema(), 'CREATE'), false)
                      AS "may_create!""#
    )
    .fetch_one(&mut *connection)
    .await?;
    if role.may_create {
        return Ok(Vec::new());
    }
    let given = first_schema(&role.search_path);
    let schema = given.unwrap_or(SCHEMA);
    let exists = sqlx::query_scalar!(
        r#"SELECT to_regnamespace($1) IS NOT NULL AS "exists!""#,
        schema
    )
    .fetch_one(connection)
    .await?;
    let missing = (!exists).then(|| Gap {
        prerequisite: format!("the schema {schema}"),
        remedy: format!(
            "whoever administers the database runs CREATE SCHEMA {schema} AUTHORIZATION vauban_migration ({PREPARING_THE_DATABASE})"
        ),
    });
    let not_given = given.is_none().then(|| Gap {
        prerequisite: "a schema on the migration role's search_path".to_owned(),
        remedy: format!("ALTER ROLE vauban_migration SET search_path = {SCHEMA}"),
    });
    let not_owned = (exists && given.is_some()).then(|| Gap {
        prerequisite: "the right to create in the schema".to_owned(),
        remedy: format!(
            "connect as the schema's owner: ALTER SCHEMA {schema} OWNER TO vauban_migration"
        ),
    });
    Ok([missing, not_given, not_owned]
        .into_iter()
        .flatten()
        .collect())
}

/// The first schema a search path names, none when it starts with the role's own name as a role's
/// does until it is given one.
fn first_schema(search_path: &str) -> Option<&str> {
    let first = search_path.split(',').next()?.trim();
    (!["", r#""""#, r#""$user""#].contains(&first)).then_some(first)
}

/// What the database holds, and what a full rebuild of the findings writes beside it at its peak, in
/// bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebuildSizes {
    pub database: u64,
    /// The tables it replaces once more, and the sort that counts them.
    pub tables: u64,
    /// The write-ahead log, which goes somewhat past its limit.
    pub log: u64,
}

pub async fn rebuild_sizes(connection: &mut PgConnection) -> Result<RebuildSizes, sqlx::Error> {
    let sizes = sqlx::query!(
        r#"SELECT pg_database_size(current_database()) AS "database!",
                  COALESCE(pg_total_relation_size(to_regclass('finding'))
                           + pg_table_size(to_regclass('finding')), 0)
                  + COALESCE(pg_total_relation_size(to_regclass('advisory_summary')), 0)
                      AS "tables!",
                  pg_size_bytes(current_setting('max_wal_size')) * 5 / 4 AS "log!""#
    )
    .fetch_one(connection)
    .await?;
    Ok(RebuildSizes {
        database: sizes.database.unsigned_abs(),
        tables: sizes.tables.unsigned_abs(),
        log: sizes.log.unsigned_abs(),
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
                "whoever administers the database runs CREATE ROLE {role} LOGIN PASSWORD '…' ({PREPARING_THE_DATABASE})"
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
    let RebuildSizes {
        database,
        tables,
        log,
    } = sizes;
    let with_tables = database.saturating_add(tables);
    if with_tables.saturating_add(log) <= capacity {
        return None;
    }
    let lacking = if with_tables > capacity {
        "the tables do not fit: grow the volume, or declare its real size".to_owned()
    } else {
        format!(
            "the tables fit, the log does not: grow the volume, or, where the log has a volume of \
             its own, declare {log} bytes more than the database's volume holds"
        )
    };
    Some(Gap {
        prerequisite: "room for a rebuild of the findings".to_owned(),
        remedy: format!(
            "the database holds {database} of the {capacity} bytes declared in \
             VAUBAN_DATABASE_STORAGE_BYTES, and a rebuild writes {tables} more in tables and \
             their sort, and up to {log} in PostgreSQL's write-ahead log; {lacking}"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sizes(database: u64, tables: u64, log: u64) -> RebuildSizes {
        RebuildSizes {
            database,
            tables,
            log,
        }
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
    fn says_the_tables_of_a_rebuild_do_not_fit() {
        let gap = headroom_gap(1_000, sizes(900, 200, 50)).expect("100 bytes free, 250 needed");

        assert_eq!(gap.prerequisite, "room for a rebuild of the findings");
        assert_eq!(
            gap.remedy,
            "the database holds 900 of the 1000 bytes declared in VAUBAN_DATABASE_STORAGE_BYTES, \
             and a rebuild writes 200 more in tables and their sort, and up to 50 in PostgreSQL's \
             write-ahead log; the tables do not fit: grow the volume, or declare its real size"
        );
    }

    #[test]
    fn says_only_the_log_does_not_fit_and_what_to_declare_where_it_has_its_own_volume() {
        let gap = headroom_gap(1_000, sizes(700, 200, 150)).expect("300 bytes free, 350 needed");

        assert_eq!(
            gap.remedy,
            "the database holds 700 of the 1000 bytes declared in VAUBAN_DATABASE_STORAGE_BYTES, \
             and a rebuild writes 200 more in tables and their sort, and up to 150 in PostgreSQL's \
             write-ahead log; the tables fit, the log does not: grow the volume, or, where the log \
             has a volume of its own, declare 150 bytes more than the database's volume holds"
        );
    }

    #[test]
    fn accepts_room_for_exactly_what_a_rebuild_writes() {
        assert_eq!(headroom_gap(1_000, sizes(700, 200, 100)), None);
    }

    #[test]
    fn names_a_database_already_larger_than_its_declared_storage() {
        assert!(headroom_gap(1_000, sizes(1_200, 0, 0)).is_some());
    }
}

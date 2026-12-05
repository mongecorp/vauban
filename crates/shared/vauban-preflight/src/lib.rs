//! The install fails rather than degrades: every unmet prerequisite, named at once (SAD §7.4).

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
) -> Result<Vec<Gap>, sqlx::Error> {
    let mut gaps = Vec::new();
    let version =
        sqlx::query_scalar!(r#"SELECT current_setting('server_version_num')::int AS "version!""#)
            .fetch_one(&mut *connection)
            .await?;
    gaps.extend(floor_gap(version));
    gaps.extend(schema_gap(connection).await?);
    gaps.extend(missing_roles(connection, roles).await?);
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let justfile = include_str!("../../../../justfile");

        assert!(
            justfile.contains(&format!("PG_FLOOR := \"{POSTGRES_FLOOR}\"")),
            "the justfile's PG_FLOOR and POSTGRES_FLOOR differ"
        );
    }
}

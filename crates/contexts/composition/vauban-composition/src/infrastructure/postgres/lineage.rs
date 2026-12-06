//! The reverse lookup over recorded compositions, read in order from the reverse index.

use sqlx::PgPool;

use crate::contract::{Lineage, LineageError, Placement};
use crate::domain::LineageKey;

pub struct PostgresLineage {
    pool: PgPool,
}

impl PostgresLineage {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Lineage for PostgresLineage {
    async fn containing(
        &self,
        purl: &str,
        after: Option<&Placement>,
        limit: u32,
    ) -> Result<Vec<Placement>, LineageError> {
        let key = LineageKey::of(purl).map_err(|refused| LineageError::NotAPurl(refused.0))?;
        let (component, artefact, path) = match after {
            Some(after) => (
                after.component.as_str(),
                after.artefact.as_str(),
                after.path.as_str(),
            ),
            None => ("", "", ""),
        };
        let placements = match key {
            LineageKey::Component(identity) => {
                sqlx::query_as!(
                    Placement,
                    r#"SELECT ac.artefact_digest AS artefact, c.purl AS component, ac.path
                         FROM component c
                         JOIN artefact_component ac ON ac.component_id = c.id
                        WHERE split_part(c.purl, '?', 1) = $1
                          AND (c.purl, ac.artefact_digest, ac.path) > ($2, $3, $4)
                        ORDER BY c.purl, ac.artefact_digest, ac.path
                        LIMIT $5"#,
                    identity,
                    component,
                    artefact,
                    path,
                    i64::from(limit),
                )
                .fetch_all(&self.pool)
                .await
            }
            LineageKey::Package(package) => {
                sqlx::query_as!(
                    Placement,
                    r#"SELECT ac.artefact_digest AS artefact, c.purl AS component, ac.path
                         FROM component c
                         JOIN artefact_component ac ON ac.component_id = c.id
                        WHERE split_part(c.purl, '@', 1) = $1
                          AND (c.purl, ac.artefact_digest, ac.path) > ($2, $3, $4)
                        ORDER BY c.purl, ac.artefact_digest, ac.path
                        LIMIT $5"#,
                    package,
                    component,
                    artefact,
                    path,
                    i64::from(limit),
                )
                .fetch_all(&self.pool)
                .await
            }
        };
        placements.map_err(|error| LineageError::Unavailable(Box::new(error)))
    }
}

//! The reverse lookup over recorded compositions, answered from the covering reverse index.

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
    async fn containing(&self, purl: &str) -> Result<Vec<Placement>, LineageError> {
        let key = LineageKey::of(purl).map_err(|refused| LineageError::NotAPurl(refused.0))?;
        let placements = match key {
            LineageKey::Component(identity) => {
                sqlx::query_as!(
                    Placement,
                    r#"SELECT ac.artefact_digest AS artefact, c.purl AS component, ac.path
                         FROM component c
                         JOIN artefact_component ac ON ac.component_id = c.id
                        WHERE split_part(c.purl, '?', 1) = $1
                        ORDER BY ac.artefact_digest, c.purl, ac.path"#,
                    identity,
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
                        ORDER BY ac.artefact_digest, c.purl, ac.path"#,
                    package,
                )
                .fetch_all(&self.pool)
                .await
            }
        };
        placements.map_err(|error| LineageError::Unavailable(Box::new(error)))
    }
}

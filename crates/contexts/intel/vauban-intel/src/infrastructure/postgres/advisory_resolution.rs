//! The advisories an id names, as PostgreSQL keeps them.

use sqlx::PgPool;

use crate::application::port::{AdvisoryReference, AdvisoryResolution};
use crate::contract::FindingsUnavailable;
use crate::domain::spelled_as_feeds_do;

pub struct PostgresAdvisoryResolution {
    pool: PgPool,
}

impl PostgresAdvisoryResolution {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AdvisoryResolution for PostgresAdvisoryResolution {
    async fn resolve(&self, id: &str) -> Result<Vec<AdvisoryReference>, FindingsUnavailable> {
        let id = spelled_as_feeds_do(id);
        sqlx::query_as!(
            AdvisoryReference,
            r#"SELECT feed AS "feed!", id AS "id!" FROM advisory WHERE id = $1
               UNION
               SELECT feed, id FROM advisory WHERE aliases @> ARRAY[$1]
               ORDER BY 1, 2"#,
            id,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))
    }
}

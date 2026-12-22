//! The advisories an id names, as PostgreSQL keeps them.

use sqlx::PgPool;

use crate::application::port::{AdvisoryReference, AdvisoryResolution, ResolvedAdvisory};
use crate::contract::{AdvisoryRecords, FindingsUnavailable, NamedRecord};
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
    async fn resolve(&self, id: &str) -> Result<Vec<ResolvedAdvisory>, FindingsUnavailable> {
        let id = spelled_as_feeds_do(id);
        let rows = sqlx::query!(
            r#"SELECT feed AS "feed!", id AS "id!", document->>'withdrawn' IS NOT NULL AS "is_withdrawn!",
                      unlisted_in_set IS NOT NULL AS "is_no_longer_listed!"
                 FROM advisory WHERE id = $1
               UNION
               SELECT feed, id, document->>'withdrawn' IS NOT NULL, unlisted_in_set IS NOT NULL
                 FROM advisory WHERE aliases @> ARRAY[$1]
               ORDER BY 1, 2"#,
            id,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(rows
            .into_iter()
            .map(|row| ResolvedAdvisory {
                advisory: AdvisoryReference {
                    feed: row.feed,
                    id: row.id,
                },
                is_withdrawn: row.is_withdrawn,
                is_no_longer_listed: row.is_no_longer_listed,
            })
            .collect())
    }
}

impl AdvisoryRecords for PostgresAdvisoryResolution {
    async fn named(&self, id: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        let id = spelled_as_feeds_do(id);
        let rows = sqlx::query!(
            r#"SELECT feed AS "feed!", id AS "id!", aliases AS "aliases!" FROM advisory WHERE id = $1
               UNION
               SELECT feed, id, aliases FROM advisory WHERE aliases @> ARRAY[$1]
               ORDER BY 1, 2"#,
            id,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(rows
            .into_iter()
            .map(|row| NamedRecord {
                id: row.id,
                aliases: row.aliases,
            })
            .collect())
    }
}

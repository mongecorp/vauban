//! The advisories an id names, as PostgreSQL keeps them.

use std::collections::{HashMap, HashSet};

use sqlx::PgPool;

use crate::application::port::{
    AdvisoryReference, AdvisoryResolution, CveOfAdvisories, FeedsNoLongerSynced, ResolvedAdvisory,
};
use crate::contract::{AdvisoryRecords, FindingsUnavailable, NamedRecord};
use crate::domain::{spelled_as_feeds_do, the_one_cve};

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
               UNION
               SELECT feed, id, document->>'withdrawn' IS NOT NULL, unlisted_in_set IS NOT NULL
                 FROM advisory WHERE document->'upstream' @> to_jsonb($1::text)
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

impl FeedsNoLongerSynced for PostgresAdvisoryResolution {
    async fn no_longer_synced(&self) -> Result<HashSet<String>, FindingsUnavailable> {
        sqlx::query_scalar!("SELECT name FROM feed WHERE NOT is_synced")
            .fetch_all(&self.pool)
            .await
            .map(HashSet::from_iter)
            .map_err(|error| FindingsUnavailable(Box::new(error)))
    }
}

impl CveOfAdvisories for PostgresAdvisoryResolution {
    async fn cve_of(
        &self,
        advisories: &[AdvisoryReference],
    ) -> Result<HashMap<AdvisoryReference, String>, FindingsUnavailable> {
        let (feeds, ids): (Vec<String>, Vec<String>) = advisories
            .iter()
            .map(|advisory| (advisory.feed.clone(), advisory.id.clone()))
            .unzip();
        let rows = sqlx::query!(
            r#"SELECT feed, id,
                      aliases || CASE jsonb_typeof(document->'upstream')
                                   WHEN 'array' THEN array(
                                     SELECT jsonb_array_elements_text(document->'upstream'))
                                   ELSE '{}' END AS "named!"
                 FROM advisory
                 JOIN unnest($1::text[], $2::text[]) AS asked (feed, id) USING (feed, id)"#,
            &feeds,
            &ids,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let cve = the_one_cve(&row.named)?.clone();
                let advisory = AdvisoryReference {
                    feed: row.feed,
                    id: row.id,
                };
                Some((advisory, cve))
            })
            .collect())
    }
}

impl AdvisoryRecords for PostgresAdvisoryResolution {
    async fn named(&self, id: &str) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        let id = spelled_as_feeds_do(id);
        let rows = sqlx::query!(
            r#"WITH named AS (
                 SELECT feed, id FROM advisory WHERE id = $1
                 UNION
                 SELECT feed, id FROM advisory WHERE aliases @> ARRAY[$1]
                 UNION
                 SELECT feed, id FROM advisory WHERE document->'upstream' @> to_jsonb($1::text))
               SELECT id AS "id!", aliases AS "aliases!",
                      CASE jsonb_typeof(document->'upstream')
                        WHEN 'array' THEN array(
                          SELECT jsonb_array_elements_text(document->'upstream'))
                        ELSE '{}' END AS "upstream!"
                 FROM named JOIN advisory USING (feed, id)
                ORDER BY feed, id"#,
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
                upstream: row.upstream,
            })
            .collect())
    }

    async fn recorded(&self, ids: &[String]) -> Result<Vec<NamedRecord>, FindingsUnavailable> {
        let rows = sqlx::query!(
            r#"WITH RECURSIVE kept AS (
                 SELECT min(feed) AS feed FROM advisory
                 UNION ALL
                 SELECT (SELECT min(next.feed) FROM advisory AS next WHERE next.feed > kept.feed)
                   FROM kept WHERE kept.feed IS NOT NULL)
               SELECT id AS "id!", aliases AS "aliases!",
                      CASE jsonb_typeof(document->'upstream')
                        WHEN 'array' THEN array(
                          SELECT jsonb_array_elements_text(document->'upstream'))
                        ELSE '{}' END AS "upstream!"
                 FROM kept CROSS JOIN unnest($1::text[]) AS asked (id)
                 JOIN advisory USING (feed, id)"#,
            ids,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| FindingsUnavailable(Box::new(error)))?;
        Ok(rows
            .into_iter()
            .map(|row| NamedRecord {
                id: row.id,
                aliases: row.aliases,
                upstream: row.upstream,
            })
            .collect())
    }
}

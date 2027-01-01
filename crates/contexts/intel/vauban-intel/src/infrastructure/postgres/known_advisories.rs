//! Every advisory kept, the last modified first, as PostgreSQL pages through them.

use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use super::{authorities_of, findings_unavailable, planned_for_its_parameters, scoring_kept};
use crate::application::port::{
    AdvisoryReference, KnownAdvisories, KnownAdvisory, KnownCursor, KnownFilter, RegisterScope,
};
use crate::contract::FindingsUnavailable;
use crate::domain::{spelled_as_feeds_do, the_one_cve};

pub struct PostgresKnownAdvisories {
    pool: PgPool,
}

impl PostgresKnownAdvisories {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl KnownAdvisories for PostgresKnownAdvisories {
    async fn page(
        &self,
        scope: &RegisterScope,
        filter: &KnownFilter,
        after: Option<&KnownCursor>,
        limit: usize,
    ) -> Result<Vec<KnownAdvisory>, FindingsUnavailable> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut transaction = planned_for_its_parameters(&self.pool).await?;
        let references = match &filter.named {
            Some(named) => {
                let feed = filter.feed.as_deref();
                named_after(&mut transaction, named, feed, after, limit).await?
            }
            None => kept_after(&mut transaction, filter.feed.as_deref(), after, limit).await?,
        };
        let advisories = described(&mut transaction, scope, &references).await?;
        transaction.commit().await.map_err(findings_unavailable)?;
        Ok(advisories)
    }

    async fn total(&self, filter: &KnownFilter) -> Result<u64, FindingsUnavailable> {
        let mut transaction = planned_for_its_parameters(&self.pool).await?;
        let total = match &filter.named {
            Some(named) => {
                let feed = filter.feed.as_deref();
                named_after(&mut transaction, named, feed, None, i64::MAX)
                    .await?
                    .len() as u64
            }
            None => sqlx::query_scalar!(
                r#"SELECT count(*) AS "total!" FROM advisory WHERE $1::text IS NULL OR feed = $1"#,
                filter.feed,
            )
            .fetch_one(&mut *transaction)
            .await
            .map_err(findings_unavailable)?
            .unsigned_abs(),
        };
        transaction.commit().await.map_err(findings_unavailable)?;
        Ok(total)
    }

    async fn feeds(&self) -> Result<Vec<String>, FindingsUnavailable> {
        sqlx::query_scalar!(
            r#"WITH RECURSIVE kept AS (
                 SELECT min(feed) AS feed FROM advisory
                 UNION ALL
                 SELECT (SELECT min(next.feed) FROM advisory AS next WHERE next.feed > kept.feed)
                   FROM kept WHERE kept.feed IS NOT NULL)
               SELECT feed AS "feed!" FROM kept WHERE feed IS NOT NULL ORDER BY feed"#
        )
        .fetch_all(&self.pool)
        .await
        .map_err(findings_unavailable)
    }
}

async fn kept_after(
    connection: &mut PgConnection,
    feed: Option<&str>,
    after: Option<&KnownCursor>,
    limit: i64,
) -> Result<Vec<AdvisoryReference>, FindingsUnavailable> {
    let (modified, after_feed, after_id) = fields_of(after);
    sqlx::query_as!(
        AdvisoryReference,
        "SELECT feed, id FROM advisory
          WHERE ($1::text IS NULL OR feed = $1)
            AND ($2::timestamptz IS NULL
                 OR (modified <= $2 AND (modified, feed, id) < ($2, $3::text, $4::text)))
          ORDER BY modified DESC, feed DESC, id DESC
          LIMIT $5",
        feed,
        modified,
        after_feed,
        after_id,
        limit,
    )
    .fetch_all(connection)
    .await
    .map_err(findings_unavailable)
}

/// Those `named` names: each feed and ecosystem is looked up in turn, so each is read by its index.
async fn named_after(
    connection: &mut PgConnection,
    named: &str,
    feed: Option<&str>,
    after: Option<&KnownCursor>,
    limit: i64,
) -> Result<Vec<AdvisoryReference>, FindingsUnavailable> {
    let (modified, after_feed, after_id) = fields_of(after);
    sqlx::query_as!(
        AdvisoryReference,
        r#"WITH RECURSIVE kept AS (
             SELECT min(feed) AS feed FROM advisory
             UNION ALL
             SELECT (SELECT min(next.feed) FROM advisory AS next WHERE next.feed > kept.feed)
               FROM kept WHERE kept.feed IS NOT NULL),
           filed AS (
             SELECT min(ecosystem) AS ecosystem FROM advisory_range
             UNION ALL
             SELECT (SELECT min(next.ecosystem) FROM advisory_range AS next
                      WHERE next.ecosystem > filed.ecosystem)
               FROM filed WHERE filed.ecosystem IS NOT NULL),
           named AS (
             SELECT feed, id FROM kept JOIN advisory USING (feed) WHERE id = $1
             UNION
             SELECT feed, id FROM advisory WHERE aliases @> ARRAY[$1]
             UNION
             SELECT feed, id FROM advisory WHERE document->'upstream' @> to_jsonb($1::text)
             UNION
             SELECT feed, advisory_id FROM filed JOIN advisory_range USING (ecosystem)
              WHERE package = $2)
           SELECT feed AS "feed!", id AS "id!" FROM named JOIN advisory USING (feed, id)
            WHERE ($3::text IS NULL OR feed = $3)
              AND ($4::timestamptz IS NULL
                   OR (modified, feed, id) < ($4, $5::text, $6::text))
            ORDER BY modified DESC, feed DESC, id DESC
            LIMIT $7"#,
        spelled_as_feeds_do(named),
        named,
        feed,
        modified,
        after_feed,
        after_id,
        limit,
    )
    .fetch_all(connection)
    .await
    .map_err(findings_unavailable)
}

fn fields_of(after: Option<&KnownCursor>) -> (Option<OffsetDateTime>, Option<&str>, Option<&str>) {
    (
        after.map(|after| after.modified),
        after.map(|after| after.advisory.feed.as_str()),
        after.map(|after| after.advisory.id.as_str()),
    )
}

/// What is shown of each of `references`, in their order.
async fn described(
    connection: &mut PgConnection,
    scope: &RegisterScope,
    references: &[AdvisoryReference],
) -> Result<Vec<KnownAdvisory>, FindingsUnavailable> {
    let (feeds, ids): (Vec<String>, Vec<String>) = references
        .iter()
        .map(|advisory| (advisory.feed.clone(), advisory.id.clone()))
        .unzip();
    let rows = sqlx::query!(
        r#"SELECT advisory.feed, advisory.id, modified, severity, is_scored, score,
                  coalesce(document->>'summary', left(document->>'details', 400)) AS summary,
                  document->>'withdrawn' IS NOT NULL AS "is_withdrawn!",
                  unlisted_in_set IS NOT NULL AS "is_no_longer_listed!",
                  aliases || CASE jsonb_typeof(document->'upstream')
                               WHEN 'array' THEN array(
                                 SELECT jsonb_array_elements_text(document->'upstream'))
                               ELSE '{}' END AS "names!",
                  coalesce(
                    CASE WHEN $3::uuid[] IS NULL
                      THEN (SELECT affected FROM advisory_exposure_total AS total
                             WHERE total.feed = advisory.feed AND total.advisory_id = advisory.id)
                      ELSE (SELECT sum(affected)::bigint FROM advisory_exposure AS exposure
                             WHERE exposure.authority = ANY($3)
                               AND exposure.feed = advisory.feed
                               AND exposure.advisory_id = advisory.id)
                    END, 0) AS "affected!"
             FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS page (feed, id, position)
             JOIN advisory ON advisory.feed = page.feed AND advisory.id = page.id
            ORDER BY position"#,
        &feeds,
        &ids,
        authorities_of(scope),
    )
    .fetch_all(connection)
    .await
    .map_err(findings_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| KnownAdvisory {
            advisory: AdvisoryReference {
                feed: row.feed,
                id: row.id,
            },
            cve: the_one_cve(&row.names).cloned(),
            summary: row.summary,
            severity: row.severity,
            scoring: scoring_kept(row.is_scored, row.score),
            modified: row.modified,
            is_withdrawn: row.is_withdrawn,
            is_no_longer_listed: row.is_no_longer_listed,
            affected: u64::try_from(row.affected).unwrap_or(0),
        })
        .collect())
}

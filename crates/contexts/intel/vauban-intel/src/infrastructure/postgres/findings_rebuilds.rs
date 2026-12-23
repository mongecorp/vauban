//! Rebuilds of the finding projection, as the role that holds the DDL to build its next table;
//! queries are checked at run time, since the compile-time checker connects as the app role.

use sqlx::{PgConnection, PgPool};

use crate::application::port::{AffectedVersion, FindingsRebuilds, MatchingError};
use crate::contract::{
    EXPOSURE_REBUILD_REQUESTED, ExposureRebuildRequested, FINDINGS_REBUILT, FindingsRebuilt,
};

pub struct PostgresFindingsRebuilds {
    pool: PgPool,
}

impl PostgresFindingsRebuilds {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Counts what each advisory affects once `indexes` are built: one of them reads the findings
    /// by advisory, which spares a sort of them all.
    async fn index_and_count(&self, indexes: &[NextIndex]) -> Result<(), MatchingError> {
        index_next(&self.pool, indexes).await?;
        sqlx::raw_sql(
            "CREATE TABLE advisory_summary_next
                 (LIKE advisory_summary INCLUDING DEFAULTS INCLUDING CONSTRAINTS);
             INSERT INTO advisory_summary_next (feed, advisory_id, affected)
                 SELECT feed, advisory_id, count(DISTINCT artefact_digest)
                 FROM finding_next GROUP BY feed, advisory_id;",
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

impl FindingsRebuilds for PostgresFindingsRebuilds {
    async fn requested(&self) -> Result<Option<i64>, MatchingError> {
        sqlx::query_scalar("SELECT max(id) FROM findings_rebuild WHERE rebuilt_at IS NULL")
            .fetch_one(&self.pool)
            .await
            .map_err(unavailable)
    }

    async fn abandon(&self) -> Result<(), MatchingError> {
        sqlx::raw_sql(
            "DROP TABLE IF EXISTS finding_next;
             DROP TABLE IF EXISTS advisory_summary_next;",
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn begin(&self) -> Result<(), MatchingError> {
        sqlx::raw_sql("CREATE TABLE finding_next (LIKE finding INCLUDING DEFAULTS)")
            .execute(&self.pool)
            .await
            .map_err(unavailable)?;
        Ok(())
    }

    async fn keep(&self, affected: &[AffectedVersion]) -> Result<usize, MatchingError> {
        if affected.is_empty() {
            return Ok(0);
        }
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::raw_sql(
            "CREATE TEMPORARY TABLE affected_version (
                 component     bigint NOT NULL,
                 feed          text   NOT NULL,
                 advisory_id   text   NOT NULL,
                 severity      text,
                 is_scored     boolean NOT NULL,
                 score         double precision,
                 fixed_version text,
                 is_version_compared boolean NOT NULL
             ) ON COMMIT DROP",
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let mut copy = transaction
            .copy_in_raw(
                "COPY affected_version (component, feed, advisory_id, severity, is_scored, score,
                                        fixed_version, is_version_compared)
                 FROM STDIN (FORMAT csv)",
            )
            .await
            .map_err(unavailable)?;
        copy.send(csv(affected).into_bytes())
            .await
            .map_err(unavailable)?;
        copy.finish().await.map_err(unavailable)?;
        let fanned_out = sqlx::query(
            "INSERT INTO finding_next (artefact_digest, component_purl, path, feed, advisory_id,
                                       severity, is_scored, score, fixed_version,
                                       is_version_compared)
             SELECT occurrence.artefact_digest, occurrence.purl, occurrence.path, affected.feed,
                    affected.advisory_id, affected.severity, affected.is_scored, affected.score,
                    affected.fixed_version, affected.is_version_compared
               FROM affected_version AS affected
               JOIN artefact_occurrence AS occurrence
                 ON occurrence.component_id = affected.component",
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?
        .rows_affected();
        transaction.commit().await.map_err(unavailable)?;
        Ok(usize::try_from(fanned_out).unwrap_or(usize::MAX))
    }

    async fn swap(&self, request: i64) -> Result<(), MatchingError> {
        let (keys, others): (Vec<_>, Vec<_>) = indexes_of(&self.pool, "finding")
            .await?
            .into_iter()
            .partition(|index| index.key.is_some());
        let (keyed, counted) =
            tokio::join!(index_next(&self.pool, &keys), self.index_and_count(&others),);
        keyed?;
        counted?;
        make_keys(&self.pool, &keys).await?;
        let of_the_summary = indexes_of(&self.pool, "advisory_summary").await?;
        index_next(&self.pool, &of_the_summary).await?;
        make_keys(&self.pool, &of_the_summary).await?;
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::raw_sql(
            "LOCK TABLE finding IN ACCESS EXCLUSIVE MODE;
             DROP TABLE finding;
             ALTER TABLE finding_next RENAME TO finding;
             GRANT SELECT, INSERT, DELETE ON finding TO vauban_app;
             LOCK TABLE advisory_summary IN ACCESS EXCLUSIVE MODE;
             DROP TABLE advisory_summary;
             ALTER TABLE advisory_summary_next RENAME TO advisory_summary;
             GRANT SELECT, INSERT, UPDATE, DELETE ON advisory_summary TO vauban_app;
             INSERT INTO findings_matched (artefact_digest, facts_version)
             SELECT artefact_digest, nextval('findings_revision')
               FROM (SELECT artefact_digest FROM findings_matched
                     UNION SELECT artefact_digest FROM finding) AS rebuilt
             ON CONFLICT (artefact_digest) DO UPDATE SET facts_version = EXCLUDED.facts_version;",
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        name_indexes_as_before(&mut transaction, "finding").await?;
        name_indexes_as_before(&mut transaction, "advisory_summary").await?;
        vauban_outbox::enqueue(&mut transaction, FINDINGS_REBUILT, &FindingsRebuilt {})
            .await
            .map_err(|error| MatchingError::Unavailable(Box::new(error)))?;
        sqlx::query(
            "UPDATE findings_rebuild SET rebuilt_at = now()
             WHERE id <= $1 AND rebuilt_at IS NULL",
        )
        .bind(request)
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let from_the_start = ExposureRebuildRequested { after: None };
        vauban_outbox::enqueue(
            &mut transaction,
            EXPOSURE_REBUILD_REQUESTED,
            &from_the_start,
        )
        .await
        .map_err(|error| MatchingError::Unavailable(Box::new(error)))?;
        transaction.commit().await.map_err(unavailable)
    }
}

/// An index the table that will replace another needs, as the catalogue defines the other's.
struct NextIndex {
    build: String,
    /// What makes a key of it, once it is built.
    key: Option<String>,
}

/// The indexes `table` has, for the table that will replace it, so a migration stays the only place
/// an index is declared.
async fn indexes_of(pool: &PgPool, table: &str) -> Result<Vec<NextIndex>, MatchingError> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        r"SELECT regexp_replace(pg_get_indexdef(indexed.indexrelid), ' INDEX \S+ ON \S+ USING ',
                                format(' INDEX %I ON %I USING ', named.relname || '_next',
                                       $1 || '_next')),
                 CASE WHEN keyed.oid IS NOT NULL
                 THEN format('ALTER TABLE %I ADD CONSTRAINT %I %s USING INDEX %I', $1 || '_next',
                             named.relname || '_next',
                             CASE keyed.contype WHEN 'p' THEN 'PRIMARY KEY' ELSE 'UNIQUE' END,
                             named.relname || '_next')
                 END
            FROM pg_index AS indexed
            JOIN pg_class AS named ON named.oid = indexed.indexrelid
            LEFT JOIN pg_constraint AS keyed
              ON keyed.conindid = indexed.indexrelid AND keyed.conrelid = indexed.indrelid
           WHERE indexed.indrelid = $1::regclass
           ORDER BY indexed.indisprimary DESC, named.relname",
    )
    .bind(table)
    .fetch_all(pool)
    .await
    .map_err(unavailable)?;
    Ok(rows
        .into_iter()
        .map(|(build, key)| NextIndex { build, key })
        .collect())
}

/// Builds each index, one after the other, without a lock that keeps others from being built.
async fn index_next(pool: &PgPool, indexes: &[NextIndex]) -> Result<(), MatchingError> {
    let statements = indexes.iter().map(|index| index.build.clone()).collect();
    run(&mut *pool.acquire().await.map_err(unavailable)?, statements).await
}

async fn make_keys(pool: &PgPool, indexes: &[NextIndex]) -> Result<(), MatchingError> {
    let statements = indexes
        .iter()
        .filter_map(|index| index.key.clone())
        .collect();
    run(&mut *pool.acquire().await.map_err(unavailable)?, statements).await
}

/// Gives the indexes of `table`, built while it was the next one, the names they are known by.
async fn name_indexes_as_before(
    connection: &mut PgConnection,
    table: &str,
) -> Result<(), MatchingError> {
    let statements = sqlx::query_scalar(
        "SELECT format('ALTER INDEX %I RENAME TO %I', named.relname,
                       regexp_replace(named.relname, '_next$', ''))
           FROM pg_index AS indexed
           JOIN pg_class AS named ON named.oid = indexed.indexrelid
          WHERE indexed.indrelid = $1::regclass",
    )
    .bind(table)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    run(connection, statements).await
}

/// Runs statements the catalogue wrote, every name in them quoted by it.
async fn run(connection: &mut PgConnection, statements: Vec<String>) -> Result<(), MatchingError> {
    for statement in statements {
        sqlx::raw_sql(sqlx::AssertSqlSafe(statement))
            .execute(&mut *connection)
            .await
            .map_err(unavailable)?;
    }
    Ok(())
}

/// `affected` as `COPY` reads CSV: every text quoted, an absent one left empty, which reads NULL.
pub(super) fn csv(affected: &[AffectedVersion]) -> String {
    let field = |value: Option<&str>| {
        value.map_or_else(String::new, |value| {
            format!("\"{}\"", value.replace('"', "\"\""))
        })
    };
    affected
        .iter()
        .map(|version| {
            let score = version
                .scoring
                .stated()
                .map(|score| score.value().to_string());
            [
                version.component.to_string(),
                field(Some(&version.feed)),
                field(Some(&version.advisory_id)),
                field(version.severity.as_deref()),
                super::is_scored(version.scoring).to_string(),
                field(score.as_deref()),
                field(version.fixed_version.as_deref()),
                version.is_version_compared.to_string(),
            ]
            .join(",")
                + "\n"
        })
        .collect()
}

fn unavailable(error: sqlx::Error) -> MatchingError {
    MatchingError::Unavailable(Box::new(error))
}

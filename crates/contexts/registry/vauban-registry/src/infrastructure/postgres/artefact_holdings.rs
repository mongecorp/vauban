//! Which repositories hold an artefact, read from their manifests and package versions.

use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_storage::contract::Digest;

use crate::contract::{
    ArtefactHoldings, EnforcedHoldings, HeldArtefact, HeldArtefactsUnavailable, HeldUnder, Holding,
    HoldingCursor, HoldingsByRepository, HoldingsError, IngestActivity, IngestActivityUnavailable,
    OCI_INDEX_TYPES, Progress, ProgressUnavailable, RegistryProgress, ReleasedHoldings,
    RepositoryHoldings,
};

pub struct PostgresArtefactHoldings {
    pool: PgPool,
}

impl PostgresArtefactHoldings {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> HoldingsError {
    HoldingsError(Box::new(error))
}

impl ArtefactHoldings for PostgresArtefactHoldings {
    async fn held(&self, digests: &[Digest]) -> Result<Vec<Holding>, HoldingsError> {
        let digests: Vec<String> = digests.iter().map(Digest::to_string).collect();
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository,
                    coalesce(r.declared_by, r.id) AS "authority!", r.is_immutable, m.aged_from AS "aged_from!"
               FROM artefact a
               JOIN holding m ON m.artefact_id = a.id
               JOIN repository r ON r.id = m.repository_id
              WHERE a.digest = ANY($1)
              ORDER BY a.digest, r.name"#,
            &digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: row.is_immutable,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }
}

impl RepositoryHoldings for PostgresArtefactHoldings {
    async fn held_under(&self, authority: &str) -> Result<Vec<Holding>, HoldingsError> {
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                    m.aged_from AS "aged_from!"
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN holding m ON m.repository_id = r.id
               JOIN artefact a ON a.id = m.artefact_id
              WHERE declared.name = $1 AND declared.declared_by IS NULL
              ORDER BY r.name, a.digest"#,
            authority,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: row.is_immutable,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }

    async fn held_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        let mut page = match after {
            Some(after) => self.held_in_after(after, limit).await?,
            None => Vec::new(),
        };
        if page.len() < limit {
            let beyond = after.map_or("", |after| after.repository.as_str());
            page.extend(self.held_beyond(beyond, limit - page.len()).await?);
        }
        Ok(page)
    }
}

impl HoldingsByRepository for PostgresArtefactHoldings {
    async fn held_in(
        &self,
        repository: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        let rows = sqlx::query!(
            r#"WITH page AS (
                   SELECT m.repository_id, m.artefact_id, m.aged_from
                     FROM holding m
                    WHERE m.repository_id = (SELECT id FROM repository WHERE name = $1)
                      AND ($2::text IS NULL
                           OR m.artefact_id > (SELECT id FROM artefact WHERE digest = $2))
                    ORDER BY m.artefact_id
                    LIMIT $3)
               SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                      page.aged_from AS "aged_from!"
                 FROM page
                 JOIN repository r ON r.id = page.repository_id
                 JOIN repository declared ON declared.id = coalesce(r.declared_by, r.id)
                 JOIN artefact a ON a.id = page.artefact_id
                ORDER BY page.artefact_id"#,
            repository,
            after,
            i64::try_from(limit).expect("a page fits in a bigint"),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: row.is_immutable,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }
}

impl PostgresArtefactHoldings {
    /// Up to `limit` holdings of the repository `after` names, after its holding, in manifest order.
    async fn held_in_after(
        &self,
        after: &HoldingCursor,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        let rows = sqlx::query!(
            r#"WITH page AS (
                   SELECT m.repository_id, m.artefact_id, m.aged_from
                     FROM holding m
                    WHERE m.repository_id = (SELECT id FROM repository WHERE name = $1)
                      AND m.artefact_id > (SELECT id FROM artefact WHERE digest = $2)
                    ORDER BY m.artefact_id
                    LIMIT $3)
               SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                      page.aged_from AS "aged_from!"
                 FROM page
                 JOIN repository r ON r.id = page.repository_id
                 JOIN repository declared ON declared.id = coalesce(r.declared_by, r.id)
                 JOIN artefact a ON a.id = page.artefact_id
                WHERE declared.declared_by IS NULL
                ORDER BY page.artefact_id"#,
            after.repository,
            after.digest,
            i64::try_from(limit).expect("a page fits in a bigint"),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: row.is_immutable,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }

    /// Up to `limit` holdings of the repositories named after `repository`, in order of name, then
    /// of manifest.
    async fn held_beyond(
        &self,
        repository: &str,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                    m.aged_from AS "aged_from!"
               FROM repository r
               JOIN repository declared ON declared.id = coalesce(r.declared_by, r.id)
               JOIN holding m ON m.repository_id = r.id
               JOIN artefact a ON a.id = m.artefact_id
              WHERE r.name > $1 AND declared.declared_by IS NULL
              ORDER BY r.name, m.artefact_id
              LIMIT $2"#,
            repository,
            i64::try_from(limit).expect("a page fits in a bigint"),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: row.is_immutable,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }
}

impl EnforcedHoldings for PostgresArtefactHoldings {
    async fn enforced_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        let (repository, digest) = after.map_or((None, None), |cursor| {
            (
                Some(cursor.repository.as_str()),
                Some(cursor.digest.as_str()),
            )
        });
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                    m.aged_from AS "aged_from!"
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN holding m ON m.repository_id = r.id
               JOIN artefact a ON a.id = m.artefact_id
              WHERE declared.declared_by IS NULL AND declared.is_enforcement_enabled
                AND ($1::text IS NULL OR (r.name, a.digest) > ($1, $2))
              ORDER BY r.name, a.digest
              LIMIT $3"#,
            repository,
            digest,
            i64::try_from(limit).expect("a page fits in a bigint"),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: row.is_immutable,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }

    async fn enforced_in(
        &self,
        repository: &str,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        let (after_repository, after_digest) = after.map_or((None, None), |cursor| {
            (
                Some(cursor.repository.as_str()),
                Some(cursor.digest.as_str()),
            )
        });
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                    m.aged_from AS "aged_from!"
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN holding m ON m.repository_id = r.id
               JOIN artefact a ON a.id = m.artefact_id
              WHERE declared.name = $1 AND declared.declared_by IS NULL
                AND declared.is_enforcement_enabled
                AND ($2::text IS NULL OR (r.name, a.digest) > ($2, $3))
              ORDER BY r.name, a.digest
              LIMIT $4"#,
            repository,
            after_repository,
            after_digest,
            i64::try_from(limit).expect("a page fits in a bigint"),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: row.is_immutable,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }

    async fn enforced_holding(&self, digest: &str) -> Result<Vec<Holding>, HoldingsError> {
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                    m.aged_from AS "aged_from!"
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN holding m ON m.repository_id = r.id
               JOIN artefact a ON a.id = m.artefact_id
              WHERE declared.declared_by IS NULL AND declared.is_enforcement_enabled
                AND a.digest = $1
              ORDER BY r.name"#,
            digest,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: row.is_immutable,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }
}

impl ReleasedHoldings for PostgresArtefactHoldings {
    async fn released_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        let (repository, digest) = after.map_or((None, None), |cursor| {
            (
                Some(cursor.repository.as_str()),
                Some(cursor.digest.as_str()),
            )
        });
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository, declared.id AS authority, m.aged_from AS "aged_from!"
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN holding m ON m.repository_id = r.id
               JOIN artefact a ON a.id = m.artefact_id
              WHERE declared.declared_by IS NULL AND r.is_immutable
                AND ($1::text IS NULL OR (r.name, a.digest) > ($1, $2))
              ORDER BY r.name, a.digest
              LIMIT $3"#,
            repository,
            digest,
            i64::try_from(limit).expect("a page fits in a bigint"),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Holding {
                    digest: row.digest.parse().map_err(unavailable)?,
                    repository: row.repository,
                    authority: row.authority,
                    is_released: true,
                    aged_from: row.aged_from,
                })
            })
            .collect()
    }
}

impl RegistryProgress for PostgresArtefactHoldings {
    async fn progress(&self) -> Result<Progress, ProgressUnavailable> {
        let row = sqlx::query!(
            r#"SELECT
                 EXISTS (SELECT 1 FROM repository WHERE declared_by IS NULL) AS "has_declared_repository!",
                 EXISTS (SELECT 1 FROM manifest) AS "has_held_artefact!",
                 EXISTS (SELECT 1 FROM repository WHERE is_enforcement_enabled) AS "has_enforcing_repository!""#
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| ProgressUnavailable(Box::new(error)))?;
        Ok(Progress {
            has_declared_repository: row.has_declared_repository,
            has_held_artefact: row.has_held_artefact,
            has_enforcing_repository: row.has_enforcing_repository,
        })
    }
}

impl IngestActivity for PostgresArtefactHoldings {
    async fn artefacts_ingested_since(
        &self,
        since: OffsetDateTime,
    ) -> Result<u64, IngestActivityUnavailable> {
        let ingested = sqlx::query_scalar!(
            r#"SELECT count(*) AS "ingested!" FROM artefact WHERE created_at >= $1"#,
            since,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|error| IngestActivityUnavailable(Box::new(error)))?;
        Ok(u64::try_from(ingested).expect("a count is never negative"))
    }
}

impl HeldUnder for PostgresArtefactHoldings {
    async fn held_under(
        &self,
        authorities: Option<&[uuid::Uuid]>,
    ) -> Result<Vec<HeldArtefact>, HeldArtefactsUnavailable> {
        sqlx::query_as!(
            HeldArtefact,
            r#"WITH attached AS MATERIALIZED (
                 SELECT repository_id, artefact_id FROM referrer
                 UNION
                 SELECT t.repository_id, t.artefact_id
                   FROM tag t
                   JOIN artefact subject
                     ON subject.digest = replace(left(t.name, -4), '-', ':')
                   JOIN manifest m ON m.artefact_id = subject.id
                                  AND m.repository_id = t.repository_id
                  WHERE t.name LIKE '%.sig' OR t.name LIKE '%.att'),
               index AS MATERIALIZED (
                 SELECT m.repository_id, m.artefact_id
                   FROM manifest m
                   JOIN artefact own ON own.id = m.artefact_id
                  WHERE m.media_type = ANY($2)
                    AND EXISTS (SELECT 1 FROM listed_manifest listed
                                 WHERE listed.repository_id = m.repository_id
                                   AND listed.artefact_id = m.artefact_id)
                    AND NOT EXISTS (
                      SELECT 1 FROM manifest_reference held
                       WHERE held.repository_id = m.repository_id
                         AND held.artefact_id = m.artefact_id
                         AND held.blob_digest <> own.digest
                         AND NOT EXISTS (
                           SELECT 1 FROM listed_manifest listed
                             JOIN artefact image ON image.digest = listed.digest
                            WHERE listed.repository_id = m.repository_id
                              AND listed.artefact_id = m.artefact_id
                              AND listed.digest = held.blob_digest
                              AND NOT EXISTS (
                                SELECT 1 FROM repository_blob blob
                                 WHERE blob.repository_id = m.repository_id
                                   AND blob.blob_digest = listed.digest)))),
               held AS (
                 SELECT repository_id, artefact_id FROM holding
                 EXCEPT (TABLE attached UNION ALL TABLE index)),
               counted AS (
                 SELECT held.artefact_id, bool_or(r.is_immutable) AS is_released
                   FROM held
                   JOIN repository r ON r.id = held.repository_id
                  WHERE $1::uuid[] IS NULL OR coalesce(r.declared_by, r.id) = ANY($1)
                  GROUP BY held.artefact_id)
               SELECT a.digest, counted.is_released AS "is_released!"
                 FROM counted
                 JOIN artefact a ON a.id = counted.artefact_id"#,
            authorities,
            &OCI_INDEX_TYPES.map(str::to_owned),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| HeldArtefactsUnavailable(Box::new(error)))
    }
}

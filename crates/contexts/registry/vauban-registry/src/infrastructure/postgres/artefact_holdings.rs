//! Which repositories hold an artefact, read from their manifests.

use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_storage::contract::Digest;

use crate::contract::{
    ArtefactHoldings, EnforcedHoldings, HeldArtefacts, HeldArtefactsUnavailable, Holding,
    HoldingCursor, HoldingsError, IngestActivity, IngestActivityUnavailable, Progress,
    ProgressUnavailable, RegistryProgress, RepositoryHoldings,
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
                    coalesce(r.declared_by, r.id) AS "authority!", r.is_immutable, m.pushed_at
               FROM artefact a
               JOIN manifest m ON m.artefact_id = a.id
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
                    pushed_at: row.pushed_at,
                })
            })
            .collect()
    }
}

impl RepositoryHoldings for PostgresArtefactHoldings {
    async fn held_under(&self, authority: &str) -> Result<Vec<Holding>, HoldingsError> {
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                    m.pushed_at
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN manifest m ON m.repository_id = r.id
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
                    pushed_at: row.pushed_at,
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
                    m.pushed_at
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN manifest m ON m.repository_id = r.id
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
                    pushed_at: row.pushed_at,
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
                    m.pushed_at
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN manifest m ON m.repository_id = r.id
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
                    pushed_at: row.pushed_at,
                })
            })
            .collect()
    }

    async fn enforced_holding(&self, digest: &str) -> Result<Vec<Holding>, HoldingsError> {
        let rows = sqlx::query!(
            r#"SELECT a.digest, r.name AS repository, declared.id AS authority, r.is_immutable,
                    m.pushed_at
               FROM repository declared
               JOIN repository r ON coalesce(r.declared_by, r.id) = declared.id
               JOIN manifest m ON m.repository_id = r.id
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
                    pushed_at: row.pushed_at,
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

impl HeldArtefacts for PostgresArtefactHoldings {
    async fn held_artefacts(&self) -> Result<u64, HeldArtefactsUnavailable> {
        let held =
            sqlx::query_scalar!(r#"SELECT count(DISTINCT artefact_id) AS "held!" FROM manifest"#)
                .fetch_one(&self.pool)
                .await
                .map_err(|error| HeldArtefactsUnavailable(Box::new(error)))?;
        Ok(u64::try_from(held).expect("a count is never negative"))
    }

    async fn unheld(&self) -> Result<Vec<String>, HeldArtefactsUnavailable> {
        sqlx::query_scalar!(
            "SELECT a.digest FROM artefact a
              WHERE NOT EXISTS (SELECT 1 FROM manifest m WHERE m.artefact_id = a.id)"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| HeldArtefactsUnavailable(Box::new(error)))
    }
}

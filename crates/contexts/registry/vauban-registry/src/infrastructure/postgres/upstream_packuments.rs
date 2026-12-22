//! The package documents a remote npm repository keeps from its upstream.

use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;

use crate::application::port::{KeptPackument, UpstreamPackuments, UpstreamPackumentsError};
use crate::contract::{UPSTREAM_PACKUMENT_STALE, UpstreamPackumentStale};
use crate::domain::{RepositoryName, UpstreamPackument};

pub struct PostgresUpstreamPackuments {
    pool: PgPool,
}

impl PostgresUpstreamPackuments {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> UpstreamPackumentsError {
    UpstreamPackumentsError(Box::new(error))
}

impl UpstreamPackuments for PostgresUpstreamPackuments {
    async fn kept(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<Option<KeptPackument>, UpstreamPackumentsError> {
        let row = sqlx::query!(
            "SELECT p.document, p.fetched_at
               FROM upstream_packument p
               JOIN repository r ON r.id = p.repository_id
              WHERE r.name = $1 AND p.package = $2",
            repository.to_string(),
            package,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(row.map(|row| KeptPackument {
            packument: UpstreamPackument::new(row.document),
            fetched_at: row.fetched_at,
        }))
    }

    async fn keep(
        &self,
        repository: &RepositoryName,
        package: &str,
        packument: &UpstreamPackument,
    ) -> Result<(), UpstreamPackumentsError> {
        sqlx::query!(
            "INSERT INTO upstream_packument (repository_id, package, document)
             SELECT id, $2, $3 FROM repository WHERE name = $1
             ON CONFLICT (repository_id, package)
             DO UPDATE SET document = EXCLUDED.document, fetched_at = now()",
            repository.to_string(),
            package,
            packument.document(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn ask_refresh(
        &self,
        repository: &RepositoryName,
        package: &str,
        interval: Duration,
    ) -> Result<bool, UpstreamPackumentsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let asked = sqlx::query!(
            "UPDATE upstream_packument p SET refresh_asked_at = now()
               FROM repository r
              WHERE r.id = p.repository_id AND r.name = $1 AND p.package = $2
                AND p.fetched_at < now() - make_interval(secs => $3)
                AND (p.refresh_asked_at IS NULL OR p.refresh_asked_at < now() - make_interval(secs => $3))",
            repository.to_string(),
            package,
            pg_interval(interval),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?
        .rows_affected()
            > 0;
        if asked {
            let stale = UpstreamPackumentStale {
                repository: repository.to_string(),
                package: package.to_owned(),
            };
            vauban_outbox::enqueue(&mut transaction, UPSTREAM_PACKUMENT_STALE, &stale)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(asked)
    }

    async fn claim_refresh(
        &self,
        repository: &RepositoryName,
        package: &str,
        interval: Duration,
        lease: Duration,
    ) -> Result<Option<OffsetDateTime>, UpstreamPackumentsError> {
        sqlx::query_scalar!(
            "UPDATE upstream_packument p SET refreshing_since = now()
               FROM repository r
              WHERE r.id = p.repository_id AND r.name = $1 AND p.package = $2
                AND p.fetched_at < now() - make_interval(secs => $3)
                AND (p.refreshing_since IS NULL OR p.refreshing_since < now() - make_interval(secs => $4))
             RETURNING p.fetched_at",
            repository.to_string(),
            package,
            pg_interval(interval),
            pg_interval(lease),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn refreshed(
        &self,
        repository: &RepositoryName,
        package: &str,
        packument: &UpstreamPackument,
        claimed: OffsetDateTime,
    ) -> Result<bool, UpstreamPackumentsError> {
        let kept = sqlx::query!(
            "UPDATE upstream_packument p
                SET document = $3, fetched_at = now(), refreshing_since = NULL
               FROM repository r
              WHERE r.id = p.repository_id AND r.name = $1 AND p.package = $2
                AND p.fetched_at = $4",
            repository.to_string(),
            package,
            packument.document(),
            claimed,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?
        .rows_affected()
            > 0;
        if !kept {
            self.release_refresh(repository, package).await?;
        }
        Ok(kept)
    }

    async fn release_refresh(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<(), UpstreamPackumentsError> {
        sqlx::query!(
            "UPDATE upstream_packument p SET refreshing_since = NULL
               FROM repository r
              WHERE r.id = p.repository_id AND r.name = $1 AND p.package = $2",
            repository.to_string(),
            package,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn record_divergence(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
        upstream_integrity: &str,
    ) -> Result<(), UpstreamPackumentsError> {
        sqlx::query!(
            "INSERT INTO package_version_divergence
                    (repository_id, package, version, upstream_integrity)
             SELECT id, $2, $3, $4 FROM repository WHERE name = $1
             ON CONFLICT DO NOTHING",
            repository.to_string(),
            package,
            version,
            upstream_integrity,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

/// `duration` in the seconds PostgreSQL makes an interval of.
fn pg_interval(duration: Duration) -> f64 {
    duration.as_secs_f64()
}

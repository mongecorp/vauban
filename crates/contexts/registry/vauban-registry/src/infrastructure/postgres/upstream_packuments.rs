//! The package documents a remote npm repository keeps from its upstream.

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::Semaphore;

use crate::application::port::{
    KeptPackument, PackumentPart, UpstreamPackuments, UpstreamPackumentsError,
};
use crate::contract::{UPSTREAM_PACKUMENT_STALE, UpstreamPackumentStale};
use crate::domain::{RepositoryName, UpstreamPackument};

/// How many documents are written at once: each is copied several times over on its way out.
const WRITTEN_AT_ONCE: usize = 1;

#[derive(Clone)]
pub struct PostgresUpstreamPackuments {
    pool: PgPool,
    writing: Arc<Semaphore>,
}

impl PostgresUpstreamPackuments {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            writing: Arc::new(Semaphore::new(WRITTEN_AT_ONCE)),
        }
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
        part: PackumentPart<'_>,
    ) -> Result<Option<KeptPackument>, UpstreamPackumentsError> {
        let (is_whole, version) = match part {
            PackumentPart::Whole => (true, None),
            PackumentPart::DistTags => (false, None),
            PackumentPart::Version(version) => (false, Some(version)),
        };
        let row = sqlx::query!(
            r#"SELECT CASE
                        WHEN $3 THEN p.document
                        WHEN $4::text IS NULL
                          THEN jsonb_build_object('dist-tags', p.document->'dist-tags')
                        ELSE jsonb_build_object(
                          'versions', jsonb_build_object($4::text, p.document->'versions'->$4),
                          'time', jsonb_build_object($4::text, p.document->'time'->$4))
                      END::text AS "document!",
                      p.fetched_at
               FROM upstream_packument p
               JOIN repository r ON r.id = p.repository_id
              WHERE r.name = $1 AND p.package = $2"#,
            repository.to_string(),
            package,
            is_whole,
            version,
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
        let _place = self.writing.acquire().await;
        sqlx::query!(
            "INSERT INTO upstream_packument (repository_id, package, document)
             SELECT id, $2, convert_from($3, 'UTF8')::jsonb FROM repository WHERE name = $1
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
                SET document = convert_from($3, 'UTF8')::jsonb, fetched_at = now(), refreshing_since = NULL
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

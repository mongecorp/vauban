//! The package documents a remote npm repository keeps from its upstream.

use sqlx::PgPool;

use crate::application::port::{KeptPackument, UpstreamPackuments, UpstreamPackumentsError};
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
}

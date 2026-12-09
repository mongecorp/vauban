//! When manifests were last pulled, kept in PostgreSQL to the hour.

use sqlx::PgPool;
use time::OffsetDateTime;
use vauban_storage::contract::Digest;

use crate::application::port::{PullLog, PullLogError};
use crate::contract::{ActivityError, ArtefactActivity};
use crate::domain::RepositoryName;

pub struct PostgresPullLog {
    pool: PgPool,
}

impl PostgresPullLog {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl PullLog for PostgresPullLog {
    async fn record_pulled(&self, pulled: &[(RepositoryName, Digest)]) -> Result<(), PullLogError> {
        let (repositories, digests): (Vec<String>, Vec<String>) = pulled
            .iter()
            .map(|(repository, digest)| (repository.to_string(), digest.to_string()))
            .unzip();
        sqlx::query!(
            "UPDATE manifest SET last_pulled_at = now()
             FROM repository, artefact, unnest($1::text[], $2::text[]) AS pulled(name, digest)
             WHERE repository.name = pulled.name AND artefact.digest = pulled.digest
               AND manifest.repository_id = repository.id AND manifest.artefact_id = artefact.id
               AND (manifest.last_pulled_at IS NULL
                    OR manifest.last_pulled_at < now() - interval '1 hour')",
            &repositories,
            &digests,
        )
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(|error| PullLogError(Box::new(error)))
    }
}

impl ArtefactActivity for PostgresPullLog {
    async fn pulled_since(
        &self,
        repository: &str,
        digests: &[Digest],
        since: OffsetDateTime,
    ) -> Result<Vec<Digest>, ActivityError> {
        let digests: Vec<String> = digests.iter().map(ToString::to_string).collect();
        let pulled = sqlx::query_scalar!(
            "SELECT artefact.digest FROM manifest
             JOIN repository ON repository.id = manifest.repository_id
             JOIN artefact ON artefact.id = manifest.artefact_id
             WHERE repository.name = $1 AND artefact.digest = ANY($2) AND manifest.last_pulled_at >= $3
             ORDER BY artefact.digest",
            repository,
            &digests,
            since,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|error| ActivityError(Box::new(error)))?;
        pulled
            .into_iter()
            .map(|digest| {
                digest
                    .parse()
                    .map_err(|error| ActivityError(Box::new(error)))
            })
            .collect()
    }
}

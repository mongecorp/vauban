//! The versions a remote Maven repository keeps from its upstream's artifact metadata.

use sqlx::PgPool;
use sqlx::types::Json;

use crate::application::port::{
    KeptUpstreamVersions, RemoteMavenVersions, RemoteMavenVersionsError,
};
use crate::domain::{ListedVersions, MavenPlugin, RepositoryName};

#[derive(Clone)]
pub struct PostgresRemoteMavenVersions {
    pool: PgPool,
}

impl PostgresRemoteMavenVersions {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RemoteMavenVersionsError {
    RemoteMavenVersionsError(Box::new(error))
}

impl RemoteMavenVersions for PostgresRemoteMavenVersions {
    async fn kept(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
    ) -> Result<Option<KeptUpstreamVersions>, RemoteMavenVersionsError> {
        let row = sqlx::query!(
            r#"SELECT v.versions, v.plugins AS "plugins: Json<Vec<MavenPlugin>>",
                    v.last_updated, v.fetched_at
               FROM remote_maven_versions v
               JOIN repository r ON r.id = v.repository_id
              WHERE r.name = $1 AND v.group_id = $2 AND v.artifact_id = $3"#,
            repository.to_string(),
            group,
            artifact,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(row.map(|row| KeptUpstreamVersions {
            versions: row.versions,
            plugins: row.plugins.0,
            last_updated: row.last_updated,
            fetched_at: row.fetched_at,
        }))
    }

    async fn forget_listing_none_read_before(
        &self,
        before: time::OffsetDateTime,
    ) -> Result<u64, RemoteMavenVersionsError> {
        let forgotten = sqlx::query!(
            "DELETE FROM remote_maven_versions
              WHERE versions = '{}' AND plugins = '[]' AND fetched_at < $1",
            before,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(forgotten.rows_affected())
    }

    async fn keep(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
        versions: &ListedVersions,
    ) -> Result<(), RemoteMavenVersionsError> {
        sqlx::query!(
            "INSERT INTO remote_maven_versions
               (repository_id, group_id, artifact_id, versions, plugins, last_updated, fetched_at)
             SELECT r.id, $2, $3, $4, $5, $6, now() FROM repository r WHERE r.name = $1
             ON CONFLICT (repository_id, group_id, artifact_id) DO UPDATE
               SET versions = EXCLUDED.versions, plugins = EXCLUDED.plugins,
                   last_updated = EXCLUDED.last_updated,
                   fetched_at = EXCLUDED.fetched_at",
            repository.to_string(),
            group,
            artifact,
            &versions.versions,
            Json(&versions.plugins) as _,
            versions.last_updated,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

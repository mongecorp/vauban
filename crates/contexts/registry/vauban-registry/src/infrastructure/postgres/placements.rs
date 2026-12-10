//! Where artefacts are held, read from manifests and their tags.

use sqlx::PgPool;
use vauban_storage::contract::Digest;

use crate::application::port::Placements;
use crate::contract::{Placement, PlacementsError};

pub struct PostgresPlacements {
    pool: PgPool,
}

impl PostgresPlacements {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PlacementsError {
    PlacementsError(Box::new(error))
}

impl Placements for PostgresPlacements {
    async fn of(&self, digest: &Digest) -> Result<Vec<Placement>, PlacementsError> {
        let rows = sqlx::query!(
            r#"SELECT r.name AS repository, coalesce(r.declared_by, r.id) AS "authority!",
                    m.media_type, r.is_immutable, m.pushed_at,
                    array(SELECT t.name FROM tag t
                           WHERE t.repository_id = m.repository_id AND t.artefact_id = a.id
                           ORDER BY t.name) AS "tags!"
               FROM artefact a
               JOIN manifest m ON m.artefact_id = a.id
               JOIN repository r ON r.id = m.repository_id
              WHERE a.digest = $1
              ORDER BY r.name"#,
            digest.to_string(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| Placement {
                repository: row.repository,
                authority: row.authority,
                media_type: row.media_type,
                tags: row.tags,
                is_released: row.is_immutable,
                pushed_at: row.pushed_at,
            })
            .collect())
    }

    async fn tagged(
        &self,
        repository: &str,
        tag: &str,
    ) -> Result<Option<(uuid::Uuid, Digest)>, PlacementsError> {
        let row = sqlx::query!(
            r#"SELECT coalesce(r.declared_by, r.id) AS "authority!", a.digest
               FROM tag t
               JOIN repository r ON r.id = t.repository_id
               JOIN artefact a ON a.id = t.artefact_id
              WHERE r.name = $1 AND t.name = $2"#,
            repository,
            tag,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        row.map(|row| Ok((row.authority, row.digest.parse().map_err(unavailable)?)))
            .transpose()
    }
}

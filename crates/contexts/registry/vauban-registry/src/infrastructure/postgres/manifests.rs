//! Pushed manifests, their tags and `artefact.ingested`, written in one transaction.

use sqlx::{PgConnection, PgPool};

use crate::application::port::{Manifests, ManifestsError};
use crate::contract::{ARTEFACT_INGESTED, ArtefactIngested};
use crate::domain::PushedManifest;

pub struct PostgresManifests {
    pool: PgPool,
}

impl PostgresManifests {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl Manifests for PostgresManifests {
    async fn record(&self, manifest: &PushedManifest) -> Result<(), ManifestsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        record(&mut transaction, manifest).await?;
        transaction.commit().await.map_err(unavailable)
    }
}

async fn record(
    transaction: &mut PgConnection,
    manifest: &PushedManifest,
) -> Result<(), ManifestsError> {
    let digest = manifest.digest.to_string();
    let repository = manifest.repository.to_string();
    sqlx::query!(
        "INSERT INTO artefact (id, digest) VALUES ($1, $2) ON CONFLICT (digest) DO NOTHING",
        uuid::Uuid::now_v7(),
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         SELECT repository.id, artefact.id, $3
         FROM repository, artefact
         WHERE repository.name = $1 AND artefact.digest = $2
         ON CONFLICT (repository_id, artefact_id) DO NOTHING",
        repository,
        digest,
        manifest.media_type,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    if let Some(tag) = &manifest.tag {
        sqlx::query!(
            "INSERT INTO tag (repository_id, name, artefact_id)
             SELECT repository.id, $3, artefact.id
             FROM repository, artefact
             WHERE repository.name = $1 AND artefact.digest = $2
             ON CONFLICT (repository_id, name)
             DO UPDATE SET artefact_id = EXCLUDED.artefact_id, updated_at = now()",
            repository,
            digest,
            tag.to_string(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
    }
    let ingested = ArtefactIngested {
        repository,
        digest,
        media_type: manifest.media_type.clone(),
    };
    vauban_outbox::enqueue(transaction, ARTEFACT_INGESTED, &ingested)
        .await
        .map_err(unavailable)
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> ManifestsError {
    ManifestsError(Box::new(error))
}

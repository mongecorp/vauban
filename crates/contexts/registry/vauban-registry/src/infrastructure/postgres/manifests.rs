//! Pushed manifests, their tags and `artefact.ingested`, written in one transaction.

use sqlx::{PgConnection, PgPool};

use crate::application::port::{Manifests, ManifestsError};
use crate::contract::{ARTEFACT_INGESTED, ArtefactIngested};
use vauban_storage::contract::Digest;

use crate::domain::{PushedManifest, Referrer, RepositoryName, TagMove, TagName};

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

    async fn delete(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> Result<bool, ManifestsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let deleted = delete(&mut transaction, repository, digest).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(deleted)
    }

    async fn record_resolution(
        &self,
        requested: &RepositoryName,
        digest: &Digest,
        source: &RepositoryName,
    ) -> Result<(), ManifestsError> {
        sqlx::query!(
            "INSERT INTO virtual_resolution (requested, digest, source) VALUES ($1, $2, $3)
             ON CONFLICT (requested, digest, source) DO UPDATE SET last_served_at = now()",
            requested.to_string(),
            digest.to_string(),
            source.to_string(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn record_divergence(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        cached: &Digest,
        upstream: &Digest,
    ) -> Result<(), ManifestsError> {
        sqlx::query!(
            "INSERT INTO upstream_divergence (repository_id, tag, cached_artefact_id, upstream_digest)
             SELECT repository.id, $2, artefact.id, $4
             FROM repository, artefact
             WHERE repository.name = $1 AND artefact.digest = $3
             ON CONFLICT (repository_id, tag, upstream_digest) DO NOTHING",
            repository.to_string(),
            tag.to_string(),
            cached.to_string(),
            upstream.to_string(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn tagged(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
    ) -> Result<Option<Digest>, ManifestsError> {
        let digest = sqlx::query_scalar!(
            "SELECT artefact.digest
             FROM tag
             JOIN repository ON repository.id = tag.repository_id
             JOIN artefact ON artefact.id = tag.artefact_id
             WHERE repository.name = $1 AND tag.name = $2",
            repository.to_string(),
            tag.to_string(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        digest
            .map(|digest| digest.parse().map_err(unavailable))
            .transpose()
    }

    async fn tags(
        &self,
        repository: &RepositoryName,
        after: Option<&TagName>,
        limit: Option<u32>,
    ) -> Result<Vec<TagName>, ManifestsError> {
        let names = sqlx::query_scalar!(
            r#"SELECT tag.name
               FROM tag
               JOIN repository ON repository.id = tag.repository_id
               WHERE repository.name = $1
                 AND ($2::text IS NULL OR tag.name COLLATE "C" > $2)
               ORDER BY tag.name COLLATE "C"
               LIMIT $3"#,
            repository.to_string(),
            after.map(TagName::to_string),
            limit.map(i64::from),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        names
            .into_iter()
            .map(|name| name.parse().map_err(unavailable))
            .collect()
    }

    async fn tag_history(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
    ) -> Result<Vec<TagMove>, ManifestsError> {
        let rows = sqlx::query!(
            "SELECT artefact.digest, tag_move.moved_at
             FROM tag_move
             JOIN repository ON repository.id = tag_move.repository_id
             JOIN artefact ON artefact.id = tag_move.artefact_id
             WHERE repository.name = $1 AND tag_move.tag = $2
             ORDER BY tag_move.id",
            repository.to_string(),
            tag.to_string(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(TagMove {
                    digest: row.digest.parse().map_err(unavailable)?,
                    moved_at: row.moved_at.into(),
                })
            })
            .collect()
    }

    async fn referrers(
        &self,
        repository: &RepositoryName,
        subject: &Digest,
        artifact_type: Option<&str>,
    ) -> Result<Vec<Referrer>, ManifestsError> {
        let rows = sqlx::query!(
            "SELECT artefact.digest, referrer.media_type, referrer.size,
                    referrer.artifact_type, referrer.annotations
             FROM referrer
             JOIN repository ON repository.id = referrer.repository_id
             JOIN artefact ON artefact.id = referrer.artefact_id
             WHERE repository.name = $1 AND referrer.subject_digest = $2
               AND ($3::text IS NULL OR referrer.artifact_type = $3)
             ORDER BY artefact.digest",
            repository.to_string(),
            subject.to_string(),
            artifact_type,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(Referrer {
                    digest: row.digest.parse().map_err(unavailable)?,
                    media_type: row.media_type,
                    size: u64::try_from(row.size).map_err(unavailable)?,
                    artifact_type: row.artifact_type,
                    annotations: serde_json::from_value(row.annotations).map_err(unavailable)?,
                })
            })
            .collect()
    }

    async fn media_type(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> Result<Option<String>, ManifestsError> {
        sqlx::query_scalar!(
            "SELECT manifest.media_type
             FROM manifest
             JOIN repository ON repository.id = manifest.repository_id
             JOIN artefact ON artefact.id = manifest.artefact_id
             WHERE repository.name = $1 AND artefact.digest = $2",
            repository.to_string(),
            digest.to_string(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)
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
    let inserted = sqlx::query_scalar!(
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         SELECT repository.id, artefact.id, $3
         FROM repository, artefact
         WHERE repository.name = $1 AND artefact.digest = $2
         ON CONFLICT (repository_id, artefact_id) DO NOTHING
         RETURNING repository_id",
        repository,
        digest,
        manifest.media_type,
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(unavailable)?;
    if inserted.is_some() {
        count_references(transaction, manifest).await?;
    }
    if let Some(tag) = &manifest.tag {
        let tagged = sqlx::query!(
            "INSERT INTO tag (repository_id, name, artefact_id)
             SELECT repository.id, $3, artefact.id
             FROM repository, artefact
             WHERE repository.name = $1 AND artefact.digest = $2
             ON CONFLICT (repository_id, name)
             DO UPDATE SET artefact_id = EXCLUDED.artefact_id, updated_at = now()
             WHERE tag.artefact_id = EXCLUDED.artefact_id
                OR NOT (SELECT is_immutable FROM repository WHERE id = tag.repository_id)",
            repository,
            digest,
            tag.to_string(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if tagged.rows_affected() == 0 {
            return Err(ManifestsError::TagImmutable(tag.clone()));
        }
        sqlx::query!(
            "INSERT INTO tag_move (id, repository_id, tag, artefact_id)
             SELECT $4, repository.id, $3, artefact.id
             FROM repository, artefact
             WHERE repository.name = $1 AND artefact.digest = $2",
            repository,
            digest,
            tag.to_string(),
            uuid::Uuid::now_v7(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
    }
    if let Some((subject, referrer)) = &manifest.subject {
        let annotations = serde_json::to_value(&referrer.annotations).map_err(unavailable)?;
        sqlx::query!(
            "INSERT INTO referrer
                 (repository_id, subject_digest, artefact_id, media_type, size, artifact_type, annotations)
             SELECT repository.id, $3, artefact.id, $4, $5, $6, $7
             FROM repository, artefact
             WHERE repository.name = $1 AND artefact.digest = $2
             ON CONFLICT (repository_id, subject_digest, artefact_id) DO NOTHING",
            repository,
            digest,
            subject.to_string(),
            referrer.media_type,
            i64::try_from(referrer.size).map_err(unavailable)?,
            referrer.artifact_type,
            annotations,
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

/// Counts the manifest and everything it points at, in digest order so that concurrent pushes
/// over shared blobs lock them in the same order.
async fn count_references(
    transaction: &mut PgConnection,
    manifest: &PushedManifest,
) -> Result<(), ManifestsError> {
    let mut counted: Vec<&Digest> = manifest
        .references
        .iter()
        .chain([&manifest.digest])
        .collect();
    counted.sort_by_key(|digest| digest.to_string());
    counted.dedup();
    for blob in counted {
        let held = sqlx::query!(
            "UPDATE blob SET reference_count = reference_count + 1, unreferenced_since = NULL
             WHERE digest = $1 AND NOT is_deleting",
            blob.to_string(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if held.rows_affected() == 0 {
            return Err(ManifestsError::BlobNotHeld(blob.clone()));
        }
        sqlx::query!(
            "INSERT INTO manifest_reference (repository_id, artefact_id, blob_digest)
             SELECT repository.id, artefact.id, $3
             FROM repository, artefact
             WHERE repository.name = $1 AND artefact.digest = $2",
            manifest.repository.to_string(),
            manifest.digest.to_string(),
            blob.to_string(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
    }
    Ok(())
}

async fn delete(
    transaction: &mut PgConnection,
    repository: &RepositoryName,
    digest: &Digest,
) -> Result<bool, ManifestsError> {
    let (repository, digest) = (repository.to_string(), digest.to_string());
    sqlx::query!(
        "DELETE FROM tag USING repository, artefact
         WHERE tag.repository_id = repository.id AND tag.artefact_id = artefact.id
           AND repository.name = $1 AND artefact.digest = $2",
        repository,
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "DELETE FROM referrer USING repository, artefact
         WHERE referrer.repository_id = repository.id AND referrer.artefact_id = artefact.id
           AND repository.name = $1 AND artefact.digest = $2",
        repository,
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "UPDATE blob
         SET reference_count = blob.reference_count - 1,
             unreferenced_since = CASE WHEN blob.reference_count = 1 THEN now() END
         FROM manifest_reference, repository, artefact
         WHERE blob.digest = manifest_reference.blob_digest
           AND manifest_reference.repository_id = repository.id
           AND manifest_reference.artefact_id = artefact.id
           AND repository.name = $1 AND artefact.digest = $2",
        repository,
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    sqlx::query!(
        "DELETE FROM manifest_reference USING repository, artefact
         WHERE manifest_reference.repository_id = repository.id
           AND manifest_reference.artefact_id = artefact.id
           AND repository.name = $1 AND artefact.digest = $2",
        repository,
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let deleted = sqlx::query!(
        "DELETE FROM manifest USING repository, artefact
         WHERE manifest.repository_id = repository.id AND manifest.artefact_id = artefact.id
           AND repository.name = $1 AND artefact.digest = $2",
        repository,
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    Ok(deleted.rows_affected() > 0)
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> ManifestsError {
    ManifestsError::Unavailable(Box::new(error))
}

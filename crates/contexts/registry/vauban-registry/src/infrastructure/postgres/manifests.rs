//! Pushed manifests, their tags and `artefact.ingested`, written in one transaction.

use std::collections::HashMap;

use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use super::holdings_changes::publish_holdings_changed;
use super::usage::{quota_held, usage_of};
use crate::application::port::{
    Expiry, Manifests, ManifestsError, RemovedFetches, RepositoryUsage, UncomposedManifests,
    UsageError,
};
use crate::contract::{
    ARTEFACT_INGESTED, ATTACHMENTS_WANTED, ArtefactIngested, AttachmentsWanted, UPSTREAM_TAG_STALE,
    UpstreamTagStale,
};
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::{Digest, UploadId};

use std::time::Duration;

use crate::domain::{
    HeldManifest, KeptManifest, PushedManifest, Referrer, RepositoryName, TagMove, TagName,
};

#[derive(Clone)]
pub struct PostgresManifests {
    pool: PgPool,
}

impl PostgresManifests {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RepositoryUsage for PostgresManifests {
    async fn usage(&self, repository: &RepositoryName) -> Result<u64, UsageError> {
        Manifests::usage(self, repository)
            .await
            .map_err(|error| UsageError(Box::new(error)))
    }
}

impl Manifests for PostgresManifests {
    async fn record(&self, manifest: &PushedManifest) -> Result<(), ManifestsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        record(&mut transaction, manifest).await?;
        transaction.commit().await.map_err(unavailable)
    }

    async fn promote(&self, manifests: &[PushedManifest]) -> Result<(), ManifestsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        for manifest in manifests {
            keep(&mut transaction, manifest).await?;
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn kept(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> Result<Option<KeptManifest>, ManifestsError> {
        let Some(row) = sqlx::query!(
            r#"SELECT manifest.repository_id, manifest.artefact_id, manifest.media_type,
                    coalesce(manifest.first_fetched_at, manifest.pushed_at) AS "aged_from!"
             FROM manifest
             JOIN artefact ON artefact.id = manifest.artefact_id
             JOIN repository ON repository.id = manifest.repository_id
             WHERE repository.name = $1 AND artefact.digest = $2"#,
            repository.to_string(),
            digest.to_string(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?
        else {
            return Ok(None);
        };
        let references = sqlx::query_scalar!(
            r#"SELECT blob_digest AS "digest!" FROM manifest_reference
               WHERE repository_id = $1 AND artefact_id = $2 AND blob_digest <> $3
               UNION
               SELECT digest FROM listed_manifest
               WHERE repository_id = $1 AND artefact_id = $2
               ORDER BY 1"#,
            row.repository_id,
            row.artefact_id,
            digest.to_string(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let lists = sqlx::query_scalar!(
            "SELECT digest FROM listed_manifest
             WHERE repository_id = $1 AND artefact_id = $2
             ORDER BY digest",
            row.repository_id,
            row.artefact_id,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(Some(KeptManifest {
            media_type: row.media_type,
            references: digests(&references)?,
            lists: digests(&lists)?,
            aged_from: row.aged_from,
        }))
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

    async fn expire(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
        read_at: time::OffsetDateTime,
    ) -> Result<Expiry, ManifestsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let is_still_expired = sqlx::query_scalar!(
            r#"SELECT NOT EXISTS (SELECT 1
                                  FROM (SELECT repository_id, artefact_id, digest FROM listed_manifest
                                        UNION ALL
                                        SELECT repository_id, artefact_id, blob_digest
                                        FROM manifest_reference) AS listed
                                  JOIN manifest AS lister
                                    ON lister.repository_id = listed.repository_id
                                   AND lister.artefact_id = listed.artefact_id
                                  WHERE listed.repository_id = manifest.repository_id
                                    AND listed.artefact_id <> manifest.artefact_id
                                    AND listed.digest = artefact.digest)
                      AND NOT EXISTS (SELECT 1 FROM tag
                                      WHERE tag.repository_id = manifest.repository_id
                                        AND tag.artefact_id = manifest.artefact_id
                                        AND tag.updated_at > $3) AS "is_still_expired!"
               FROM manifest
               JOIN artefact ON artefact.id = manifest.artefact_id
               JOIN repository ON repository.id = manifest.repository_id
               WHERE repository.name = $1 AND artefact.digest = $2"#,
            repository.to_string(),
            digest.to_string(),
            read_at,
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?;
        match is_still_expired {
            None => return Ok(Expiry::NotHeld),
            Some(false) => return Ok(Expiry::Kept),
            Some(true) => {}
        }
        let is_deleted = delete(&mut transaction, repository, digest).await?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(if is_deleted {
            Expiry::Expired
        } else {
            Expiry::NotHeld
        })
    }

    async fn held(&self, repository: &RepositoryName) -> Result<Vec<HeldManifest>, ManifestsError> {
        let name = repository.to_string();
        let manifests = sqlx::query!(
            r#"SELECT artefact.digest,
                      (EXTRACT(EPOCH FROM now() - manifest.pushed_at) * 1000000)::bigint AS "age_micros!",
                      EXISTS (SELECT 1 FROM tag
                              WHERE tag.repository_id = manifest.repository_id
                                AND tag.artefact_id = manifest.artefact_id) AS "is_tagged!"
               FROM manifest
               JOIN artefact ON artefact.id = manifest.artefact_id
               JOIN repository ON repository.id = manifest.repository_id
               WHERE repository.name = $1"#,
            name,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let listing = sqlx::query!(
            r#"SELECT artefact.digest AS "manifest!", listed.digest AS "listed!"
               FROM (SELECT repository_id, artefact_id, digest FROM listed_manifest
                     UNION
                     SELECT repository_id, artefact_id, blob_digest FROM manifest_reference) AS listed
               JOIN repository ON repository.id = listed.repository_id
               JOIN artefact ON artefact.id = listed.artefact_id
               JOIN artefact AS listed_artefact ON listed_artefact.digest = listed.digest
               JOIN manifest AS held
                 ON held.repository_id = listed.repository_id
                AND held.artefact_id = listed_artefact.id
               WHERE repository.name = $1 AND listed.digest <> artefact.digest"#,
            name,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let attaching = sqlx::query!(
            r#"SELECT artefact.digest AS "attachment!", attached.subject AS "subject!"
               FROM (SELECT repository_id, artefact_id, subject_digest AS subject FROM referrer
                     UNION
                     SELECT repository_id, artefact_id,
                            'sha256:' || substring(name FROM '^sha256-([0-9a-f]{64})\.(sig|att|sbom)$')
                     FROM tag
                     WHERE name ~ '^sha256-[0-9a-f]{64}\.(sig|att|sbom)$') AS attached
               JOIN repository ON repository.id = attached.repository_id
               JOIN artefact ON artefact.id = attached.artefact_id
               WHERE repository.name = $1"#,
            name,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let mut lists: HashMap<String, Vec<Digest>> = HashMap::new();
        for row in listing {
            if let Ok(listed) = row.listed.parse() {
                lists.entry(row.manifest).or_default().push(listed);
            }
        }
        let mut attached_to: HashMap<String, Vec<Digest>> = HashMap::new();
        for row in attaching {
            if let Ok(subject) = row.subject.parse() {
                attached_to.entry(row.attachment).or_default().push(subject);
            }
        }
        manifests
            .into_iter()
            .map(|row| {
                Ok(HeldManifest {
                    lists: lists.remove(&row.digest).unwrap_or_default(),
                    attached_to: attached_to.remove(&row.digest).unwrap_or_default(),
                    digest: row.digest.parse().map_err(unavailable)?,
                    age: Duration::from_micros(u64::try_from(row.age_micros).unwrap_or_default()),
                    is_tagged: row.is_tagged,
                })
            })
            .collect()
    }

    async fn holds(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> Result<bool, ManifestsError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM repository_blob
                 JOIN repository ON repository.id = repository_blob.repository_id
                 WHERE repository.name = $1 AND repository_blob.blob_digest = $2
               UNION ALL
                 SELECT 1 FROM manifest_reference
                 JOIN repository ON repository.id = manifest_reference.repository_id
                 WHERE repository.name = $1 AND manifest_reference.blob_digest = $2
               UNION ALL
                 SELECT 1 FROM manifest
                 JOIN repository ON repository.id = manifest.repository_id
                 JOIN artefact ON artefact.id = manifest.artefact_id
                 WHERE repository.name = $1 AND artefact.digest = $2
               ) AS "holds!""#,
            repository.to_string(),
            digest.to_string(),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn lists(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> Result<bool, ManifestsError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM listed_manifest
                 JOIN repository ON repository.id = listed_manifest.repository_id
                 WHERE repository.name = $1 AND listed_manifest.digest = $2
               ) AS "is_listed!""#,
            repository.to_string(),
            digest.to_string(),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn begin_upload(
        &self,
        upload: UploadId,
        repository: &RepositoryName,
        principal: PrincipalId,
    ) -> Result<(), ManifestsError> {
        sqlx::query!(
            "INSERT INTO upload_session (upload_id, repository_id, principal_id)
             SELECT $1, id, $3 FROM repository WHERE name = $2",
            upload.as_uuid(),
            repository.to_string(),
            principal.as_uuid(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn is_upload_of(
        &self,
        upload: UploadId,
        repository: &RepositoryName,
        principal: PrincipalId,
    ) -> Result<bool, ManifestsError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM upload_session s JOIN repository r ON r.id = s.repository_id
                  WHERE s.upload_id = $1 AND r.name = $2 AND s.principal_id = $3
               ) AS "is_owned!""#,
            upload.as_uuid(),
            repository.to_string(),
            principal.as_uuid(),
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn touch_upload(&self, upload: UploadId) -> Result<(), ManifestsError> {
        sqlx::query!(
            "UPDATE upload_session SET touched_at = now() WHERE upload_id = $1",
            upload.as_uuid()
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn idle_uploads(&self, idle: Duration) -> Result<Vec<UploadId>, ManifestsError> {
        let idle_seconds = i64::try_from(idle.as_secs()).unwrap_or(i64::MAX);
        let idle = sqlx::query_scalar!(
            "SELECT upload_id FROM upload_session
              WHERE touched_at < now() - make_interval(secs => $1::bigint)
              ORDER BY touched_at",
            idle_seconds
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(idle.into_iter().map(UploadId::from_uuid).collect())
    }

    async fn end_upload(&self, upload: UploadId) -> Result<(), ManifestsError> {
        sqlx::query!(
            "DELETE FROM upload_session WHERE upload_id = $1",
            upload.as_uuid()
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn hold(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> Result<(), ManifestsError> {
        sqlx::query!(
            "INSERT INTO repository_blob (repository_id, blob_digest)
             SELECT id, $2 FROM repository WHERE name = $1
             ON CONFLICT DO NOTHING",
            repository.to_string(),
            digest.to_string(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn usage(&self, repository: &RepositoryName) -> Result<u64, ManifestsError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        usage_of(&mut connection, &repository.to_string())
            .await
            .map_err(unavailable)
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

    async fn move_tag(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        from: &Digest,
        to: &Digest,
    ) -> Result<bool, ManifestsError> {
        let moved = sqlx::query!(
            "WITH moved AS (
                 UPDATE tag SET artefact_id = onto.id, updated_at = now()
                   FROM repository, artefact away, artefact onto, manifest
                  WHERE repository.id = tag.repository_id
                    AND repository.name = $1 AND tag.name = $2
                    AND away.digest = $3 AND tag.artefact_id = away.id
                    AND onto.digest = $4
                    AND manifest.repository_id = tag.repository_id
                    AND manifest.artefact_id = onto.id
                 RETURNING tag.repository_id, onto.id AS artefact_id)
             INSERT INTO tag_move (id, repository_id, tag, artefact_id, moved_by)
             SELECT $5, moved.repository_id, $2, moved.artefact_id, $6 FROM moved",
            repository.to_string(),
            tag.to_string(),
            from.to_string(),
            to.to_string(),
            uuid::Uuid::now_v7(),
            PrincipalId::SYSTEM.as_uuid(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?
        .rows_affected()
            > 0;
        Ok(moved)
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

    async fn ask_tag_refresh(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        interval: Duration,
    ) -> Result<bool, ManifestsError> {
        let asked = sqlx::query_scalar!(
            r#"SELECT upstream_tag.checked_at < now() - make_interval(secs => $3)
                  AND (upstream_tag.refresh_asked_at IS NULL
                       OR upstream_tag.refresh_asked_at < now() - make_interval(secs => $3))
                  AND (upstream_tag.retry_after IS NULL OR upstream_tag.retry_after <= now())
                  AS "is_due!"
                 FROM upstream_tag
                 JOIN repository ON repository.id = upstream_tag.repository_id
                WHERE repository.name = $1 AND upstream_tag.tag = $2"#,
            repository.to_string(),
            tag.to_string(),
            interval.as_secs_f64(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let is_due = match asked {
            Some(is_due) => Some(is_due),
            None => sqlx::query_scalar!(
                r#"SELECT tag.updated_at < now() - make_interval(secs => $3) AS "is_due!"
                     FROM tag
                     JOIN repository ON repository.id = tag.repository_id
                    WHERE repository.name = $1 AND tag.name = $2"#,
                repository.to_string(),
                tag.to_string(),
                interval.as_secs_f64(),
            )
            .fetch_optional(&self.pool)
            .await
            .map_err(unavailable)?,
        };
        if is_due != Some(true) {
            return Ok(false);
        }
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!(
            "INSERT INTO upstream_tag (repository_id, tag, checked_at)
             SELECT tag.repository_id, tag.name, tag.updated_at
               FROM tag JOIN repository ON repository.id = tag.repository_id
              WHERE repository.name = $1 AND tag.name = $2
             ON CONFLICT DO NOTHING",
            repository.to_string(),
            tag.to_string(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let asked = sqlx::query!(
            "UPDATE upstream_tag SET refresh_asked_at = now()
               FROM repository
              WHERE repository.id = upstream_tag.repository_id
                AND repository.name = $1 AND upstream_tag.tag = $2
                AND upstream_tag.checked_at < now() - make_interval(secs => $3)
                AND (upstream_tag.refresh_asked_at IS NULL
                     OR upstream_tag.refresh_asked_at < now() - make_interval(secs => $3))
                AND (upstream_tag.retry_after IS NULL OR upstream_tag.retry_after <= now())",
            repository.to_string(),
            tag.to_string(),
            interval.as_secs_f64(),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?
        .rows_affected()
            > 0;
        if asked {
            let stale = UpstreamTagStale {
                repository: repository.to_string(),
                tag: tag.to_string(),
            };
            vauban_outbox::enqueue(&mut transaction, UPSTREAM_TAG_STALE, &stale)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(asked)
    }

    async fn claim_tag_refresh(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        interval: Duration,
        lease: Duration,
    ) -> Result<Option<OffsetDateTime>, ManifestsError> {
        sqlx::query_scalar!(
            "UPDATE upstream_tag SET refreshing_since = now()
               FROM repository
              WHERE repository.id = upstream_tag.repository_id
                AND repository.name = $1 AND upstream_tag.tag = $2
                AND upstream_tag.checked_at < now() - make_interval(secs => $3)
                AND (upstream_tag.refreshing_since IS NULL
                     OR upstream_tag.refreshing_since < now() - make_interval(secs => $4))
                AND (upstream_tag.retry_after IS NULL OR upstream_tag.retry_after <= now())
             RETURNING upstream_tag.checked_at",
            repository.to_string(),
            tag.to_string(),
            interval.as_secs_f64(),
            lease.as_secs_f64(),
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn tag_checked(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        upstream: Option<&Digest>,
        claimed: OffsetDateTime,
    ) -> Result<bool, ManifestsError> {
        let is_kept = sqlx::query!(
            "UPDATE upstream_tag
                SET upstream_digest = $3, checked_at = now(), refreshing_since = NULL,
                    retry_after = NULL
               FROM repository
              WHERE repository.id = upstream_tag.repository_id
                AND repository.name = $1 AND upstream_tag.tag = $2
                AND upstream_tag.checked_at = $4",
            repository.to_string(),
            tag.to_string(),
            upstream.map(ToString::to_string),
            claimed,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?
        .rows_affected()
            > 0;
        if !is_kept {
            sqlx::query!(
                "UPDATE upstream_tag SET refreshing_since = NULL
                   FROM repository
                  WHERE repository.id = upstream_tag.repository_id
                    AND repository.name = $1 AND upstream_tag.tag = $2",
                repository.to_string(),
                tag.to_string(),
            )
            .execute(&self.pool)
            .await
            .map_err(unavailable)?;
        }
        Ok(is_kept)
    }

    async fn tag_unanswered(
        &self,
        repository: &RepositoryName,
        tag: &TagName,
        retry_after: OffsetDateTime,
    ) -> Result<(), ManifestsError> {
        sqlx::query!(
            "UPDATE upstream_tag SET refreshing_since = NULL, retry_after = $3
               FROM repository
              WHERE repository.id = upstream_tag.repository_id
                AND repository.name = $1 AND upstream_tag.tag = $2",
            repository.to_string(),
            tag.to_string(),
            retry_after,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn want_attachments(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
        interval: std::time::Duration,
    ) -> Result<bool, ManifestsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let asked = sqlx::query_scalar!(
            r#"WITH asked AS (
                 INSERT INTO attachments_asked_again AS asked (repository_id, artefact_id)
                 SELECT manifest.repository_id, manifest.artefact_id
                   FROM manifest
                   JOIN repository ON repository.id = manifest.repository_id
                   JOIN artefact ON artefact.id = manifest.artefact_id
                  WHERE repository.name = $1 AND repository.kind = 'remote'
                    AND (artefact.digest = $2
                         OR EXISTS (SELECT 1 FROM listed_manifest listed
                                     WHERE listed.repository_id = manifest.repository_id
                                       AND listed.artefact_id = manifest.artefact_id
                                       AND listed.digest = $2))
                 ON CONFLICT (artefact_id, repository_id) DO UPDATE SET asked_at = now()
                  WHERE asked.asked_at < now() - make_interval(secs => $3)
                 RETURNING asked.artefact_id)
               SELECT artefact.digest AS "digest!"
                 FROM asked JOIN artefact ON artefact.id = asked.artefact_id
                ORDER BY artefact.digest <> $2, artefact.digest"#,
            repository.to_string(),
            digest.to_string(),
            interval.as_secs_f64(),
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        for asked in &asked {
            let wanted = AttachmentsWanted {
                repository: repository.to_string(),
                digest: asked.clone(),
            };
            vauban_outbox::enqueue(&mut transaction, ATTACHMENTS_WANTED, &wanted)
                .await
                .map_err(unavailable)?;
        }
        let is_asked = !asked.is_empty();
        transaction.commit().await.map_err(unavailable)?;
        Ok(is_asked)
    }

    async fn forget_attachments_to_ask(
        &self,
        repository: &RepositoryName,
        digest: &Digest,
    ) -> Result<(), ManifestsError> {
        sqlx::query!(
            "DELETE FROM attachments_to_ask
             USING repository, artefact
             WHERE repository.id = attachments_to_ask.repository_id
               AND artefact.id = attachments_to_ask.artefact_id
               AND repository.name = $1 AND artefact.digest = $2",
            repository.to_string(),
            digest.to_string(),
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
            "SELECT artefact.digest, tag_move.moved_at, tag_move.moved_by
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
                    moved_by: row.moved_by.map(PrincipalId::from_uuid),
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

/// The repository's quota, if it has one, with the repository locked so racing pushes are
/// counted one after the other.
async fn record(
    transaction: &mut PgConnection,
    manifest: &PushedManifest,
) -> Result<(), ManifestsError> {
    keep(transaction, manifest).await?;
    let ingested = ArtefactIngested {
        repository: manifest.repository.to_string(),
        digest: manifest.digest.to_string(),
        media_type: manifest.media_type.clone(),
        pushed_by: Some(manifest.pushed_by.as_uuid().to_string()),
        is_pulled_through: manifest.is_pulled_through,
        held_as: None,
    };
    vauban_outbox::enqueue(transaction, ARTEFACT_INGESTED, &ingested)
        .await
        .map_err(unavailable)
}

async fn keep_attachments_to_ask(
    transaction: &mut PgConnection,
    repository: &str,
    digest: &str,
) -> Result<(), ManifestsError> {
    sqlx::query!(
        "INSERT INTO attachments_to_ask (repository_id, artefact_id)
         SELECT repository.id, artefact.id
         FROM repository, artefact
         WHERE repository.name = $1 AND artefact.digest = $2",
        repository,
        digest,
    )
    .execute(transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// The manifest, its references, its tag and its place among its subject's referrers.
async fn keep(
    transaction: &mut PgConnection,
    manifest: &PushedManifest,
) -> Result<(), ManifestsError> {
    let digest = manifest.digest.to_string();
    let repository = manifest.repository.to_string();
    let quota = quota_held(transaction, &repository)
        .await
        .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO artefact (id, digest) VALUES ($1, $2) ON CONFLICT (digest) DO NOTHING",
        uuid::Uuid::now_v7(),
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let inserted = sqlx::query_scalar!(
        "WITH fetched_before AS (
             DELETE FROM removed_fetch USING repository
             WHERE removed_fetch.repository_id = repository.id
               AND repository.name = $1 AND removed_fetch.digest = $2
             RETURNING removed_fetch.first_fetched_at
         )
         INSERT INTO manifest (repository_id, artefact_id, media_type, first_fetched_at)
         SELECT repository.id, artefact.id, $3, (SELECT first_fetched_at FROM fetched_before)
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
        keep_listed(transaction, manifest).await?;
        if manifest.has_attachments_to_ask {
            keep_attachments_to_ask(transaction, &repository, &digest).await?;
        }
        publish_holdings_changed(transaction, &digest)
            .await
            .map_err(unavailable)?;
    }
    if let Some(quota) = quota
        && quota.is_passed(transaction).await.map_err(unavailable)?
    {
        return Err(ManifestsError::QuotaExceeded);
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
            "INSERT INTO tag_move (id, repository_id, tag, artefact_id, moved_by)
             SELECT $4, repository.id, $3, artefact.id, $5
             FROM repository, artefact
             WHERE repository.name = $1 AND artefact.digest = $2",
            repository,
            digest,
            tag.to_string(),
            uuid::Uuid::now_v7(),
            manifest.pushed_by.as_uuid(),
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
    Ok(())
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

/// Keeps what an index lists, whether the repository holds it or not.
async fn keep_listed(
    transaction: &mut PgConnection,
    manifest: &PushedManifest,
) -> Result<(), ManifestsError> {
    let listed: Vec<String> = manifest.lists.iter().map(Digest::to_string).collect();
    sqlx::query!(
        "INSERT INTO listed_manifest (repository_id, artefact_id, digest)
         SELECT DISTINCT repository.id, artefact.id, listed
         FROM repository, artefact, unnest($3::text[]) AS listed
         WHERE repository.name = $1 AND artefact.digest = $2",
        manifest.repository.to_string(),
        manifest.digest.to_string(),
        &listed,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Removes the manifest and all kept with it, once however many ask at the same time: its row is
/// taken first, and whoever finds it gone changes nothing.
async fn delete(
    transaction: &mut PgConnection,
    repository: &RepositoryName,
    digest: &Digest,
) -> Result<bool, ManifestsError> {
    let (repository, digest) = (repository.to_string(), digest.to_string());
    let deleted = sqlx::query!(
        r#"DELETE FROM manifest USING repository, artefact
         WHERE manifest.repository_id = repository.id AND manifest.artefact_id = artefact.id
           AND repository.name = $1 AND artefact.digest = $2
         RETURNING manifest.repository_id, repository.kind = 'remote' AS "is_fetched!",
                   coalesce(manifest.first_fetched_at, manifest.pushed_at) AS "aged_from!""#,
        repository,
        digest,
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let Some(deleted) = deleted else {
        return Ok(false);
    };
    if deleted.is_fetched {
        remember_first_fetch(
            transaction,
            deleted.repository_id,
            &digest,
            deleted.aged_from,
        )
        .await?;
    }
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
    publish_holdings_changed(transaction, &digest)
        .await
        .map_err(unavailable)?;
    Ok(true)
}

/// Keeps when a remote repository first fetched an image removed from it.
async fn remember_first_fetch(
    transaction: &mut PgConnection,
    repository: uuid::Uuid,
    digest: &str,
    first_fetched_at: time::OffsetDateTime,
) -> Result<(), ManifestsError> {
    sqlx::query!(
        "INSERT INTO removed_fetch (repository_id, digest, first_fetched_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (repository_id, digest) DO UPDATE SET removed_at = now()",
        repository,
        digest,
        first_fetched_at,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

fn digests(kept: &[String]) -> Result<Vec<Digest>, ManifestsError> {
    kept.iter()
        .map(|digest| digest.parse().map_err(unavailable))
        .collect()
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> ManifestsError {
    ManifestsError::Unavailable(Box::new(error))
}

impl RemovedFetches for PostgresManifests {
    async fn forget_removed_before(
        &self,
        moment: time::OffsetDateTime,
    ) -> Result<(), ManifestsError> {
        sqlx::query!("DELETE FROM removed_fetch WHERE removed_at < $1", moment)
            .execute(&self.pool)
            .await
            .map_err(unavailable)?;
        Ok(())
    }
}

impl UncomposedManifests for PostgresManifests {
    async fn images_never_examined(
        &self,
        pushed_before: time::OffsetDateTime,
        limit: u64,
    ) -> Result<Vec<ArtefactIngested>, ManifestsError> {
        let rows = sqlx::query!(
            "SELECT repository.name, artefact.digest, manifest.media_type
             FROM manifest
             JOIN repository ON repository.id = manifest.repository_id
             JOIN artefact ON artefact.id = manifest.artefact_id
             WHERE manifest.examined_at IS NULL
               AND manifest.pushed_at < $2
               AND manifest.media_type IN ('application/vnd.oci.image.manifest.v1+json',
                                           'application/vnd.docker.distribution.manifest.v2+json')
             ORDER BY manifest.pushed_at, manifest.repository_id, manifest.artefact_id
             LIMIT $1",
            i64::try_from(limit).map_err(unavailable)?,
            pushed_before,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| ArtefactIngested {
                repository: row.name,
                digest: row.digest,
                media_type: row.media_type,
                pushed_by: None,
                is_pulled_through: false,
                held_as: None,
            })
            .collect())
    }

    async fn examined(&self, composed: &[ArtefactIngested]) -> Result<(), ManifestsError> {
        let (repositories, digests): (Vec<String>, Vec<String>) = composed
            .iter()
            .map(|ingested| (ingested.repository.clone(), ingested.digest.clone()))
            .unzip();
        sqlx::query!(
            "UPDATE manifest SET examined_at = now()
             FROM repository, artefact, unnest($1::text[], $2::text[]) AS examined(name, digest)
             WHERE repository.id = manifest.repository_id AND repository.name = examined.name
               AND artefact.id = manifest.artefact_id AND artefact.digest = examined.digest
               AND manifest.examined_at IS NULL",
            &repositories,
            &digests,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn ingest_again(&self, ingested: &ArtefactIngested) -> Result<(), ManifestsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let marked = sqlx::query!(
            "UPDATE manifest SET examined_at = now()
             FROM repository, artefact
             WHERE repository.id = manifest.repository_id AND repository.name = $1
               AND artefact.id = manifest.artefact_id AND artefact.digest = $2
               AND manifest.examined_at IS NULL",
            ingested.repository,
            ingested.digest,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if marked.rows_affected() == 0 {
            return Ok(());
        }
        vauban_outbox::enqueue(&mut transaction, ARTEFACT_INGESTED, ingested)
            .await
            .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)
    }
}

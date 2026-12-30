//! Where artefacts are held, read from manifests, package versions and Maven releases' main archives,
//! and their tags.

use std::collections::HashMap;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_storage::contract::Digest;

use super::repositories::{ecosystem_text, known_ecosystem};
use crate::application::port::{
    ArtefactQuery, ListCursor, ListedPlacement, ManifestHolder, ManifestHolders, Placements,
    Referred,
};
use crate::contract::{
    ArtefactAttachments, AttachedManifest, AttachedManifests, AttachedPage, CARGO_CRATE,
    HeldMediaTypes, HeldPackage, HeldReferrers, ListingIndexes, MAVEN_JAR, MAVEN_POM,
    MOST_ATTACHMENTS, ManifestCursor, ManifestTags, NPM_TARBALL, Placement, PlacementsAmong,
    PlacementsError, SIGNED_KINDS,
};

pub struct PostgresPlacements {
    pool: PgPool,
}

impl PostgresPlacements {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// What each of `held` refers to, by its repository and digest; a referrer of several
    /// subjects is said by the first.
    async fn referred_among(
        &self,
        held: &[(&str, &str)],
    ) -> Result<HashMap<(String, String), Referred>, PlacementsError> {
        let (repositories, digests): (Vec<&str>, Vec<&str>) = held.iter().copied().unzip();
        let rows = sqlx::query!(
            r#"SELECT DISTINCT ON (held.repository, held.digest)
                      held.repository AS "repository!", held.digest AS "digest!",
                      f.subject_digest AS "subject!", f.artifact_type,
                      array(SELECT t.name FROM tag t JOIN artefact s ON s.id = t.artefact_id
                             WHERE t.repository_id = f.repository_id
                               AND s.digest = f.subject_digest
                             ORDER BY t.name) AS "subject_tags!",
                      EXISTS (SELECT 1 FROM manifest h JOIN artefact s ON s.id = h.artefact_id
                               WHERE h.repository_id = f.repository_id
                                 AND s.digest = f.subject_digest) AS "is_subject_held!"
                 FROM unnest($1::text[], $2::text[]) AS held(repository, digest)
                 JOIN repository r ON r.name = held.repository
                 JOIN artefact a ON a.digest = held.digest
                 JOIN referrer f ON f.repository_id = r.id AND f.artefact_id = a.id
                ORDER BY held.repository, held.digest, f.subject_digest"#,
            &repositories as &[&str],
            &digests as &[&str],
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                let referred = Referred {
                    subject: row.subject.parse().map_err(unavailable)?,
                    subject_tags: row.subject_tags,
                    is_subject_held: row.is_subject_held,
                    artifact_type: row.artifact_type,
                };
                Ok(((row.repository, row.digest), referred))
            })
            .collect()
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PlacementsError {
    PlacementsError(Box::new(error))
}

/// The package version a placement is held as, when its row names one.
fn held_package(name: Option<String>, version: Option<String>) -> Option<HeldPackage> {
    Some(HeldPackage {
        name: name?,
        version: version?,
    })
}

impl HeldMediaTypes for PostgresPlacements {
    async fn media_types_of(&self, digest: &Digest) -> Result<Vec<String>, PlacementsError> {
        sqlx::query_scalar!(
            r#"SELECT m.media_type AS "media_type!"
                 FROM artefact a JOIN manifest m ON m.artefact_id = a.id
                WHERE a.digest = $1
               UNION
               SELECT CASE r.ecosystem WHEN 'cargo' THEN $4::text ELSE $2::text END
                 FROM artefact a JOIN package_version v ON v.artefact_id = a.id
                 JOIN repository r ON r.id = v.repository_id
                WHERE a.digest = $1
               UNION
               SELECT $3
                 FROM artefact a JOIN maven_file f ON f.held_artefact_id = a.id
                WHERE a.digest = $1"#,
            digest.to_string(),
            NPM_TARBALL,
            MAVEN_JAR,
            CARGO_CRATE,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
    }
}

impl ListingIndexes for PostgresPlacements {
    async fn listing(
        &self,
        asked: &[(String, String)],
    ) -> Result<Vec<Vec<Digest>>, PlacementsError> {
        let repositories: Vec<String> = asked.iter().map(|(name, _)| name.clone()).collect();
        let digests: Vec<String> = asked.iter().map(|(_, digest)| digest.to_string()).collect();
        let rows = sqlx::query!(
            r#"SELECT asked.n AS "n!", a.digest AS "index!"
                 FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS asked(repository, digest, n)
                 JOIN repository r ON r.name = asked.repository
                 JOIN listed_manifest l ON l.repository_id = r.id AND l.digest = asked.digest
                 JOIN artefact a ON a.id = l.artefact_id
                ORDER BY asked.n, a.digest"#,
            &repositories,
            &digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let mut listing = vec![Vec::new(); asked.len()];
        for row in rows {
            let index = row.index.parse().map_err(unavailable)?;
            let at = usize::try_from(row.n - 1).map_err(unavailable)?;
            listing[at].push(index);
        }
        Ok(listing)
    }

    async fn listed_by(&self, index: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        sqlx::query_scalar!(
            "SELECT DISTINCT l.digest
               FROM artefact a
               JOIN manifest m ON m.artefact_id = a.id
               JOIN listed_manifest l
                 ON l.repository_id = m.repository_id AND l.artefact_id = m.artefact_id
              WHERE a.digest = $1
              ORDER BY 1",
            index.to_string(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?
        .into_iter()
        .map(|digest| digest.parse().map_err(unavailable))
        .collect()
    }
}

impl ManifestTags for PostgresPlacements {
    async fn tags_ever_at(
        &self,
        repository: &str,
        digest: &Digest,
    ) -> Result<Vec<String>, PlacementsError> {
        sqlx::query_scalar!(
            "SELECT DISTINCT tag_move.tag
             FROM tag_move
             JOIN repository ON repository.id = tag_move.repository_id
             JOIN artefact ON artefact.id = tag_move.artefact_id
             WHERE repository.name = $1 AND artefact.digest = $2
             ORDER BY tag_move.tag",
            repository,
            digest.to_string(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
    }
}

impl ArtefactAttachments for PostgresPlacements {
    async fn attached_to(&self, digest: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        let encoded = digest.to_string().replace(':', "-");
        let tags = ["sig", "att"].map(|kind| format!("{encoded}.{kind}"));
        let kinds = SIGNED_KINDS.map(|kind| format!("{kind}%"));
        let attached = sqlx::query_scalar!(
            r#"SELECT artefact.digest
                 FROM (SELECT referrer.artefact_id
                         FROM artefact AS subject
                         JOIN manifest ON manifest.artefact_id = subject.id
                         JOIN referrer ON referrer.repository_id = manifest.repository_id
                                      AND referrer.subject_digest = subject.digest
                        WHERE subject.digest = $1 AND referrer.artifact_type LIKE ANY ($2)
                       UNION
                       SELECT tag.artefact_id
                         FROM artefact AS subject
                         JOIN manifest ON manifest.artefact_id = subject.id
                         JOIN tag ON tag.repository_id = manifest.repository_id
                                 AND tag.name = ANY ($3)
                        WHERE subject.digest = $1) AS attached
                 JOIN artefact ON artefact.id = attached.artefact_id
                ORDER BY artefact.digest
                LIMIT $4"#,
            digest.to_string(),
            &kinds as &[String],
            &tags as &[String],
            i64::try_from(MOST_ATTACHMENTS).map_err(unavailable)?,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        attached
            .iter()
            .map(|digest| digest.parse().map_err(unavailable))
            .collect()
    }

    async fn referring_to(&self, digest: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        let referring = sqlx::query_scalar!(
            r#"SELECT DISTINCT referring.digest
                 FROM artefact AS subject
                 JOIN manifest ON manifest.artefact_id = subject.id
                 JOIN referrer ON referrer.repository_id = manifest.repository_id
                              AND referrer.subject_digest = subject.digest
                 JOIN artefact AS referring ON referring.id = referrer.artefact_id
                WHERE subject.digest = $1
                ORDER BY referring.digest
                LIMIT $2"#,
            digest.to_string(),
            i64::try_from(MOST_ATTACHMENTS).map_err(unavailable)?,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        referring
            .iter()
            .map(|digest| digest.parse().map_err(unavailable))
            .collect()
    }

    async fn are_to_ask(&self, digest: &Digest, authority: Uuid) -> Result<bool, PlacementsError> {
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT FROM artefact
                   JOIN attachments_to_ask asking ON asking.artefact_id = artefact.id
                   JOIN repository ON repository.id = asking.repository_id
                  WHERE artefact.digest = $1
                    AND coalesce(repository.declared_by, repository.id) = $2
               ) AS "exists!""#,
            digest.to_string(),
            authority,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }
}

impl HeldReferrers for PostgresPlacements {
    async fn are_referrers(&self, held: &[(&str, &Digest)]) -> Result<Vec<bool>, PlacementsError> {
        let (repositories, digests): (Vec<String>, Vec<String>) = held
            .iter()
            .map(|(repository, digest)| ((*repository).to_owned(), digest.to_string()))
            .unzip();
        sqlx::query_scalar!(
            r#"SELECT EXISTS (SELECT FROM artefact
                                 JOIN referrer ON referrer.artefact_id = artefact.id
                                 JOIN repository ON repository.id = referrer.repository_id
                                WHERE artefact.digest = held.digest
                                  AND repository.name = held.repository) AS "is_referrer!"
                 FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS held(repository, digest, n)
                ORDER BY held.n"#,
            &repositories,
            &digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
    }
}

impl AttachedManifests for PostgresPlacements {
    async fn attached_among(
        &self,
        after: Option<&ManifestCursor>,
        limit: usize,
    ) -> Result<AttachedPage, PlacementsError> {
        let rows = sqlx::query!(
            r#"WITH looked_at AS (
                   SELECT repository_id, artefact_id, media_type FROM manifest
                    WHERE $1::uuid IS NULL OR (repository_id, artefact_id) > ($1, $2::uuid)
                    ORDER BY repository_id, artefact_id
                    LIMIT $3),
               attached AS (
                   SELECT repository_id, artefact_id FROM referrer
                    WHERE (repository_id, artefact_id)
                          IN (SELECT repository_id, artefact_id FROM looked_at)
                   UNION
                   SELECT repository_id, artefact_id FROM tag_move
                    WHERE (repository_id, artefact_id)
                          IN (SELECT repository_id, artefact_id FROM looked_at)
                      AND tag LIKE 'sha256-%')
               SELECT looked_at.repository_id, looked_at.artefact_id, looked_at.media_type,
                      repository.name AS repository, artefact.digest,
                      (looked_at.repository_id, looked_at.artefact_id) IN (SELECT * FROM attached)
                          AS "is_attached!"
                 FROM looked_at
                 JOIN repository ON repository.id = looked_at.repository_id
                 JOIN artefact ON artefact.id = looked_at.artefact_id
                ORDER BY looked_at.repository_id, looked_at.artefact_id"#,
            after.map(|after| after.repository),
            after.map(|after| after.artefact),
            i64::try_from(limit).map_err(unavailable)?,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let looked_up_to = rows.last().map(|row| ManifestCursor {
            repository: row.repository_id,
            artefact: row.artefact_id,
        });
        let attached = rows
            .into_iter()
            .filter(|row| row.is_attached)
            .map(|row| {
                Ok(AttachedManifest {
                    repository: row.repository,
                    digest: row.digest.parse().map_err(unavailable)?,
                    media_type: row.media_type,
                })
            })
            .collect::<Result<_, PlacementsError>>()?;
        Ok(AttachedPage {
            attached,
            looked_up_to,
        })
    }
}

impl ManifestHolders for PostgresPlacements {
    async fn holders_of(&self, digests: &[Digest]) -> Result<Vec<ManifestHolder>, PlacementsError> {
        let digests: Vec<String> = digests.iter().map(Digest::to_string).collect();
        sqlx::query_as!(
            ManifestHolder,
            r#"SELECT artefact.digest, repository.name AS repository,
                      coalesce(repository.declared_by, repository.id) AS "authority!"
               FROM artefact
               JOIN manifest ON manifest.artefact_id = artefact.id
               JOIN repository ON repository.id = manifest.repository_id
               WHERE artefact.digest = ANY($1)
               ORDER BY repository.name COLLATE "C""#,
            &digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
    }
}

impl PlacementsAmong for PostgresPlacements {
    async fn placements_among(
        &self,
        digests: &[Digest],
    ) -> Result<HashMap<Digest, Vec<Placement>>, PlacementsError> {
        let digests: Vec<String> = digests.iter().map(Digest::to_string).collect();
        let rows = sqlx::query!(
            r#"WITH tagged AS MATERIALIZED (
                 SELECT repository_id, artefact_id, name FROM tag
                  WHERE artefact_id IN (SELECT id FROM artefact WHERE digest = ANY($1)))
               SELECT a.digest AS "digest!", r.name AS "repository!", coalesce(r.declared_by, r.id) AS "authority!",
                    m.media_type AS "media_type!", r.is_immutable AS "is_immutable!",
                    m.pushed_at AS "pushed_at!",
                    coalesce(m.first_fetched_at, m.pushed_at) AS "aged_from!",
                    array(SELECT t.name FROM tagged t
                           WHERE t.repository_id = m.repository_id AND t.artefact_id = a.id
                           ORDER BY t.name) AS "tags!",
                    NULL::text AS "package?", NULL::text AS "version?"
               FROM artefact a
               JOIN manifest m ON m.artefact_id = a.id
               JOIN repository r ON r.id = m.repository_id
              WHERE a.digest = ANY($1)
             UNION ALL
             SELECT a.digest, r.name, coalesce(r.declared_by, r.id),
                    CASE r.ecosystem WHEN 'cargo' THEN $4::text ELSE $2::text END,
                    r.is_immutable, v.published_at,
                    v.published_at,
                    array(SELECT t.tag FROM package_tag t
                           WHERE t.repository_id = v.repository_id AND t.package = v.package
                             AND t.version = v.version
                           ORDER BY t.tag),
                    v.package, v.version
               FROM artefact a
               JOIN package_version v ON v.artefact_id = a.id
               JOIN repository r ON r.id = v.repository_id
              WHERE a.digest = ANY($1)
             UNION ALL
             SELECT a.digest, r.name, coalesce(r.declared_by, r.id), $3, r.is_immutable, f.deployed_at,
                    f.deployed_at, '{}'::text[], f.group_id || ':' || f.artifact_id, f.version
               FROM artefact a
               JOIN maven_file f ON f.held_artefact_id = a.id
               JOIN repository r ON r.id = f.repository_id
              WHERE a.digest = ANY($1)
              ORDER BY 2"#,
            &digests,
            NPM_TARBALL,
            MAVEN_JAR,
            CARGO_CRATE,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let mut placements: HashMap<Digest, Vec<Placement>> = HashMap::new();
        for row in rows {
            placements
                .entry(row.digest.parse().map_err(unavailable)?)
                .or_default()
                .push(Placement {
                    repository: row.repository,
                    authority: row.authority,
                    media_type: row.media_type,
                    tags: row.tags,
                    is_released: row.is_immutable,
                    pushed_at: row.pushed_at,
                    aged_from: row.aged_from,
                    package: held_package(row.package, row.version),
                });
        }
        Ok(placements)
    }
}

impl Placements for PostgresPlacements {
    async fn of(&self, digest: &Digest) -> Result<Vec<Placement>, PlacementsError> {
        let mut placements = self.placements_among(std::slice::from_ref(digest)).await?;
        Ok(placements.remove(digest).unwrap_or_default())
    }

    async fn placed_by_pom(&self, digest: &Digest) -> Result<Vec<Placement>, PlacementsError> {
        let rows = sqlx::query!(
            r#"SELECT r.name AS "repository!", coalesce(r.declared_by, r.id) AS "authority!",
                    r.is_immutable AS "is_immutable!", f.deployed_at AS "deployed_at!",
                    f.group_id || ':' || f.artifact_id AS "package!", f.version AS "version!"
               FROM artefact a
               JOIN pom_only_release f ON f.artefact_id = a.id
               JOIN repository r ON r.id = f.repository_id
              WHERE a.digest = $1
              ORDER BY 1"#,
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
                media_type: MAVEN_POM.to_owned(),
                tags: Vec::new(),
                is_released: row.is_immutable,
                pushed_at: row.deployed_at,
                aged_from: row.deployed_at,
                package: held_package(Some(row.package), Some(row.version)),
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

    async fn listed(
        &self,
        authorities: &[uuid::Uuid],
        query: &ArtefactQuery,
        after: Option<&ListCursor>,
        limit: u32,
    ) -> Result<Vec<ListedPlacement>, PlacementsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        sqlx::query!("SET LOCAL plan_cache_mode = force_custom_plan")
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        let rows = sqlx::query!(
            r#"(SELECT a.digest AS "digest!", r.name AS "repository!",
                     coalesce(r.declared_by, r.id) AS "authority!", r.ecosystem AS "ecosystem!",
                     m.media_type AS "media_type!", r.is_immutable AS "is_immutable!",
                     m.pushed_at AS "pushed_at!",
                     coalesce(m.first_fetched_at, m.pushed_at) AS "aged_from!",
                     array(SELECT t.name FROM tag t
                            WHERE t.repository_id = m.repository_id AND t.artefact_id = a.id
                            ORDER BY t.name) AS "tags!",
                     NULL::text AS "package?", NULL::text AS "version?"
                FROM manifest m
                JOIN artefact a ON a.id = m.artefact_id
                JOIN repository r ON r.id = m.repository_id
               WHERE coalesce(r.declared_by, r.id) = ANY($1)
                 AND ($2::text IS NULL
                      OR strpos(lower(r.name), lower($2)) > 0
                      OR strpos(lower(a.digest), lower($2)) > 0
                      OR EXISTS (SELECT 1 FROM tag t
                                  WHERE t.repository_id = m.repository_id AND t.artefact_id = a.id
                                    AND strpos(lower(t.name), lower($2)) > 0))
                 AND ($3::text IS NULL OR r.name = $3)
                 AND ($4::text IS NULL OR r.ecosystem = $4)
                 AND ($5::timestamptz IS NULL
                      OR (m.pushed_at <= $5 AND (m.pushed_at, r.name, a.digest) < ($5, $6, $7)))
               ORDER BY m.pushed_at DESC, r.name DESC, a.digest DESC
               LIMIT $8)
             UNION ALL
             (SELECT a.digest, r.name, coalesce(r.declared_by, r.id), r.ecosystem,
                     CASE r.ecosystem WHEN 'cargo' THEN $12::text ELSE $9::text END,
                     r.is_immutable, v.published_at, v.published_at,
                     array(SELECT t.tag FROM package_tag t
                            WHERE t.repository_id = v.repository_id AND t.package = v.package
                              AND t.version = v.version
                            ORDER BY t.tag),
                     v.package, v.version
                FROM package_version v
                JOIN artefact a ON a.id = v.artefact_id
                JOIN repository r ON r.id = v.repository_id
                 -- asked once, so a reader of no npm nor Cargo repository walks no version
               WHERE EXISTS (SELECT 1 FROM repository n
                              WHERE n.ecosystem IN ('npm', 'cargo')
                                AND coalesce(n.declared_by, n.id) = ANY($1))
                 AND coalesce(r.declared_by, r.id) = ANY($1)
                 AND ($2::text IS NULL
                      OR strpos(lower(r.name), lower($2)) > 0
                      OR strpos(lower(a.digest), lower($2)) > 0
                      OR strpos(lower(v.package || '@' || v.version), lower($2)) > 0
                      OR EXISTS (SELECT 1 FROM package_tag t
                                  WHERE t.repository_id = v.repository_id
                                    AND t.package = v.package AND t.version = v.version
                                    AND strpos(lower(t.tag), lower($2)) > 0))
                 AND ($3::text IS NULL OR r.name = $3)
                 AND ($4::text IS NULL OR r.ecosystem = $4)
                 AND ($5::timestamptz IS NULL
                      OR (v.published_at <= $5
                          AND (v.published_at, r.name, a.digest) < ($5, $6, $7)))
               ORDER BY v.published_at DESC, r.name DESC, a.digest DESC
               LIMIT $8)
             UNION ALL
             (SELECT a.digest, r.name, coalesce(r.declared_by, r.id), r.ecosystem, $10,
                     r.is_immutable, f.deployed_at, f.deployed_at, '{}'::text[],
                     f.group_id || ':' || f.artifact_id, f.version
                FROM maven_file f
                JOIN artefact a ON a.id = f.held_artefact_id
                JOIN repository r ON r.id = f.repository_id
               WHERE f.held_artefact_id IS NOT NULL
                 -- asked once, so a reader of no Maven repository walks no release
                 AND EXISTS (SELECT 1 FROM repository m
                              WHERE m.ecosystem = 'maven'
                                AND coalesce(m.declared_by, m.id) = ANY($1))
                 AND coalesce(r.declared_by, r.id) = ANY($1)
                 AND ($2::text IS NULL
                      OR strpos(lower(r.name), lower($2)) > 0
                      OR strpos(lower(a.digest), lower($2)) > 0
                      OR strpos(lower(f.group_id || ':' || f.artifact_id || ':' || f.version),
                                lower($2)) > 0)
                 AND ($3::text IS NULL OR r.name = $3)
                 AND ($4::text IS NULL OR r.ecosystem = $4)
                 AND ($5::timestamptz IS NULL
                      OR (f.deployed_at <= $5
                          AND (f.deployed_at, r.name, a.digest) < ($5, $6, $7)))
               ORDER BY f.deployed_at DESC, r.name DESC, a.digest DESC
               LIMIT $8)
             UNION ALL
             (SELECT a.digest, r.name, coalesce(r.declared_by, r.id), r.ecosystem, $11,
                     r.is_immutable, f.deployed_at, f.deployed_at, '{}'::text[],
                     f.group_id || ':' || f.artifact_id, f.version
                FROM pom_only_release f
                JOIN artefact a ON a.id = f.artefact_id
                JOIN repository r ON r.id = f.repository_id
               WHERE EXISTS (SELECT 1 FROM repository m
                              WHERE m.ecosystem = 'maven'
                                AND coalesce(m.declared_by, m.id) = ANY($1))
                 AND coalesce(r.declared_by, r.id) = ANY($1)
                 AND ($2::text IS NULL
                      OR strpos(lower(r.name), lower($2)) > 0
                      OR strpos(lower(a.digest), lower($2)) > 0
                      OR strpos(lower(f.group_id || ':' || f.artifact_id || ':' || f.version),
                                lower($2)) > 0)
                 AND ($3::text IS NULL OR r.name = $3)
                 AND ($4::text IS NULL OR r.ecosystem = $4)
                 AND ($5::timestamptz IS NULL
                      OR (f.deployed_at <= $5
                          AND (f.deployed_at, r.name, a.digest) < ($5, $6, $7)))
               ORDER BY f.deployed_at DESC, r.name DESC, a.digest DESC
               LIMIT $8)
             ORDER BY 7 DESC, 2 DESC, 1 DESC
             LIMIT $8"#,
            authorities,
            query.text.as_deref(),
            query.repository.as_deref(),
            query.ecosystem.map(ecosystem_text),
            after.map(|cursor| cursor.pushed_at),
            after.map(|cursor| cursor.repository.as_str()),
            after.map(|cursor| cursor.digest.as_str()),
            i64::from(limit),
            NPM_TARBALL,
            MAVEN_JAR,
            MAVEN_POM,
            CARGO_CRATE,
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)?;
        let held: Vec<(&str, &str)> = rows
            .iter()
            .map(|row| (row.repository.as_str(), row.digest.as_str()))
            .collect();
        let mut referred = self.referred_among(&held).await?;
        rows.into_iter()
            .filter_map(|row| {
                let ecosystem = known_ecosystem(&row.repository, &row.ecosystem)?;
                Some((row, ecosystem))
            })
            .map(|(row, ecosystem)| {
                let referred = referred.remove(&(row.repository.clone(), row.digest.clone()));
                Ok(ListedPlacement {
                    digest: row.digest.parse().map_err(unavailable)?,
                    ecosystem,
                    placement: Placement {
                        repository: row.repository,
                        authority: row.authority,
                        media_type: row.media_type,
                        tags: row.tags,
                        is_released: row.is_immutable,
                        pushed_at: row.pushed_at,
                        aged_from: row.aged_from,
                        package: held_package(row.package, row.version),
                    },
                    referred,
                })
            })
            .collect()
    }
}

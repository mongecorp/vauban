//! The Maven files repositories hold, each with a reference on its blob.

use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use super::holdings_changes::publish_holdings_changed;
use super::usage::{quota_held, usage_of};
use crate::application::port::{MavenFiles, MavenFilesError};
use crate::contract::{
    ARTEFACT_INGESTED, ArtefactIngested, HeldAs, MAVEN_JAR, MAVEN_SBOM_SUPPLIED, MavenSbomSupplied,
};
use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::Digest;

use crate::domain::{
    ArtifactVersions, FileChecksums, HeldMavenFile, HeldSnapshotFile, KeptMavenFile,
    MavenCoordinates, RepositoryName, base_version_of,
};

pub struct PostgresMavenFiles {
    pool: PgPool,
}

impl PostgresMavenFiles {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl MavenFiles for PostgresMavenFiles {
    async fn kept(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<KeptMavenFile>, MavenFilesError> {
        let row = sqlx::query!(
            r#"SELECT f.sha1, f.md5, a.digest, f.size, f.sha512, f.deployed_by, f.deployed_at
               FROM maven_file f
               JOIN repository r ON r.id = f.repository_id
               JOIN artefact a ON a.id = f.artefact_id
               WHERE r.name = $1 AND f.group_id = $2 AND f.artifact_id = $3 AND f.version = $4
                 AND f.classifier = $5 AND f.extension = $6"#,
            repository.to_string(),
            coordinates.group,
            coordinates.artifact,
            coordinates.version,
            classifier(coordinates),
            coordinates.extension,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let digest: Digest = row.digest.parse().map_err(unavailable)?;
        Ok(Some(KeptMavenFile {
            checksums: FileChecksums {
                sha1: row.sha1,
                md5: row.md5,
                sha256: row
                    .digest
                    .strip_prefix("sha256:")
                    .unwrap_or(&row.digest)
                    .to_owned(),
                sha512: row.sha512,
            },
            digest,
            size: u64::try_from(row.size).unwrap_or_default(),
            deployed_by: PrincipalId::from_uuid(row.deployed_by),
            deployed_at: row.deployed_at,
        }))
    }

    async fn hold(&self, file: &HeldMavenFile) -> Result<(), MavenFilesError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        hold(&mut transaction, file).await?;
        transaction.commit().await.map_err(unavailable)
    }

    async fn withdraw(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
        digest: &Digest,
    ) -> Result<(), MavenFilesError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let digest = digest.to_string();
        let withdrawn = sqlx::query!(
            "WITH withdrawn AS (
               DELETE FROM maven_file f USING repository r, artefact held
               WHERE r.id = f.repository_id AND r.name = $1 AND f.group_id = $2
                 AND f.artifact_id = $3 AND f.version = $4 AND f.classifier = $5
                 AND f.extension = $6 AND held.id = f.artefact_id AND held.digest = $7
               RETURNING f.artefact_id
             )
             UPDATE blob SET reference_count = reference_count - 1,
                             unreferenced_since = CASE WHEN reference_count = 1 THEN now()
                                                       ELSE unreferenced_since END
             FROM artefact a, withdrawn w
             WHERE a.id = w.artefact_id AND blob.digest = a.digest",
            repository.to_string(),
            coordinates.group,
            coordinates.artifact,
            coordinates.version,
            classifier(coordinates),
            coordinates.extension,
            digest,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        sqlx::query!(
            "UPDATE maven_file SET may_stand_for_release = true
             FROM repository
             WHERE repository.id = maven_file.repository_id AND repository.name = $1
               AND group_id = $2 AND artifact_id = $3 AND version = $4
               AND classifier = '' AND extension = 'pom'",
            repository.to_string(),
            coordinates.group,
            coordinates.artifact,
            coordinates.version,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        withhold_pom(&mut transaction, &repository.to_string(), coordinates).await?;
        if withdrawn.rows_affected() > 0 && coordinates.is_main_archive() {
            publish_holdings_changed(&mut transaction, &digest)
                .await
                .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn versions(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
    ) -> Result<Option<ArtifactVersions>, MavenFilesError> {
        let rows = sqlx::query!(
            r#"SELECT f.version, max(f.deployed_at) AS "last_deployed!"
               FROM maven_file f
               JOIN repository r ON r.id = f.repository_id
               WHERE r.name = $1 AND f.group_id = $2 AND f.artifact_id = $3
               GROUP BY f.version
               ORDER BY min(f.deployed_at), f.version"#,
            repository.to_string(),
            group,
            artifact,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        let Some(last_updated) = rows.iter().map(|row| row.last_deployed).max() else {
            return Ok(None);
        };
        Ok(Some(ArtifactVersions {
            versions: rows.into_iter().map(|row| row.version).collect(),
            plugins: Vec::new(),
            last_updated,
        }))
    }

    async fn snapshot_files(
        &self,
        repository: &RepositoryName,
        group: &str,
        artifact: &str,
        version: &str,
    ) -> Result<Vec<HeldSnapshotFile>, MavenFilesError> {
        let Some(stem) = version.strip_suffix("SNAPSHOT") else {
            return Ok(Vec::new());
        };
        let rows = sqlx::query!(
            "SELECT f.version, f.classifier, f.extension, f.deployed_at FROM maven_file f
             JOIN repository r ON r.id = f.repository_id
             WHERE r.name = $1 AND f.group_id = $2 AND f.artifact_id = $3
               AND left(f.version, length($4)) = $4",
            repository.to_string(),
            group,
            artifact,
            stem,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows
            .into_iter()
            .filter(|row| base_version_of(&row.version) == version)
            .map(|row| HeldSnapshotFile {
                coordinates: MavenCoordinates {
                    group: group.to_owned(),
                    artifact: artifact.to_owned(),
                    version: row.version,
                    classifier: Some(row.classifier).filter(|classifier| !classifier.is_empty()),
                    extension: row.extension,
                },
                deployed_at: row.deployed_at,
            })
            .collect())
    }

    async fn release_files(
        &self,
        repository: &RepositoryName,
        file: &MavenCoordinates,
    ) -> Result<Vec<MavenCoordinates>, MavenFilesError> {
        let rows = sqlx::query!(
            "SELECT f.classifier, f.extension FROM maven_file f
             JOIN repository r ON r.id = f.repository_id
             WHERE r.name = $1 AND f.group_id = $2 AND f.artifact_id = $3 AND f.version = $4",
            repository.to_string(),
            file.group,
            file.artifact,
            file.version,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| MavenCoordinates {
                classifier: Some(row.classifier).filter(|classifier| !classifier.is_empty()),
                extension: row.extension,
                ..file.clone()
            })
            .collect())
    }

    async fn usage(&self, repository: &RepositoryName) -> Result<u64, MavenFilesError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        usage_of(&mut connection, &repository.to_string())
            .await
            .map_err(unavailable)
    }

    async fn main_archives_never_ingested_again(
        &self,
        deployed_before: OffsetDateTime,
        skipped: u64,
        limit: u64,
    ) -> Result<Vec<ArtefactIngested>, MavenFilesError> {
        let rows = sqlx::query!(
            "SELECT r.name, a.digest, f.deployed_by, f.group_id, f.artifact_id, f.version
               FROM maven_file f
               JOIN repository r ON r.id = f.repository_id
               JOIN artefact a ON a.id = f.held_artefact_id
              WHERE f.ingested_again_at IS NULL AND f.deployed_at < $3
              ORDER BY f.deployed_at, f.repository_id, f.group_id, f.artifact_id, f.version,
                       f.extension
             OFFSET $1 LIMIT $2",
            i64::try_from(skipped).map_err(unavailable)?,
            i64::try_from(limit).map_err(unavailable)?,
            deployed_before,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| ArtefactIngested {
                repository: row.name,
                digest: row.digest,
                media_type: MAVEN_JAR.to_owned(),
                pushed_by: Some(row.deployed_by.to_string()),
                is_pulled_through: false,
                held_as: Some(HeldAs::maven(
                    &row.group_id,
                    &row.artifact_id,
                    &base_version_of(&row.version),
                )),
            })
            .collect())
    }

    async fn ingest_again(&self, ingested: &ArtefactIngested) -> Result<(), MavenFilesError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let marked = sqlx::query!(
            "UPDATE maven_file SET ingested_again_at = now()
               FROM repository, artefact
              WHERE repository.id = maven_file.repository_id AND repository.name = $1
                AND artefact.id = maven_file.held_artefact_id AND artefact.digest = $2
                AND maven_file.ingested_again_at IS NULL",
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

/// The file, its artefact and a reference on its blob; refused for a file already held.
async fn hold(transaction: &mut PgConnection, file: &HeldMavenFile) -> Result<(), MavenFilesError> {
    let repository = file.repository.to_string();
    let digest = file.digest.to_string();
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
    let inserted = sqlx::query!(
        "INSERT INTO maven_file
           (repository_id, group_id, artifact_id, version, classifier, extension, artefact_id,
            size, sha1, md5, sha512, deployed_by)
         SELECT repository.id, $2, $3, $4, $5, $6, artefact.id, $8, $9, $10, $11, $12
         FROM repository, artefact
         WHERE repository.name = $1 AND artefact.digest = $7
         ON CONFLICT DO NOTHING",
        repository,
        file.coordinates.group,
        file.coordinates.artifact,
        file.coordinates.version,
        classifier(&file.coordinates),
        file.coordinates.extension,
        digest,
        i64::try_from(file.size).unwrap_or(i64::MAX),
        file.checksums.sha1,
        file.checksums.md5,
        file.checksums.sha512,
        file.deployed_by.as_uuid(),
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    if inserted.rows_affected() == 0 {
        return Err(MavenFilesError::Taken);
    }
    withhold_pom(transaction, &repository, &file.coordinates).await?;
    let referenced = sqlx::query!(
        "UPDATE blob SET reference_count = reference_count + 1, unreferenced_since = NULL
         WHERE digest = $1 AND NOT is_deleting",
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    if referenced.rows_affected() == 0 {
        return Err(MavenFilesError::BlobNotHeld(file.digest.clone()));
    }
    if let Some(quota) = quota
        && quota.is_passed(transaction).await.map_err(unavailable)?
    {
        return Err(MavenFilesError::QuotaExceeded);
    }
    if file.coordinates.is_main_archive() || file.coordinates.is_supplied_sbom() {
        announce_supplied_sbom(transaction, &repository, &file.coordinates).await?;
    }
    if file.coordinates.is_main_archive() {
        publish_holdings_changed(transaction, &digest)
            .await
            .map_err(unavailable)?;
        let ingested = ArtefactIngested {
            repository,
            digest,
            media_type: MAVEN_JAR.to_owned(),
            pushed_by: Some(file.deployed_by.as_uuid().to_string()),
            is_pulled_through: false,
            held_as: Some(HeldAs::maven(
                &file.coordinates.group,
                &file.coordinates.artifact,
                &base_version_of(&file.coordinates.version),
            )),
        };
        vauban_outbox::enqueue(transaction, ARTEFACT_INGESTED, &ingested)
            .await
            .map_err(unavailable)?;
    }
    Ok(())
}

/// Keeps the pom of the release `coordinates` belongs to from standing for it in the artefacts list,
/// once the release holds more than its pom.
async fn withhold_pom(
    transaction: &mut PgConnection,
    repository: &str,
    coordinates: &MavenCoordinates,
) -> Result<(), MavenFilesError> {
    sqlx::query!(
        "UPDATE maven_file pom SET may_stand_for_release = false
         FROM repository
         WHERE repository.id = pom.repository_id AND repository.name = $1
           AND pom.group_id = $2 AND pom.artifact_id = $3 AND pom.version = $4
           AND pom.classifier = '' AND pom.extension = 'pom' AND pom.may_stand_for_release
           AND NOT EXISTS (SELECT FROM pom_only_release alone
                            WHERE alone.repository_id = pom.repository_id
                              AND alone.group_id = pom.group_id
                              AND alone.artifact_id = pom.artifact_id
                              AND alone.version = pom.version)",
        repository,
        coordinates.group,
        coordinates.artifact,
        coordinates.version,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    Ok(())
}

/// Announces the SBOM the release `coordinates` belongs to supplies for its main archive, once it
/// holds both and one main archive alone; supplied by whoever deployed the SBOM, never by Vauban.
async fn announce_supplied_sbom(
    transaction: &mut PgConnection,
    repository: &str,
    coordinates: &MavenCoordinates,
) -> Result<(), MavenFilesError> {
    let release = format!(
        "{repository}:{}:{}:{}",
        coordinates.group, coordinates.artifact, coordinates.version
    );
    sqlx::query!(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
        release
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let files = sqlx::query!(
        "SELECT f.classifier, f.extension, a.digest, f.deployed_by
           FROM maven_file f
           JOIN repository r ON r.id = f.repository_id
           JOIN artefact a ON a.id = f.artefact_id
          WHERE r.name = $1 AND f.group_id = $2 AND f.artifact_id = $3 AND f.version = $4",
        repository,
        coordinates.group,
        coordinates.artifact,
        coordinates.version,
    )
    .fetch_all(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let file_of = |classifier: &str, extension: &str| MavenCoordinates {
        classifier: (!classifier.is_empty()).then(|| classifier.to_owned()),
        extension: extension.to_owned(),
        ..coordinates.clone()
    };
    let archives: Vec<_> = files
        .iter()
        .filter(|row| file_of(&row.classifier, &row.extension).is_main_archive())
        .collect();
    let sboms: Vec<_> = files
        .iter()
        .filter(|row| file_of(&row.classifier, &row.extension).is_supplied_sbom())
        .collect();
    let ([subject], [sbom]) = (archives.as_slice(), sboms.as_slice()) else {
        return Ok(());
    };
    let supplied = MavenSbomSupplied {
        repository: repository.to_owned(),
        subject: subject.digest.clone(),
        sbom: sbom.digest.clone(),
        supplied_by: sbom.deployed_by.to_string(),
    };
    vauban_outbox::enqueue(transaction, MAVEN_SBOM_SUPPLIED, &supplied)
        .await
        .map_err(unavailable)
}

/// The classifier as its column keeps it: empty for none.
fn classifier(coordinates: &MavenCoordinates) -> &str {
    coordinates.classifier.as_deref().unwrap_or_default()
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> MavenFilesError {
    MavenFilesError::Unavailable(Box::new(error))
}

use std::collections::BTreeMap;

use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use vauban_ecosystem::contract::Ecosystem;
use vauban_storage::contract::Digest;

use super::holdings_changes::publish_holdings_changed;
use super::usage::quota_held;
use crate::application::port::{PackageVersions, PackageVersionsError};
use crate::contract::{
    ARTEFACT_HELD_AS, ARTEFACT_INGESTED, ArtefactHeldAs, ArtefactIngested, CARGO_CRATE, HeldAs,
    NPM_TARBALL,
};
use crate::domain::{HeldVersion, KeptVersion, RepositoryName};

pub struct PostgresPackageVersions {
    pool: PgPool,
}

impl PostgresPackageVersions {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl PackageVersions for PostgresPackageVersions {
    async fn hold(&self, version: &HeldVersion) -> Result<(), PackageVersionsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        hold(&mut transaction, version).await?;
        transaction.commit().await.map_err(unavailable)
    }

    async fn kept(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
    ) -> Result<Option<KeptVersion>, PackageVersionsError> {
        let Some(row) = sqlx::query!(
            r#"SELECT package_version.version, artefact.digest, package_version.integrity,
                    package_version.metadata::text AS "metadata!", package_version.published_at,
                    package_version.deprecated
             FROM package_version
             JOIN artefact ON artefact.id = package_version.artefact_id
             JOIN repository ON repository.id = package_version.repository_id
             WHERE repository.name = $1 AND package_version.package = $2
               AND package_version.version = $3"#,
            repository.to_string(),
            package,
            version,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?
        else {
            return Ok(None);
        };
        Ok(Some(KeptVersion {
            version: row.version,
            tarball: row.digest.parse().map_err(unavailable)?,
            integrity: row.integrity,
            metadata: row.metadata.into(),
            published_at: row.published_at,
            deprecated: row.deprecated,
        }))
    }

    async fn is_held_in_any(
        &self,
        repositories: &[RepositoryName],
        package: &str,
    ) -> Result<bool, PackageVersionsError> {
        let names: Vec<String> = repositories.iter().map(ToString::to_string).collect();
        sqlx::query_scalar!(
            r#"SELECT EXISTS (
                 SELECT 1 FROM package_version
                 JOIN repository ON repository.id = package_version.repository_id
                 WHERE repository.name = ANY($1) AND package_version.package = $2
             ) AS "is_held!""#,
            &names,
            package,
        )
        .fetch_one(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn of(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<Vec<KeptVersion>, PackageVersionsError> {
        let rows = sqlx::query!(
            r#"SELECT package_version.version, artefact.digest, package_version.integrity,
                    package_version.metadata::text AS "metadata!", package_version.published_at,
                    package_version.deprecated
             FROM package_version
             JOIN artefact ON artefact.id = package_version.artefact_id
             JOIN repository ON repository.id = package_version.repository_id
             WHERE repository.name = $1 AND package_version.package = $2
             ORDER BY package_version.published_at, package_version.version"#,
            repository.to_string(),
            package,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(KeptVersion {
                    version: row.version,
                    tarball: row.digest.parse().map_err(unavailable)?,
                    integrity: row.integrity,
                    metadata: row.metadata.into(),
                    published_at: row.published_at,
                    deprecated: row.deprecated,
                })
            })
            .collect()
    }

    async fn tags(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<BTreeMap<String, String>, PackageVersionsError> {
        let rows = sqlx::query!(
            "SELECT package_tag.tag, package_tag.version FROM package_tag
             JOIN repository ON repository.id = package_tag.repository_id
             WHERE repository.name = $1 AND package_tag.package = $2",
            repository.to_string(),
            package,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows.into_iter().map(|row| (row.tag, row.version)).collect())
    }

    async fn set_tag(
        &self,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
        version: &str,
    ) -> Result<(), PackageVersionsError> {
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        set_tag(
            &mut connection,
            &repository.to_string(),
            package,
            tag,
            version,
        )
        .await
    }

    async fn deprecate(
        &self,
        repository: &RepositoryName,
        package: &str,
        version: &str,
        message: Option<&str>,
    ) -> Result<Option<Digest>, PackageVersionsError> {
        let tarball = sqlx::query_scalar!(
            "UPDATE package_version SET deprecated = $4
             FROM repository, artefact
             WHERE repository.id = package_version.repository_id AND repository.name = $1
               AND package_version.package = $2 AND package_version.version = $3
               AND package_version.deprecated IS DISTINCT FROM $4
               AND artefact.id = package_version.artefact_id
             RETURNING artefact.digest",
            repository.to_string(),
            package,
            version,
            message,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        tarball
            .map(|tarball| tarball.parse().map_err(unavailable))
            .transpose()
    }

    async fn tarballs_never_ingested_again(
        &self,
        published_before: OffsetDateTime,
        skipped: u64,
        limit: u64,
    ) -> Result<Vec<ArtefactIngested>, PackageVersionsError> {
        let rows = sqlx::query!(
            "SELECT repository.name, repository.ecosystem, artefact.digest,
                    package_version.published_by,
                    package_version.package, package_version.version
             FROM package_version
             JOIN repository ON repository.id = package_version.repository_id
             JOIN artefact ON artefact.id = package_version.artefact_id
             WHERE package_version.ingested_again_at IS NULL
               AND package_version.published_at < $3
             ORDER BY package_version.published_at, package_version.repository_id,
                      package_version.package, package_version.version
             OFFSET $1 LIMIT $2",
            i64::try_from(skipped).map_err(unavailable)?,
            i64::try_from(limit).map_err(unavailable)?,
            published_before,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(rows
            .into_iter()
            .map(|row| {
                ingested_tarball(
                    row.name,
                    row.digest,
                    row.published_by,
                    held_as(&row.ecosystem, &row.package, &row.version),
                )
            })
            .collect())
    }

    async fn publish_held_as(
        &self,
        limit: u64,
        due: OffsetDateTime,
    ) -> Result<u64, PackageVersionsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let rows = sqlx::query!(
            "SELECT package_version.repository_id, package_version.package,
                    package_version.version, repository.name, repository.ecosystem,
                    artefact.digest
             FROM package_version
             JOIN repository ON repository.id = package_version.repository_id
             JOIN artefact ON artefact.id = package_version.artefact_id
             WHERE package_version.held_as_published_at IS NULL
             ORDER BY package_version.repository_id, package_version.package,
                      package_version.version
             LIMIT $1
             FOR UPDATE OF package_version SKIP LOCKED",
            i64::try_from(limit).map_err(unavailable)?,
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(unavailable)?;
        for row in &rows {
            let (media_type, held_as) = held_as(&row.ecosystem, &row.package, &row.version);
            let held = ArtefactHeldAs {
                repository: row.name.clone(),
                digest: row.digest.clone(),
                media_type: media_type.to_owned(),
                held_as,
            };
            vauban_outbox::enqueue_at(&mut transaction, ARTEFACT_HELD_AS, &held, due)
                .await
                .map_err(unavailable)?;
            sqlx::query!(
                "UPDATE package_version SET held_as_published_at = now()
                 WHERE repository_id = $1 AND package = $2 AND version = $3",
                row.repository_id,
                row.package,
                row.version,
            )
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(rows.len() as u64)
    }

    async fn ingest_again(&self, ingested: &ArtefactIngested) -> Result<(), PackageVersionsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let marked = sqlx::query!(
            "UPDATE package_version SET ingested_again_at = now()
             FROM repository, artefact
             WHERE repository.id = package_version.repository_id AND repository.name = $1
               AND artefact.id = package_version.artefact_id AND artefact.digest = $2
               AND package_version.ingested_again_at IS NULL",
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

    async fn remove_tag(
        &self,
        repository: &RepositoryName,
        package: &str,
        tag: &str,
    ) -> Result<Option<Digest>, PackageVersionsError> {
        let tarball = sqlx::query_scalar!(
            "WITH removed AS (
               DELETE FROM package_tag
               USING repository
               WHERE repository.id = package_tag.repository_id AND repository.name = $1
                 AND package_tag.package = $2 AND package_tag.tag = $3
               RETURNING package_tag.repository_id, package_tag.package, package_tag.version
             )
             SELECT artefact.digest FROM removed
             JOIN package_version USING (repository_id, package, version)
             JOIN artefact ON artefact.id = package_version.artefact_id",
            repository.to_string(),
            package,
            tag,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        tarball
            .map(|tarball| tarball.parse().map_err(unavailable))
            .transpose()
    }
}

/// The version, its artefact and a reference on its tarball; refused for a version already held.
async fn hold(
    transaction: &mut PgConnection,
    version: &HeldVersion,
) -> Result<(), PackageVersionsError> {
    let repository = version.repository.to_string();
    let tarball = version.tarball.to_string();
    let quota = quota_held(transaction, &repository)
        .await
        .map_err(unavailable)?;
    sqlx::query!(
        "INSERT INTO artefact (id, digest) VALUES ($1, $2) ON CONFLICT (digest) DO NOTHING",
        uuid::Uuid::now_v7(),
        tarball,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let ecosystem = sqlx::query_scalar!(
        r#"INSERT INTO package_version
           (repository_id, package, version, artefact_id, integrity, metadata, published_by,
            published_at)
         SELECT repository.id, $2, $3, artefact.id, $5, $6, $7, coalesce($8, now())
         FROM repository, artefact
         WHERE repository.name = $1 AND artefact.digest = $4
         ON CONFLICT (repository_id, package, version) DO NOTHING
         RETURNING (SELECT ecosystem FROM repository WHERE id = repository_id) AS "ecosystem!""#,
        repository,
        version.package,
        version.version,
        tarball,
        version.integrity,
        version.metadata,
        version.published_by.as_uuid(),
        version.published_at,
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(unavailable)?
    .ok_or(PackageVersionsError::VersionTaken)?;
    let referenced = sqlx::query!(
        "UPDATE blob SET reference_count = reference_count + 1, unreferenced_since = NULL
         WHERE digest = $1 AND NOT is_deleting",
        tarball,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    if referenced.rows_affected() == 0 {
        return Err(PackageVersionsError::TarballNotHeld(
            version.tarball.clone(),
        ));
    }
    if let Some(quota) = quota
        && quota.is_passed(transaction).await.map_err(unavailable)?
    {
        return Err(PackageVersionsError::QuotaExceeded);
    }
    publish_holdings_changed(transaction, &tarball)
        .await
        .map_err(unavailable)?;
    for tag in &version.tags {
        set_tag(
            transaction,
            &repository,
            &version.package,
            tag,
            &version.version,
        )
        .await?;
    }
    ingest(transaction, version, &ecosystem).await
}

/// The version's tarball, ingested so analysis may begin, in the same transaction it is held in.
async fn ingest(
    transaction: &mut PgConnection,
    version: &HeldVersion,
    ecosystem: &str,
) -> Result<(), PackageVersionsError> {
    let ingested = ingested_tarball(
        version.repository.to_string(),
        version.tarball.to_string(),
        version.published_by.as_uuid(),
        held_as(ecosystem, &version.package, &version.version),
    );
    vauban_outbox::enqueue(transaction, ARTEFACT_INGESTED, &ingested)
        .await
        .map_err(unavailable)
}

/// The media type and the package a repository of `ecosystem` holds a version as.
fn held_as(ecosystem: &str, package: &str, version: &str) -> (&'static str, HeldAs) {
    if ecosystem == Ecosystem::Cargo.as_str() {
        (CARGO_CRATE, HeldAs::cargo(package, version))
    } else {
        (NPM_TARBALL, HeldAs::npm(package, version))
    }
}

/// A held version's tarball, ingested on its publisher's account as the package it is held as.
fn ingested_tarball(
    repository: String,
    tarball: String,
    published_by: uuid::Uuid,
    (media_type, held_as): (&str, HeldAs),
) -> ArtefactIngested {
    ArtefactIngested {
        repository,
        digest: tarball,
        media_type: media_type.to_owned(),
        pushed_by: Some(published_by.to_string()),
        is_pulled_through: false,
        held_as: Some(held_as),
    }
}

/// Points `tag` at `version`, which must be held.
async fn set_tag(
    connection: &mut PgConnection,
    repository: &str,
    package: &str,
    tag: &str,
    version: &str,
) -> Result<(), PackageVersionsError> {
    let set = sqlx::query!(
        "INSERT INTO package_tag (repository_id, package, tag, version)
         SELECT package_version.repository_id, package_version.package, $3, package_version.version
         FROM package_version
         JOIN repository ON repository.id = package_version.repository_id
         WHERE repository.name = $1 AND package_version.package = $2
           AND package_version.version = $4
         ON CONFLICT (repository_id, package, tag)
         DO UPDATE SET version = EXCLUDED.version, updated_at = now()",
        repository,
        package,
        tag,
        version,
    )
    .execute(&mut *connection)
    .await
    .map_err(unavailable)?;
    match set.rows_affected() {
        0 => Err(PackageVersionsError::VersionNotKept),
        _ => Ok(()),
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PackageVersionsError {
    PackageVersionsError::Unavailable(Box::new(error))
}

use sqlx::{PgConnection, PgPool};

use super::usage::{quota_held, usage_of};
use crate::application::port::{PackageVersions, PackageVersionsError};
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
            "SELECT package_version.version, artefact.digest, package_version.integrity,
                    package_version.metadata, package_version.published_at
             FROM package_version
             JOIN artefact ON artefact.id = package_version.artefact_id
             JOIN repository ON repository.id = package_version.repository_id
             WHERE repository.name = $1 AND package_version.package = $2
               AND package_version.version = $3",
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
            metadata: row.metadata,
            published_at: row.published_at,
        }))
    }

    async fn of(
        &self,
        repository: &RepositoryName,
        package: &str,
    ) -> Result<Vec<KeptVersion>, PackageVersionsError> {
        let rows = sqlx::query!(
            "SELECT package_version.version, artefact.digest, package_version.integrity,
                    package_version.metadata, package_version.published_at
             FROM package_version
             JOIN artefact ON artefact.id = package_version.artefact_id
             JOIN repository ON repository.id = package_version.repository_id
             WHERE repository.name = $1 AND package_version.package = $2
             ORDER BY package_version.published_at, package_version.version",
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
                    metadata: row.metadata,
                    published_at: row.published_at,
                })
            })
            .collect()
    }
}

/// The version, its artefact and a reference on its tarball, or the version as already held.
async fn hold(
    transaction: &mut PgConnection,
    version: &HeldVersion,
) -> Result<(), PackageVersionsError> {
    let repository = version.repository.to_string();
    let tarball = version.tarball.to_string();
    let quota = quota_held(transaction, &repository)
        .await
        .map_err(unavailable)?;
    let held = sqlx::query_scalar!(
        "SELECT artefact.digest FROM package_version
         JOIN artefact ON artefact.id = package_version.artefact_id
         JOIN repository ON repository.id = package_version.repository_id
         WHERE repository.name = $1 AND package_version.package = $2
           AND package_version.version = $3
         FOR UPDATE OF package_version",
        repository,
        version.package,
        version.version,
    )
    .fetch_optional(&mut *transaction)
    .await
    .map_err(unavailable)?;
    match held {
        Some(held) if held == tarball => return Ok(()),
        Some(_) => return Err(PackageVersionsError::VersionTaken),
        None => {}
    }
    sqlx::query!(
        "INSERT INTO artefact (id, digest) VALUES ($1, $2) ON CONFLICT (digest) DO NOTHING",
        uuid::Uuid::now_v7(),
        tarball,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let inserted = sqlx::query!(
        "INSERT INTO package_version
           (repository_id, package, version, artefact_id, integrity, metadata, published_by)
         SELECT repository.id, $2, $3, artefact.id, $5, $6, $7
         FROM repository, artefact
         WHERE repository.name = $1 AND artefact.digest = $4
         ON CONFLICT (repository_id, package, version) DO NOTHING",
        repository,
        version.package,
        version.version,
        tarball,
        version.integrity,
        version.metadata,
        version.published_by.as_uuid(),
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    if inserted.rows_affected() == 0 {
        return Err(PackageVersionsError::VersionTaken);
    }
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
        && usage_of(transaction, &repository)
            .await
            .map_err(unavailable)?
            > quota
    {
        return Err(PackageVersionsError::QuotaExceeded);
    }
    Ok(())
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> PackageVersionsError {
    PackageVersionsError::Unavailable(Box::new(error))
}

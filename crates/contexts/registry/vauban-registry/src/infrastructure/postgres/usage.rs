//! What a repository holds against its quota.

use sqlx::PgConnection;

/// A quota, and the repository it bounds.
pub(super) struct Quota {
    repository: String,
    bytes: u64,
}

impl Quota {
    /// Whether what its repository holds is more than it allows.
    pub(super) async fn is_passed(
        &self,
        connection: &mut PgConnection,
    ) -> Result<bool, sqlx::Error> {
        Ok(usage_of(connection, &self.repository).await? > self.bytes)
    }
}

/// The quota a write to `repository` counts against, its own, else that of the declared one it was
/// reached below, that row locked so two writes cannot both fit; none without one.
pub(super) async fn quota_held(
    transaction: &mut PgConnection,
    repository: &str,
) -> Result<Option<Quota>, sqlx::Error> {
    let bounding = sqlx::query!(
        r#"SELECT bounding.name, bounding.quota_bytes AS "quota_bytes!"
           FROM repository AS held
           JOIN repository AS bounding
             ON bounding.id = CASE WHEN held.quota_bytes IS NULL
                                   THEN coalesce(held.declared_by, held.id)
                                   ELSE held.id END
           WHERE held.name = $1 AND bounding.quota_bytes IS NOT NULL
           FOR UPDATE OF bounding"#,
        repository
    )
    .fetch_optional(&mut *transaction)
    .await?;
    Ok(bounding.and_then(|bounding| {
        Some(Quota {
            bytes: u64::try_from(bounding.quota_bytes).ok()?,
            repository: bounding.name,
        })
    }))
}

/// Bytes the repository holds, with those reached below it: their manifests, the blobs they
/// reference, their package versions' tarballs and their Maven files, each counted once.
pub(super) async fn usage_of(
    connection: &mut PgConnection,
    repository: &str,
) -> Result<u64, sqlx::Error> {
    let usage = sqlx::query_scalar!(
        r#"WITH counted AS (
             SELECT held.id FROM repository AS held
             JOIN repository AS named ON named.id = held.id OR named.id = held.declared_by
             WHERE named.name = $1
           )
           SELECT COALESCE(SUM(blob.size), 0)::bigint AS "usage!" FROM blob
           WHERE blob.digest IN (
             SELECT manifest_reference.blob_digest FROM manifest_reference
             JOIN counted ON counted.id = manifest_reference.repository_id
             UNION
             SELECT artefact.digest FROM manifest
             JOIN artefact ON artefact.id = manifest.artefact_id
             JOIN counted ON counted.id = manifest.repository_id
             UNION
             SELECT artefact.digest FROM package_version
             JOIN artefact ON artefact.id = package_version.artefact_id
             JOIN counted ON counted.id = package_version.repository_id
             UNION
             SELECT artefact.digest FROM maven_file
             JOIN artefact ON artefact.id = maven_file.artefact_id
             JOIN counted ON counted.id = maven_file.repository_id
           )"#,
        repository
    )
    .fetch_one(&mut *connection)
    .await?;
    Ok(u64::try_from(usage).unwrap_or_default())
}

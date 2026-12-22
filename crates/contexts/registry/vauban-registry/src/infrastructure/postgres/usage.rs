//! What a repository holds against its quota.

use sqlx::PgConnection;

/// The repository's quota, its row locked so two writes cannot both fit; none without one.
pub(super) async fn quota_held(
    transaction: &mut PgConnection,
    repository: &str,
) -> Result<Option<u64>, sqlx::Error> {
    let quota = sqlx::query_scalar!(
        "SELECT quota_bytes FROM repository WHERE name = $1",
        repository
    )
    .fetch_optional(&mut *transaction)
    .await?
    .flatten();
    if quota.is_some() {
        sqlx::query!(
            "SELECT id FROM repository WHERE name = $1 FOR UPDATE",
            repository
        )
        .fetch_one(&mut *transaction)
        .await?;
    }
    Ok(quota.and_then(|bytes| u64::try_from(bytes).ok()))
}

/// Bytes the repository holds: its manifests, the blobs they reference, its package versions'
/// tarballs and its Maven files, each counted once.
pub(super) async fn usage_of(
    connection: &mut PgConnection,
    repository: &str,
) -> Result<u64, sqlx::Error> {
    let usage = sqlx::query_scalar!(
        r#"SELECT COALESCE(SUM(blob.size), 0)::bigint AS "usage!" FROM blob
           WHERE blob.digest IN (
             SELECT manifest_reference.blob_digest FROM manifest_reference
             JOIN repository ON repository.id = manifest_reference.repository_id
             WHERE repository.name = $1
             UNION
             SELECT artefact.digest FROM manifest
             JOIN artefact ON artefact.id = manifest.artefact_id
             JOIN repository ON repository.id = manifest.repository_id
             WHERE repository.name = $1
             UNION
             SELECT artefact.digest FROM package_version
             JOIN artefact ON artefact.id = package_version.artefact_id
             JOIN repository ON repository.id = package_version.repository_id
             WHERE repository.name = $1
             UNION
             SELECT artefact.digest FROM maven_file
             JOIN artefact ON artefact.id = maven_file.artefact_id
             JOIN repository ON repository.id = maven_file.repository_id
             WHERE repository.name = $1
           )"#,
        repository
    )
    .fetch_one(&mut *connection)
    .await?;
    Ok(u64::try_from(usage).unwrap_or_default())
}

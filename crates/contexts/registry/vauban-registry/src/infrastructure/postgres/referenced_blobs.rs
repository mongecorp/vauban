use sqlx::PgPool;
use vauban_storage::contract::Digest;

use crate::contract::{ReferencedBlobs, ReferencedBlobsError};

pub struct PostgresReferencedBlobs {
    pool: PgPool,
}

impl PostgresReferencedBlobs {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Whether the blob's count was raised to what references it. Its row is locked before the
    /// references are read: whoever adds one changes the row in the same transaction.
    async fn raised(&self, digest: &str) -> Result<bool, sqlx::Error> {
        let mut transaction = self.pool.begin().await?;
        sqlx::query!(
            "SELECT digest FROM blob WHERE digest = $1 FOR UPDATE",
            digest
        )
        .fetch_optional(&mut *transaction)
        .await?;
        let raised = sqlx::query!(
            "UPDATE blob SET reference_count = held.total, unreferenced_since = NULL
             FROM (SELECT count(*) AS total FROM blob_reference WHERE digest = $1) AS held
             WHERE blob.digest = $1 AND blob.reference_count < held.total",
            digest,
        )
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(raised.rows_affected() > 0)
    }
}

impl ReferencedBlobs for PostgresReferencedBlobs {
    async fn holders(&self, digest: &Digest) -> Result<Vec<String>, ReferencedBlobsError> {
        sqlx::query_scalar!(
            "SELECT DISTINCT repository.name
             FROM blob_reference
             JOIN repository ON repository.id = blob_reference.repository_id
             WHERE blob_reference.digest = $1
             ORDER BY repository.name",
            digest.to_string(),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)
    }

    async fn raise_low_counts(&self) -> Result<Vec<Digest>, ReferencedBlobsError> {
        let low = sqlx::query_scalar!(
            r#"SELECT blob.digest
               FROM blob
               JOIN (SELECT digest, count(*) AS total FROM blob_reference GROUP BY digest) AS held
                 ON held.digest = blob.digest
               WHERE blob.reference_count < held.total
               ORDER BY blob.digest"#
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        let mut raised = Vec::new();
        for digest in low {
            if self.raised(&digest).await.map_err(unreadable)? {
                raised.push(digest.parse().map_err(unreadable)?);
            }
        }
        Ok(raised)
    }
}

fn unreadable(error: impl std::error::Error + Send + Sync + 'static) -> ReferencedBlobsError {
    ReferencedBlobsError(Box::new(error))
}

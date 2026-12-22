//! The blob ledger in PostgreSQL: the `blob` table it shares with the registry.

use std::time::SystemTime;

use sqlx::PgPool;

use crate::application::port::{BlobLedger, BlobLedgerError};
use crate::contract::Digest;

pub struct PostgresBlobLedger {
    pool: PgPool,
}

impl PostgresBlobLedger {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl BlobLedger for PostgresBlobLedger {
    async fn collectable(&self, cutoff: SystemTime) -> Result<Vec<Digest>, BlobLedgerError> {
        let digests = sqlx::query_scalar!(
            "SELECT digest FROM blob
             WHERE reference_count = 0 AND (is_deleting OR unreferenced_since < $1)
             ORDER BY digest",
            time::OffsetDateTime::from(cutoff),
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        digests
            .into_iter()
            .map(|digest| digest.parse().map_err(unavailable))
            .collect()
    }

    async fn claim(&self, digest: &Digest, cutoff: SystemTime) -> Result<bool, BlobLedgerError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let is_collectable = sqlx::query_scalar!(
            r#"SELECT reference_count = 0 AND (is_deleting OR unreferenced_since < $2) AS "is_collectable!"
               FROM blob WHERE digest = $1 FOR UPDATE"#,
            digest.to_string(),
            time::OffsetDateTime::from(cutoff),
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?
        .unwrap_or(false);
        if !is_collectable {
            return Ok(false);
        }
        sqlx::query!(
            "UPDATE blob SET is_deleting = true WHERE digest = $1",
            digest.to_string()
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)?;
        Ok(true)
    }

    async fn forget(&self, digest: &Digest) -> Result<(), BlobLedgerError> {
        sqlx::query!(
            "DELETE FROM blob WHERE digest = $1 AND is_deleting AND reference_count = 0",
            digest.to_string(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn claimed_yet_counted(&self) -> Result<Vec<Digest>, BlobLedgerError> {
        let digests = sqlx::query_scalar!(
            "SELECT digest FROM blob WHERE is_deleting AND reference_count > 0 ORDER BY digest"
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        digests
            .into_iter()
            .map(|digest| digest.parse().map_err(unavailable))
            .collect()
    }

    async fn release(&self, digest: &Digest) -> Result<(), BlobLedgerError> {
        sqlx::query!(
            "UPDATE blob
             SET is_deleting = false,
                 unreferenced_since = CASE WHEN reference_count = 0 THEN now() END
             WHERE digest = $1 AND is_deleting",
            digest.to_string(),
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> BlobLedgerError {
    BlobLedgerError(Box::new(error))
}

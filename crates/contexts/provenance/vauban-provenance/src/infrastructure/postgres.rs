//! Provenance claims in PostgreSQL: kept once per attestation, with the artefact's revision they
//! move, in one transaction.

use sqlx::{PgConnection, PgPool};
use vauban_storage::contract::Digest;

use crate::application::port::{ProvenanceRecords, RecordsError};
use crate::contract::{
    ClaimedLevels, ClaimedProvenance, PROVENANCE_CHANGED, ProvenanceChanged, ProvenanceClaims,
    ProvenanceRevisions, ReadModelError,
};
use crate::domain::{LevelsClaim, ProvenanceClaim};

pub struct PostgresProvenance {
    pool: PgPool,
}

impl PostgresProvenance {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> RecordsError {
    RecordsError(Box::new(error))
}

fn unreadable(error: impl std::error::Error + Send + Sync + 'static) -> ReadModelError {
    ReadModelError(Box::new(error))
}

impl ProvenanceRecords for PostgresProvenance {
    async fn keep(
        &self,
        subject: &Digest,
        attestation: &Digest,
        claim: &ProvenanceClaim,
    ) -> Result<(), RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = subject.to_string();
        let kept = sqlx::query!(
            "INSERT INTO provenance_claim (artefact_digest, attestation_digest, builder, source)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (artefact_digest, attestation_digest) DO NOTHING",
            subject,
            attestation.to_string(),
            claim.builder,
            claim.source,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if kept.rows_affected() == 1 {
            revise(&mut transaction, &subject).await?;
        }
        transaction.commit().await.map_err(unavailable)
    }

    async fn keep_levels(
        &self,
        subject: &Digest,
        attestation: &Digest,
        claim: &LevelsClaim,
    ) -> Result<(), RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = subject.to_string();
        let kept = sqlx::query!(
            "INSERT INTO levels_claim (artefact_digest, attestation_digest, verifier, levels)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (artefact_digest, attestation_digest) DO NOTHING",
            subject,
            attestation.to_string(),
            claim.verifier,
            &claim.levels,
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if kept.rows_affected() == 1 {
            revise(&mut transaction, &subject).await?;
        }
        transaction.commit().await.map_err(unavailable)
    }
}

/// Gives the artefact a fresh provenance revision, so a verdict judged on its claims before is
/// not found again, and announces it.
async fn revise(transaction: &mut PgConnection, digest: &str) -> Result<(), RecordsError> {
    sqlx::query!(
        "INSERT INTO provenance_recorded (artefact_digest, revision)
         VALUES ($1, nextval('provenance_revision'))
         ON CONFLICT (artefact_digest) DO UPDATE SET revision = EXCLUDED.revision",
        digest,
    )
    .execute(&mut *transaction)
    .await
    .map_err(unavailable)?;
    let changed = ProvenanceChanged {
        artefact: digest.to_owned(),
    };
    vauban_outbox::enqueue(transaction, PROVENANCE_CHANGED, &changed)
        .await
        .map_err(unavailable)
}

impl ProvenanceRevisions for PostgresProvenance {
    async fn provenance_revisions(&self, digests: &[String]) -> Result<Vec<i64>, ReadModelError> {
        sqlx::query_scalar!(
            r#"SELECT coalesce((SELECT r.revision FROM provenance_recorded r
                                 WHERE r.artefact_digest = asked.digest), 0) AS "revision!"
                 FROM unnest($1::text[]) WITH ORDINALITY AS asked(digest, n)
                ORDER BY asked.n"#,
            digests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)
    }
}

impl ProvenanceClaims for PostgresProvenance {
    async fn claimed(&self, digest: &str) -> Result<Vec<ClaimedProvenance>, ReadModelError> {
        sqlx::query_as!(
            ClaimedProvenance,
            "SELECT attestation_digest, builder, source FROM provenance_claim
             WHERE artefact_digest = $1 ORDER BY attestation_digest",
            digest,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)
    }

    async fn claimed_levels(&self, digest: &str) -> Result<Vec<ClaimedLevels>, ReadModelError> {
        sqlx::query_as!(
            ClaimedLevels,
            "SELECT attestation_digest, verifier, levels FROM levels_claim
             WHERE artefact_digest = $1 ORDER BY attestation_digest",
            digest,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)
    }

    async fn revision(&self, digest: &str) -> Result<i64, ReadModelError> {
        let revision = sqlx::query_scalar!(
            "SELECT revision FROM provenance_recorded WHERE artefact_digest = $1",
            digest,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(revision.unwrap_or(0))
    }
}

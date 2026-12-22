//! Provenance claims in PostgreSQL: kept once per attestation, with the artefact's revision they
//! move, in one transaction.

use sqlx::{PgConnection, PgPool};
use vauban_registry::contract::ManifestCursor;
use vauban_storage::contract::Digest;

use crate::application::port::{
    AttachedReading, AttachedReadings, Pass, ProvenanceRecords, RecordsError, SignatureCheck,
    SignatureRecords,
};
use crate::contract::{
    ClaimedLevels, ClaimedProvenance, PROVENANCE_CHANGED, ProvenanceChanged, ProvenanceClaims,
    ProvenanceRevisions, ReadModelError,
};
use crate::domain::{Assurance, LevelsClaim, ProvenanceClaim, SignatureRefusal};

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

impl SignatureRecords for PostgresProvenance {
    async fn keep_signature(
        &self,
        subject: &Digest,
        signature: &Digest,
        bundle: &Digest,
        check: &SignatureCheck,
    ) -> Result<(), RecordsError> {
        let verified = check.outcome.as_ref().ok();
        let refusal = check.outcome.as_ref().err();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = subject.to_string();
        let kept = sqlx::query!(
            "INSERT INTO signature_fact
                    (artefact_digest, signature_digest, bundle_digest, trusted_root, identity,
                     issuer, log_id, integrated_at, refusal, detail, assurance)
             VALUES ($1, $2, $3, $4, $5, $6, $7, to_timestamp($8::bigint), $9, $10, $11)
             ON CONFLICT (artefact_digest, signature_digest) DO NOTHING",
            subject,
            signature.to_string(),
            bundle.to_string(),
            check.trusted_root,
            verified.map(|verified| verified.signer.identity.as_str()),
            verified.map(|verified| verified.signer.issuer.as_str()),
            verified.map(|verified| verified.log_id.as_str()),
            verified.map(|verified| verified.integrated_time),
            refusal.map(refusal_text),
            refusal.and_then(refusal_detail),
            assurance_text(check.assurance),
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

impl AttachedReadings for PostgresProvenance {
    async fn reading(&self) -> Result<Option<AttachedReading>, RecordsError> {
        let row = sqlx::query!(
            "SELECT began_at, is_second_pass, repository_id, artefact_id, is_done
               FROM attached_reading"
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(row.map(|row| AttachedReading {
            began_at: row.began_at,
            pass: if row.is_second_pass {
                Pass::Second
            } else {
                Pass::First
            },
            after: row
                .repository_id
                .zip(row.artefact_id)
                .map(|(repository, artefact)| ManifestCursor {
                    repository,
                    artefact,
                }),
            is_done: row.is_done,
        }))
    }

    async fn keep(&self, reading: &AttachedReading) -> Result<(), RecordsError> {
        sqlx::query!(
            "INSERT INTO attached_reading
                    (began_at, is_second_pass, repository_id, artefact_id, is_done)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (is_the_only_row)
             DO UPDATE SET began_at = EXCLUDED.began_at, is_second_pass = EXCLUDED.is_second_pass,
                           repository_id = EXCLUDED.repository_id,
                           artefact_id = EXCLUDED.artefact_id, is_done = EXCLUDED.is_done",
            reading.began_at,
            reading.pass == Pass::Second,
            reading.after.map(|after| after.repository),
            reading.after.map(|after| after.artefact),
            reading.is_done,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

fn refusal_text(refusal: &SignatureRefusal) -> &'static str {
    match refusal {
        SignatureRefusal::NotABundle(_) => "not-a-bundle",
        SignatureRefusal::NotASignature => "not-a-signature",
        SignatureRefusal::NotAnAttestation => "not-an-attestation",
        SignatureRefusal::NotInTheLog => "not-in-the-log",
        SignatureRefusal::UntimedEntry => "untimed-entry",
        SignatureRefusal::UnknownLog => "unknown-log",
        SignatureRefusal::UnknownAuthority => "unknown-authority",
        SignatureRefusal::OverAnotherArtefact(_) => "over-another-artefact",
        SignatureRefusal::AmbiguousSigner => "ambiguous-signer",
        SignatureRefusal::UntrustedSigner(_) => "untrusted-signer",
        SignatureRefusal::SignedWithAKey => "signed-with-a-key",
        SignatureRefusal::Invalid(_) => "invalid",
    }
}

fn assurance_text(assurance: Assurance) -> &'static str {
    match assurance {
        Assurance::InclusionProof => "inclusion-proof",
        Assurance::SignedPromise => "signed-promise",
    }
}

fn refusal_detail(refusal: &SignatureRefusal) -> Option<String> {
    match refusal {
        SignatureRefusal::NotABundle(detail) | SignatureRefusal::Invalid(detail) => {
            Some(detail.clone())
        }
        SignatureRefusal::OverAnotherArtefact(subjects) => Some(subjects.join(", ")),
        _ => None,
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

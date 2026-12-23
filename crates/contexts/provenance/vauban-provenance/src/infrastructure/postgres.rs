//! Provenance claims in PostgreSQL: kept once per attestation, with the artefact's revision they
//! move, in one transaction.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use sqlx::{PgConnection, PgPool};
use vauban_outbox::Settlement;
use vauban_registry::contract::{ARTEFACT_INGESTED, ManifestCursor};
use vauban_storage::contract::Digest;

use super::{PROVENANCE, PostgresTrustPolicies};
use crate::application::port::{
    AttachedReading, AttachedReadings, BundlesKeptBefore, IngestionSettlements, KeptCheck,
    KeptProvenance, KeptProvenanceStandings, KeptProvenances, KeptSignature,
    KeptSignatureStandings, KeptSignatures, KeyBundleReading, KeyCheck, KeyCheckPages,
    KeySignatures, Pass, ProvenanceRecords, ProvenanceSignature, RecordsError, RefusedProvenance,
    RefusedProvenances, RefusedSignature, RefusedSignatures, SignatureCheck, SignatureRecords,
    TrustPolicies,
};
use crate::contract::{
    AttachedProvenance, AttachedTo, AttachmentsReading, AttestationStanding, ClaimedLevels,
    ClaimedProvenance, HeldUnder, KEY_CHECKS_PAGE, KeyCheckedUpTo, KeyChecksPage,
    PROVENANCE_CHANGED, ProvenanceAttachments, ProvenanceChanged, ProvenanceClaims,
    ProvenanceRevisions, ReadModelError, SignatureShortfall, SignatureStanding, VerifiedSignatures,
    algorithm_said,
};
use crate::domain::{
    Assurance, AttachedContent, KeptSigner, KeyChecks, LevelsClaim, ProvenanceClaim,
    SignatureAlgorithms, SignatureRefusal, Signer,
};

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
        bundle: &Digest,
        claim: &ProvenanceClaim,
        check: &SignatureCheck,
    ) -> Result<(), RecordsError> {
        let verified = check.outcome.as_ref().ok();
        let refusal = check.outcome.as_ref().err();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = subject.to_string();
        let kept = sqlx::query!(
            "INSERT INTO provenance_claim
                    (artefact_digest, attestation_digest, builder, source, bundle_digest,
                     trusted_root, identity, issuer, refusal, detail, key_algorithm, log_algorithm)
             VALUES ($1, $2, $3, $4, $10, $5, $6, $7, $8, $9, $11, $12)
             ON CONFLICT (artefact_digest, attestation_digest) DO UPDATE
                SET bundle_digest = excluded.bundle_digest,
                    trusted_root = excluded.trusted_root, identity = excluded.identity,
                    issuer = excluded.issuer, refusal = excluded.refusal, detail = excluded.detail,
                    key_algorithm = excluded.key_algorithm, log_algorithm = excluded.log_algorithm
              WHERE provenance_claim.trusted_root IS NULL",
            subject,
            attestation.to_string(),
            claim.builder,
            claim.source,
            check.trusted_root,
            verified.map(|verified| verified.signer.identity.as_str()),
            verified.map(|verified| verified.signer.issuer.as_str()),
            refusal.map(refusal_text),
            refusal.and_then(refusal_detail),
            bundle.to_string(),
            verified.map(|verified| verified.key_algorithm),
            verified.map(|verified| verified.log_algorithm),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if kept.rows_affected() == 1 {
            revise(&mut transaction, &subject).await?;
        } else if let Some(verified) = verified {
            sqlx::query!(
                "UPDATE provenance_claim SET key_algorithm = $3, log_algorithm = $4
                  WHERE artefact_digest = $1 AND attestation_digest = $2
                    AND refusal IS NULL AND key_algorithm IS NULL",
                subject,
                attestation.to_string(),
                verified.key_algorithm,
                verified.log_algorithm,
            )
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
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

    async fn keep_attached_content(
        &self,
        manifest: &Digest,
        content: &AttachedContent,
    ) -> Result<(), RecordsError> {
        let attached_to = match content {
            AttachedContent::OnlyAttachments { subject } => Some(subject.to_string()),
            AttachedContent::NotOnlyAttachments | AttachedContent::Unreadable => None,
        };
        sqlx::query!(
            "INSERT INTO attached_content (manifest_digest, attached_to) VALUES ($1, $2)
             ON CONFLICT (manifest_digest) DO NOTHING",
            manifest.to_string(),
            attached_to,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }
}

impl ProvenanceAttachments for PostgresProvenance {
    async fn attached_to(&self, manifest: &Digest) -> Result<AttachedTo, ReadModelError> {
        let manifest = manifest.to_string();
        let read = sqlx::query_scalar!(
            "SELECT attached_to FROM attached_content WHERE manifest_digest = $1",
            manifest,
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unreadable)?;
        if let Some(attached_to) = read {
            return attached_to.map_or(Ok(AttachedTo::Nothing), |image| {
                image.parse().map(AttachedTo::Image).map_err(unreadable)
            });
        }
        let settlement =
            vauban_outbox::settlement(&self.pool, ARTEFACT_INGESTED, PROVENANCE, &manifest)
                .await
                .map_err(unreadable)?;
        Ok(match settlement {
            Settlement::Awaited => AttachedTo::NotReadYet,
            Settlement::Settled | Settlement::GivenUp => AttachedTo::Nothing,
        })
    }

    async fn attached_among(
        &self,
        manifests: &[Digest],
    ) -> Result<Vec<(Digest, Digest)>, ReadModelError> {
        let manifests: Vec<String> = manifests.iter().map(Digest::to_string).collect();
        sqlx::query!(
            r#"SELECT manifest_digest, attached_to AS "image!" FROM attached_content
                WHERE manifest_digest = ANY($1) AND attached_to IS NOT NULL"#,
            &manifests,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?
        .into_iter()
        .map(|row| {
            Ok((
                row.manifest_digest.parse().map_err(unreadable)?,
                row.image.parse().map_err(unreadable)?,
            ))
        })
        .collect()
    }
}

impl AttachmentsReading for PostgresProvenance {
    async fn is_any_unread(&self, manifests: &[Digest]) -> Result<bool, ReadModelError> {
        if manifests.is_empty() {
            return Ok(false);
        }
        let manifests: Vec<String> = manifests.iter().map(Digest::to_string).collect();
        let unsettled =
            vauban_outbox::unsettled_among(&self.pool, ARTEFACT_INGESTED, PROVENANCE, &manifests)
                .await
                .map_err(unreadable)?;
        Ok(unsettled
            .values()
            .any(|settlement| *settlement == Settlement::Awaited))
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
                     issuer, log_id, integrated_at, refusal, detail, assurance, key_algorithm,
                     log_algorithm)
             VALUES ($1, $2, $3, $4, $5, $6, $7, to_timestamp($8::bigint), $9, $10, $11, $12, $13)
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
            verified.map(|verified| verified.key_algorithm),
            verified.map(|verified| verified.log_algorithm),
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if kept.rows_affected() == 1 {
            revise(&mut transaction, &subject).await?;
        } else if let Some(verified) = verified {
            sqlx::query!(
                "UPDATE signature_fact SET key_algorithm = $4, log_algorithm = $5
                  WHERE artefact_digest = $1 AND signature_digest = $2 AND log_id = $3
                    AND key_algorithm IS NULL",
                subject,
                signature.to_string(),
                verified.log_id,
                verified.key_algorithm,
                verified.log_algorithm,
            )
            .execute(&mut *transaction)
            .await
            .map_err(unavailable)?;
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

impl RefusedSignatures for PostgresProvenance {
    async fn refused_as_unknown(
        &self,
        trusted_root: &str,
        after: Option<&RefusedSignature>,
        limit: usize,
    ) -> Result<Vec<RefusedSignature>, RecordsError> {
        let rows = sqlx::query!(
            "SELECT artefact_digest, signature_digest, bundle_digest, assurance FROM signature_fact
             WHERE refusal IN ('unknown-log', 'unknown-authority') AND trusted_root <> $1
               AND ($2::text IS NULL OR (artefact_digest, signature_digest) > ($2, $3))
             ORDER BY artefact_digest, signature_digest
             LIMIT $4",
            trusted_root,
            after.map(|after| after.subject.to_string()),
            after.map(|after| after.signature.to_string()),
            i64::try_from(limit).map_err(unavailable)?,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(RefusedSignature {
                    subject: row.artefact_digest.parse().map_err(unavailable)?,
                    signature: row.signature_digest.parse().map_err(unavailable)?,
                    document: row.bundle_digest.parse().map_err(unavailable)?,
                    assurance: assurance_kept(&row.assurance)?,
                })
            })
            .collect()
    }

    async fn judge_again(
        &self,
        refused: &RefusedSignature,
        check: &SignatureCheck,
    ) -> Result<bool, RecordsError> {
        let verified = check.outcome.as_ref().ok();
        let refusal = check.outcome.as_ref().err();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = refused.subject.to_string();
        let is_changed = sqlx::query_scalar!(
            r#"UPDATE signature_fact
                  SET trusted_root = $3, identity = $4, issuer = $5, log_id = $6,
                      integrated_at = to_timestamp($7::bigint), refusal = $8, detail = $9,
                      key_algorithm = $10, log_algorithm = $11
                 FROM (SELECT refusal FROM signature_fact
                        WHERE artefact_digest = $1 AND signature_digest = $2
                          AND refusal IN ('unknown-log', 'unknown-authority')
                          FOR UPDATE) AS before
                WHERE artefact_digest = $1 AND signature_digest = $2
            RETURNING before.refusal IS DISTINCT FROM signature_fact.refusal AS "is_changed!""#,
            subject,
            refused.signature.to_string(),
            check.trusted_root,
            verified.map(|verified| verified.signer.identity.as_str()),
            verified.map(|verified| verified.signer.issuer.as_str()),
            verified.map(|verified| verified.log_id.as_str()),
            verified.map(|verified| verified.integrated_time),
            refusal.map(refusal_text),
            refusal.and_then(refusal_detail),
            verified.map(|verified| verified.key_algorithm),
            verified.map(|verified| verified.log_algorithm),
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?
        .unwrap_or(false);
        if is_changed {
            revise(&mut transaction, &subject).await?;
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(is_changed)
    }
}

/// How long after one page of key checks the next is due: longer than `work` takes over one, so
/// what is pushed meanwhile goes between them.
const BETWEEN_KEY_CHECK_PAGES: time::Duration = time::Duration::seconds(5);

impl KeySignatures for PostgresProvenance {
    async fn keys_in_force(&self) -> Result<Vec<String>, RecordsError> {
        sqlx::query_scalar!(
            r#"SELECT DISTINCT unnest(keys) AS "key!"
                 FROM (SELECT DISTINCT ON (repository) keys FROM trust_policy
                        ORDER BY repository, version DESC) AS in_force"#,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)
    }

    async fn signed_with_a_key(
        &self,
        in_force: &[String],
        after: Option<&KeyCheckedUpTo>,
        limit: usize,
    ) -> Result<Vec<(RefusedSignature, Vec<String>)>, RecordsError> {
        if in_force.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query!(
            r#"SELECT s.artefact_digest, s.signature_digest, s.bundle_digest, s.assurance,
                      array(SELECT k.key_fingerprint FROM key_signature_fact k
                             WHERE k.artefact_digest = s.artefact_digest
                               AND k.signature_digest = s.signature_digest) AS "checked!"
                 FROM signature_fact s
                WHERE s.refusal = 'signed-with-a-key'
                  AND ($1::text IS NULL OR (s.artefact_digest, s.signature_digest) > ($1, $2))
                  AND EXISTS (SELECT 1 FROM unnest($4::text[]) AS in_force (fingerprint)
                               WHERE NOT EXISTS (
                                     SELECT 1 FROM key_signature_fact k
                                      WHERE k.artefact_digest = s.artefact_digest
                                        AND k.signature_digest = s.signature_digest
                                        AND k.key_fingerprint = in_force.fingerprint))
                ORDER BY s.artefact_digest, s.signature_digest
                LIMIT $3"#,
            after.map(|after| after.artefact.as_str()),
            after.map(|after| after.signature.as_str()),
            i64::try_from(limit).map_err(unavailable)?,
            in_force,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                let signature = RefusedSignature {
                    subject: row.artefact_digest.parse().map_err(unavailable)?,
                    signature: row.signature_digest.parse().map_err(unavailable)?,
                    document: row.bundle_digest.parse().map_err(unavailable)?,
                    assurance: assurance_kept(&row.assurance)?,
                };
                Ok((signature, row.checked))
            })
            .collect()
    }

    async fn keep_key_checks(
        &self,
        subject: &Digest,
        signature: &Digest,
        checks: &[KeyCheck],
    ) -> Result<(), RecordsError> {
        if checks.is_empty() {
            return Ok(());
        }
        let fingerprints: Vec<&str> = checks
            .iter()
            .map(|check| check.key_fingerprint.as_str())
            .collect();
        let algorithms: Vec<&str> = checks.iter().map(|check| check.key_algorithm).collect();
        let verified: Vec<bool> = checks.iter().map(|check| check.is_verified).collect();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = subject.to_string();
        let kept = sqlx::query!(
            "INSERT INTO key_signature_fact
                    (artefact_digest, signature_digest, key_fingerprint, is_verified, key_algorithm)
             SELECT $1, $2, checked.fingerprint, checked.is_verified, checked.algorithm
               FROM unnest($3::text[], $4::bool[], $5::text[])
                    AS checked(fingerprint, is_verified, algorithm)
             ON CONFLICT (artefact_digest, signature_digest, key_fingerprint)
             DO UPDATE SET is_verified = true
              WHERE NOT key_signature_fact.is_verified AND EXCLUDED.is_verified",
            subject,
            signature.to_string(),
            &fingerprints as &[&str],
            &verified,
            &algorithms as &[&str],
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        if kept.rows_affected() > 0 {
            revise(&mut transaction, &subject).await?;
        }
        sqlx::query!(
            "UPDATE key_signature_fact k SET key_algorithm = checked.algorithm
               FROM unnest($3::text[], $4::text[]) AS checked(fingerprint, algorithm)
              WHERE k.artefact_digest = $1 AND k.signature_digest = $2
                AND k.key_fingerprint = checked.fingerprint AND k.key_algorithm IS NULL",
            subject,
            signature.to_string(),
            &fingerprints as &[&str],
            &algorithms as &[&str],
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        transaction.commit().await.map_err(unavailable)
    }
}

/// The refusals a bundle made with a key was given before it was told apart.
const REFUSED_BEFORE_KEYS: [&str; 5] = [
    "not-in-the-log",
    "untimed-entry",
    "unknown-log",
    "unknown-authority",
    "invalid",
];

impl BundlesKeptBefore for PostgresProvenance {
    async fn key_bundle_reading(&self) -> Result<Option<KeyBundleReading>, RecordsError> {
        let row = sqlx::query!(
            "SELECT began_at, is_second_pass, artefact_digest, signature_digest, is_done
               FROM key_bundle_reading"
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(row.map(|row| KeyBundleReading {
            began_at: row.began_at,
            pass: if row.is_second_pass {
                Pass::Second
            } else {
                Pass::First
            },
            after: row
                .artefact_digest
                .zip(row.signature_digest)
                .map(|(artefact, signature)| KeyCheckedUpTo {
                    artefact,
                    signature,
                }),
            is_done: row.is_done,
        }))
    }

    async fn keep_key_bundle_reading(
        &self,
        reading: &KeyBundleReading,
    ) -> Result<(), RecordsError> {
        sqlx::query!(
            "INSERT INTO key_bundle_reading
                    (began_at, is_second_pass, artefact_digest, signature_digest, is_done)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (is_the_only_row)
             DO UPDATE SET began_at = EXCLUDED.began_at, is_second_pass = EXCLUDED.is_second_pass,
                           artefact_digest = EXCLUDED.artefact_digest,
                           signature_digest = EXCLUDED.signature_digest,
                           is_done = EXCLUDED.is_done",
            reading.began_at,
            reading.pass == Pass::Second,
            reading.after.as_ref().map(|after| after.artefact.as_str()),
            reading.after.as_ref().map(|after| after.signature.as_str()),
            reading.is_done,
        )
        .execute(&self.pool)
        .await
        .map_err(unavailable)?;
        Ok(())
    }

    async fn refused_before(
        &self,
        after: Option<&KeyCheckedUpTo>,
        limit: usize,
    ) -> Result<Vec<RefusedSignature>, RecordsError> {
        let rows = sqlx::query!(
            "SELECT artefact_digest, signature_digest, bundle_digest FROM signature_fact
              WHERE assurance = 'inclusion-proof' AND refusal = ANY($4)
                AND ($1::text IS NULL OR (artefact_digest, signature_digest) > ($1, $2))
              ORDER BY artefact_digest, signature_digest
              LIMIT $3",
            after.map(|after| after.artefact.as_str()),
            after.map(|after| after.signature.as_str()),
            i64::try_from(limit).map_err(unavailable)?,
            &REFUSED_BEFORE_KEYS as &[&str],
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(RefusedSignature {
                    subject: row.artefact_digest.parse().map_err(unavailable)?,
                    signature: row.signature_digest.parse().map_err(unavailable)?,
                    document: row.bundle_digest.parse().map_err(unavailable)?,
                    assurance: Assurance::InclusionProof,
                })
            })
            .collect()
    }

    async fn tell_apart_as_made_with_a_key(
        &self,
        refused: &RefusedSignature,
    ) -> Result<bool, RecordsError> {
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = refused.subject.to_string();
        let told = sqlx::query!(
            "UPDATE signature_fact SET refusal = 'signed-with-a-key', detail = NULL
              WHERE artefact_digest = $1 AND signature_digest = $2 AND refusal = ANY($3)",
            subject,
            refused.signature.to_string(),
            &REFUSED_BEFORE_KEYS as &[&str],
        )
        .execute(&mut *transaction)
        .await
        .map_err(unavailable)?;
        let is_told = told.rows_affected() == 1;
        if is_told {
            revise(&mut transaction, &subject).await?;
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(is_told)
    }
}

impl KeyCheckPages for PostgresProvenance {
    async fn continue_after(&self, last: &KeyCheckedUpTo) -> Result<(), RecordsError> {
        let next = KeyChecksPage {
            after: Some(last.clone()),
        };
        let due = time::OffsetDateTime::now_utc() + BETWEEN_KEY_CHECK_PAGES;
        let mut connection = self.pool.acquire().await.map_err(unavailable)?;
        vauban_outbox::enqueue_at(&mut connection, KEY_CHECKS_PAGE, &next, due)
            .await
            .map_err(unavailable)
    }
}

impl RefusedProvenances for PostgresProvenance {
    async fn refused_provenances(
        &self,
        trusted_root: &str,
        after: Option<&RefusedProvenance>,
        limit: usize,
    ) -> Result<Vec<RefusedProvenance>, RecordsError> {
        let rows = sqlx::query!(
            r#"SELECT artefact_digest, attestation_digest, bundle_digest AS "bundle_digest!"
                 FROM provenance_claim
                WHERE refusal IN ('unknown-log', 'unknown-authority') AND trusted_root <> $1
                  AND bundle_digest IS NOT NULL
                  AND ($2::text IS NULL OR (artefact_digest, attestation_digest) > ($2, $3))
                ORDER BY artefact_digest, attestation_digest
                LIMIT $4"#,
            trusted_root,
            after.map(|after| after.subject.to_string()),
            after.map(|after| after.attestation.to_string()),
            i64::try_from(limit).map_err(unavailable)?,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unavailable)?;
        rows.into_iter()
            .map(|row| {
                Ok(RefusedProvenance {
                    subject: row.artefact_digest.parse().map_err(unavailable)?,
                    attestation: row.attestation_digest.parse().map_err(unavailable)?,
                    bundle: row.bundle_digest.parse().map_err(unavailable)?,
                })
            })
            .collect()
    }

    async fn judge_provenance_again(
        &self,
        refused: &RefusedProvenance,
        check: &SignatureCheck,
    ) -> Result<bool, RecordsError> {
        let verified = check.outcome.as_ref().ok();
        let refusal = check.outcome.as_ref().err();
        let mut transaction = self.pool.begin().await.map_err(unavailable)?;
        let subject = refused.subject.to_string();
        let is_changed = sqlx::query_scalar!(
            r#"UPDATE provenance_claim
                  SET trusted_root = $3, identity = $4, issuer = $5, refusal = $6, detail = $7,
                      key_algorithm = $8, log_algorithm = $9
                 FROM (SELECT refusal FROM provenance_claim
                        WHERE artefact_digest = $1 AND attestation_digest = $2
                          AND refusal IN ('unknown-log', 'unknown-authority')
                          FOR UPDATE) AS before
                WHERE artefact_digest = $1 AND attestation_digest = $2
            RETURNING before.refusal IS DISTINCT FROM provenance_claim.refusal AS "is_changed!""#,
            subject,
            refused.attestation.to_string(),
            check.trusted_root,
            verified.map(|verified| verified.signer.identity.as_str()),
            verified.map(|verified| verified.signer.issuer.as_str()),
            refusal.map(refusal_text),
            refusal.and_then(refusal_detail),
            verified.map(|verified| verified.key_algorithm),
            verified.map(|verified| verified.log_algorithm),
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(unavailable)?
        .unwrap_or(false);
        if is_changed {
            revise(&mut transaction, &subject).await?;
        }
        transaction.commit().await.map_err(unavailable)?;
        Ok(is_changed)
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

/// Why a provenance's signature does not hold, in words, from the refusal it was kept with.
fn unverified_because(refusal: Option<&str>, detail: Option<&str>) -> String {
    let because = match refusal {
        None => "its signature was not checked when it was kept",
        Some("not-a-bundle") => "it is not a Sigstore bundle",
        Some("not-a-signature" | "not-an-attestation") => "it holds no signed in-toto statement",
        Some("not-in-the-log") => "its signature is not proved to be in the transparency log",
        Some("untimed-entry") => "its log entry carries no signed timestamp",
        Some("unknown-log") => "its signature was logged by a log the trusted root does not name",
        Some("unknown-authority") => {
            "its certificate was issued by an authority the trusted root does not name"
        }
        Some("over-another-artefact") => "it is about another artefact",
        Some("ambiguous-signer") => "its certificate names no single signer",
        Some("signed-with-a-key") => {
            "it is signed with a key, which the trusted root cannot vouch for"
        }
        Some(_) => "its signature does not hold",
    };
    match detail {
        Some(detail) => format!("{because}: {detail}"),
        None => because.to_owned(),
    }
}

fn algorithms_kept(key: Option<String>, log: Option<String>) -> Option<SignatureAlgorithms> {
    key.zip(log)
        .map(|(key, log)| SignatureAlgorithms { key, log })
}

fn assurance_text(assurance: Assurance) -> &'static str {
    match assurance {
        Assurance::InclusionProof => "inclusion-proof",
        Assurance::SignedPromise => "signed-promise",
    }
}

fn assurance_kept(text: &str) -> Result<Assurance, RecordsError> {
    match text {
        "inclusion-proof" => Ok(Assurance::InclusionProof),
        "signed-promise" => Ok(Assurance::SignedPromise),
        _ => Err(RecordsError(
            format!("no signature is kept on `{text}`").into(),
        )),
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
         ON CONFLICT (artefact_digest) DO UPDATE SET revision = nextval('provenance_revision')",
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
    /// What is kept of the artefact, plus the version of the trust its authority declares.
    async fn provenance_revisions(&self, held: &[HeldUnder]) -> Result<Vec<i64>, ReadModelError> {
        let artefacts: Vec<String> = held.iter().map(|held| held.artefact.clone()).collect();
        let authorities: Vec<uuid::Uuid> = held.iter().map(|held| held.authority).collect();
        sqlx::query_scalar!(
            r#"SELECT coalesce((SELECT r.revision FROM provenance_recorded r
                                 WHERE r.artefact_digest = asked.artefact), 0)
                    + coalesce((SELECT max(t.version) FROM trust_policy t
                                 WHERE t.repository = asked.authority), 0) AS "revision!"
                 FROM unnest($1::text[], $2::uuid[]) WITH ORDINALITY AS asked(artefact, authority, n)
                ORDER BY asked.n"#,
            &artefacts,
            &authorities,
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

impl IngestionSettlements for PostgresProvenance {
    async fn is_settled(&self, artefact: &str) -> Result<bool, ReadModelError> {
        let settlement =
            vauban_outbox::settlement(&self.pool, ARTEFACT_INGESTED, PROVENANCE, artefact)
                .await
                .map_err(unreadable)?;
        Ok(settlement != Settlement::Awaited)
    }
}

impl KeptProvenances for PostgresProvenance {
    async fn kept(&self, artefact: &str) -> Result<Vec<KeptProvenance>, ReadModelError> {
        let rows = sqlx::query!(
            "SELECT attestation_digest, builder, source, trusted_root, identity, issuer, refusal,
                    detail, key_algorithm, log_algorithm
               FROM provenance_claim
              WHERE artefact_digest = $1
              ORDER BY attestation_digest",
            artefact,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        Ok(rows
            .into_iter()
            .map(|row| KeptProvenance {
                algorithms: algorithms_kept(row.key_algorithm, row.log_algorithm),
                attestation_digest: row.attestation_digest,
                builder: row.builder,
                source: row.source,
                signature: match (row.identity, row.issuer, row.trusted_root) {
                    (Some(identity), Some(issuer), _) => {
                        ProvenanceSignature::Verified(Signer { identity, issuer })
                    }
                    (_, _, None) => ProvenanceSignature::Unchecked,
                    _ => ProvenanceSignature::Unverified(unverified_because(
                        row.refusal.as_deref(),
                        row.detail.as_deref(),
                    )),
                },
            })
            .collect())
    }
}

impl KeptProvenanceStandings for PostgresProvenance {
    async fn kept_provenances(
        &self,
        held: &HeldUnder,
    ) -> Result<Vec<AttachedProvenance>, ReadModelError> {
        let kept = self.kept(&held.artefact).await?;
        let trust = PostgresTrustPolicies::new(self.pool.clone())
            .current(held.authority)
            .await
            .map_err(unreadable)?;
        Ok(kept
            .into_iter()
            .map(|provenance| {
                let standing = match provenance.signature {
                    ProvenanceSignature::Verified(signer) if trust.trusts(&signer) => {
                        trusted_standing(signer, trust.unaccepted(provenance.algorithms.as_ref()))
                    }
                    ProvenanceSignature::Verified(signer) => {
                        AttestationStanding::SignedByUntrusted {
                            identity: signer.identity,
                            issuer: signer.issuer,
                        }
                    }
                    ProvenanceSignature::Unverified(why) => AttestationStanding::Unverified(why),
                    ProvenanceSignature::Unchecked => {
                        AttestationStanding::Unverified(unverified_because(None, None))
                    }
                };
                AttachedProvenance {
                    attestation_digest: provenance.attestation_digest,
                    builder: provenance.builder,
                    source: provenance.source,
                    standing,
                }
            })
            .collect())
    }
}

fn trusted_standing(signer: Signer, unaccepted: Option<SignatureShortfall>) -> AttestationStanding {
    let (why, is_yet_to_read) = match unaccepted {
        None => {
            return AttestationStanding::Trusted {
                identity: signer.identity,
                issuer: signer.issuer,
            };
        }
        Some(SignatureShortfall::AlgorithmNotAccepted { algorithm }) => (
            format!(
                "it is signed with {}, which the repository does not accept",
                algorithm_said(&algorithm)
            ),
            false,
        ),
        Some(SignatureShortfall::LogAlgorithmNotAccepted { algorithm }) => (
            format!(
                "the log that recorded its signature signs with {}, which the repository does not \
                 accept",
                algorithm_said(&algorithm)
            ),
            false,
        ),
        Some(_) => (
            "which algorithm its signature was made with is not read yet".to_owned(),
            true,
        ),
    };
    AttestationStanding::Unaccepted {
        why,
        is_yet_to_read,
    }
}

impl KeptSignatureStandings for PostgresProvenance {
    async fn kept_standing(&self, held: &HeldUnder) -> Result<SignatureStanding, ReadModelError> {
        let signed_by: Vec<KeptSigner> = sqlx::query!(
            r#"SELECT DISTINCT identity AS "identity!", issuer AS "issuer!",
                      assurance = 'signed-promise' AS "is_promised_only!",
                      key_algorithm, log_algorithm
                 FROM signature_fact
                WHERE artefact_digest = $1 AND refusal IS NULL
                ORDER BY 1, 2, 3, 4, 5"#,
            held.artefact,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?
        .into_iter()
        .map(|row| KeptSigner {
            signer: Signer {
                identity: row.identity,
                issuer: row.issuer,
            },
            assurance: if row.is_promised_only {
                Assurance::SignedPromise
            } else {
                Assurance::InclusionProof
            },
            algorithms: algorithms_kept(row.key_algorithm, row.log_algorithm),
        })
        .collect();
        let keyed: Vec<KeyChecks> = sqlx::query!(
            r#"SELECT array(SELECT k.key_fingerprint FROM key_signature_fact k
                             WHERE k.artefact_digest = s.artefact_digest
                               AND k.signature_digest = s.signature_digest
                             ORDER BY 1) AS "fingerprints!",
                      array(SELECT k.is_verified FROM key_signature_fact k
                             WHERE k.artefact_digest = s.artefact_digest
                               AND k.signature_digest = s.signature_digest
                             ORDER BY k.key_fingerprint) AS "verified!"
                 FROM signature_fact s
                WHERE s.artefact_digest = $1 AND s.refusal = 'signed-with-a-key'
                ORDER BY s.signature_digest"#,
            held.artefact,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?
        .into_iter()
        .map(|row| KeyChecks(row.fingerprints.into_iter().zip(row.verified).collect()))
        .collect();
        let trust = PostgresTrustPolicies::new(self.pool.clone())
            .current(held.authority)
            .await
            .map_err(unreadable)?;
        Ok(trust.standing(&signed_by, &keyed))
    }
}

impl KeptSignatures for PostgresProvenance {
    async fn kept_signatures(&self, artefact: &str) -> Result<Vec<KeptSignature>, ReadModelError> {
        sqlx::query!(
            r#"SELECT s.signature_digest, s.bundle_digest, s.identity, s.issuer,
                      s.integrated_at, s.assurance, s.refusal, s.detail,
                      array(SELECT k.key_fingerprint FROM key_signature_fact k
                             WHERE k.artefact_digest = s.artefact_digest
                               AND k.signature_digest = s.signature_digest
                             ORDER BY 1) AS "fingerprints!",
                      array(SELECT k.is_verified FROM key_signature_fact k
                             WHERE k.artefact_digest = s.artefact_digest
                               AND k.signature_digest = s.signature_digest
                             ORDER BY k.key_fingerprint) AS "verified!"
                 FROM signature_fact s
                WHERE s.artefact_digest = $1
                ORDER BY s.signature_digest"#,
            artefact,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?
        .into_iter()
        .map(|row| {
            let check = match (row.refusal, row.identity, row.issuer, row.integrated_at) {
                (None, Some(identity), Some(issuer), Some(logged_at)) => KeptCheck::Verified {
                    signer: Signer { identity, issuer },
                    logged_at,
                    assurance: assurance_kept(&row.assurance).map_err(unreadable)?,
                },
                (Some(refusal), ..) if refusal == "signed-with-a-key" => KeptCheck::WithKey(
                    KeyChecks(row.fingerprints.into_iter().zip(row.verified).collect()),
                ),
                (Some(refusal), ..) => {
                    KeptCheck::Refused(refusal_kept(&refusal, row.detail).map_err(unreadable)?)
                }
                _ => {
                    return Err(unreadable(RecordsError(
                        "a verified signature is kept without its signer".into(),
                    )));
                }
            };
            Ok(KeptSignature {
                signature_digest: row.signature_digest,
                bundle_digest: row.bundle_digest,
                check,
            })
        })
        .collect()
    }
}

/// The refusal kept as `text`, with the detail kept beside it.
fn refusal_kept(text: &str, detail: Option<String>) -> Result<SignatureRefusal, RecordsError> {
    let detail = || detail.clone().unwrap_or_default();
    Ok(match text {
        "not-a-bundle" => SignatureRefusal::NotABundle(detail()),
        "not-a-signature" => SignatureRefusal::NotASignature,
        "not-an-attestation" => SignatureRefusal::NotAnAttestation,
        "not-in-the-log" => SignatureRefusal::NotInTheLog,
        "untimed-entry" => SignatureRefusal::UntimedEntry,
        "unknown-log" => SignatureRefusal::UnknownLog,
        "unknown-authority" => SignatureRefusal::UnknownAuthority,
        "over-another-artefact" => SignatureRefusal::OverAnotherArtefact(
            detail()
                .split(", ")
                .filter(|subject| !subject.is_empty())
                .map(str::to_owned)
                .collect(),
        ),
        "ambiguous-signer" => SignatureRefusal::AmbiguousSigner,
        "signed-with-a-key" => SignatureRefusal::SignedWithAKey,
        "invalid" => SignatureRefusal::Invalid(detail()),
        _ => {
            return Err(RecordsError(
                format!("no signature is kept refused as `{text}`").into(),
            ));
        }
    })
}

impl VerifiedSignatures for PostgresProvenance {
    async fn verified_among(&self, held: &[HeldUnder]) -> Result<Vec<bool>, ReadModelError> {
        let artefacts: Vec<String> = held.iter().map(|held| held.artefact.clone()).collect();
        let rows = sqlx::query!(
            r#"SELECT EXISTS (SELECT 1 FROM signature_fact s
                               WHERE s.artefact_digest = asked.artefact
                                 AND s.refusal IS NULL) AS "is_keyless!",
                      array(SELECT DISTINCT k.key_fingerprint FROM key_signature_fact k
                             WHERE k.artefact_digest = asked.artefact
                               AND k.is_verified) AS "fingerprints!"
                 FROM unnest($1::text[]) WITH ORDINALITY AS asked(artefact, n)
                ORDER BY asked.n"#,
            &artefacts,
        )
        .fetch_all(&self.pool)
        .await
        .map_err(unreadable)?;
        let trusts = PostgresTrustPolicies::new(self.pool.clone());
        let mut fingerprints_of = HashMap::new();
        let mut verified = Vec::with_capacity(rows.len());
        for (row, held) in rows.into_iter().zip(held) {
            if row.is_keyless {
                verified.push(true);
                continue;
            }
            if let Entry::Vacant(unread) = fingerprints_of.entry(held.authority) {
                let trust = trusts.current(held.authority).await.map_err(unreadable)?;
                unread.insert(trust.fingerprints());
            }
            let trusted = &fingerprints_of[&held.authority];
            verified.push(row.fingerprints.iter().any(|kept| trusted.contains(kept)));
        }
        Ok(verified)
    }
}

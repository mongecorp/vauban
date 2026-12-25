//! From `artefact.ingested` to a kept signature or provenance claim, when the artefact is an
//! attestation.

use vauban_registry::contract::ArtefactIngested;
use vauban_registry::contract::HeldMediaTypes;
use vauban_storage::contract::Digest;

use super::check_with_keys::{key_checks, usable};
use super::port::{
    AttestationError, Attestations, KeySignatures, KeySigned, ProvenanceFailure, ProvenanceRecords,
    RecordProvenance, SignatureCheck, SignatureChecks, SignatureRecords,
};
use crate::domain::{
    AttachedContent, KeyDescription, LevelsClaim, ProvenanceClaim, SignatureRefusal,
};

pub struct ProvenanceRecording<A, R, S, H> {
    attestations: A,
    records: R,
    signatures: S,
    held: H,
}

impl<A, R, S, H> ProvenanceRecording<A, R, S, H> {
    pub fn new(attestations: A, records: R, signatures: S, held: H) -> Self {
        Self {
            attestations,
            records,
            signatures,
            held,
        }
    }
}

impl<A, R, S, H> RecordProvenance for ProvenanceRecording<A, R, S, H>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords + KeySignatures,
    S: SignatureChecks,
    H: HeldMediaTypes,
{
    /// A signature is kept as it checks against the trusted root; an attestation of anything but
    /// SLSA v1 provenance or a verification summary about its subject is kept unread; one no
    /// repository holds any longer, its documents gone, too.
    async fn record(&self, ingested: &ArtefactIngested) -> Result<(), ProvenanceFailure> {
        let attestation: Digest = ingested.digest.parse()?;
        match self.recorded(ingested, &attestation).await {
            Err(ProvenanceFailure::Attestation(AttestationError::Missing(_)))
                if !self.is_held(&attestation).await? =>
            {
                Ok(())
            }
            outcome => outcome,
        }
    }
}

impl<A, R, S, H> ProvenanceRecording<A, R, S, H>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords + KeySignatures,
    S: SignatureChecks,
    H: HeldMediaTypes,
{
    async fn is_held(&self, attestation: &Digest) -> Result<bool, ProvenanceFailure> {
        Ok(!self.held.media_types_of(attestation).await?.is_empty())
    }

    async fn recorded(
        &self,
        ingested: &ArtefactIngested,
        attestation: &Digest,
    ) -> Result<(), ProvenanceFailure> {
        if let Some(attached) = self
            .attestations
            .attached_layers(attestation, &ingested.media_type)
            .await?
        {
            let content = AttachedContent::read(attached.subject.as_ref(), &attached.layers);
            self.records
                .keep_attached_content(attestation, &content)
                .await?;
        }
        let Some(bundle) = self
            .attestations
            .attached_bundle(attestation, &ingested.media_type)
            .await?
        else {
            return self.keep_tag_signatures(ingested, attestation).await;
        };
        if let Some(check) = self
            .signatures
            .checked(&bundle.content, &bundle.subject)
            .await
        {
            self.records
                .keep_signature(&bundle.subject, attestation, &bundle.digest, &check)
                .await?;
            let signed = KeySigned::Bundle {
                bundle: &bundle.content,
                subject: &bundle.subject,
            };
            return self
                .keep_key_checks(&bundle.subject, attestation, &check, &signed)
                .await;
        }
        if let Ok(claim) = ProvenanceClaim::read(&bundle.content, &bundle.subject) {
            let check = self
                .signatures
                .checked_attestation(&bundle.content, &bundle.subject)
                .await;
            self.records
                .keep(&bundle.subject, attestation, &bundle.digest, &claim, &check)
                .await?;
        } else if let Ok(claim) = LevelsClaim::read(&bundle.content, &bundle.subject) {
            self.records
                .keep_levels(&bundle.subject, attestation, &claim)
                .await?;
        }
        Ok(())
    }
}

impl<A, R, S, H> ProvenanceRecording<A, R, S, H>
where
    A: Attestations,
    R: ProvenanceRecords + SignatureRecords + KeySignatures,
    S: SignatureChecks,
{
    /// Keeps each signature cosign 2 stored under an image's tag, as the tag's image's.
    async fn keep_tag_signatures(
        &self,
        ingested: &ArtefactIngested,
        manifest: &Digest,
    ) -> Result<(), ProvenanceFailure> {
        let signed = self
            .attestations
            .signed_under_tags(&ingested.repository, manifest, &ingested.media_type)
            .await?;
        for signed in signed {
            let check = self.signatures.checked_under_tag(&signed).await;
            self.records
                .keep_signature(&signed.image, &signed.signature, &signed.manifest, &check)
                .await?;
            self.keep_key_checks(
                &signed.image,
                &signed.signature,
                &check,
                &KeySigned::UnderTag(&signed),
            )
            .await?;
        }
        Ok(())
    }

    /// Checks a signature made with a key against each key in force, read once it is kept so
    /// that a key declared meanwhile is either read here or finds the signature kept.
    async fn keep_key_checks(
        &self,
        subject: &Digest,
        signature: &Digest,
        check: &SignatureCheck,
        signed: &KeySigned<'_>,
    ) -> Result<(), ProvenanceFailure> {
        if check.outcome != Err(SignatureRefusal::SignedWithAKey) {
            return Ok(());
        }
        let keys = usable(&self.records.keys_in_force().await?);
        let keys: Vec<&KeyDescription> = keys.iter().collect();
        let checks = key_checks(&self.signatures, signed, &keys);
        Ok(self
            .records
            .keep_key_checks(subject, signature, &checks)
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use vauban_registry::contract::PlacementsError;

    use super::*;
    use crate::application::port::{
        AttachedBundle, AttachedLayers, KeyCheck, RecordsError, RefusedSignature, TagSignature,
    };
    use crate::contract::KeyCheckedUpTo;
    use crate::domain::{Assurance, described};

    const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhyQCx0E9wQWSFI9ULGwy3BuRklnt\nIqozONbbdbqz11hlRJy9c7SG+hdcFl9jE9uE/dwtuwU2MqU9T/cN0YkWww==\n-----END PUBLIC KEY-----\n";
    const SUBJECT: &str = "sha256:7fa555fb8a3a271fef40686959029690d3d41b6a48c2d23106d69784d4aeb48c";
    const SIGNATURE: &str =
        "sha256:ab2873adfff56169b011a76d196a1391ee963bc9ebfab6b5e4cc0aa5a2432efe";

    fn digest(text: &str) -> Digest {
        text.parse().expect("a digest")
    }

    struct Bundled;

    impl Attestations for Bundled {
        async fn attached_layers(
            &self,
            _: &Digest,
            _: &str,
        ) -> Result<Option<AttachedLayers>, AttestationError> {
            Ok(None)
        }

        async fn attached_bundle(
            &self,
            _: &Digest,
            _: &str,
        ) -> Result<Option<AttachedBundle>, AttestationError> {
            Ok(Some(AttachedBundle {
                subject: digest(SUBJECT),
                digest: digest(SIGNATURE),
                content: Vec::new(),
            }))
        }

        async fn signed_under_tags(
            &self,
            _: &str,
            _: &Digest,
            _: &str,
        ) -> Result<Vec<TagSignature>, AttestationError> {
            Ok(Vec::new())
        }
    }

    /// Signatures always made with a key, and with every key.
    struct SignedWithEveryKey;

    impl SignatureChecks for SignedWithEveryKey {
        fn trusted_root(&self) -> &str {
            "root"
        }

        async fn checked(&self, _: &[u8], _: &Digest) -> Option<SignatureCheck> {
            Some(SignatureCheck {
                trusted_root: "root".to_owned(),
                assurance: Assurance::InclusionProof,
                outcome: Err(SignatureRefusal::SignedWithAKey),
            })
        }

        async fn checked_attestation(&self, _: &[u8], _: &Digest) -> SignatureCheck {
            unreachable!("no provenance is attached here")
        }

        async fn checked_under_tag(&self, _: &TagSignature) -> SignatureCheck {
            unreachable!("no signature is stored under a tag here")
        }

        fn is_signed_with(&self, _: &KeySigned<'_>, _: &str) -> bool {
            true
        }
    }

    /// A key is declared the moment the signature is kept: in force from then on.
    #[derive(Default)]
    struct DeclaredAsKept {
        is_kept: Mutex<bool>,
        checks: Mutex<Vec<KeyCheck>>,
    }

    impl ProvenanceRecords for DeclaredAsKept {
        async fn keep(
            &self,
            _: &Digest,
            _: &Digest,
            _: &Digest,
            _: &ProvenanceClaim,
            _: &SignatureCheck,
        ) -> Result<(), RecordsError> {
            Ok(())
        }

        async fn keep_levels(
            &self,
            _: &Digest,
            _: &Digest,
            _: &LevelsClaim,
        ) -> Result<(), RecordsError> {
            Ok(())
        }

        async fn keep_attached_content(
            &self,
            _: &Digest,
            _: &AttachedContent,
        ) -> Result<(), RecordsError> {
            Ok(())
        }
    }

    impl SignatureRecords for DeclaredAsKept {
        async fn keep_signature(
            &self,
            _: &Digest,
            _: &Digest,
            _: &Digest,
            _: &SignatureCheck,
        ) -> Result<(), RecordsError> {
            *self.is_kept.lock().expect("unpoisoned") = true;
            Ok(())
        }
    }

    impl KeySignatures for DeclaredAsKept {
        async fn keys_in_force(&self) -> Result<Vec<String>, RecordsError> {
            let is_kept = *self.is_kept.lock().expect("unpoisoned");
            Ok(if is_kept {
                vec![KEY.to_owned()]
            } else {
                Vec::new()
            })
        }

        async fn signed_with_a_key(
            &self,
            _: &[String],
            _: Option<&KeyCheckedUpTo>,
            _: usize,
        ) -> Result<Vec<(RefusedSignature, Vec<String>)>, RecordsError> {
            Ok(Vec::new())
        }

        async fn keep_key_checks(
            &self,
            _: &Digest,
            _: &Digest,
            checks: &[KeyCheck],
        ) -> Result<(), RecordsError> {
            self.checks
                .lock()
                .expect("unpoisoned")
                .extend_from_slice(checks);
            Ok(())
        }
    }

    struct HeldSomewhere;

    impl HeldMediaTypes for HeldSomewhere {
        async fn media_types_of(&self, _: &Digest) -> Result<Vec<String>, PlacementsError> {
            Ok(vec![
                "application/vnd.oci.image.manifest.v1+json".to_owned(),
            ])
        }
    }

    #[tokio::test]
    async fn a_key_declared_while_a_signature_is_kept_is_checked_at_its_push() {
        let records = DeclaredAsKept::default();
        let recording =
            ProvenanceRecording::new(Bundled, records, SignedWithEveryKey, HeldSomewhere);
        let ingested = ArtefactIngested {
            repository: "team/app".to_owned(),
            digest: SIGNATURE.to_owned(),
            media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
            pushed_by: None,
            is_pulled_through: false,
            held_as: None,
        };

        recording.record(&ingested).await.expect("recorded");

        assert_eq!(
            *recording.records.checks.lock().expect("unpoisoned"),
            vec![KeyCheck {
                key_fingerprint: described(KEY).expect("a usable key").fingerprint,
                key_algorithm: "ecdsa-p256",
                is_verified: true,
            }]
        );
    }
}

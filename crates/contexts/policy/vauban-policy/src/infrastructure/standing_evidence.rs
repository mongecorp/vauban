use uuid::Uuid;
use vauban_provenance::contract::{
    AttachmentsReading, HeldUnder, ProvenanceRead, ProvenanceStandings, SignatureShortfall,
    SignatureStanding, SignatureStandings,
};
use vauban_registry::contract::{ArtefactAttachments, ListingIndexes};
use vauban_storage::contract::Digest;

use crate::application::port::{Evidence, ProvenanceEvidence, ProvenanceEvidenceError};

/// Signatures and provenances as they stand under the trust of the repository holding the
/// artefact, and how far reading what is attached to it is; an artefact not signed by whom it
/// trusts stands as signed by an index that repository holds listing it, signed by whom it trusts.
pub struct StandingEvidence<S, P, L, A, R> {
    pub signatures: S,
    pub provenances: P,
    pub indexes: L,
    pub attachments: A,
    pub reading: R,
}

impl<S, P, L, A, R> ProvenanceEvidence for StandingEvidence<S, P, L, A, R>
where
    S: SignatureStandings,
    P: ProvenanceStandings,
    L: ListingIndexes,
    A: ArtefactAttachments,
    R: AttachmentsReading,
{
    async fn of(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
    ) -> Result<Evidence, ProvenanceEvidenceError> {
        let held = HeldUnder {
            artefact: digest.to_string(),
            authority,
        };
        let under_trust = self.signatures.standing(&held).await.map_err(unavailable)?;
        let provenance = self
            .provenances
            .provenances(&held)
            .await
            .map_err(unavailable)?;
        let signed_index = if is_trusted(&under_trust.standing) {
            None
        } else {
            self.trusted_index(digest, repository, authority).await?
        };
        let (signature, signed_index) = match signed_index {
            Some((index, standing)) => (standing, Some(index.to_string())),
            None => (under_trust.standing, None),
        };
        let evidence = Evidence {
            signature,
            trusted_by: under_trust.trusted_by,
            signed_index,
            provenance,
        };
        let are_to_ask = (is_unsigned(&evidence) || has_no_provenance(&evidence))
            && self
                .attachments
                .are_to_ask(digest, authority)
                .await
                .map_err(|error| ProvenanceEvidenceError::Unavailable(Box::new(error)))?;
        Ok(if are_to_ask {
            still_to_ask(evidence)
        } else {
            evidence
        })
    }

    async fn has_unread_attachments(
        &self,
        digest: &Digest,
    ) -> Result<bool, ProvenanceEvidenceError> {
        let attached = self
            .attachments
            .attached_to(digest)
            .await
            .map_err(unavailable)?;
        self.reading
            .is_any_unread(&attached)
            .await
            .map_err(unavailable)
    }
}

impl<S: SignatureStandings, P, L: ListingIndexes, A, R> StandingEvidence<S, P, L, A, R> {
    /// The first index `repository` holds listing `digest` whose signer it trusts, and how its
    /// signatures stand.
    async fn trusted_index(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
    ) -> Result<Option<(Digest, SignatureStanding)>, ProvenanceEvidenceError> {
        let asked = [(repository.to_owned(), digest.to_string())];
        let listing = self.indexes.listing(&asked).await.map_err(unavailable)?;
        for index in listing.into_iter().flatten() {
            let held = HeldUnder {
                artefact: index.to_string(),
                authority,
            };
            let standing = self.signatures.standing(&held).await.map_err(unavailable)?;
            if is_trusted(&standing.standing) {
                return Ok(Some((index, standing.standing)));
            }
        }
        Ok(None)
    }
}

fn is_trusted(standing: &SignatureStanding) -> bool {
    !matches!(standing, SignatureStanding::Untrusted(_))
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> ProvenanceEvidenceError {
    ProvenanceEvidenceError::Unavailable(Box::new(error))
}

fn is_unsigned(evidence: &Evidence) -> bool {
    evidence.signature == SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
}

fn has_no_provenance(evidence: &Evidence) -> bool {
    evidence.provenance == ProvenanceRead::Attached(Vec::new())
}

/// `evidence`, saying of what it lacks that the upstream could not be asked for it.
fn still_to_ask(evidence: Evidence) -> Evidence {
    Evidence {
        signature: if is_unsigned(&evidence) {
            SignatureStanding::Untrusted(SignatureShortfall::UpstreamNotAsked)
        } else {
            evidence.signature.clone()
        },
        provenance: if has_no_provenance(&evidence) {
            ProvenanceRead::UpstreamNotAsked
        } else {
            evidence.provenance.clone()
        },
        ..evidence
    }
}

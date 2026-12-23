use uuid::Uuid;
use vauban_provenance::contract::{ProvenanceRead, SignatureShortfall, SignatureStanding};
use vauban_storage::contract::Digest;

use crate::application::port::{Evidence, ProvenanceEvidence, ProvenanceEvidenceError};

/// No signature or provenance is verified yet, so a rule requiring either refuses.
pub struct NothingVerified;

impl ProvenanceEvidence for NothingVerified {
    async fn of(&self, _: &Digest, _: &str, _: Uuid) -> Result<Evidence, ProvenanceEvidenceError> {
        Ok(Evidence {
            signature: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            trusted_by: None,
            signed_index: None,
            provenance: ProvenanceRead::Attached(Vec::new()),
            index_provenances: Vec::new(),
        })
    }

    async fn has_unread_attachments(
        &self,
        _: &Digest,
        _: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        Ok(false)
    }
}

use vauban_storage::contract::Digest;

use crate::application::port::{Evidence, ProvenanceEvidence, ProvenanceEvidenceError};

/// No signature or provenance is verified yet, so a rule requiring either refuses (VFR-8).
pub struct NothingVerified;

impl ProvenanceEvidence for NothingVerified {
    async fn of(&self, _: &Digest) -> Result<Evidence, ProvenanceEvidenceError> {
        Ok(Evidence {
            is_signature_verified: false,
            provenance: None,
        })
    }
}

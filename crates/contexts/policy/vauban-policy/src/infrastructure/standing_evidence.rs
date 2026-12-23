use uuid::Uuid;
use vauban_provenance::contract::{
    HeldUnder, ProvenanceStandings, SignatureStanding, SignatureStandings,
};
use vauban_registry::contract::ListingIndexes;
use vauban_storage::contract::Digest;

use crate::application::port::{Evidence, ProvenanceEvidence, ProvenanceEvidenceError};

/// Signatures and provenances as they stand under the trust of the repository holding the
/// artefact; an artefact not signed by whom it trusts stands as signed by an index that
/// repository holds listing it, signed by whom it trusts.
pub struct StandingEvidence<S, P, L> {
    pub signatures: S,
    pub provenances: P,
    pub indexes: L,
}

impl<S, P, L> ProvenanceEvidence for StandingEvidence<S, P, L>
where
    S: SignatureStandings,
    P: ProvenanceStandings,
    L: ListingIndexes,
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
        Ok(Evidence {
            signature,
            trusted_by: under_trust.trusted_by,
            signed_index,
            provenance,
        })
    }
}

impl<S: SignatureStandings, P, L: ListingIndexes> StandingEvidence<S, P, L> {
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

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
        self.evidence(digest, repository, authority, None).await
    }

    async fn of_arriving(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
        arriving_with: &Digest,
    ) -> Result<Evidence, ProvenanceEvidenceError> {
        let evidence = self.evidence(digest, repository, authority, Some(arriving_with));
        evidence.await
    }

    async fn has_unread_attachments(
        &self,
        digest: &Digest,
        repository: &str,
    ) -> Result<bool, ProvenanceEvidenceError> {
        let mut attached = Vec::new();
        for manifest in self.with_listing_indexes(digest, repository, None).await? {
            let attached_to = self.attachments.attached_to(&manifest).await;
            attached.extend(attached_to.map_err(unavailable)?);
        }
        self.reading
            .is_any_unread(&attached)
            .await
            .map_err(unavailable)
    }
}

impl<S, P, L, A, R> StandingEvidence<S, P, L, A, R>
where
    S: SignatureStandings,
    P: ProvenanceStandings,
    L: ListingIndexes,
    A: ArtefactAttachments,
    R: AttachmentsReading,
{
    /// The evidence of `digest`, with `arriving_with` counted among the indexes listing it.
    async fn evidence(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
        arriving_with: Option<&Digest>,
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
        let listed = if is_trusted(&under_trust.standing) {
            ListedStanding::Uncounted
        } else {
            let listed = self.listed_standing(digest, repository, authority, arriving_with);
            listed.await?
        };
        let (signature, signed_index) = match listed {
            ListedStanding::Trusted(index, standing) => (standing, Some(index.to_string())),
            ListedStanding::AwaitingAlgorithm => (
                SignatureStanding::Untrusted(SignatureShortfall::AlgorithmNotKnown),
                None,
            ),
            ListedStanding::NotAccepted(index, shortfall)
                if is_unsigned_standing(&under_trust.standing) =>
            {
                (
                    SignatureStanding::Untrusted(shortfall),
                    Some(index.to_string()),
                )
            }
            _ => (under_trust.standing, None),
        };
        let evidence = Evidence {
            signature,
            trusted_by: under_trust.trusted_by,
            signed_index,
            provenance,
        };
        let are_to_ask = (is_unsigned(&evidence) || has_no_provenance(&evidence))
            && self
                .is_any_to_ask(&evidence, digest, repository, authority, arriving_with)
                .await?;
        Ok(if are_to_ask {
            still_to_ask(evidence)
        } else {
            evidence
        })
    }
}

impl<S, P, L: ListingIndexes, A: ArtefactAttachments, R> StandingEvidence<S, P, L, A, R> {
    /// `digest`, then each index `repository` holds listing it.
    async fn with_listing_indexes(
        &self,
        digest: &Digest,
        repository: &str,
        arriving_with: Option<&Digest>,
    ) -> Result<Vec<Digest>, ProvenanceEvidenceError> {
        let listing = listing(&self.indexes, digest, repository, arriving_with).await?;
        Ok(std::iter::once(digest.clone()).chain(listing).collect())
    }

    /// Whether an upstream could not be asked what is attached to the artefact, or, for its
    /// signatures, to an index `repository` holds listing it.
    async fn is_any_to_ask(
        &self,
        evidence: &Evidence,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
        arriving_with: Option<&Digest>,
    ) -> Result<bool, ProvenanceEvidenceError> {
        let asked = if is_unsigned(evidence) {
            self.with_listing_indexes(digest, repository, arriving_with)
                .await?
        } else {
            vec![digest.clone()]
        };
        for manifest in asked {
            let is_to_ask = self.attachments.are_to_ask(&manifest, authority).await;
            if is_to_ask.map_err(unavailable)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<S: SignatureStandings, P, L: ListingIndexes, A, R> StandingEvidence<S, P, L, A, R> {
    /// The first index `repository` holds listing `digest` whose signer it trusts, and how its
    /// signatures stand; else whether one awaits the reading of its signature's algorithm; else
    /// the first signed by whom it trusts with an algorithm it does not accept.
    async fn listed_standing(
        &self,
        digest: &Digest,
        repository: &str,
        authority: Uuid,
        arriving_with: Option<&Digest>,
    ) -> Result<ListedStanding, ProvenanceEvidenceError> {
        let mut listed = ListedStanding::Uncounted;
        for index in listing(&self.indexes, digest, repository, arriving_with).await? {
            let held = HeldUnder {
                artefact: index.to_string(),
                authority,
            };
            let standing = self.signatures.standing(&held).await.map_err(unavailable)?;
            match standing.standing {
                SignatureStanding::Untrusted(SignatureShortfall::AlgorithmNotKnown) => {
                    listed = ListedStanding::AwaitingAlgorithm;
                }
                SignatureStanding::Untrusted(
                    shortfall @ (SignatureShortfall::AlgorithmNotAccepted { .. }
                    | SignatureShortfall::LogAlgorithmNotAccepted { .. }),
                ) if matches!(listed, ListedStanding::Uncounted) => {
                    listed = ListedStanding::NotAccepted(index, shortfall);
                }
                SignatureStanding::Untrusted(_) => {}
                trusted => return Ok(ListedStanding::Trusted(index, trusted)),
            }
        }
        Ok(listed)
    }
}

/// The indexes `repository` holds listing `digest`, then `arriving_with` if it is not one of them.
async fn listing(
    indexes: &impl ListingIndexes,
    digest: &Digest,
    repository: &str,
    arriving_with: Option<&Digest>,
) -> Result<Vec<Digest>, ProvenanceEvidenceError> {
    let asked = [(repository.to_owned(), digest.to_string())];
    let held = indexes.listing(&asked).await.map_err(unavailable)?;
    let mut listing: Vec<Digest> = held.into_iter().flatten().collect();
    if let Some(arriving) = arriving_with.filter(|arriving| !listing.contains(arriving)) {
        listing.push(arriving.clone());
    }
    Ok(listing)
}

/// What the indexes listing an artefact count for it.
enum ListedStanding {
    Trusted(Digest, SignatureStanding),
    AwaitingAlgorithm,
    NotAccepted(Digest, SignatureShortfall),
    Uncounted,
}

fn is_unsigned_standing(standing: &SignatureStanding) -> bool {
    *standing == SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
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

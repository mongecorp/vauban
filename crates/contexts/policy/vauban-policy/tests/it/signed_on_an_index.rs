use uuid::Uuid;
use vauban_policy::application::port::ProvenanceEvidence;
use vauban_policy::infrastructure::StandingEvidence;
use vauban_provenance::contract::{
    AttachmentsReading, HeldUnder, ProvenanceRead, ProvenanceStandings, ReadModelError,
    SignatureShortfall, SignatureStanding, SignatureStandings, StandingUnderTrust,
};
use vauban_registry::contract::{ArtefactAttachments, ListingIndexes, PlacementsError};
use vauban_storage::contract::Digest;

const APP: &str = "team/app";
const AUTHORITY: Uuid = Uuid::from_u128(7);

fn digest(byte: &str) -> Digest {
    format!("sha256:{}", byte.repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn image() -> Digest {
    digest("aa")
}

fn trusted_index() -> Digest {
    digest("bb")
}

fn untrusted_index() -> Digest {
    digest("cc")
}

fn trusted() -> SignatureStanding {
    SignatureStanding::Trusted {
        identity: "release".to_owned(),
        issuer: "https://token.actions.githubusercontent.com".to_owned(),
        is_promised_only: false,
    }
}

fn signed_by_a_stranger() -> SignatureStanding {
    SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
        identity: "a stranger".to_owned(),
        issuer: None,
    })
}

/// The image unsigned, one index signed by whom [`AUTHORITY`] trusts, another by a stranger, and
/// everything trusted under no other authority.
struct Signatures;

impl SignatureStandings for Signatures {
    async fn standing(&self, held: &HeldUnder) -> Result<StandingUnderTrust, ReadModelError> {
        let standing = if held.authority != AUTHORITY {
            SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
        } else if held.artefact == trusted_index().to_string() {
            trusted()
        } else if held.artefact == untrusted_index().to_string() {
            signed_by_a_stranger()
        } else {
            SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
        };
        Ok(StandingUnderTrust {
            standing,
            trusted_by: Some(APP.to_owned()),
        })
    }
}

struct NoProvenance;

impl ProvenanceStandings for NoProvenance {
    async fn provenances(&self, _: &HeldUnder) -> Result<ProvenanceRead, ReadModelError> {
        Ok(ProvenanceRead::Attached(Vec::new()))
    }
}

/// [`APP`] holds the indexes given, each listing the image.
struct Listing(Vec<Digest>);

impl ListingIndexes for Listing {
    async fn listing(
        &self,
        asked: &[(String, String)],
    ) -> Result<Vec<Vec<Digest>>, PlacementsError> {
        Ok(asked
            .iter()
            .map(|(repository, _)| {
                if repository == APP {
                    self.0.clone()
                } else {
                    Vec::new()
                }
            })
            .collect())
    }

    async fn listed_by(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(vec![image()])
    }
}

struct NothingAttached;

impl ArtefactAttachments for NothingAttached {
    async fn attached_to(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(Vec::new())
    }

    async fn are_to_ask(&self, _: &Digest, _: Uuid) -> Result<bool, PlacementsError> {
        Ok(false)
    }
}

struct AllRead;

impl AttachmentsReading for AllRead {
    async fn is_any_unread(&self, _: &[Digest]) -> Result<bool, ReadModelError> {
        Ok(false)
    }
}

fn evidence(
    indexes: Vec<Digest>,
) -> StandingEvidence<Signatures, NoProvenance, Listing, NothingAttached, AllRead> {
    StandingEvidence {
        signatures: Signatures,
        provenances: NoProvenance,
        indexes: Listing(indexes),
        attachments: NothingAttached,
        reading: AllRead,
    }
}

#[tokio::test]
async fn an_image_unsigned_stands_as_signed_by_an_index_listing_it_whose_signer_is_trusted() {
    let evidence = evidence(vec![untrusted_index(), trusted_index()])
        .of(&image(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(
        (evidence.signature, evidence.signed_index),
        (trusted(), Some(trusted_index().to_string()))
    );
}

#[tokio::test]
async fn an_image_no_index_counts_for_stands_as_its_own_signatures_do() {
    let evidence = evidence(vec![untrusted_index()])
        .of(&image(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(
        (evidence.signature, evidence.signed_index),
        (
            SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            None
        )
    );
}

#[tokio::test]
async fn an_index_another_repository_holds_counts_for_nothing() {
    let evidence = evidence(vec![trusted_index()])
        .of(&image(), "team/other", AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(evidence.signed_index, None);
}

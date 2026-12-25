use uuid::Uuid;
use vauban_policy::application::port::ProvenanceEvidence;
use vauban_policy::infrastructure::StandingEvidence;
use vauban_provenance::contract::{
    AttachmentsReading, HeldUnder, ProvenanceRead, ProvenanceStandings, ReadModelError,
    SignatureShortfall, SignatureStanding, SignatureStandings, StandingUnderTrust,
};
use vauban_registry::contract::{ArtefactAttachments, ListingIndexes, PlacementsError};
use vauban_storage::contract::Digest;

use crate::supply_read::SupplyRead;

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

/// An index signed with a key whose algorithm is not read yet.
fn index_awaiting_its_algorithm() -> Digest {
    digest("ee")
}

/// An index signed by a trusted signer, with an algorithm [`APP`] does not accept.
fn index_signed_with_an_algorithm_not_accepted() -> Digest {
    digest("99")
}

/// An image signed by a signer [`APP`] does not trust.
fn image_signed_by_a_stranger() -> Digest {
    digest("ff")
}

fn not_accepted() -> SignatureShortfall {
    SignatureShortfall::AlgorithmNotAccepted {
        algorithm: "ecdsa-p256".to_owned(),
    }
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
        } else if held.artefact == index_awaiting_its_algorithm().to_string() {
            SignatureStanding::Untrusted(SignatureShortfall::AlgorithmNotKnown)
        } else if held.artefact == index_signed_with_an_algorithm_not_accepted().to_string() {
            SignatureStanding::Untrusted(not_accepted())
        } else if held.artefact == image_signed_by_a_stranger().to_string() {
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

fn index_signature() -> Digest {
    digest("dd")
}

/// What is attached to the untrusted index: its signature, unread or read, and whether its
/// upstream is still to be asked; nothing is attached to anything else.
struct AttachedToTheUntrustedIndex {
    is_to_ask: bool,
}

impl ArtefactAttachments for AttachedToTheUntrustedIndex {
    async fn attached_to(&self, asked: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(if *asked == untrusted_index() {
            vec![index_signature()]
        } else {
            Vec::new()
        })
    }

    async fn referring_to(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(Vec::new())
    }

    async fn are_to_ask(&self, asked: &Digest, _: Uuid) -> Result<bool, PlacementsError> {
        Ok(self.is_to_ask && *asked == untrusted_index())
    }
}

/// Whether the index's signature is read yet.
struct Reading {
    is_unread: bool,
}

impl AttachmentsReading for Reading {
    async fn is_any_unread(&self, manifests: &[Digest]) -> Result<bool, ReadModelError> {
        Ok(self.is_unread && manifests.contains(&index_signature()))
    }
}

fn evidence(
    indexes: Vec<Digest>,
) -> StandingEvidence<
    Signatures,
    NoProvenance,
    Listing,
    AttachedToTheUntrustedIndex,
    Reading,
    SupplyRead,
> {
    attached(indexes, false, false)
}

fn attached(
    indexes: Vec<Digest>,
    is_to_ask: bool,
    is_unread: bool,
) -> StandingEvidence<
    Signatures,
    NoProvenance,
    Listing,
    AttachedToTheUntrustedIndex,
    Reading,
    SupplyRead,
> {
    StandingEvidence {
        signatures: Signatures,
        provenances: NoProvenance,
        indexes: Listing(indexes),
        attachments: AttachedToTheUntrustedIndex { is_to_ask },
        reading: Reading { is_unread },
        supply: SupplyRead,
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

#[tokio::test]
async fn an_image_waits_while_what_is_attached_to_an_index_listing_it_is_unread() {
    let is_waiting = attached(vec![untrusted_index()], false, true)
        .has_unread_attachments(&image(), APP)
        .await
        .expect("the attachments are readable");

    assert!(is_waiting);
}

#[tokio::test]
async fn an_index_another_repository_holds_is_not_waited_for() {
    let is_waiting = attached(vec![untrusted_index()], false, true)
        .has_unread_attachments(&image(), "team/other")
        .await
        .expect("the attachments are readable");

    assert!(!is_waiting);
}

#[tokio::test]
async fn an_image_no_index_counts_for_stands_as_not_asked_while_a_listing_index_was_not_asked() {
    let evidence = attached(vec![untrusted_index()], true, false)
        .of(&image(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(
        evidence.signature,
        SignatureStanding::Untrusted(SignatureShortfall::UpstreamNotAsked)
    );
}

#[tokio::test]
async fn an_unsigned_image_awaits_the_algorithm_of_an_index_listing_it() {
    let evidence = evidence(vec![untrusted_index(), index_awaiting_its_algorithm()])
        .of(&image(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(
        (evidence.signature, evidence.signed_index),
        (
            SignatureStanding::Untrusted(SignatureShortfall::AlgorithmNotKnown),
            None
        )
    );
}

#[tokio::test]
async fn an_index_whose_signer_is_trusted_counts_before_one_awaiting_its_algorithm() {
    let evidence = evidence(vec![index_awaiting_its_algorithm(), trusted_index()])
        .of(&image(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(evidence.signed_index, Some(trusted_index().to_string()));
}

#[tokio::test]
async fn an_image_signed_by_a_stranger_awaits_the_algorithm_of_an_index_listing_it() {
    let evidence = evidence(vec![index_awaiting_its_algorithm()])
        .of(&image_signed_by_a_stranger(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(
        evidence.signature,
        SignatureStanding::Untrusted(SignatureShortfall::AlgorithmNotKnown)
    );
}

#[tokio::test]
async fn an_image_signed_by_a_stranger_stands_as_signed_by_an_index_listing_it_once_it_counts() {
    let evidence = evidence(vec![trusted_index()])
        .of(&image_signed_by_a_stranger(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(
        (evidence.signature, evidence.signed_index),
        (trusted(), Some(trusted_index().to_string()))
    );
}

#[tokio::test]
async fn an_unsigned_image_stands_refused_for_the_algorithm_of_an_index_listing_it() {
    let evidence = evidence(vec![index_signed_with_an_algorithm_not_accepted()])
        .of(&image(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(
        (evidence.signature, evidence.signed_index),
        (
            SignatureStanding::Untrusted(not_accepted()),
            Some(index_signed_with_an_algorithm_not_accepted().to_string())
        )
    );
}

#[tokio::test]
async fn an_index_awaiting_its_algorithm_counts_before_one_whose_algorithm_is_not_accepted() {
    let evidence = evidence(vec![
        index_signed_with_an_algorithm_not_accepted(),
        index_awaiting_its_algorithm(),
    ])
    .of(&image(), APP, AUTHORITY)
    .await
    .expect("the signatures are readable");

    assert_eq!(
        evidence.signature,
        SignatureStanding::Untrusted(SignatureShortfall::AlgorithmNotKnown)
    );
}

#[tokio::test]
async fn an_image_signed_by_a_stranger_keeps_its_own_shortfall_beside_an_index_not_accepted() {
    let evidence = evidence(vec![index_signed_with_an_algorithm_not_accepted()])
        .of(&image_signed_by_a_stranger(), APP, AUTHORITY)
        .await
        .expect("the signatures are readable");

    assert_eq!(
        (evidence.signature, evidence.signed_index),
        (signed_by_a_stranger(), None)
    );
}

use uuid::Uuid;
use vauban_policy::application::port::{Evidence, ProvenanceEvidence};
use vauban_policy::infrastructure::StandingEvidence;

use crate::no_indexes::NoIndexes;
use vauban_provenance::contract::{
    AttachedProvenance, AttachmentsReading, AttestationStanding, HeldUnder, ProvenanceRead,
    ProvenanceStandings, ReadModelError, SignatureShortfall, SignatureStanding, SignatureStandings,
    StandingUnderTrust,
};
use vauban_registry::contract::{ArtefactAttachments, PlacementsError};
use vauban_storage::contract::Digest;

const TRUSTING: Uuid = Uuid::from_u128(1);

/// Trusts the artefact's signer under one authority alone.
struct TrustedUnderOne;

impl SignatureStandings for TrustedUnderOne {
    async fn standing(&self, held: &HeldUnder) -> Result<StandingUnderTrust, ReadModelError> {
        let standing = if held.authority == TRUSTING {
            SignatureStanding::Trusted {
                identity: "release".to_owned(),
                issuer: "https://token.actions.githubusercontent.com".to_owned(),
                is_promised_only: false,
            }
        } else {
            SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
                identity: "a stranger".to_owned(),
                issuer: Some("https://accounts.google.com".to_owned()),
            })
        };
        Ok(StandingUnderTrust {
            standing,
            trusted_by: Some("released/app".to_owned()),
        })
    }
}

/// One provenance, vouched for under one authority alone.
struct VouchedUnderOne;

impl ProvenanceStandings for VouchedUnderOne {
    async fn provenances(&self, held: &HeldUnder) -> Result<ProvenanceRead, ReadModelError> {
        let standing = if held.authority == TRUSTING {
            AttestationStanding::Trusted {
                identity: "release".to_owned(),
                issuer: "https://token.actions.githubusercontent.com".to_owned(),
            }
        } else {
            AttestationStanding::Unverified("it is about another artefact".to_owned())
        };
        Ok(ProvenanceRead::Attached(vec![AttachedProvenance {
            attestation_digest: format!("sha256:{}", "55".repeat(32)),
            builder: "https://ci.example/runner".to_owned(),
            source: "git+https://git.example/app".to_owned(),
            standing,
        }]))
    }
}

struct Attached;

impl ArtefactAttachments for Attached {
    async fn attached_to(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(vec![signature()])
    }
}

/// The one signature is still to be read, and nothing else.
struct Unread;

impl AttachmentsReading for Unread {
    async fn is_any_unread(&self, manifests: &[Digest]) -> Result<bool, ReadModelError> {
        Ok(manifests.contains(&signature()))
    }
}

fn signature() -> Digest {
    format!("sha256:{}", "cd".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

fn evidence() -> StandingEvidence<TrustedUnderOne, VouchedUnderOne, NoIndexes, Attached, Unread> {
    StandingEvidence {
        signatures: TrustedUnderOne,
        provenances: VouchedUnderOne,
        indexes: NoIndexes,
        attachments: Attached,
        reading: Unread,
    }
}

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

#[tokio::test]
async fn an_artefact_s_signature_is_judged_as_it_stands_under_the_authority_holding_it() {
    let evidence = evidence()
        .of(&digest(), "team/app", Uuid::from_u128(2))
        .await
        .expect("the signatures are readable");

    assert_eq!(
        evidence,
        Evidence {
            signature: SignatureStanding::Untrusted(SignatureShortfall::SignedByUntrusted {
                identity: "a stranger".to_owned(),
                issuer: Some("https://accounts.google.com".to_owned()),
            }),
            trusted_by: Some("released/app".to_owned()),
            signed_index: None,
            provenance: ProvenanceRead::Attached(vec![AttachedProvenance {
                attestation_digest: format!("sha256:{}", "55".repeat(32)),
                builder: "https://ci.example/runner".to_owned(),
                source: "git+https://git.example/app".to_owned(),
                standing: AttestationStanding::Unverified(
                    "it is about another artefact".to_owned()
                ),
            }]),
        }
    );
}

#[tokio::test]
async fn an_artefact_signed_by_whom_its_holder_trusts_is_judged_signed() {
    let evidence = evidence()
        .of(&digest(), "team/app", TRUSTING)
        .await
        .expect("the signatures are readable");

    assert!(matches!(
        evidence.signature,
        SignatureStanding::Trusted { .. }
    ));
}

#[tokio::test]
async fn an_artefact_s_provenance_is_judged_as_it_stands_under_the_authority_holding_it() {
    let evidence = evidence()
        .of(&digest(), "team/app", TRUSTING)
        .await
        .expect("the provenances are readable");

    assert!(matches!(
        evidence.provenance,
        ProvenanceRead::Attached(attached)
            if attached.first().is_some_and(|provenance| {
                matches!(provenance.standing, AttestationStanding::Trusted { .. })
            })
    ));
}

#[tokio::test]
async fn an_artefact_has_unread_attachments_while_one_held_beside_it_is_still_to_be_read() {
    let has_unread = evidence()
        .has_unread_attachments(&digest())
        .await
        .expect("the attachments are readable");

    assert!(has_unread);
}

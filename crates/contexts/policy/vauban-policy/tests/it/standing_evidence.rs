use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use uuid::Uuid;
use vauban_policy::application::port::{Evidence, ProvenanceEvidence};
use vauban_policy::infrastructure::StandingEvidence;

use crate::no_indexes::NoIndexes;
use crate::supply_read::SupplyRead;
use vauban_composition::contract::{ReadModelError as UnreadSupply, SupplyReading};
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

/// One signature is held; whether the upstream is still to be asked for others.
struct Attached {
    is_to_ask: bool,
}

impl ArtefactAttachments for Attached {
    async fn attached_to(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(vec![signature()])
    }

    async fn referring_to(&self, _: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(Vec::new())
    }

    async fn are_to_ask(&self, _: &Digest, _: Uuid) -> Result<bool, PlacementsError> {
        Ok(self.is_to_ask)
    }
}

/// Holds nothing of the artefact.
struct Nothing;

impl SignatureStandings for Nothing {
    async fn standing(&self, _: &HeldUnder) -> Result<StandingUnderTrust, ReadModelError> {
        Ok(StandingUnderTrust {
            standing: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            trusted_by: None,
        })
    }
}

impl ProvenanceStandings for Nothing {
    async fn provenances(&self, _: &HeldUnder) -> Result<ProvenanceRead, ReadModelError> {
        Ok(ProvenanceRead::Attached(Vec::new()))
    }
}

async fn evidence_of_nothing_held(is_to_ask: bool) -> Evidence {
    let evidence = StandingEvidence {
        signatures: Nothing,
        provenances: Nothing,
        indexes: NoIndexes,
        attachments: Attached { is_to_ask },
        reading: Unread,
        supply: SupplyRead,
    };
    evidence
        .of(&digest(), "team/app", TRUSTING)
        .await
        .expect("the evidence is readable")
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

fn evidence()
-> StandingEvidence<TrustedUnderOne, VouchedUnderOne, NoIndexes, Attached, Unread, SupplyRead> {
    StandingEvidence {
        signatures: TrustedUnderOne,
        provenances: VouchedUnderOne,
        indexes: NoIndexes,
        attachments: Attached { is_to_ask: true },
        reading: Unread,
        supply: SupplyRead,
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
            index_provenances: vec![],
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
        .has_unread_attachments(&digest(), "team/app")
        .await
        .expect("the attachments are readable");

    assert!(has_unread);
}

#[tokio::test]
async fn an_artefact_is_not_said_unsigned_while_its_upstream_is_still_to_be_asked() {
    let evidence = evidence_of_nothing_held(true).await;

    assert_eq!(
        evidence.signature,
        SignatureStanding::Untrusted(SignatureShortfall::UpstreamNotAsked)
    );
}

#[tokio::test]
async fn an_artefact_is_not_said_without_provenance_while_its_upstream_is_still_to_be_asked() {
    let evidence = evidence_of_nothing_held(true).await;

    assert_eq!(evidence.provenance, ProvenanceRead::UpstreamNotAsked);
}

#[tokio::test]
async fn an_artefact_nothing_is_attached_to_is_unsigned_once_its_upstream_was_asked() {
    let evidence = evidence_of_nothing_held(false).await;

    assert_eq!(
        evidence.signature,
        SignatureStanding::Untrusted(SignatureShortfall::Unsigned)
    );
}

fn sbom() -> Digest {
    format!("sha256:{}", "5b".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

/// An SBOM refers to the artefact, and the one signature held is the SBOM's.
struct ReferredToByAnSbom;

impl ArtefactAttachments for ReferredToByAnSbom {
    async fn attached_to(&self, asked: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(if *asked == sbom() {
            vec![signature()]
        } else {
            Vec::new()
        })
    }

    async fn referring_to(&self, asked: &Digest) -> Result<Vec<Digest>, PlacementsError> {
        Ok(if *asked == digest() {
            vec![sbom()]
        } else {
            Vec::new()
        })
    }

    async fn are_to_ask(&self, _: &Digest, _: Uuid) -> Result<bool, PlacementsError> {
        Ok(false)
    }
}

/// Composition is still to read the SBOM.
struct SbomUnread;

impl SupplyReading for SbomUnread {
    async fn is_any_unread(&self, manifests: &[Digest]) -> Result<bool, UnreadSupply> {
        Ok(manifests.contains(&sbom()))
    }
}

/// Nothing attached is still to be read.
struct AllRead;

impl AttachmentsReading for AllRead {
    async fn is_any_unread(&self, _: &[Digest]) -> Result<bool, ReadModelError> {
        Ok(false)
    }
}

async fn has_unread_referrers(
    evidence: StandingEvidence<
        Nothing,
        Nothing,
        NoIndexes,
        ReferredToByAnSbom,
        impl AttachmentsReading,
        impl SupplyReading,
    >,
) -> bool {
    evidence
        .has_unread_referrers(&digest(), "team/app")
        .await
        .expect("what refers to it is readable")
}

#[tokio::test]
async fn an_artefact_has_unread_referrers_while_composition_is_still_to_read_an_sbom_referring_to_it()
 {
    let evidence = StandingEvidence {
        signatures: Nothing,
        provenances: Nothing,
        indexes: NoIndexes,
        attachments: ReferredToByAnSbom,
        reading: AllRead,
        supply: SbomUnread,
    };

    assert!(has_unread_referrers(evidence).await);
}

#[tokio::test]
async fn an_artefact_has_unread_referrers_while_the_signature_of_an_sbom_referring_to_it_is_unread()
{
    let evidence = StandingEvidence {
        signatures: Nothing,
        provenances: Nothing,
        indexes: NoIndexes,
        attachments: ReferredToByAnSbom,
        reading: Unread,
        supply: SupplyRead,
    };

    assert!(has_unread_referrers(evidence).await);
}

#[tokio::test]
async fn an_artefact_has_no_unread_referrers_once_an_sbom_referring_to_it_and_its_signature_are_read()
 {
    let evidence = StandingEvidence {
        signatures: Nothing,
        provenances: Nothing,
        indexes: NoIndexes,
        attachments: ReferredToByAnSbom,
        reading: AllRead,
        supply: SupplyRead,
    };

    assert!(!has_unread_referrers(evidence).await);
}

/// The SBOM's signature, read the moment it is asked of, provenance having told composition of it.
struct SettledWhenAsked(Arc<AtomicBool>);

impl AttachmentsReading for SettledWhenAsked {
    async fn is_any_unread(&self, _: &[Digest]) -> Result<bool, ReadModelError> {
        self.0.store(true, Ordering::SeqCst);
        Ok(false)
    }
}

/// Composition, still to take the change of the SBOM's provenance into account once told of it.
struct ToldOfTheChange(Arc<AtomicBool>);

impl SupplyReading for ToldOfTheChange {
    async fn is_any_unread(&self, _: &[Digest]) -> Result<bool, UnreadSupply> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}

#[tokio::test]
async fn an_artefact_has_unread_referrers_while_composition_takes_in_an_sbom_s_signature_read_meanwhile()
 {
    let told = Arc::new(AtomicBool::new(false));
    let evidence = StandingEvidence {
        signatures: Nothing,
        provenances: Nothing,
        indexes: NoIndexes,
        attachments: ReferredToByAnSbom,
        reading: SettledWhenAsked(told.clone()),
        supply: ToldOfTheChange(told),
    };

    assert!(has_unread_referrers(evidence).await);
}

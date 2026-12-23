use uuid::Uuid;
use vauban_policy::application::port::{Evidence, ProvenanceEvidence};
use vauban_policy::infrastructure::StandingEvidence;

use crate::no_indexes::NoIndexes;
use vauban_provenance::contract::{
    AttachedProvenance, AttestationStanding, HeldUnder, ProvenanceRead, ProvenanceStandings,
    ReadModelError, SignatureShortfall, SignatureStanding, SignatureStandings, StandingUnderTrust,
};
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

fn evidence() -> StandingEvidence<TrustedUnderOne, VouchedUnderOne, NoIndexes> {
    StandingEvidence {
        signatures: TrustedUnderOne,
        provenances: VouchedUnderOne,
        indexes: NoIndexes,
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

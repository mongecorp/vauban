use uuid::Uuid;
use vauban_policy::application::port::{Evidence, ProvenanceEvidence};
use vauban_policy::infrastructure::StandingSignatures;
use vauban_provenance::contract::ProvenanceRead;
use vauban_provenance::contract::{
    HeldUnder, ReadModelError, SignatureShortfall, SignatureStanding, SignatureStandings,
    StandingUnderTrust,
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

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a well-formed digest")
}

#[tokio::test]
async fn an_artefact_s_signature_is_judged_as_it_stands_under_the_authority_holding_it() {
    let evidence = StandingSignatures(TrustedUnderOne)
        .of(&digest(), Uuid::from_u128(2))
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
            provenance: ProvenanceRead::Attached(Vec::new()),
        }
    );
}

#[tokio::test]
async fn an_artefact_signed_by_whom_its_holder_trusts_is_judged_signed() {
    let evidence = StandingSignatures(TrustedUnderOne)
        .of(&digest(), TRUSTING)
        .await
        .expect("the signatures are readable");

    assert!(matches!(
        evidence.signature,
        SignatureStanding::Trusted { .. }
    ));
}

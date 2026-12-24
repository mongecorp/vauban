//! A SLSA provenance attached to an artefact, verified as an attestation against the trusted root
//! alone: who signed it, whether or not anyone trusts them, or why its signature does not hold.

use vauban_provenance::application::port::SignatureChecks;
use vauban_provenance::domain::SignatureRefusal;
use vauban_provenance::infrastructure::{SigstoreSignatures, TrustRoot};
use vauban_storage::contract::Digest;

use crate::own_sigstore::{OwnSigstore, slsa_provenance};

const BUILDER: &str = "https://ci.specs.example/builder";
const SOURCE: &str = "git+https://git.specs.example/app@refs/heads/main";
const WHILE_CERTIFIED: i64 = crate::own_sigstore::CERTIFIED_FROM + 3600;

fn image() -> Digest {
    "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        .parse()
        .expect("a digest")
}

fn another_image() -> Digest {
    "sha256:2222222222222222222222222222222222222222222222222222222222222222"
        .parse()
        .expect("a digest")
}

fn checks(sigstore: &OwnSigstore) -> SigstoreSignatures {
    SigstoreSignatures::new(
        TrustRoot::from_json(&sigstore.trusted_root()).expect("the specs' own trusted root parses"),
    )
}

#[tokio::test]
async fn verifies_who_signed_a_provenance_under_the_trusted_root() {
    let sigstore = OwnSigstore::new();
    let bundle = sigstore.attested(&slsa_provenance(&image(), BUILDER, SOURCE), WHILE_CERTIFIED);

    let check = checks(&sigstore)
        .checked_attestation(&bundle, &image())
        .await;

    assert_eq!(
        check.outcome.map(|verified| verified.signer),
        Ok(OwnSigstore::signer())
    );
}

#[tokio::test]
async fn refuses_a_provenance_about_another_artefact() {
    let sigstore = OwnSigstore::new();
    let bundle = sigstore.attested(
        &slsa_provenance(&another_image(), BUILDER, SOURCE),
        WHILE_CERTIFIED,
    );

    let check = checks(&sigstore)
        .checked_attestation(&bundle, &image())
        .await;

    assert!(
        matches!(check.outcome, Err(SignatureRefusal::OverAnotherArtefact(_))),
        "{:?}",
        check.outcome
    );
}

#[tokio::test]
async fn refuses_a_provenance_signed_under_another_root() {
    let (theirs, ours) = (OwnSigstore::new(), OwnSigstore::new());
    let bundle = theirs.attested(&slsa_provenance(&image(), BUILDER, SOURCE), WHILE_CERTIFIED);

    let check = checks(&ours).checked_attestation(&bundle, &image()).await;

    assert_eq!(
        check.outcome.map(|verified| verified.signer),
        Err(SignatureRefusal::UnknownLog)
    );
}

#[tokio::test]
async fn refuses_a_provenance_signed_with_a_key_and_logged_nowhere_as_not_in_the_log() {
    let sigstore = OwnSigstore::new();
    let bundle = sigstore.attested_with_a_key(&slsa_provenance(&image(), BUILDER, SOURCE));

    let check = checks(&sigstore)
        .checked_attestation(&bundle, &image())
        .await;

    assert_eq!(
        check.outcome.map(|verified| verified.signer),
        Err(SignatureRefusal::NotInTheLog)
    );
}

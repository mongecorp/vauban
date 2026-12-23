//! A signature counts only when the log recorded it while its certificate was valid: one logged
//! before or after is kept as not verified, whether the log proves its inclusion or only promised
//! it.

use vauban_provenance::domain::{SignatureRefusal, SignatureVerdict, Signer};
use vauban_provenance::infrastructure::{
    TrustRoot, signed_layers, verify_signature, verify_tag_signature,
};

use crate::own_sigstore::{CERTIFIED_FROM, CERTIFIED_UNTIL, OwnSigstore};

const WHILE_CERTIFIED: i64 = CERTIFIED_FROM + 12 * 3600;
const BEFORE_CERTIFIED: i64 = CERTIFIED_FROM - 12 * 3600;
const AFTER_CERTIFIED: i64 = CERTIFIED_UNTIL + 12 * 3600;

fn root(sigstore: &OwnSigstore) -> TrustRoot {
    TrustRoot::from_json(&sigstore.trusted_root()).expect("the specs' own trusted root parses")
}

/// The verdict on an artefact signed under the specs' own root and recorded at `logged_at`.
async fn verdict_on_an_artefact_logged_at(logged_at: i64) -> SignatureVerdict {
    let sigstore = OwnSigstore::new();
    let signed = sigstore.signed_artefact(logged_at);
    verify_signature(
        &signed.bundle,
        &signed.artefact,
        &[OwnSigstore::signer()],
        &root(&sigstore),
    )
    .await
}

/// Who signed an image under its tag, under the specs' own root, recorded at `logged_at`.
async fn signer_of_an_image_logged_at(logged_at: i64) -> Result<Signer, SignatureRefusal> {
    let sigstore = OwnSigstore::new();
    let signed = sigstore.signed_under_tag(logged_at);
    let layers = signed_layers(&signed.manifest).expect("a manifest of cosign signatures");
    verify_tag_signature(&layers[0], &signed.payload, &signed.image, &root(&sigstore))
        .await
        .map(|verified| verified.signer)
}

#[tokio::test]
async fn verifies_a_signature_its_log_proves_it_recorded_while_its_certificate_was_valid() {
    let verdict = verdict_on_an_artefact_logged_at(WHILE_CERTIFIED).await;

    assert_eq!(verdict, SignatureVerdict::Verified(OwnSigstore::signer()));
}

#[tokio::test]
async fn keeps_as_not_verified_a_signature_its_log_proves_it_recorded_before_its_certificate_was_valid()
 {
    let verdict = verdict_on_an_artefact_logged_at(BEFORE_CERTIFIED).await;

    assert!(
        matches!(&verdict, SignatureVerdict::Refused(SignatureRefusal::Invalid(reason)) if reason.contains("expired")),
        "{verdict:?}"
    );
}

#[tokio::test]
async fn keeps_as_not_verified_a_signature_its_log_proves_it_recorded_after_its_certificate_expired()
 {
    let verdict = verdict_on_an_artefact_logged_at(AFTER_CERTIFIED).await;

    assert!(
        matches!(&verdict, SignatureVerdict::Refused(SignatureRefusal::Invalid(reason)) if reason.contains("expired")),
        "{verdict:?}"
    );
}

#[tokio::test]
async fn verifies_a_signature_its_log_promised_to_record_while_its_certificate_was_valid() {
    let signer = signer_of_an_image_logged_at(WHILE_CERTIFIED).await;

    assert_eq!(signer, Ok(OwnSigstore::signer()));
}

#[tokio::test]
async fn keeps_as_not_verified_a_signature_its_log_promised_to_record_before_its_certificate_was_valid()
 {
    let signer = signer_of_an_image_logged_at(BEFORE_CERTIFIED).await;

    assert!(
        matches!(&signer, Err(SignatureRefusal::Invalid(reason)) if reason.contains("expired")),
        "{signer:?}"
    );
}

#[tokio::test]
async fn keeps_as_not_verified_a_signature_its_log_promised_to_record_after_its_certificate_expired()
 {
    let signer = signer_of_an_image_logged_at(AFTER_CERTIFIED).await;

    assert!(
        matches!(&signer, Err(SignatureRefusal::Invalid(reason)) if reason.contains("expired")),
        "{signer:?}"
    );
}

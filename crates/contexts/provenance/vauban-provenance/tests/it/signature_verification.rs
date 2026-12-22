//! A signature verified from the bundle attached to the artefact and a pinned trusted root alone.
//!
//! The fixtures are cosign's own keyless signature of its image, as pushed beside it, and
//! Sigstore's public trusted root.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use vauban_provenance::domain::{SignatureRefusal, SignatureVerdict, Signer};
use vauban_provenance::infrastructure::{MAX_BUNDLE_BYTES, TrustRoot, verify_signature};
use vauban_storage::contract::Digest;

const BUNDLE: &[u8] = include_bytes!("../signatures/cosign-keyless.sigstore.json");
/// A signature cosign 2 stored under another image's tag, and the payload it signs.
const TAG_SIGNATURES: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.manifest.json");
const TAG_PAYLOAD: &[u8] = include_bytes!("../signatures/cosign2-tag-signature.payload.json");
const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
/// A self-signed certificate naming `release@example.com` and Google as its OIDC issuer.
const IMPOSTOR_CERTIFICATE: &[u8] = include_bytes!("../signatures/impostor-certificate.der");
const SIGNED_IMAGE: &str =
    "sha256:c0a27beac000421ab241a3e6e5a26e2abf4a1b33b984303f32712903a120b9d5";
const ANOTHER_IMAGE: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn cosign_release() -> Signer {
    Signer {
        identity: "keyless@projectsigstore.iam.gserviceaccount.com".to_owned(),
        issuer: "https://accounts.google.com".to_owned(),
    }
}

fn someone_else() -> Signer {
    Signer {
        identity: "release@example.com".to_owned(),
        issuer: "https://accounts.google.com".to_owned(),
    }
}

fn root() -> TrustRoot {
    TrustRoot::from_json(TRUSTED_ROOT).expect("Sigstore's trusted root parses")
}

fn image(digest: &str) -> Digest {
    digest.parse().expect("a digest")
}

/// The bundle with one field of its transparency-log entry replaced.
fn forged(path: &[&str], value: serde_json::Value) -> Vec<u8> {
    edited(|bundle| {
        let mut field = &mut bundle["verificationMaterial"]["tlogEntries"][0];
        for key in &path[..path.len() - 1] {
            field = &mut field[*key];
        }
        field[path[path.len() - 1]] = value;
    })
}

fn edited(edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut bundle: serde_json::Value = serde_json::from_slice(BUNDLE).expect("the bundle is JSON");
    edit(&mut bundle);
    serde_json::to_vec(&bundle).expect("JSON serialises")
}

fn genuine_certificate() -> serde_json::Value {
    let bundle: serde_json::Value = serde_json::from_slice(BUNDLE).expect("the bundle is JSON");
    bundle["verificationMaterial"]["certificate"]["rawBytes"].clone()
}

#[tokio::test]
async fn verifies_a_keyless_signature_over_the_artefact_by_a_trusted_signer() {
    let verdict =
        verify_signature(BUNDLE, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(verdict, SignatureVerdict::Verified(cosign_release()));
}

#[tokio::test]
async fn verifies_when_any_one_of_the_trusted_signers_signed() {
    let verdict = verify_signature(
        BUNDLE,
        &image(SIGNED_IMAGE),
        &[someone_else(), cosign_release()],
        &root(),
    )
    .await;

    assert_eq!(verdict, SignatureVerdict::Verified(cosign_release()));
}

#[tokio::test]
async fn refuses_a_signature_over_another_artefact() {
    let verdict =
        verify_signature(BUNDLE, &image(ANOTHER_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::OverAnotherArtefact(vec![
            SIGNED_IMAGE.to_owned()
        ]))
    );
}

#[tokio::test]
async fn refuses_a_signer_the_trust_policy_does_not_name_and_names_the_signer() {
    let verdict = verify_signature(BUNDLE, &image(SIGNED_IMAGE), &[someone_else()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::UntrustedSigner(cosign_release()))
    );
}

#[tokio::test]
async fn refuses_a_bundle_whose_log_entry_carries_only_the_log_s_promise() {
    let bundle = edited(|bundle| {
        bundle["verificationMaterial"]["tlogEntries"][0]
            .as_object_mut()
            .expect("a log entry")
            .remove("inclusionProof");
    });

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotInTheLog)
    );
}

#[tokio::test]
async fn refuses_a_bundle_whose_logged_entry_records_another_signature() {
    let manifest: serde_json::Value = serde_json::from_slice(TAG_SIGNATURES).expect("a manifest");
    let keyless = &manifest["layers"][1]["annotations"];
    let certificate = x509_der(
        keyless["dev.sigstore.cosign/certificate"]
            .as_str()
            .expect("a certificate"),
    );
    let bundle = edited(|bundle| {
        let bundle = bundle.as_object_mut().expect("a bundle");
        bundle.remove("dsseEnvelope");
        bundle["verificationMaterial"]["certificate"] =
            serde_json::json!({ "rawBytes": STANDARD.encode(certificate) });
        bundle.insert(
            "messageSignature".to_owned(),
            serde_json::json!({
                "messageDigest": { "algorithm": "SHA2_256",
                                   "digest": STANDARD.encode(sha256(TAG_PAYLOAD)) },
                "signature": keyless["dev.cosignproject.cosign/signature"],
            }),
        );
    });

    let verdict = verify_signature(
        &bundle,
        &image(&format!("sha256:{}", hex(&sha256(TAG_PAYLOAD)))),
        &[cosign_release()],
        &root(),
    )
    .await;

    assert!(
        matches!(&verdict, SignatureVerdict::Refused(SignatureRefusal::Invalid(reason))
            if reason.contains("transparency")),
        "{verdict:?}"
    );
}

#[tokio::test]
async fn refuses_a_bundle_whose_inclusion_proof_path_is_forged() {
    let bundle = forged(&["inclusionProof", "hashes"], serde_json::json!([]));

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotInTheLog)
    );
}

#[tokio::test]
async fn refuses_a_bundle_whose_inclusion_proof_root_is_forged() {
    let zero = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let bundle = forged(&["inclusionProof", "rootHash"], serde_json::json!(zero));

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotInTheLog)
    );
}

#[tokio::test]
async fn refuses_a_document_that_is_not_a_sigstore_bundle() {
    let verdict = verify_signature(
        b"{\"not\": \"a bundle\"}",
        &image(SIGNED_IMAGE),
        &[cosign_release()],
        &root(),
    )
    .await;

    assert!(matches!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotABundle(_))
    ));
}

#[tokio::test]
async fn refuses_a_bundle_that_spells_its_certificate_twice() {
    let bundle = edited(|bundle| {
        bundle["verificationMaterial"]["certificate"] = serde_json::json!({
            "rawBytes": STANDARD.encode(IMPOSTOR_CERTIFICATE),
            "raw_bytes": genuine_certificate(),
        });
    });

    let verdict = verify_signature(&bundle, &image(SIGNED_IMAGE), &[someone_else()], &root()).await;

    assert!(matches!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotABundle(_))
    ));
}

#[tokio::test]
async fn refuses_a_bundle_that_spells_its_log_entries_twice() {
    let bundle = edited(|bundle| {
        let mut entry = bundle["verificationMaterial"]["tlogEntries"][0].clone();
        entry["inclusionProof"]["rootHash"] =
            serde_json::json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        bundle["verificationMaterial"]["tlog_entries"] = serde_json::json!([entry]);
    });

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert!(matches!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotABundle(_))
    ));
}

#[tokio::test]
async fn refuses_a_bundle_that_repeats_a_field() {
    let impostor = format!(
        r#""certificate":{{"rawBytes":"{}","#,
        STANDARD.encode(IMPOSTOR_CERTIFICATE)
    );
    let bundle = String::from_utf8(BUNDLE.to_vec())
        .expect("the bundle is UTF-8")
        .replacen(r#""certificate":{"#, &impostor, 1);

    let verdict = verify_signature(
        bundle.as_bytes(),
        &image(SIGNED_IMAGE),
        &[someone_else()],
        &root(),
    )
    .await;

    assert!(matches!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotABundle(_))
    ));
}

#[tokio::test]
async fn refuses_a_log_entry_whose_integration_time_the_log_did_not_sign() {
    let bundle = forged(&["integratedTime"], serde_json::json!("1796309759"));

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotInTheLog)
    );
}

#[tokio::test]
async fn refuses_a_log_entry_without_the_log_s_signed_timestamp_as_untimed() {
    let bundle = edited(|bundle| {
        let entry = &mut bundle["verificationMaterial"]["tlogEntries"][0];
        entry
            .as_object_mut()
            .expect("a log entry is an object")
            .remove("inclusionPromise");
    });

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::UntimedEntry)
    );
}

#[tokio::test]
async fn refuses_an_attestation_that_is_not_a_signature() {
    let bundle = edited(|bundle| {
        bundle["dsseEnvelope"]["payloadType"] = serde_json::json!("application/vnd.cyclonedx+json");
    });

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotASignature)
    );
}

#[tokio::test]
async fn refuses_a_bundle_larger_than_any_signature_needs() {
    let oversized = vec![b' '; MAX_BUNDLE_BYTES + 1];

    let verdict = verify_signature(
        &oversized,
        &image(SIGNED_IMAGE),
        &[cosign_release()],
        &root(),
    )
    .await;

    assert!(matches!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotABundle(_))
    ));
}

/// Sigstore's trusted root with `edit` applied.
fn root_edited(edit: impl FnOnce(&mut serde_json::Value)) -> TrustRoot {
    let mut root: serde_json::Value =
        serde_json::from_slice(TRUSTED_ROOT).expect("the trusted root is JSON");
    edit(&mut root);
    TrustRoot::from_json(&serde_json::to_vec(&root).expect("JSON serialises"))
        .expect("the edited root is still usable")
}

const NO_KNOWN_LOG: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

#[tokio::test]
async fn refuses_a_signature_logged_by_a_log_the_root_does_not_know_as_such() {
    let bundle = forged(&["logId", "keyId"], serde_json::json!(NO_KNOWN_LOG));

    let verdict =
        verify_signature(&bundle, &image(SIGNED_IMAGE), &[cosign_release()], &root()).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::UnknownLog)
    );
}

#[tokio::test]
async fn refuses_a_certificate_timestamped_by_a_log_the_root_does_not_know_as_such() {
    let root = root_edited(|root| {
        let another_log_key = root["tlogs"][0]["publicKey"].clone();
        for log in root["ctlogs"]
            .as_array_mut()
            .expect("the root lists its CT logs")
        {
            log["publicKey"] = another_log_key.clone();
        }
    });

    let verdict = verify_signature(BUNDLE, &image(SIGNED_IMAGE), &[cosign_release()], &root).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::UnknownLog)
    );
}

#[tokio::test]
async fn refuses_a_certificate_from_an_authority_the_root_does_not_know_as_such() {
    let impostor = STANDARD.encode(IMPOSTOR_CERTIFICATE);
    let root = root_edited(|root| {
        for authority in root["certificateAuthorities"]
            .as_array_mut()
            .expect("the root lists its authorities")
        {
            authority["certChain"]["certificates"] = serde_json::json!([{"rawBytes": impostor}]);
        }
    });

    let verdict = verify_signature(BUNDLE, &image(SIGNED_IMAGE), &[cosign_release()], &root).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::UnknownAuthority)
    );
}

fn x509_der(pem: &str) -> Vec<u8> {
    use x509_cert::der::{DecodePem, Encode};
    x509_cert::Certificate::from_pem(pem)
        .and_then(|certificate| certificate.to_der())
        .expect("a PEM certificate")
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

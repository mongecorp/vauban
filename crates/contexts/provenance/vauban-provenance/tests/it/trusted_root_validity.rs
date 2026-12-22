//! A signature is judged by the logs and authorities in force when it was made: one since retired
//! still vouches for what it saw in its time, and for nothing after it.
//!
//! The fixture was certified, and its certificate logged, at 14:54:59.489 on 2026-12-03 and
//! recorded in the transparency log at 14:54:59.

use vauban_provenance::application::port::SignatureChecks;
use vauban_provenance::domain::{SignatureRefusal, SignatureVerdict, Signer};
use vauban_provenance::infrastructure::{SigstoreSignatures, TrustRoot, verify_signature};

const BUNDLE: &[u8] = include_bytes!("../signatures/cosign-keyless.sigstore.json");
const TRUSTED_ROOT: &[u8] = include_bytes!("../signatures/trusted_root.json");
const SIGNED_IMAGE: &str =
    "sha256:c0a27beac000421ab241a3e6e5a26e2abf4a1b33b984303f32712903a120b9d5";
const AS_IT_WAS_RECORDED: &str = "2026-12-03T14:54:59Z";
const JUST_BEFORE: &str = "2026-12-03T14:54:58Z";
const JUST_AFTER: &str = "2026-12-03T14:55:00Z";

/// The entries of Sigstore's trusted root the fixture was made under.
const LOG: &str = "/tlogs/0/publicKey/validFor";
const CERTIFICATE_LOG: &str = "/ctlogs/1/publicKey/validFor";
const AUTHORITY: &str = "/certificateAuthorities/1/validFor";

fn signer() -> Signer {
    Signer {
        identity: "keyless@projectsigstore.iam.gserviceaccount.com".to_owned(),
        issuer: "https://accounts.google.com".to_owned(),
    }
}

fn edited(edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut root: serde_json::Value =
        serde_json::from_slice(TRUSTED_ROOT).expect("the trusted root is JSON");
    edit(&mut root);
    serde_json::to_vec(&root).expect("JSON serialises")
}

/// The verdict on the fixture under a root whose `entry` starts or ends at `instant`.
async fn verdict_when(entry: &str, bound: &str, instant: &str) -> SignatureVerdict {
    let json = edited(|root| {
        let validity = root.pointer_mut(entry).expect("the root holds the entry");
        validity[bound] = serde_json::json!(instant);
    });
    let root = TrustRoot::from_json(&json).expect("the root parses");
    let image = SIGNED_IMAGE.parse().expect("a digest");
    verify_signature(BUNDLE, &image, &[signer()], &root).await
}

/// Whether the fixture is kept as verified when the root's `entry` starts or ends at `instant`.
async fn is_kept_as_verified_when(entry: &str, bound: &str, instant: &str) -> bool {
    let json = edited(|root| {
        let validity = root.pointer_mut(entry).expect("the root holds the entry");
        validity[bound] = serde_json::json!(instant);
    });
    let checks = SigstoreSignatures::new(TrustRoot::from_json(&json).expect("the root parses"));
    let image = SIGNED_IMAGE.parse().expect("a digest");
    let check = checks.checked(BUNDLE, &image).await.expect("a signature");
    check.outcome.is_ok()
}

/// Why a root is unusable once `edit` is made to it.
fn unusable(edit: impl FnOnce(&mut serde_json::Value)) -> Option<String> {
    TrustRoot::from_json(&edited(edit))
        .err()
        .map(|error| error.to_string())
}

#[tokio::test]
async fn verifies_a_signature_recorded_before_its_log_was_retired() {
    let verdict = verdict_when(LOG, "end", AS_IT_WAS_RECORDED).await;

    assert_eq!(verdict, SignatureVerdict::Verified(signer()));
}

#[tokio::test]
async fn refuses_a_signature_recorded_after_its_log_was_retired() {
    let verdict = verdict_when(LOG, "end", JUST_BEFORE).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotInTheLog)
    );
}

#[tokio::test]
async fn refuses_a_signature_recorded_before_its_log_was_in_force() {
    let verdict = verdict_when(LOG, "start", JUST_AFTER).await;

    assert_eq!(
        verdict,
        SignatureVerdict::Refused(SignatureRefusal::NotInTheLog)
    );
}

#[tokio::test]
async fn verifies_a_signature_certified_before_its_certificate_log_was_retired() {
    let verdict = verdict_when(CERTIFICATE_LOG, "end", JUST_AFTER).await;

    assert_eq!(verdict, SignatureVerdict::Verified(signer()));
}

#[tokio::test]
async fn refuses_a_signature_certified_after_its_certificate_log_was_retired() {
    let verdict = verdict_when(CERTIFICATE_LOG, "end", AS_IT_WAS_RECORDED).await;

    assert!(
        matches!(
            verdict,
            SignatureVerdict::Refused(SignatureRefusal::Invalid(_))
        ),
        "{verdict:?}"
    );
}

#[tokio::test]
async fn refuses_a_signature_certified_before_its_certificate_log_was_in_force() {
    let verdict = verdict_when(CERTIFICATE_LOG, "start", JUST_AFTER).await;

    assert!(
        matches!(
            verdict,
            SignatureVerdict::Refused(SignatureRefusal::Invalid(_))
        ),
        "{verdict:?}"
    );
}

#[tokio::test]
async fn verifies_a_signature_made_before_its_authority_was_retired() {
    let verdict = verdict_when(AUTHORITY, "end", AS_IT_WAS_RECORDED).await;

    assert_eq!(verdict, SignatureVerdict::Verified(signer()));
}

#[tokio::test]
async fn refuses_a_signature_made_after_its_authority_was_retired() {
    let verdict = verdict_when(AUTHORITY, "end", JUST_BEFORE).await;

    assert!(
        matches!(
            verdict,
            SignatureVerdict::Refused(SignatureRefusal::Invalid(_))
        ),
        "{verdict:?}"
    );
}

#[tokio::test]
async fn refuses_a_signature_made_before_its_authority_was_in_force() {
    let verdict = verdict_when(AUTHORITY, "start", JUST_AFTER).await;

    assert!(
        matches!(
            verdict,
            SignatureVerdict::Refused(SignatureRefusal::Invalid(_))
        ),
        "{verdict:?}"
    );
}

#[test]
fn refuses_a_root_without_a_transparency_log() {
    let reason = unusable(|root| root["tlogs"] = serde_json::json!([]));

    assert_eq!(
        reason.as_deref(),
        Some("the trusted root is unusable: it names no transparency log")
    );
}

#[test]
fn refuses_a_root_without_a_certificate_log() {
    let reason = unusable(|root| root["ctlogs"] = serde_json::json!([]));

    assert_eq!(
        reason.as_deref(),
        Some("the trusted root is unusable: it names no certificate log")
    );
}

#[test]
fn refuses_a_root_without_a_certificate_authority() {
    let reason = unusable(|root| root["certificateAuthorities"] = serde_json::json!([]));

    assert_eq!(
        reason.as_deref(),
        Some("the trusted root is unusable: it names no certificate authority")
    );
}

#[test]
fn refuses_a_root_holding_a_log_key_it_cannot_use() {
    let reason =
        unusable(|root| root["ctlogs"][0]["publicKey"]["rawBytes"] = serde_json::json!("AAAA"));

    assert!(
        reason.is_some_and(|reason| reason.contains("https://ctfe.sigstore.dev/test")),
        "the reason names the log"
    );
}

#[tokio::test]
async fn keeps_a_signature_recorded_after_its_log_was_retired_as_refused() {
    assert!(!is_kept_as_verified_when(LOG, "end", JUST_BEFORE).await);
}

#[tokio::test]
async fn keeps_a_signature_certified_after_its_certificate_log_was_retired_as_refused() {
    assert!(!is_kept_as_verified_when(CERTIFICATE_LOG, "end", AS_IT_WAS_RECORDED).await);
}

#[tokio::test]
async fn keeps_a_signature_made_after_its_authority_was_retired_as_refused() {
    assert!(!is_kept_as_verified_when(AUTHORITY, "end", JUST_BEFORE).await);
}

#[tokio::test]
async fn keeps_a_signature_made_while_its_log_and_authority_were_in_force_as_verified() {
    assert!(is_kept_as_verified_when(AUTHORITY, "end", AS_IT_WAS_RECORDED).await);
}

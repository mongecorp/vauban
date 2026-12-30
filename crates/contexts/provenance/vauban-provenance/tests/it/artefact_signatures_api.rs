//! `/api/artefacts/{digest}/signatures`: the signatures attached to an artefact the caller may
//! read, and whether each verifies.

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_provenance::application::port::{
    KeptCheck, KeptSignature, KeptSignatures, TrustPolicies, TrustPoliciesError,
};
use vauban_provenance::contract::{AttachmentsReading, ReadModelError};
use vauban_provenance::domain::{Assurance, KeyChecks, SignatureRefusal, Signer, TrustPolicy};
use vauban_provenance::infrastructure::http::{ArtefactSignaturesApi, artefact_signatures_router};
use vauban_registry::contract::{
    ArtefactPlacements, CARGO_CRATE, NPM_TARBALL, Placement, PlacementsError,
};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";
const UNHELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const SIGNATURE: &str = "sha256:9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b";
const BUNDLE: &str = "sha256:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b";
const ELSEWHERE: &str = "sha256:7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const WORKFLOW: &str = "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main";
const GITHUB: &str = "https://token.actions.githubusercontent.com";
const KEY: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJ0zV17pJY5lcrJjyWiPoGSBezCXX\n9NKV7UKHQjmSIIZk5UiVQtfrNu7xwUzjchFJsdPIttTevj4Rl8mmtquRLg==\n-----END PUBLIC KEY-----\n";
const FINGERPRINT: &str = "sha256:921f1ae0c8e16057c4fd74ee4f55c678f5aece5f049b8ed4e6454e895f5a9577";
const OTHER_FINGERPRINT: &str =
    "sha256:5b0f9a1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a";

fn released_app() -> Uuid {
    Uuid::from_u128(1)
}

fn placement(media_type: &str) -> Placement {
    Placement {
        repository: "released/app".to_owned(),
        authority: released_app(),
        media_type: media_type.to_owned(),
        tags: Vec::new(),
        is_released: false,
        pushed_at: datetime!(2026-12-01 09:00 UTC),
        aged_from: datetime!(2026-12-01 09:00 UTC),
        package: None,
    }
}

/// Where the caller may read the artefact and what is attached to it: the registry's check, as a
/// double.
struct Readable {
    placements: Vec<Placement>,
    digests: Vec<&'static str>,
}

impl ArtefactPlacements for Readable {
    async fn readable(
        &self,
        _: &Caller,
        digest: &Digest,
    ) -> Result<Vec<Placement>, PlacementsError> {
        Ok(if self.digests.contains(&digest.to_string().as_str()) {
            self.placements.clone()
        } else {
            Vec::new()
        })
    }
}

/// The artefact and its signature, both where the caller may read them.
fn readable_as(media_type: &str) -> Readable {
    Readable {
        placements: vec![placement(media_type)],
        digests: vec![DIGEST, SIGNATURE],
    }
}

fn kept(check: KeptCheck) -> KeptSignature {
    KeptSignature {
        signature_digest: SIGNATURE.to_owned(),
        bundle_digest: BUNDLE.to_owned(),
        check,
    }
}

fn signed_by_the_release_workflow(assurance: Assurance) -> KeptCheck {
    KeptCheck::Verified {
        signer: Signer {
            identity: WORKFLOW.to_owned(),
            issuer: GITHUB.to_owned(),
        },
        logged_at: datetime!(2026-12-01 08:59:30 UTC),
        assurance,
    }
}

fn checked_against(checks: &[(&str, bool)]) -> KeptCheck {
    KeptCheck::WithKey(KeyChecks(
        checks
            .iter()
            .map(|(fingerprint, is_verified)| ((*fingerprint).to_owned(), *is_verified))
            .collect(),
    ))
}

/// The signatures kept for every artefact, and whether its ingestion is settled, as the test says.
struct Kept {
    signatures: Vec<KeptSignature>,
    is_settled: bool,
}

impl KeptSignatures for Kept {
    async fn kept_signatures(&self, _: &str) -> Result<Vec<KeptSignature>, ReadModelError> {
        Ok(self.signatures.clone())
    }
}

impl AttachmentsReading for Kept {
    async fn is_any_unread(&self, _: &[Digest]) -> Result<bool, ReadModelError> {
        Ok(!self.is_settled)
    }
}

fn settled(signatures: Vec<KeptSignature>) -> Kept {
    Kept {
        signatures,
        is_settled: true,
    }
}

/// The trust released/app declares, as the test says.
struct Trusting(Vec<&'static str>);

impl TrustPolicies for Trusting {
    async fn current(&self, repository: Uuid) -> Result<TrustPolicy, TrustPoliciesError> {
        Ok(TrustPolicy {
            repository,
            version: 1,
            signers: Vec::new(),
            workflows: Vec::new(),
            keys: self.0.iter().map(|key| (*key).to_owned()).collect(),
            algorithms: None,
        })
    }

    async fn keep(&self, _: &TrustPolicy, _: &str) -> Result<(), TrustPoliciesError> {
        Err(TrustPoliciesError::Superseded)
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

async fn get(
    readable: Readable,
    kept: Kept,
    trusting: Trusting,
    digest: &str,
) -> (StatusCode, Value) {
    let api = ArtefactSignaturesApi::new(readable, kept, trusting, Session);
    let request = Request::get(format!("/api/artefacts/{digest}/signatures"))
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = artefact_signatures_router(api)
        .oneshot(request)
        .await
        .expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn answers_a_keyless_signature_with_who_signed_it_when_it_was_logged_and_how_that_is_proved()
{
    let answer = get(
        readable_as(IMAGE),
        settled(vec![kept(signed_by_the_release_workflow(
            Assurance::InclusionProof,
        ))]),
        Trusting(Vec::new()),
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "reading": "read",
                "signatures": [{
                    "digest": SIGNATURE,
                    "verifies": true,
                    "signedBy": { "identity": WORKFLOW, "issuer": GITHUB },
                    "loggedAt": "2026-12-01T08:59:30Z",
                    "proof": "inclusion-proof"
                }]
            })
        )
    );
}

#[tokio::test]
async fn says_when_the_log_only_promised_to_include_a_signature() {
    let (_, body) = get(
        readable_as(IMAGE),
        settled(vec![kept(signed_by_the_release_workflow(
            Assurance::SignedPromise,
        ))]),
        Trusting(Vec::new()),
        DIGEST,
    )
    .await;

    assert_eq!(body["signatures"][0]["proof"], "signed-promise");
}

#[tokio::test]
async fn answers_a_signature_made_with_a_key_a_readable_repository_trusts_by_its_fingerprint() {
    let (_, body) = get(
        readable_as(IMAGE),
        settled(vec![kept(checked_against(&[(FINGERPRINT, true)]))]),
        Trusting(vec![KEY]),
        DIGEST,
    )
    .await;

    assert_eq!(
        body["signatures"],
        json!([{
            "digest": SIGNATURE,
            "verifies": true,
            "signedWithKey": { "fingerprint": FINGERPRINT, "algorithm": "ecdsa-p256" }
        }])
    );
}

#[tokio::test]
async fn names_no_key_that_no_repository_the_caller_may_read_trusts() {
    let (_, body) = get(
        readable_as(IMAGE),
        settled(vec![kept(checked_against(&[(OTHER_FINGERPRINT, true)]))]),
        Trusting(Vec::new()),
        DIGEST,
    )
    .await;

    assert_eq!(
        body["signatures"],
        json!([{
            "digest": SIGNATURE,
            "verifies": false,
            "notVerifiedBecause": "It is signed with a key no repository you can read trusts."
        }])
    );
}

#[tokio::test]
async fn says_in_a_sentence_why_a_signature_does_not_verify() {
    let (_, body) = get(
        readable_as(IMAGE),
        settled(vec![kept(KeptCheck::Refused(SignatureRefusal::UnknownLog))]),
        Trusting(Vec::new()),
        DIGEST,
    )
    .await;

    assert_eq!(
        body["signatures"],
        json!([{
            "digest": SIGNATURE,
            "verifies": false,
            "notVerifiedBecause": "It was logged by a transparency log the trusted root does not hold."
        }])
    );
}

#[tokio::test]
async fn leaves_out_a_signature_attached_where_the_caller_may_not_read_it() {
    let elsewhere = KeptSignature {
        signature_digest: ELSEWHERE.to_owned(),
        bundle_digest: ELSEWHERE.to_owned(),
        check: signed_by_the_release_workflow(Assurance::InclusionProof),
    };

    let (_, body) = get(
        readable_as(IMAGE),
        settled(vec![elsewhere]),
        Trusting(Vec::new()),
        DIGEST,
    )
    .await;

    assert_eq!(body, json!({ "reading": "read", "signatures": [] }));
}

#[tokio::test]
async fn shows_a_signature_whose_document_alone_the_caller_may_read() {
    let readable = Readable {
        placements: vec![placement(IMAGE)],
        digests: vec![DIGEST, BUNDLE],
    };

    let (_, body) = get(
        readable,
        settled(vec![kept(signed_by_the_release_workflow(
            Assurance::SignedPromise,
        ))]),
        Trusting(Vec::new()),
        DIGEST,
    )
    .await;

    assert_eq!(body["signatures"][0]["digest"], SIGNATURE);
}

#[tokio::test]
async fn reads_none_yet_while_what_was_pushed_is_not_read() {
    let unsettled = Kept {
        signatures: Vec::new(),
        is_settled: false,
    };

    let (_, body) = get(readable_as(IMAGE), unsettled, Trusting(Vec::new()), DIGEST).await;

    assert_eq!(body, json!({ "reading": "not-read-yet", "signatures": [] }));
}

#[tokio::test]
async fn reads_none_yet_while_a_signature_is_not_checked_against_a_key_a_readable_repository_trusts()
 {
    let (_, body) = get(
        readable_as(IMAGE),
        settled(vec![kept(checked_against(&[]))]),
        Trusting(vec![KEY]),
        DIGEST,
    )
    .await;

    assert_eq!(body, json!({ "reading": "not-read-yet", "signatures": [] }));
}

#[tokio::test]
async fn reads_an_unsigned_artefact_as_read_with_no_signature() {
    let (_, body) = get(
        readable_as(IMAGE),
        settled(Vec::new()),
        Trusting(Vec::new()),
        DIGEST,
    )
    .await;

    assert_eq!(body, json!({ "reading": "read", "signatures": [] }));
}

#[tokio::test]
async fn never_reads_the_signatures_of_a_package() {
    for package in [NPM_TARBALL, CARGO_CRATE] {
        let (_, body) = get(
            readable_as(package),
            settled(Vec::new()),
            Trusting(Vec::new()),
            DIGEST,
        )
        .await;

        assert_eq!(
            body,
            json!({ "reading": "never-read-for-this-kind", "signatures": [] })
        );
    }
}

#[tokio::test]
async fn answers_an_artefact_the_caller_may_read_nowhere_as_unknown() {
    let (status, body) = get(
        readable_as(IMAGE),
        settled(vec![kept(signed_by_the_release_workflow(
            Assurance::InclusionProof,
        ))]),
        Trusting(Vec::new()),
        UNHELD,
    )
    .await;

    assert_eq!(
        (status, &body["type"]),
        (
            StatusCode::NOT_FOUND,
            &json!("urn:vauban:problem:artefact-unknown")
        )
    );
}

//! `/api/artefacts/{digest}/provenance`: the SLSA provenances attached to an artefact the caller
//! may read, what they claim, and whether their signature verifies.

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use time::macros::datetime;
use tower::ServiceExt;
use uuid::Uuid;
use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};
use vauban_provenance::application::port::{KeptProvenance, KeptProvenances, ProvenanceSignature};
use vauban_provenance::contract::{AttachmentsReading, ReadModelError};
use vauban_provenance::domain::Signer;
use vauban_provenance::infrastructure::http::{ArtefactProvenanceApi, artefact_provenance_router};
use vauban_registry::contract::{ArtefactPlacements, MAVEN_JAR, Placement, PlacementsError};
use vauban_storage::contract::Digest;

const SESSION: &str = "vauban_session=a-live-session";
const DIGEST: &str = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e";
const UNHELD: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const ATTESTATION: &str = "sha256:9b8a7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b";
const BUILDER: &str = "https://github.com/actions/runner/github-hosted";
const SOURCE: &str = "https://github.com/acme/app";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";

fn placement(media_type: &str) -> Placement {
    Placement {
        repository: "released/app".to_owned(),
        authority: Uuid::from_u128(1),
        media_type: media_type.to_owned(),
        tags: Vec::new(),
        is_released: false,
        pushed_at: datetime!(2026-12-01 09:00 UTC),
        aged_from: datetime!(2026-12-01 09:00 UTC),
        package: None,
    }
}

fn signed_by_the_release_workflow() -> ProvenanceSignature {
    ProvenanceSignature::Verified(Signer {
        identity: "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main"
            .to_owned(),
        issuer: "https://token.actions.githubusercontent.com".to_owned(),
    })
}

fn kept(source: &str, signature: ProvenanceSignature) -> KeptProvenance {
    KeptProvenance {
        algorithms: None,
        attestation_digest: ATTESTATION.to_owned(),
        builder: BUILDER.to_owned(),
        source: source.to_owned(),
        signature,
    }
}

/// Where the caller may read the artefact and its attestations: the registry's check, as a double.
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

/// The artefact and its attestation, both where the caller may read them.
fn readable_as(media_type: &str) -> Readable {
    Readable {
        placements: vec![placement(media_type)],
        digests: vec![DIGEST, ATTESTATION],
    }
}

/// The provenances kept for every artefact, and whether its ingestion is settled, as the test says.
struct Kept {
    provenances: Vec<KeptProvenance>,
    is_settled: bool,
}

impl KeptProvenances for Kept {
    async fn kept(&self, _: &str) -> Result<Vec<KeptProvenance>, ReadModelError> {
        Ok(self.provenances.clone())
    }
}

impl AttachmentsReading for Kept {
    async fn is_any_unread(&self, _: &[Digest]) -> Result<bool, ReadModelError> {
        Ok(!self.is_settled)
    }
}

fn settled(provenances: Vec<KeptProvenance>) -> Kept {
    Kept {
        provenances,
        is_settled: true,
    }
}

struct Session;

impl Sessions for Session {
    async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((cookie_header == SESSION)
            .then(|| Caller::unscoped(PrincipalId::from_uuid(Uuid::from_u128(7)))))
    }
}

async fn get(readable: Readable, kept: Kept, digest: &str) -> (StatusCode, Value) {
    let router = artefact_provenance_router(ArtefactProvenanceApi::new(readable, kept, Session));
    let request = Request::get(format!("/api/artefacts/{digest}/provenance"))
        .header(header::COOKIE, SESSION)
        .body(Body::empty())
        .expect("a request");
    let response = router.oneshot(request).await.expect("a response");
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn answers_each_attached_provenance_with_its_builder_its_source_and_who_signed_it() {
    let answer = get(
        readable_as(IMAGE),
        settled(vec![kept(SOURCE, signed_by_the_release_workflow())]),
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "reading": "read",
                "attestations": [{
                    "digest": ATTESTATION,
                    "builder": { "name": BUILDER, "href": BUILDER },
                    "source": { "name": SOURCE, "href": SOURCE },
                    "verifies": true,
                    "signedBy": {
                        "identity": "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/main",
                        "issuer": "https://token.actions.githubusercontent.com"
                    }
                }]
            })
        )
    );
}

#[tokio::test]
async fn links_neither_builder_nor_source_of_a_provenance_that_does_not_verify_and_says_why_in_a_sentence()
 {
    let answer = get(
        readable_as(IMAGE),
        settled(vec![kept(
            SOURCE,
            ProvenanceSignature::Unverified("it is about another artefact".to_owned()),
        )]),
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({
                "reading": "read",
                "attestations": [{
                    "digest": ATTESTATION,
                    "builder": { "name": BUILDER },
                    "source": { "name": SOURCE },
                    "verifies": false,
                    "notVerifiedBecause": "It is about another artefact."
                }]
            })
        )
    );
}

#[tokio::test]
async fn links_only_a_name_that_is_an_https_address_and_names_it_in_full() {
    let (_, body) = get(
        readable_as(IMAGE),
        settled(vec![kept(
            "git+https://github.com/acme/app@refs/heads/main",
            signed_by_the_release_workflow(),
        )]),
        DIGEST,
    )
    .await;

    assert_eq!(
        body["attestations"][0]["source"],
        json!({ "name": "git+https://github.com/acme/app@refs/heads/main" })
    );
}

#[tokio::test]
async fn answers_that_provenance_is_never_read_for_a_package() {
    let answer = get(
        readable_as(MAVEN_JAR),
        settled(vec![kept(SOURCE, signed_by_the_release_workflow())]),
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({ "reading": "never-read-for-this-kind", "attestations": [] })
        )
    );
}

#[tokio::test]
async fn answers_not_read_yet_while_the_artefact_s_ingestion_is_not_settled() {
    let answer = get(
        readable_as(IMAGE),
        Kept {
            provenances: Vec::new(),
            is_settled: false,
        },
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({ "reading": "not-read-yet", "attestations": [] })
        )
    );
}

#[tokio::test]
async fn answers_not_read_yet_while_a_kept_provenance_was_never_checked() {
    let answer = get(
        readable_as(IMAGE),
        settled(vec![kept(SOURCE, ProvenanceSignature::Unchecked)]),
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({ "reading": "not-read-yet", "attestations": [] })
        )
    );
}

#[tokio::test]
async fn leaves_out_an_attestation_held_only_where_the_caller_may_not_read() {
    let answer = get(
        Readable {
            placements: vec![placement(IMAGE)],
            digests: vec![DIGEST],
        },
        settled(vec![kept(SOURCE, signed_by_the_release_workflow())]),
        DIGEST,
    )
    .await;

    assert_eq!(
        answer,
        (
            StatusCode::OK,
            json!({ "reading": "read", "attestations": [] })
        )
    );
}

#[tokio::test]
async fn answers_an_artefact_the_caller_may_read_nowhere_as_unknown() {
    let (status, body) = get(
        readable_as(IMAGE),
        settled(vec![kept(SOURCE, signed_by_the_release_workflow())]),
        UNHELD,
    )
    .await;

    assert_eq!(
        (status, body["type"].clone()),
        (
            StatusCode::NOT_FOUND,
            json!("urn:vauban:problem:artefact-unknown")
        )
    );
}

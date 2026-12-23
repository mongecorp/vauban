//! A multi-arch image is promoted when every image it lists may be, and refused naming the one that
//! may not.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use vauban_policy_contract::{
    DenialReference, PromotionDecision, Refusal, RefusalKind, Unevaluable,
};
use vauban_registry::application::ListedImages;
use vauban_registry::application::port::{
    DeclaredType, JsonDocumentError, JsonDocuments, PromotedImages, PromotedImagesError,
    ReadThrough,
};
use vauban_registry::domain::{Unjudgeable, UnjudgeableReason};
use vauban_storage::contract::Digest;

use crate::oci::{self, AskedGate, OCI_INDEX, OCI_MANIFEST, Registry, Response, blob_digest};

const IN_TOTO: &str = "application/vnd.in-toto+json";
const LAYER: &str = "application/vnd.oci.image.layer.v1.tar";
const IMAGE_CONFIG: &str = "application/vnd.oci.image.config.v1+json";

/// A registry holding what is promoted, and the repository it is promoted into.
struct Promoting {
    registry: Registry,
    target: String,
    gate: AskedGate,
}

impl Promoting {
    /// Policy lets everything enter, until a spec says otherwise of one image.
    async fn everything() -> Self {
        Self::asking(AskedGate::deciding(PromotionDecision::Promote)).await
    }

    async fn asking(gate: AskedGate) -> Self {
        let id = uuid::Uuid::now_v7().simple();
        let target = format!("releases/{id}");
        let registry = Registry::declaring_all(&[format!("built/{id}"), target.clone()]).await;
        Self {
            registry: registry.promoting(gate.clone()),
            target,
            gate,
        }
    }

    /// Pushes `document` as a manifest of `media_type`, and answers how an index lists it.
    async fn pushed(&self, media_type: &str, document: &Value, platform: &str) -> Value {
        let bytes = serde_json::to_vec(document).expect("a manifest serialises");
        let digest = blob_digest(&bytes);
        let size = bytes.len();
        let uri = format!("/v2/{}/manifests/{digest}", self.registry.name);
        let pushed = self
            .registry
            .send(Method::PUT, &uri, &[("content-type", media_type)], bytes)
            .await;
        assert_eq!(pushed.status, StatusCode::CREATED);
        let (os, architecture) = platform.split_once('/').expect("os/architecture");
        json!({
            "mediaType": media_type, "digest": digest, "size": size,
            "platform": { "os": os, "architecture": architecture },
        })
    }

    async fn image(&self, platform: &str) -> Value {
        self.manifest_of(IMAGE_CONFIG, &[LAYER], platform).await
    }

    /// A manifest over a config and layers of these media types.
    async fn manifest_of(&self, config: &str, layers: &[&str], platform: &str) -> Value {
        let mut held = Vec::new();
        for media_type in layers {
            held.push((*media_type, oci::blob(16).1));
        }
        self.manifest_holding(config, &held, platform).await
    }

    /// The same, its layers of this content.
    async fn manifest_holding(
        &self,
        config: &str,
        layers: &[(&str, Vec<u8>)],
        platform: &str,
    ) -> Value {
        let (config_digest, _) = self.registry.uploaded_blob(16).await;
        let mut listed = Vec::new();
        for (media_type, content) in layers {
            let digest = self.registry.uploaded_blob_of(content).await;
            listed
                .push(json!({ "mediaType": media_type, "digest": digest, "size": content.len() }));
        }
        let document = json!({
            "schemaVersion": 2, "mediaType": OCI_MANIFEST,
            "config": { "mediaType": config, "digest": config_digest, "size": 16 },
            "layers": listed,
        });
        self.pushed(OCI_MANIFEST, &document, platform).await
    }

    /// An attestation as buildkit adds one, referring to `image` in the index that lists both.
    async fn attestation_of(&self, image: &Value) -> Value {
        let statement = json!({
            "_type": "https://in-toto.io/Statement/v0.1",
            "predicateType": "https://slsa.dev/provenance/v0.2",
            "subject": [{ "name": "_", "digest": {} }], "predicate": {},
        });
        self.attesting(image, statement.to_string().into_bytes())
            .await
    }

    /// The same, its one layer of this content whatever it declares.
    async fn attesting(&self, image: &Value, content: Vec<u8>) -> Value {
        let layers = [(IN_TOTO, content)];
        let listed = self
            .manifest_holding(IMAGE_CONFIG, &layers, "unknown/unknown")
            .await;
        marked_as_attesting(listed, image)
    }

    async fn index(&self, listed: &[&Value]) -> Value {
        let document = json!({ "schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": listed });
        self.pushed(OCI_INDEX, &document, "unknown/unknown").await
    }

    async fn promoted(&self, index: &Value) -> Response {
        self.registry
            .promote(&self.target, digest(index), "1.4.2", None)
            .await
    }

    async fn enters_the_target(&self, listed: &Value) -> bool {
        let manifest = self
            .registry
            .manifest_in(&self.target, digest(listed))
            .await;
        manifest.status == StatusCode::OK
    }
}

fn digest(listed: &Value) -> &str {
    listed["digest"].as_str().expect("a digest")
}

fn marked_as_attesting(mut listed: Value, image: &Value) -> Value {
    listed["annotations"] = json!({
        "vnd.docker.reference.type": "attestation-manifest",
        "vnd.docker.reference.digest": digest(image),
    });
    listed
}

fn refusal() -> PromotionDecision {
    PromotionDecision::Refuse(Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new("dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6".to_owned()),
        rule: "no-critical".to_owned(),
        rule_author: "alice".to_owned(),
        rule_author_name: None,
        rule_modified_at: time::macros::datetime!(2026-12-01 09:00 UTC),
        advisory: None,
        component: None,
        path: None,
        explanation: None,
    })
}

/// The problem a refused promotion answers: what it is, why, and the image it names.
fn told(response: &Response) -> (StatusCode, Value, Value) {
    let body = response.json();
    let why = match &body["reason"] {
        Value::Null => body["rule"].clone(),
        reason => reason.clone(),
    };
    (response.status, why, body["image"].clone())
}

fn named(listed: &Value, platform: &str) -> Value {
    json!({ "digest": digest(listed), "platform": platform })
}

fn not_evaluated_yet() -> PromotionDecision {
    PromotionDecision::RefuseUnevaluable(Unevaluable::CompositionNotRecorded)
}

/// Every image policy was asked about, in order.
fn judged(promoting: &Promoting) -> Vec<String> {
    let asked = promoting.gate.asked().into_iter();
    asked.map(|(_, _, digest)| digest).collect()
}

#[tokio::test]
async fn is_promoted_with_every_image_once_each_may_be() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let arm64 = promoting.image("linux/arm64").await;
    let index = promoting.index(&[&amd64, &arm64]).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(judged(&promoting), [digest(&amd64), digest(&arm64)]);
    for entered in [&amd64, &arm64, &index] {
        assert!(promoting.enters_the_target(entered).await);
    }
}

#[tokio::test]
async fn is_refused_whole_naming_the_one_image_policy_refuses() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let arm64 = promoting.image("linux/arm64").await;
    let index = promoting.index(&[&amd64, &arm64]).await;
    promoting.gate.decides_of(digest(&arm64), refusal());

    let response = promoting.promoted(&index).await;

    assert_eq!(
        told(&response),
        (
            StatusCode::FORBIDDEN,
            json!("no-critical"),
            named(&arm64, "linux/arm64")
        )
    );
    for kept_out in [&amd64, &arm64, &index] {
        assert!(!promoting.enters_the_target(kept_out).await);
    }
}

#[tokio::test]
async fn names_the_image_not_evaluated_yet_then_is_promoted_once_it_is() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let index = promoting.index(&[&amd64]).await;
    promoting
        .gate
        .decides_of(digest(&amd64), not_evaluated_yet());

    let before = promoting.promoted(&index).await;
    promoting
        .gate
        .decides_of(digest(&amd64), PromotionDecision::Promote);
    let after = promoting.promoted(&index).await;

    assert_eq!(
        told(&before),
        (
            StatusCode::FORBIDDEN,
            json!("composition-not-recorded"),
            named(&amd64, "linux/amd64")
        )
    );
    assert_eq!(
        before.json()["detail"],
        "The artefact cannot be judged yet, so it is not promoted."
    );
    assert_eq!(after.status, StatusCode::CREATED);
}

#[tokio::test]
async fn is_refused_by_policy_even_while_another_image_is_not_evaluated_yet() {
    let gate = AskedGate::deciding(not_evaluated_yet());
    let promoting = Promoting::asking(gate).await;
    let amd64 = promoting.image("linux/amd64").await;
    let arm64 = promoting.image("linux/arm64").await;
    let index = promoting.index(&[&amd64, &arm64]).await;
    promoting.gate.decides_of(digest(&arm64), refusal());

    let response = promoting.promoted(&index).await;

    assert_eq!(told(&response).1, json!("no-critical"));
}

#[tokio::test]
async fn brings_an_attestation_of_one_of_its_images_without_judging_it() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let attestation = promoting.attestation_of(&amd64).await;
    let index = promoting.index(&[&amd64, &attestation]).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(judged(&promoting), [digest(&amd64)]);
    assert!(promoting.enters_the_target(&attestation).await);
}

/// A tar archive holding one file under `name`.
fn tar_naming(name: &str) -> Vec<u8> {
    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o755);
    header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
    header.set_cksum();
    let mut archive = tar::Builder::new(Vec::new());
    archive
        .append(&header, b"\"}  ".as_slice())
        .expect("a file is archived");
    archive.into_inner().expect("an archive")
}

#[tokio::test]
async fn is_refused_naming_what_declares_an_attestation_and_holds_none() {
    let contents = [
        ("an archive", tar_naming("usr/bin/server")),
        (
            "an archive that starts as a statement does",
            tar_naming(r#"{"_type":"https://in-toto.io/Statement/v1","predicate":""#),
        ),
        (
            "a document of another type",
            br#"{"_type":"https://example.org/Statement/v1"}"#.to_vec(),
        ),
        ("a list", br#"["https://in-toto.io/Statement/v1"]"#.to_vec()),
    ];
    let promoting = Promoting::everything().await;
    for (which, content) in contents {
        let amd64 = promoting.image("linux/amd64").await;
        let declared = promoting.attesting(&amd64, content).await;
        let index = promoting.index(&[&amd64, &declared]).await;

        let response = promoting.promoted(&index).await;

        assert_eq!(
            told(&response),
            (
                StatusCode::FORBIDDEN,
                json!("lists-what-is-no-image"),
                named(&declared, "unknown/unknown")
            ),
            "{which}"
        );
        assert!(!promoting.enters_the_target(&declared).await);
    }
}

#[tokio::test]
async fn brings_an_attestation_as_large_as_the_sbom_of_a_large_image() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let statement = format!(
        r#"{{"_type":"https://in-toto.io/Statement/v0.1","predicate":["{}"]}}"#,
        "x".repeat(18 * 1024 * 1024)
    );
    let attestation = promoting.attesting(&amd64, statement.into_bytes()).await;
    let index = promoting.index(&[&amd64, &attestation]).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(response.status, StatusCode::CREATED);
    assert!(promoting.enters_the_target(&attestation).await);
}

const MIB: u64 = 1024 * 1024;

/// Documents as they are kept, each attestation passing for one of `length` bytes; none is read
/// past `manifests_up_to`.
struct Passing<D> {
    documents: D,
    manifests_up_to: usize,
    length: u64,
}

impl<D: JsonDocuments> JsonDocuments for Passing<D> {
    async fn read(
        &self,
        digest: &Digest,
        at_most: usize,
    ) -> Result<Option<Vec<u8>>, JsonDocumentError> {
        let at_most = at_most.min(self.manifests_up_to);
        self.documents.read(digest, at_most).await
    }

    async fn declared_type(
        &self,
        _: &Digest,
        at_most: u64,
    ) -> Result<ReadThrough, JsonDocumentError> {
        let is_within = self.length <= at_most;
        Ok(ReadThrough {
            declared: match is_within {
                true => DeclaredType::Of("https://in-toto.io/Statement/v1".to_owned()),
                false => DeclaredType::TooLarge,
            },
            length: self.length.min(at_most),
        })
    }
}

impl Promoting {
    /// What keeps an index of one image and `attestations` of it from being judged, each of
    /// `length` bytes.
    async fn unjudgeable_over(&self, attestations: usize, length: u64) -> Option<Unjudgeable> {
        let amd64 = self.image("linux/amd64").await;
        let attestation = self.attestation_of(&amd64).await;
        let mut listed = vec![&amd64];
        listed.extend(std::iter::repeat_n(&attestation, attestations));
        let index = self.index(&listed).await;
        self.unjudgeable(&index, usize::MAX, length).await
    }

    async fn unjudgeable(
        &self,
        index: &Value,
        manifests_up_to: usize,
        length: u64,
    ) -> Option<Unjudgeable> {
        let images = ListedImages {
            manifests: self.registry.manifests(),
            documents: Passing {
                documents: self.registry.documents(),
                manifests_up_to,
                length,
            },
        };
        let digest = digest(index).parse().expect("a digest");
        let judged = images.images_of(&self.registry.repository(), &digest).await;
        match judged {
            Ok(_) => None,
            Err(PromotedImagesError::Unjudgeable(why)) => Some(*why),
            Err(error) => panic!("the images are read: {error}"),
        }
    }
}

#[tokio::test]
async fn reads_an_attestation_of_256_mebibytes_and_names_a_larger_one() {
    let promoting = Promoting::everything().await;

    let largest = promoting.unjudgeable_over(1, 256 * MIB).await;
    let larger = promoting.unjudgeable_over(1, 256 * MIB + 1).await;

    assert_eq!(largest, None);
    let larger = larger.expect("it is not judged");
    assert_eq!(larger.reason, UnjudgeableReason::AttestationTooLarge);
    assert!(larger.listed.is_some());
}

#[tokio::test]
async fn reads_a_gibibyte_of_attestations_counting_one_each_time_it_is_listed() {
    let promoting = Promoting::everything().await;

    let most = promoting.unjudgeable_over(4, 256 * MIB).await;
    let more = promoting.unjudgeable_over(5, 256 * MIB).await;

    assert_eq!(most, None);
    let more = more.expect("it is not judged");
    assert_eq!(
        (more.reason, more.listed),
        (UnjudgeableReason::AttestationsTooLarge, None)
    );
}

#[tokio::test]
async fn cannot_be_judged_when_a_manifest_is_too_large_to_be_read() {
    let promoting = Promoting::everything().await;
    let index = promoting.index(&[]).await;

    let why = promoting.unjudgeable(&index, 1, 0).await;

    assert_eq!(
        why.map(|why| why.reason),
        Some(UnjudgeableReason::ListsWhatIsTooLarge)
    );
}

#[tokio::test]
async fn judges_an_image_marked_as_an_attestation_like_any_other() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let marked = marked_as_attesting(promoting.image("linux/arm64").await, &amd64);
    let index = promoting.index(&[&amd64, &marked]).await;
    promoting.gate.decides_of(digest(&marked), refusal());

    let response = promoting.promoted(&index).await;

    assert_eq!(
        told(&response),
        (
            StatusCode::FORBIDDEN,
            json!("no-critical"),
            named(&marked, "linux/arm64")
        )
    );
}

#[tokio::test]
async fn judges_an_image_that_carries_an_attestation_among_its_layers() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let mixed = marked_as_attesting(
        promoting
            .manifest_of(IMAGE_CONFIG, &[IN_TOTO, LAYER], "linux/arm64")
            .await,
        &amd64,
    );
    let index = promoting.index(&[&amd64, &mixed]).await;

    promoting.promoted(&index).await;

    assert_eq!(judged(&promoting), [digest(&amd64), digest(&mixed)]);
}

#[tokio::test]
async fn is_refused_naming_an_attestation_of_no_image_it_lists() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let elsewhere = promoting.image("linux/arm64").await;
    let attestation = promoting.attestation_of(&elsewhere).await;
    let index = promoting.index(&[&amd64, &attestation]).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(
        told(&response),
        (
            StatusCode::FORBIDDEN,
            json!("lists-what-is-no-image"),
            named(&attestation, "unknown/unknown")
        )
    );
}

#[tokio::test]
async fn is_refused_naming_what_it_lists_that_is_no_image() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let chart = promoting
        .manifest_of(
            "application/vnd.cncf.helm.config.v1+json",
            &[LAYER],
            "linux/arm64",
        )
        .await;
    let index = promoting.index(&[&amd64, &chart]).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(
        told(&response),
        (
            StatusCode::FORBIDDEN,
            json!("lists-what-is-no-image"),
            named(&chart, "linux/arm64")
        )
    );
}

#[tokio::test]
async fn is_refused_when_it_lists_no_image() {
    let promoting = Promoting::everything().await;
    let index = promoting.index(&[]).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(
        told(&response),
        (StatusCode::FORBIDDEN, json!("lists-no-image"), Value::Null)
    );
    assert_eq!(
        response.json()["detail"],
        "The artefact cannot be judged, so it is not promoted."
    );
}

#[tokio::test]
async fn is_refused_naming_an_image_deleted_since_from_the_repository_it_leaves() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let index = promoting.index(&[&amd64]).await;
    promoting.registry.deleted_manifest(digest(&amd64)).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(told(&response).1, json!("lists-what-is-not-held"));
    assert_eq!(
        response.json()["detail"],
        format!(
            "An image it lists is not held by {}, so it is not promoted.",
            promoting.registry.name
        )
    );
    assert_eq!(
        response.json()["missing"],
        json!([named(&amd64, "linux/amd64")])
    );
}

#[tokio::test]
async fn is_decided_by_the_images_of_the_indexes_it_nests() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let nested = promoting.index(&[&amd64]).await;
    let index = promoting.index(&[&nested]).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(judged(&promoting), [digest(&amd64)]);
}

#[tokio::test]
async fn is_refused_when_it_nests_deeper_than_four_indexes() {
    let promoting = Promoting::everything().await;
    let mut listed = promoting.image("linux/amd64").await;
    for _ in 0..5 {
        listed = promoting.index(&[&listed]).await;
    }

    let response = promoting.promoted(&listed).await;

    assert_eq!(
        told(&response),
        (StatusCode::FORBIDDEN, json!("nests-too-deep"), Value::Null)
    );
}

#[tokio::test]
async fn is_refused_when_it_lists_more_than_a_thousand_manifests() {
    let promoting = Promoting::everything().await;
    let amd64 = promoting.image("linux/amd64").await;
    let index = promoting.index(&vec![&amd64; 1001]).await;

    let response = promoting.promoted(&index).await;

    assert_eq!(told(&response).1, json!("lists-too-many"));
}

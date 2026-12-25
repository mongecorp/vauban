//! An image signed in its upstream is pulled through a remote repository that requires a signature,
//! and its signature is read there as cosign looks for it.

use std::collections::HashMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rcgen::{KeyPair, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::PostgresPolicies;
use vauban_provenance::application::port::TrustPolicies;
use vauban_provenance::domain::TrustPolicy;
use vauban_provenance::infrastructure::PostgresTrustPolicies;

use crate::judged_on_a_signed_sbom::{ZLIB, advisory_about_zlib};
use crate::own_sigstore::{CERTIFIED_FROM, OwnSigstore, slsa_provenance};
use crate::served_registry::ServedRegistry;

pub const MIRROR: &str = "team/mirror";
const LOCAL: &str = "team/local";
pub const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
pub(crate) const INDEX: &str = "application/vnd.oci.image.index.v1+json";
const BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
pub(crate) const LAYER: &str = "application/vnd.oci.image.layer.v1.tar";
const CYCLONEDX: &str = "application/vnd.cyclonedx+json";
const EMPTY: &[u8] = b"{}";

/// A layer that adds nothing.
pub(crate) fn no_file() -> Vec<u8> {
    let empty = tar::Builder::new(Vec::new());
    empty.into_inner().expect("a layer")
}

pub(crate) fn digest_of(content: &[u8]) -> String {
    let hash = Sha256::digest(content);
    let hex: String = hash.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("sha256:{hex}")
}

/// Another vendor's registry holding one image, and what is attached to it.
#[derive(Clone, Default)]
pub struct Upstream {
    held: HashMap<String, (&'static str, Vec<u8>)>,
    cannot_list_referrers: bool,
    /// The one manifest whose referrers it cannot list, by digest.
    cannot_list_referrers_of: Option<String>,
    /// The one path it fails to answer, every time.
    fails_on: Option<String>,
}

impl Upstream {
    /// Holds an image tagged `1.0`, and answers its manifest.
    pub fn holding_an_image() -> (Self, Vec<u8>) {
        let mut upstream = Self::default();
        let config = json!({
            "architecture": "amd64", "os": "linux", "author": Uuid::now_v7(),
            "rootfs": { "type": "layers", "diff_ids": [] },
        });
        let config = config.to_string().into_bytes();
        let manifest = json!({
            "schemaVersion": 2, "mediaType": IMAGE,
            "config": upstream.blob("application/vnd.oci.image.config.v1+json", &config),
            "layers": [upstream.blob(LAYER, &no_file())],
        });
        let manifest = manifest.to_string().into_bytes();
        upstream.manifest("1.0", IMAGE, &manifest);
        (upstream, manifest)
    }

    /// Holds `content` as a blob, and answers its descriptor.
    pub(crate) fn blob(&mut self, media_type: &str, content: &[u8]) -> Value {
        let digest = digest_of(content);
        let held = ("application/octet-stream", content.to_vec());
        self.held.insert(format!("/v2/app/blobs/{digest}"), held);
        json!({ "mediaType": media_type, "digest": digest, "size": content.len() })
    }

    pub(crate) fn manifest(&mut self, tag: &str, media_type: &'static str, content: &[u8]) {
        for reference in [tag, &digest_of(content)] {
            let path = format!("/v2/app/manifests/{reference}");
            self.held.insert(path, (media_type, content.to_vec()));
        }
    }

    /// Holds a Helm chart tagged `1.0`, of which Vauban reads no component, and answers its manifest.
    fn holding_a_chart() -> (Self, Vec<u8>) {
        let mut upstream = Self::default();
        let marked = Uuid::now_v7();
        let config =
            json!({ "name": "app", "version": "1.0.0", "apiVersion": "v2", "description": marked });
        let config = config.to_string().into_bytes();
        let content = format!("a chart {marked}").into_bytes();
        let manifest = json!({
            "schemaVersion": 2, "mediaType": IMAGE,
            "config": upstream.blob("application/vnd.cncf.helm.config.v1+json", &config),
            "layers": [upstream.blob("application/vnd.cncf.helm.chart.content.v1.tar+gzip", &content)],
        });
        let manifest = manifest.to_string().into_bytes();
        upstream.manifest("1.0", IMAGE, &manifest);
        (upstream, manifest)
    }

    /// Holds a CycloneDX SBOM claiming Debian's zlib as the one referrer of `subject`, and answers its
    /// manifest.
    fn supply_an_sbom(&mut self, subject: &[u8]) -> Vec<u8> {
        let document = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": format!("urn:uuid:{}", Uuid::now_v7()),
            "components": [{ "type": "library", "name": "zlib", "purl": ZLIB }],
        });
        let manifest = json!({
            "schemaVersion": 2, "mediaType": IMAGE, "artifactType": CYCLONEDX,
            "config": self.blob("application/vnd.oci.empty.v1+json", EMPTY),
            "layers": [self.blob(CYCLONEDX, document.to_string().as_bytes())],
            "subject": { "mediaType": IMAGE, "digest": digest_of(subject), "size": subject.len() },
        });
        let manifest = manifest.to_string().into_bytes();
        let digest = digest_of(&manifest);
        self.manifest(&digest, IMAGE, &manifest);
        let referrers = json!({
            "schemaVersion": 2, "mediaType": INDEX,
            "manifests": [{
                "mediaType": IMAGE, "digest": digest, "size": manifest.len(), "artifactType": CYCLONEDX,
            }],
        });
        let path = format!("/v2/app/referrers/{}", digest_of(subject));
        self.held
            .insert(path, (INDEX, referrers.to_string().into_bytes()));
        manifest
    }

    /// Holds an index tagged `1.0` listing an image, and answers both manifests.
    pub(crate) fn holding_an_index() -> (Self, Vec<u8>, Vec<u8>) {
        let (mut upstream, image) = Self::holding_an_image();
        let index = json!({
            "schemaVersion": 2, "mediaType": INDEX,
            "manifests": [{
                "mediaType": IMAGE, "digest": digest_of(&image), "size": image.len(),
                "platform": { "architecture": "amd64", "os": "linux" },
            }],
        });
        let index = index.to_string().into_bytes();
        upstream.manifest("1.0", INDEX, &index);
        (upstream, image, index)
    }

    /// Signs `image` as cosign 3 does: a Sigstore bundle that refers to it.
    pub fn sign_by_a_referrer(&mut self, sigstore: &OwnSigstore, image: &[u8]) {
        let bundle = sigstore.signed(image, CERTIFIED_FROM + 60);
        self.refer_to(image, &bundle);
    }

    /// Attests that `builder` built `subject`, as cosign 3 does.
    fn attest(&mut self, sigstore: &OwnSigstore, subject: &[u8], builder: &str) {
        let about = digest_of(subject).parse().expect("a digest");
        let statement = slsa_provenance(&about, builder, "git+https://git.example/app");
        let bundle = sigstore.attested(&statement, CERTIFIED_FROM + 60);
        self.refer_to(subject, &bundle);
    }

    /// Holds `bundle` as the one referrer of `image`.
    fn refer_to(&mut self, image: &[u8], bundle: &[u8]) {
        let manifest = json!({
            "schemaVersion": 2, "mediaType": IMAGE, "artifactType": BUNDLE,
            "config": self.blob("application/vnd.oci.empty.v1+json", EMPTY),
            "layers": [self.blob(BUNDLE, bundle)],
            "subject": { "mediaType": IMAGE, "digest": digest_of(image), "size": image.len() },
        });
        let manifest = manifest.to_string().into_bytes();
        let digest = digest_of(&manifest);
        self.manifest(&digest, IMAGE, &manifest);
        let referrers = json!({
            "schemaVersion": 2, "mediaType": INDEX,
            "manifests": [{
                "mediaType": IMAGE, "digest": digest, "size": manifest.len(), "artifactType": BUNDLE,
            }],
        });
        let path = format!("/v2/app/referrers/{}", digest_of(image));
        let held = (INDEX, referrers.to_string().into_bytes());
        self.held.insert(path, held);
    }

    /// Signs `image` as cosign 2 does with a key, one nobody here trusts.
    fn sign_with_a_stranger_s_key(&mut self, sigstore: &OwnSigstore, image: &[u8]) {
        let signature = self.sign_under_its_tag(sigstore, image);
        let mut signature: Value = serde_json::from_slice(&signature).expect("a manifest");
        let digest = digest_of(image).parse().expect("a digest");
        let payload = sigstore
            .image_signed_under_tag(digest, CERTIFIED_FROM + 60)
            .payload;
        let key = KeyPair::generate().expect("a key");
        let signed = STANDARD.encode(key.sign(&payload).expect("the key signs"));
        signature["layers"][0]["annotations"] =
            json!({ "dev.cosignproject.cosign/signature": signed });
        let signature = signature.to_string().into_bytes();
        self.manifest(&signature_tag(image), IMAGE, &signature);
    }

    /// Signs `image` as cosign 2 does, under its tag, and answers the signature's manifest.
    fn sign_under_its_tag(&mut self, sigstore: &OwnSigstore, image: &[u8]) -> Vec<u8> {
        let digest = digest_of(image).parse().expect("a digest");
        let signed = sigstore.image_signed_under_tag(digest, CERTIFIED_FROM + 60);
        self.blob("application/vnd.oci.image.config.v1+json", EMPTY);
        self.blob(LAYER, &signed.payload);
        self.manifest(&signature_tag(image), IMAGE, &signed.manifest);
        signed.manifest
    }

    fn answer(&self, asked: &Uri) -> Response {
        if self.cannot_list_referrers && asked.path().contains("/referrers/") {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let unlisted = self.cannot_list_referrers_of.as_deref();
        if unlisted.is_some_and(|digest| asked.path().ends_with(&format!("/referrers/{digest}"))) {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        if self.fails_on.as_deref() == Some(asked.path()) {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let Some((media_type, content)) = self.held.get(asked.path()) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let digest = HeaderValue::from_str(&digest_of(content)).expect("a digest is a header");
        let content_type = HeaderValue::from_static(media_type);
        let headers = [
            ("content-type", content_type),
            ("docker-content-digest", digest),
        ];
        (headers, content.clone()).into_response()
    }

    /// Serves it on a local port, and answers its address, and what it holds from then on.
    async fn served(self) -> (String, Arc<Mutex<Self>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await;
        let listener = listener.expect("a free port");
        let address = listener.local_addr().expect("a bound address");
        let held = Arc::new(Mutex::new(self));
        let upstream = held.clone();
        let router = Router::new().fallback(move |asked: Uri| async move {
            let upstream = upstream.lock().expect("no spec panics holding it");
            upstream.answer(&asked)
        });
        tokio::spawn(async move { axum::serve(listener, router).await });
        (format!("http://{address}/app"), held)
    }
}

fn signature_tag(image: &[u8]) -> String {
    format!("{}.sig", digest_of(image).replace(':', "-"))
}

/// The registry, where [`MIRROR`] is a remote of an upstream and requires a signature by the specs'
/// own signer.
pub struct Mirroring {
    pub registry: ServedRegistry,
    pub(crate) upstream: Arc<Mutex<Upstream>>,
    _trusted_root: NamedTempFile,
}

impl Mirroring {
    pub async fn of(upstream: Upstream, sigstore: &OwnSigstore) -> Self {
        Self::requiring(Rule::SignatureRequired, upstream, sigstore).await
    }

    async fn requiring(rule: Rule, upstream: Upstream, sigstore: &OwnSigstore) -> Self {
        let mut trusted_root = NamedTempFile::new().expect("a temporary file");
        trusted_root
            .write_all(&sigstore.trusted_root())
            .expect("the trusted root is written");
        let registry = ServedRegistry::trusting(&[MIRROR, LOCAL], trusted_root.path()).await;
        for shared_with_other_specs in [EMPTY, &no_file()] {
            registry.uploads(LOCAL, shared_with_other_specs);
        }
        let pool = registry.database.pool().await;
        let signed = AuthoredRule {
            id: "signed".to_owned(),
            author: "operator".to_owned(),
            modified_at: OffsetDateTime::now_utc(),
            disabled_for: vec![],
            rule,
        };
        PostgresPolicies::new(pool.clone())
            .supersede(0, &Policy::new(vec![signed]).expect("one rule"))
            .await
            .expect("the policy is kept");
        let (address, upstream) = upstream.served().await;
        let mirror: Uuid = sqlx::query_scalar(
            "UPDATE repository SET kind = 'remote', upstream = $2, is_enforcement_enabled = true
             WHERE name = $1 RETURNING id",
        )
        .bind(MIRROR)
        .bind(address)
        .fetch_one(&pool)
        .await
        .expect("the repository is a remote that enforces policy");
        let trust = TrustPolicy {
            repository: mirror,
            version: 1,
            signers: vec![OwnSigstore::signer()],
            workflows: Vec::new(),
            keys: vec![],
            algorithms: None,
        };
        PostgresTrustPolicies::new(pool)
            .keep(&trust, MIRROR)
            .await
            .expect("the trust policy is kept");
        Self {
            registry,
            upstream,
            _trusted_root: trusted_root,
        }
    }

    pub(crate) fn pulled(&self, reference: &str) -> (u16, String) {
        let path = format!("/v2/{MIRROR}/manifests/{reference}");
        let answer = self.registry.asks("GET", &path, IMAGE, b"");
        (answer.status, answer.body)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_pull_of_an_image_a_referrer_signs_upstream_is_served() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, image) = Upstream::holding_an_image();
    upstream.sign_by_a_referrer(&sigstore, &image);
    let mirroring = Mirroring::of(upstream, &sigstore).await;

    let (status, body) = mirroring.pulled("1.0");

    assert_eq!(status, 200, "{body}");
    assert_eq!(body.as_bytes(), image);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_pull_of_an_image_cosign_2_signed_upstream_is_served() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, image) = Upstream::holding_an_image();
    upstream.sign_under_its_tag(&sigstore, &image);
    let mirroring = Mirroring::of(upstream, &sigstore).await;

    let (status, body) = mirroring.pulled("1.0");

    assert_eq!(status, 200, "{body}");
    assert_eq!(body.as_bytes(), image);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_pull_of_a_chart_whose_sbom_is_signed_upstream_is_served() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, chart) = Upstream::holding_a_chart();
    let sbom = upstream.supply_an_sbom(&chart);
    upstream.sign_under_its_tag(&sigstore, &sbom);
    let mirroring = Mirroring::requiring(Rule::ComponentsKnown, upstream, &sigstore).await;

    let (status, body) = mirroring.pulled("1.0");

    assert_eq!(status, 200, "{body}");
    assert_eq!(body.as_bytes(), chart);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_pull_of_a_chart_whose_sbom_is_unsigned_upstream_is_refused() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, chart) = Upstream::holding_a_chart();
    upstream.supply_an_sbom(&chart);
    let mirroring = Mirroring::requiring(Rule::ComponentsKnown, upstream, &sigstore).await;

    let (status, body) = mirroring.pulled("1.0");

    assert_eq!(status, 403, "{body}");
    assert!(
        body.contains("Vauban does not know its components"),
        "{body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_chart_whose_upstream_always_fails_its_sbom_s_signature_is_answered_at_once_from_its_second_pull()
 {
    let sigstore = OwnSigstore::new();
    let (mut upstream, chart) = Upstream::holding_a_chart();
    let sbom = upstream.supply_an_sbom(&chart);
    upstream.fails_on = Some(format!("/v2/app/manifests/{}", signature_tag(&sbom)));
    let mirroring = Mirroring::requiring(Rule::ComponentsKnown, upstream, &sigstore).await;
    mirroring.pulled("1.0");

    let asked = Instant::now();
    let (status, body) = mirroring.pulled("1.0");

    assert_eq!(status, 403, "{body}");
    assert!(
        asked.elapsed() < Duration::from_secs(2),
        "{:?}",
        asked.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_image_whose_unsigned_sbom_upstream_claims_an_affected_component_is_served() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, image) = Upstream::holding_an_image();
    upstream.supply_an_sbom(&image);
    let no_critical = Rule::SeverityThreshold {
        minimum: Severity::Critical,
    };
    let mirroring = Mirroring::requiring(no_critical, upstream, &sigstore).await;
    advisory_about_zlib(&mirroring.registry).await;

    let (status, body) = served_at_last(&mirroring, "1.0").await;

    assert_eq!(status, 200, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_signature_of_an_image_signed_upstream_is_read_through_the_remote_repository() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, image) = Upstream::holding_an_image();
    let signature = upstream.sign_under_its_tag(&sigstore, &image);
    let mirroring = Mirroring::of(upstream, &sigstore).await;
    mirroring.pulled("1.0");

    let (status, body) = mirroring.pulled(&signature_tag(&image));

    assert_eq!(status, 200, "{body}");
    assert_eq!(body.as_bytes(), signature);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_image_whose_upstream_has_no_signature_is_refused_as_unsigned() {
    let sigstore = OwnSigstore::new();
    let (upstream, _) = Upstream::holding_an_image();
    let mirroring = Mirroring::of(upstream, &sigstore).await;

    let (status, body) = mirroring.pulled("1.0");

    assert_eq!(status, 403, "{body}");
    assert!(body.contains("It is unsigned."), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_image_whose_upstream_cannot_say_what_signs_it_is_refused_saying_so() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, _) = Upstream::holding_an_image();
    upstream.cannot_list_referrers = true;
    let mirroring = Mirroring::of(upstream, &sigstore).await;

    let (status, body) = mirroring.pulled("1.0");

    assert_eq!(status, 403, "{body}");
    assert!(
        body.contains("could not be asked for its signatures"),
        "{body}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_image_signed_upstream_after_it_was_refused_is_served_without_anyone_acting() {
    let sigstore = OwnSigstore::new();
    let (upstream, image) = Upstream::holding_an_image();
    let mirroring = Mirroring::of(upstream, &sigstore).await;
    assert_eq!(mirroring.pulled("1.0").0, 403);
    mirroring.registry.database.all_delivered().await;
    let signing = || {
        mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it")
    };
    signing().sign_under_its_tag(&sigstore, &image);
    let pool = mirroring.registry.database.pool().await;
    sqlx::query("UPDATE attachments_asked_again SET asked_at = now() - interval '11 minutes'")
        .execute(&pool)
        .await
        .expect("ten minutes go by");

    let refused = mirroring.pulled("1.0").0;
    let asked = Instant::now();
    let mut pulled = refused;
    while pulled != 200 && asked.elapsed() < Duration::from_secs(30) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        pulled = mirroring.pulled("1.0").0;
    }

    assert_eq!((refused, pulled), (403, 200));
}

/// Lets the upstream list every referrer once it was asked in vain, and the time before it is asked
/// again goes by.
async fn upstream_answers_again(mirroring: &Mirroring) {
    mirroring.registry.database.all_delivered().await;
    let upstream = || {
        mirroring
            .upstream
            .lock()
            .expect("no spec panics holding it")
    };
    upstream().cannot_list_referrers_of = None;
    let pool = mirroring.registry.database.pool().await;
    sqlx::query("UPDATE attachments_asked_again SET asked_at = now() - interval '11 minutes'")
        .execute(&pool)
        .await
        .expect("ten minutes go by");
}

/// What a pull of `reference` answers at last, once it is served or 30 s went by.
async fn served_at_last(mirroring: &Mirroring, reference: &str) -> (u16, String) {
    let asked = Instant::now();
    loop {
        let answer = mirroring.pulled(reference);
        if answer.0 == 200 || asked.elapsed() > Duration::from_secs(30) {
            return answer;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_image_built_elsewhere_is_served_once_its_index_s_upstream_answers() {
    const BUILDER: &str = "https://ci.example/builder";
    let sigstore = OwnSigstore::new();
    let (mut upstream, image, index) = Upstream::holding_an_index();
    upstream.attest(&sigstore, &image, "https://ci.example/another-builder");
    upstream.attest(&sigstore, &index, BUILDER);
    upstream.cannot_list_referrers_of = Some(digest_of(&index));
    let built = Rule::ProvenanceRequired {
        builder: Some(BUILDER.to_owned()),
        source: None,
    };
    let mirroring = Mirroring::requiring(built, upstream, &sigstore).await;
    assert_eq!(mirroring.pulled("1.0").0, 200);
    let refused = mirroring.pulled(&digest_of(&image));
    assert_eq!(refused.0, 403, "{}", refused.1);
    upstream_answers_again(&mirroring).await;

    let (status, body) = served_at_last(&mirroring, &digest_of(&image)).await;

    assert_eq!(status, 200, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_image_a_stranger_signed_is_served_once_its_index_s_upstream_answers() {
    let sigstore = OwnSigstore::new();
    let (mut upstream, image, index) = Upstream::holding_an_index();
    upstream.sign_with_a_stranger_s_key(&sigstore, &image);
    upstream.sign_by_a_referrer(&sigstore, &index);
    upstream.cannot_list_referrers_of = Some(digest_of(&index));
    let mirroring = Mirroring::of(upstream, &sigstore).await;
    assert_eq!(mirroring.pulled("1.0").0, 200);
    let (refused, why) = mirroring.pulled(&digest_of(&image));
    assert_eq!(refused, 403, "{why}");
    assert!(!why.contains("It is unsigned."), "{why}");
    upstream_answers_again(&mirroring).await;

    let (status, body) = served_at_last(&mirroring, &digest_of(&image)).await;

    assert_eq!(status, 200, "{body}");
}

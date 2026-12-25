//! A SLSA provenance pushed beside an image counts only as its signature stands: verified against
//! the trusted root when it is kept, and trusted, or not, by the repository holding the image.

use crate::own_sigstore::{CERTIFIED_FROM, OwnSigstore, slsa_provenance};
use crate::support::{Held, MemoryStore, Untagged};

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;
use vauban_outbox::Handler;
use vauban_provenance::application::ProvenancesUnderTrust;
use vauban_provenance::application::port::{
    KeptProvenance, KeptProvenances, ProvenanceSignature, TrustPolicies,
};
use vauban_provenance::contract::{
    AttachedProvenance, AttestationStanding, HeldUnder, ProvenanceClaims, ProvenanceRead,
    ProvenanceStandings,
};
use vauban_provenance::domain::{SignatureAlgorithms, Signer, TrustDeclaration};
use vauban_provenance::infrastructure::{
    ArtefactIngestedHandler, PostgresProvenance, PostgresTrustPolicies, SigstoreSignatures,
    StoredAttestations, TrustRoot,
};
use vauban_registry::contract::ArtefactIngested;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const IMAGE_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const BUNDLE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
pub(crate) const BUILDER: &str = "https://ci.specs.example/builder";
pub(crate) const SOURCE: &str = "git+https://git.specs.example/app@refs/heads/main";
pub(crate) const WHILE_CERTIFIED: i64 = CERTIFIED_FROM + 3600;

pub(crate) async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn manifest(
    artifact_type: Option<&str>,
    layer: (&str, &Digest),
    subject: Option<&Digest>,
) -> Vec<u8> {
    let mut manifest = json!({
        "schemaVersion": 2,
        "mediaType": IMAGE_MANIFEST,
        "config": { "mediaType": "application/vnd.oci.empty.v1+json", "digest": format!("sha256:{}", "44".repeat(32)), "size": 2 },
        "layers": [{ "mediaType": layer.0, "digest": layer.1.to_string(), "size": 1 }],
    });
    if let Some(artifact_type) = artifact_type {
        manifest["artifactType"] = Value::from(artifact_type);
    }
    if let Some(subject) = subject {
        manifest["subject"] =
            json!({ "mediaType": IMAGE_MANIFEST, "digest": subject.to_string(), "size": 1 });
    }
    serde_json::to_vec(&manifest).expect("a JSON manifest")
}

/// An image of this spec's own, and a store holding it.
pub(crate) fn an_image() -> (Arc<MemoryStore>, Digest) {
    let store = Arc::new(MemoryStore::default());
    let layer = store.hold(format!("a layer {}", Uuid::now_v7()).into_bytes());
    let image = store.hold(manifest(
        None,
        ("application/vnd.oci.image.layer.v1.tar", &layer),
        None,
    ));
    (store, image)
}

/// `bundle` attached to `image` as cosign attaches an attestation; the attestation's digest.
pub(crate) fn attached(store: &MemoryStore, image: &Digest, bundle: Vec<u8>) -> Digest {
    let bundle = store.hold(bundle);
    store.hold(manifest(Some(BUNDLE), (BUNDLE, &bundle), Some(image)))
}

/// Records the attestation as `work` does on its push, checked against `sigstore`'s root.
pub(crate) async fn pushed(
    pool: &PgPool,
    store: &Arc<MemoryStore>,
    attestation: &Digest,
    sigstore: &OwnSigstore,
) {
    let ingested = serde_json::to_value(ArtefactIngested {
        repository: "library/app".to_owned(),
        digest: attestation.to_string(),
        media_type: IMAGE_MANIFEST.to_owned(),
        pushed_by: None,
        is_pulled_through: false,
        held_as: None,
    })
    .expect("a serialisable event");
    ArtefactIngestedHandler::new(
        StoredAttestations::new(store.clone(), Untagged),
        PostgresProvenance::new(pool.clone()),
        SigstoreSignatures::new(
            TrustRoot::from_json(&sigstore.trusted_root()).expect("the root parses"),
        ),
        Held::Somewhere,
    )
    .handle(&ingested)
    .await
    .expect("the delivery is handled");
}

/// A repository trusting `signers`.
pub(crate) async fn trusting(pool: &PgPool, signers: Vec<Signer>) -> Uuid {
    let repository = Uuid::now_v7();
    let policies = PostgresTrustPolicies::new(pool.clone());
    let current = policies
        .current(repository)
        .await
        .expect("trust is readable");
    let declared = current
        .declared(TrustDeclaration {
            signers,
            workflows: Vec::new(),
            keys: Vec::new(),
            algorithms: None,
        })
        .expect("a trustworthy declaration");
    policies
        .keep(&declared, "team/app")
        .await
        .expect("the policy is kept");
    repository
}

pub(crate) async fn read(
    pool: &PgPool,
    image: &Digest,
    repository: Uuid,
    held: Held,
) -> ProvenanceRead {
    ProvenancesUnderTrust {
        kept: PostgresProvenance::new(pool.clone()),
        held,
    }
    .provenances(&HeldUnder {
        artefact: image.to_string(),
        authority: repository,
    })
    .await
    .expect("the provenances are readable")
}

pub(crate) fn provenance(attestation: &Digest, standing: AttestationStanding) -> ProvenanceRead {
    ProvenanceRead::Attached(vec![AttachedProvenance {
        attestation_digest: attestation.to_string(),
        builder: BUILDER.to_owned(),
        source: SOURCE.to_owned(),
        standing,
    }])
}

pub(crate) fn signed_by_the_specs() -> (String, String) {
    let signer = OwnSigstore::signer();
    (signer.identity, signer.issuer)
}

#[tokio::test]
async fn a_provenance_signed_by_a_signer_the_repository_trusts_stands_trusted() {
    let (pool, sigstore) = (pool().await, OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &sigstore).await;
    let repository = trusting(&pool, vec![OwnSigstore::signer()]).await;

    let read = read(&pool, &image, repository, Held::Somewhere).await;

    let (identity, issuer) = signed_by_the_specs();
    assert_eq!(
        read,
        provenance(
            &attestation,
            AttestationStanding::Trusted { identity, issuer }
        )
    );
}

#[tokio::test]
async fn a_provenance_signed_by_a_signer_the_repository_does_not_trust_names_its_signer() {
    let (pool, sigstore) = (pool().await, OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &sigstore).await;
    let repository = trusting(&pool, Vec::new()).await;

    let read = read(&pool, &image, repository, Held::Somewhere).await;

    let (identity, issuer) = signed_by_the_specs();
    assert_eq!(
        read,
        provenance(
            &attestation,
            AttestationStanding::SignedByUntrusted { identity, issuer }
        )
    );
}

/// Has `repository` accept only `algorithms`, trusting whom it did.
async fn accepting(pool: &PgPool, repository: Uuid, algorithms: &[&str]) {
    let policies = PostgresTrustPolicies::new(pool.clone());
    let current = policies
        .current(repository)
        .await
        .expect("trust is readable");
    let declared = current
        .declared(TrustDeclaration {
            signers: current.signers.clone(),
            workflows: Vec::new(),
            keys: Vec::new(),
            algorithms: Some(algorithms.iter().map(|name| (*name).to_owned()).collect()),
        })
        .expect("a trustworthy declaration");
    policies
        .keep(&declared, "team/app")
        .await
        .expect("the policy is kept");
}

#[tokio::test]
async fn a_provenance_resting_on_an_algorithm_the_repository_does_not_accept_says_which() {
    let (pool, sigstore) = (pool().await, OwnSigstore::logging_on_p384());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &sigstore).await;
    let repository = trusting(&pool, vec![OwnSigstore::signer()]).await;

    accepting(&pool, repository, &["ecdsa-p256"]).await;
    let of_its_log = read(&pool, &image, repository, Held::Somewhere).await;
    accepting(&pool, repository, &["ecdsa-p384"]).await;
    let of_its_key = read(&pool, &image, repository, Held::Somewhere).await;

    let unaccepted = |why: &str| {
        provenance(
            &attestation,
            AttestationStanding::Unaccepted {
                why: why.to_owned(),
                is_yet_to_read: false,
            },
        )
    };
    assert_eq!(
        (of_its_log, of_its_key),
        (
            unaccepted(
                "the log that recorded its signature signs with ECDSA P-384, which the repository \
                 does not accept"
            ),
            unaccepted("it is signed with ECDSA P-256, which the repository does not accept")
        )
    );
}

#[tokio::test]
async fn a_provenance_whose_signature_does_not_hold_stands_unverified_saying_why() {
    let (pool, theirs, ours) = (pool().await, OwnSigstore::new(), OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = theirs.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &ours).await;
    let repository = trusting(&pool, vec![OwnSigstore::signer()]).await;

    let read = read(&pool, &image, repository, Held::Somewhere).await;

    assert_eq!(
        read,
        provenance(
            &attestation,
            AttestationStanding::Unverified(
                "its signature was logged by a log the trusted root does not name".to_owned()
            )
        )
    );
}

#[tokio::test]
async fn a_provenance_kept_before_its_signature_was_checked_is_verified_when_read_again() {
    let (pool, sigstore) = (pool().await, OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    sqlx::query(
        "INSERT INTO provenance_claim (artefact_digest, attestation_digest, builder, source)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(image.to_string())
    .bind(attestation.to_string())
    .bind(BUILDER)
    .bind(SOURCE)
    .execute(&pool)
    .await
    .expect("a claim is kept as it was before its signature was checked");
    pushed(&pool, &store, &attestation, &sigstore).await;
    let repository = trusting(&pool, vec![OwnSigstore::signer()]).await;

    let read = read(&pool, &image, repository, Held::Somewhere).await;

    let (identity, issuer) = signed_by_the_specs();
    assert_eq!(
        read,
        provenance(
            &attestation,
            AttestationStanding::Trusted { identity, issuer }
        )
    );
}

/// The algorithms the signature of `attestation` over `image` is kept with.
pub(crate) async fn algorithms(pool: &PgPool, image: &Digest, attestation: &Digest) -> Value {
    sqlx::query_scalar(
        "SELECT jsonb_build_object('key', key_algorithm, 'log', log_algorithm)
           FROM provenance_claim WHERE artefact_digest = $1 AND attestation_digest = $2",
    )
    .bind(image.to_string())
    .bind(attestation.to_string())
    .fetch_one(pool)
    .await
    .expect("the claims are readable")
}

#[tokio::test]
async fn a_provenance_is_kept_with_the_algorithms_of_its_signer_s_key_and_of_its_log() {
    let (pool, sigstore) = (pool().await, OwnSigstore::logging_on_p384());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);

    pushed(&pool, &store, &attestation, &sigstore).await;

    assert_eq!(
        algorithms(&pool, &image, &attestation).await,
        json!({ "key": "ecdsa-p256", "log": "ecdsa-p384" })
    );
}

#[tokio::test]
async fn a_provenance_kept_before_takes_its_algorithms_when_read_again_and_is_not_judged_anew() {
    let (pool, sigstore) = (pool().await, OwnSigstore::logging_on_p384());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &sigstore).await;
    sqlx::query(
        "UPDATE provenance_claim SET key_algorithm = NULL, log_algorithm = NULL
          WHERE artefact_digest = $1",
    )
    .bind(image.to_string())
    .execute(&pool)
    .await
    .expect("the claim is as a release before this one kept it");
    let before = revision(&pool, &image).await;

    pushed(&pool, &store, &attestation, &sigstore).await;

    assert_eq!(
        (
            algorithms(&pool, &image, &attestation).await,
            revision(&pool, &image).await
        ),
        (json!({ "key": "ecdsa-p256", "log": "ecdsa-p384" }), before)
    );
}

pub(crate) async fn revision(pool: &PgPool, image: &Digest) -> i64 {
    PostgresProvenance::new(pool.clone())
        .revision(&image.to_string())
        .await
        .expect("the revision is readable")
}

#[tokio::test]
async fn an_image_with_no_provenance_has_none_attached() {
    let pool = pool().await;
    let (_, image) = an_image();

    let read = read(&pool, &image, Uuid::now_v7(), Held::Somewhere).await;

    assert_eq!(read, ProvenanceRead::Attached(Vec::new()));
}

#[tokio::test]
async fn a_package_has_its_provenance_unread() {
    let pool = pool().await;
    let (_, tarball) = an_image();

    let read = read(&pool, &tarball, Uuid::now_v7(), Held::AsAnNpmPackage).await;

    assert_eq!(read, ProvenanceRead::NotReadForPackages);
}

#[tokio::test]
async fn what_a_kept_provenance_claims_cannot_be_rewritten_by_the_application() {
    let (pool, sigstore) = (pool().await, OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &sigstore).await;

    let rewritten = sqlx::query(
        "UPDATE provenance_claim SET builder = 'https://elsewhere.example/builder'
          WHERE artefact_digest = $1",
    )
    .bind(image.to_string())
    .execute(&pool)
    .await;

    let refused = rewritten.expect_err("the application may not rewrite a claim");
    assert_eq!(
        refused
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("42501")
    );
}

#[tokio::test]
async fn a_kept_provenance_names_who_signed_it_whatever_a_repository_trusts() {
    let (pool, sigstore) = (pool().await, OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &sigstore).await;

    let kept = PostgresProvenance::new(pool.clone())
        .kept(&image.to_string())
        .await
        .expect("the provenances are readable");

    assert_eq!(
        kept,
        vec![KeptProvenance {
            algorithms: Some(SignatureAlgorithms {
                key: "ecdsa-p256".to_owned(),
                log: "ecdsa-p256".to_owned(),
            }),
            attestation_digest: attestation.to_string(),
            builder: BUILDER.to_owned(),
            source: SOURCE.to_owned(),
            signature: ProvenanceSignature::Verified(OwnSigstore::signer()),
        }]
    );
}

#[tokio::test]
async fn a_provenance_kept_before_signatures_were_checked_is_kept_unchecked() {
    let pool = pool().await;
    let (_, image) = an_image();
    let attestation = format!("sha256:{}", "ab".repeat(32));
    sqlx::query(
        "INSERT INTO provenance_claim (artefact_digest, attestation_digest, builder, source)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(image.to_string())
    .bind(&attestation)
    .bind(BUILDER)
    .bind(SOURCE)
    .execute(&pool)
    .await
    .expect("a claim is kept as it was before its signature was checked");

    let kept = PostgresProvenance::new(pool.clone())
        .kept(&image.to_string())
        .await
        .expect("the provenances are readable");

    assert_eq!(
        kept,
        vec![KeptProvenance {
            algorithms: None,
            attestation_digest: attestation,
            builder: BUILDER.to_owned(),
            source: SOURCE.to_owned(),
            signature: ProvenanceSignature::Unchecked,
        }]
    );
}

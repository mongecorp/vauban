//! A provenance refused because the trusted root did not know its log or its authority is checked
//! again under another root; one verified before stays as it was judged.

use std::sync::Arc;

use serde_json::json;
use sqlx::PgPool;
use vauban_provenance::application::check_provenances_again;
use vauban_provenance::contract::{AttestationStanding, ProvenanceRead};
use vauban_provenance::infrastructure::{
    PostgresProvenance, SigstoreSignatures, StoredAttestations, TrustRoot,
};
use vauban_storage::contract::Digest;

use crate::own_sigstore::{OwnSigstore, slsa_provenance};
use crate::provenance_standings::{
    BUILDER, SOURCE, WHILE_CERTIFIED, algorithms, an_image, attached, pool, provenance, pushed,
    read, revision, signed_by_the_specs, trusting,
};
use crate::support::{Held, MemoryStore, Untagged};

/// Smaller than what the database holds, so that a run reads more than one page.
const BATCH: usize = 1;

async fn check_again_under(sigstore: &OwnSigstore, store: &Arc<MemoryStore>, pool: &PgPool) {
    check_provenances_again(
        &PostgresProvenance::new(pool.clone()),
        &StoredAttestations::new(store.clone(), Untagged),
        &SigstoreSignatures::new(
            TrustRoot::from_json(&sigstore.trusted_root()).expect("the root parses"),
        ),
        BATCH,
    )
    .await
    .expect("the refused provenances are checked again");
}

/// How the provenances of `image` stand where the specs' own signer is trusted.
async fn standing(pool: &PgPool, image: &Digest) -> ProvenanceRead {
    let repository = trusting(pool, vec![OwnSigstore::signer()]).await;
    read(pool, image, repository, Held::Somewhere).await
}

fn trusted(attestation: &Digest) -> ProvenanceRead {
    let (identity, issuer) = signed_by_the_specs();
    provenance(
        attestation,
        AttestationStanding::Trusted { identity, issuer },
    )
}

#[tokio::test]
async fn a_provenance_whose_log_was_unknown_is_verified_once_the_root_knows_it() {
    let (pool, theirs, ours) = (pool().await, OwnSigstore::new(), OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = theirs.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &ours).await;

    check_again_under(&theirs, &store, &pool).await;

    assert_eq!(standing(&pool, &image).await, trusted(&attestation));
}

#[tokio::test]
async fn a_provenance_verified_before_stays_verified_under_a_root_that_does_not_know_its_log() {
    let (pool, sigstore, stranger) = (pool().await, OwnSigstore::new(), OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = sigstore.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &sigstore).await;

    check_again_under(&stranger, &store, &pool).await;

    assert_eq!(standing(&pool, &image).await, trusted(&attestation));
}

#[tokio::test]
async fn checking_a_provenance_anew_moves_its_image_s_revision() {
    let (pool, theirs, ours) = (pool().await, OwnSigstore::new(), OwnSigstore::new());
    let (store, image) = an_image();
    let bundle = theirs.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &ours).await;
    let before = revision(&pool, &image).await;

    check_again_under(&theirs, &store, &pool).await;

    assert!(revision(&pool, &image).await > before);
}

#[tokio::test]
async fn a_provenance_verified_once_the_root_knows_its_log_takes_its_algorithms() {
    let (pool, theirs, ours) = (
        pool().await,
        OwnSigstore::logging_on_p384(),
        OwnSigstore::new(),
    );
    let (store, image) = an_image();
    let bundle = theirs.attested(&slsa_provenance(&image, BUILDER, SOURCE), WHILE_CERTIFIED);
    let attestation = attached(&store, &image, bundle);
    pushed(&pool, &store, &attestation, &ours).await;

    check_again_under(&theirs, &store, &pool).await;

    assert_eq!(
        algorithms(&pool, &image, &attestation).await,
        json!({ "key": "ecdsa-p256", "log": "ecdsa-p384" })
    );
}

#[tokio::test]
async fn a_provenance_kept_before_its_bundle_was_named_is_passed_over_until_it_is_read_again() {
    let (pool, sigstore) = (pool().await, OwnSigstore::new());
    let (store, image) = an_image();
    let attestation = format!("sha256:{}", "cd".repeat(32));
    sqlx::query(
        "INSERT INTO provenance_claim
                (artefact_digest, attestation_digest, builder, source, trusted_root, refusal)
         VALUES ($1, $2, $3, $4, 'an earlier root', 'unknown-log')",
    )
    .bind(image.to_string())
    .bind(&attestation)
    .bind(BUILDER)
    .bind(SOURCE)
    .execute(&pool)
    .await
    .expect("a claim is kept as a release before this one kept it");

    check_again_under(&sigstore, &store, &pool).await;

    let attestation: Digest = attestation.parse().expect("a digest");
    assert_eq!(
        standing(&pool, &image).await,
        provenance(
            &attestation,
            AttestationStanding::Unverified(
                "its signature was logged by a log the trusted root does not name".to_owned()
            )
        )
    );
}

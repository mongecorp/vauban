//! A signature refused because the trusted root did not know its log or its authority is checked
//! again under another root; one refused for any other reason, or accepted, stays as it was judged.

use std::sync::Arc;

use serde_json::{Value, json};
use sqlx::PgPool;
use vauban_provenance::application::check_signatures_again;
use vauban_provenance::infrastructure::{
    PostgresProvenance, SigstoreSignatures, StoredAttestations, TrustRoot,
};

use crate::own_sigstore::{CERTIFIED_FROM, OwnSigstore, digest_of};
use crate::signatures_pushed::{
    BUNDLE, COSIGN_RELEASE, GOOGLE, SIGNED_IMAGE, Signed, TRUSTED_ROOT, TRUSTED_ROOT_DIGEST,
    algorithms, another_image, checked_against, deliver_under, forget_algorithms, kept, pool,
    signed,
};
use crate::support::{MemoryStore, Untagged};

/// The log and the authority the fixture was made under, in Sigstore's trusted root.
const LOG: (&str, usize) = ("tlogs", 0);
const AUTHORITY: (&str, usize) = ("certificateAuthorities", 1);

/// Smaller than what one spec refuses, so that a run reads more than one page.
const BATCH: usize = 1;

/// Sigstore's trusted root, as it was before it named `entry`.
fn root_without((kind, at): (&str, usize)) -> Vec<u8> {
    let mut root: Value = serde_json::from_slice(TRUSTED_ROOT).expect("the trusted root is JSON");
    let entries = root[kind].as_array_mut().expect("a list of entries");
    if entries.len() == 1 {
        let mut stranger = entries[at].clone();
        stranger["logId"]["keyId"] = json!("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        entries.push(stranger);
    }
    entries.remove(at);
    serde_json::to_vec(&root).expect("JSON serialises")
}

async fn check_again_under(trusted_root: &[u8], store: &Arc<MemoryStore>, pool: &PgPool) {
    check_signatures_again(
        &PostgresProvenance::new(pool.clone()),
        &StoredAttestations::new(store.clone(), Untagged),
        &SigstoreSignatures::new(TrustRoot::from_json(trusted_root).expect("the root parses")),
        BATCH,
    )
    .await
    .expect("the refused signatures are checked again");
}

async fn refused_without(entry: (&str, usize), pool: &PgPool) -> Signed {
    let signed = signed(SIGNED_IMAGE, BUNDLE);
    deliver_under(&signed, pool, &root_without(entry)).await;
    signed
}

fn verified() -> Option<Value> {
    Some(json!({ "identity": COSIGN_RELEASE, "issuer": GOOGLE, "refusal": null }))
}

#[tokio::test]
async fn a_signature_whose_log_was_unknown_is_verified_once_the_root_knows_it() {
    let pool = pool().await;
    let signed = refused_without(LOG, &pool).await;
    let before = kept(&pool, SIGNED_IMAGE, &signed.signature).await;

    check_again_under(TRUSTED_ROOT, &signed.store, &pool).await;

    assert_eq!(before.expect("a kept signature")["refusal"], "unknown-log");
    assert_eq!(
        kept(&pool, SIGNED_IMAGE, &signed.signature).await,
        verified()
    );
}

#[tokio::test]
async fn a_signature_whose_authority_was_unknown_is_verified_once_the_root_knows_it() {
    let pool = pool().await;
    let signed = refused_without(AUTHORITY, &pool).await;
    let before = kept(&pool, SIGNED_IMAGE, &signed.signature).await;

    check_again_under(TRUSTED_ROOT, &signed.store, &pool).await;

    assert_eq!(
        before.expect("a kept signature")["refusal"],
        "unknown-authority"
    );
    assert_eq!(
        kept(&pool, SIGNED_IMAGE, &signed.signature).await,
        verified()
    );
}

#[tokio::test]
async fn a_signature_verified_once_the_root_knows_its_log_takes_its_algorithms() {
    let pool = pool().await;
    let signed = refused_without(LOG, &pool).await;

    check_again_under(TRUSTED_ROOT, &signed.store, &pool).await;

    assert_eq!(
        algorithms(&pool, SIGNED_IMAGE, &signed.signature).await,
        json!({ "key": "ecdsa-p256", "log": "ecdsa-p256" })
    );
}

#[tokio::test]
async fn a_signature_still_unknown_is_kept_as_refused_by_the_root_it_was_checked_against_last() {
    let pool = pool().await;
    let signed = refused_without(LOG, &pool).await;
    let mut reformatted = root_without(LOG);
    reformatted.push(b'\n');

    check_again_under(&reformatted, &signed.store, &pool).await;

    let last = SigstoreSignatures::new(TrustRoot::from_json(&reformatted).expect("a root"));
    assert_eq!(
        checked_against(&pool, SIGNED_IMAGE, &signed.signature)
            .await
            .expect("a kept signature")["trusted_root"],
        vauban_provenance::application::port::SignatureChecks::trusted_root(&last)
    );
    assert_eq!(
        kept(&pool, SIGNED_IMAGE, &signed.signature)
            .await
            .expect("a kept signature")["refusal"],
        "unknown-log"
    );
}

#[tokio::test]
async fn a_signature_refused_for_another_reason_is_not_checked_again() {
    let pool = pool().await;
    let subject = another_image();
    let signed = signed(&subject, BUNDLE);
    deliver_under(&signed, &pool, TRUSTED_ROOT).await;

    check_again_under(&root_without(LOG), &signed.store, &pool).await;

    let kept = checked_against(&pool, &subject, &signed.signature).await;
    assert_eq!(
        kept.expect("a kept signature")["trusted_root"],
        TRUSTED_ROOT_DIGEST
    );
}

#[tokio::test]
async fn a_signature_accepted_before_stays_accepted_under_a_root_that_does_not_know_its_log() {
    let pool = pool().await;
    let signed = signed(SIGNED_IMAGE, BUNDLE);
    deliver_under(&signed, &pool, TRUSTED_ROOT).await;

    check_again_under(&root_without(LOG), &signed.store, &pool).await;

    assert_eq!(
        kept(&pool, SIGNED_IMAGE, &signed.signature).await,
        verified()
    );
}

#[tokio::test]
async fn a_signature_kept_before_stays_without_algorithms_once_its_log_is_unknown() {
    let pool = pool().await;
    let sigstore = OwnSigstore::new();
    let artefact = uuid::Uuid::now_v7().to_string();
    let subject = digest_of(artefact.as_bytes()).to_string();
    let signed = signed(
        &subject,
        &sigstore.signed(artefact.as_bytes(), CERTIFIED_FROM + 3600),
    );
    deliver_under(&signed, &pool, &sigstore.trusted_root()).await;
    forget_algorithms(&pool, &subject).await;

    deliver_under(&signed, &pool, &OwnSigstore::new().trusted_root()).await;

    assert_eq!(
        (
            algorithms(&pool, &subject, &signed.signature).await,
            kept(&pool, &subject, &signed.signature)
                .await
                .expect("a kept signature")["refusal"]
                .clone()
        ),
        (json!({ "key": null, "log": null }), Value::Null)
    );
}

#[tokio::test]
async fn a_signature_whose_bundle_is_gone_stays_as_it_was_judged() {
    let pool = pool().await;
    let signed = refused_without(LOG, &pool).await;

    check_again_under(TRUSTED_ROOT, &Arc::new(MemoryStore::default()), &pool).await;

    assert_eq!(
        kept(&pool, SIGNED_IMAGE, &signed.signature)
            .await
            .expect("a kept signature")["refusal"],
        "unknown-log"
    );
}

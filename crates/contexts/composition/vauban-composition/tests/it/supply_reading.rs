//! Whether composition is still to read what refers to an artefact: an SBOM pushed for it, or the
//! change of that SBOM's provenance once its signature is read.

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::contract::SupplyReading;
use vauban_composition::infrastructure::{COMPOSITION, PostgresCompositionRecords};
use vauban_provenance::contract::PROVENANCE_CHANGED;
use vauban_registry::contract::ARTEFACT_INGESTED;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique_digest() -> Digest {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
        .parse()
        .expect("a well-formed digest")
}

/// That an event of `topic` naming `sbom` under `field` is owed to composition, its delivery parked
/// or not: due only later, so no `work` running beside this takes it.
async fn owed(pool: &PgPool, topic: &str, field: &str, sbom: &Digest, is_parked: bool) {
    let event = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, $2, jsonb_build_object($3::text, $4::text), now() + interval '1 hour')",
    )
    .bind(event)
    .bind(topic)
    .bind(field)
    .bind(sbom.to_string())
    .execute(pool)
    .await
    .expect("the event is kept");
    sqlx::query(
        "INSERT INTO outbox_delivery (event_id, subscriber, topic, available_at, parked_at)
         VALUES ($1, $2, $3, now() + interval '1 hour', CASE WHEN $4 THEN now() END)",
    )
    .bind(event)
    .bind(COMPOSITION)
    .bind(topic)
    .bind(is_parked)
    .execute(pool)
    .await
    .expect("the delivery is kept");
}

async fn is_unread(pool: &PgPool, sbom: &Digest) -> bool {
    PostgresCompositionRecords::new(pool.clone())
        .is_any_unread(std::slice::from_ref(sbom))
        .await
        .expect("the outbox is readable")
}

#[tokio::test]
async fn an_sbom_composition_is_still_to_read_is_unread() {
    let (pool, sbom) = (pool().await, unique_digest());
    owed(&pool, ARTEFACT_INGESTED, "digest", &sbom, false).await;

    assert!(is_unread(&pool, &sbom).await);
}

#[tokio::test]
async fn an_sbom_whose_change_of_provenance_composition_is_still_to_handle_is_unread() {
    let (pool, sbom) = (pool().await, unique_digest());
    owed(&pool, PROVENANCE_CHANGED, "artefact", &sbom, false).await;

    assert!(is_unread(&pool, &sbom).await);
}

#[tokio::test]
async fn an_sbom_whose_change_of_provenance_was_given_up_on_is_read() {
    let (pool, sbom) = (pool().await, unique_digest());
    owed(&pool, PROVENANCE_CHANGED, "artefact", &sbom, true).await;

    assert!(!is_unread(&pool, &sbom).await);
}

#[tokio::test]
async fn an_sbom_composition_owes_nothing_of_is_read() {
    assert!(!is_unread(&pool().await, &unique_digest()).await);
}

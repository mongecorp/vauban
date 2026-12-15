//! Granting a waiver schedules, in its transaction, the event its expiry is taken out by.

use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::PrincipalId;
use vauban_policy::application::port::Waivers;
use vauban_policy::domain::{Waiver, WaiverRequest, WaiverScope};
use vauban_policy::infrastructure::postgres::PostgresWaivers;
use vauban_policy_contract::WAIVER_EXPIRY_REACHED;

use crate::verdict_inputs_published::pool;

fn waiver_until(expires_at: OffsetDateTime) -> Waiver {
    Waiver::grant(
        WaiverRequest {
            advisory: format!("CVE-2026-{}", Uuid::now_v7().simple()),
            scope: WaiverScope::Component {
                component: "pkg:npm/expiring@1.0.0".to_owned(),
            },
            authority: Uuid::now_v7(),
            justification: "Not reachable from the service".to_owned(),
            expires_at,
        },
        OffsetDateTime::now_utc(),
    )
    .expect("a justified waiver within the cap")
}

#[tokio::test]
async fn granting_a_waiver_schedules_its_expiry_for_the_moment_it_expires() {
    let pool = pool().await;
    let expires_at = (OffsetDateTime::now_utc() + Duration::days(7))
        .replace_nanosecond(0)
        .expect("zero nanoseconds is a valid time");
    let waiver = waiver_until(expires_at);
    PostgresWaivers::new(pool.clone())
        .keep(&waiver, PrincipalId::from_uuid(Uuid::now_v7()))
        .await
        .expect("the waiver is kept");
    let scheduled: Vec<OffsetDateTime> = sqlx::query_scalar(
        "SELECT available_at FROM outbox WHERE topic = $1 AND payload->>'waiver' = $2::text",
    )
    .bind(WAIVER_EXPIRY_REACHED)
    .bind(waiver.id)
    .fetch_all(&pool)
    .await
    .expect("the outbox is readable");
    assert_eq!(scheduled, vec![expires_at]);
}

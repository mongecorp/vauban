//! A waiver of a CVE, judged on the records the feeds publish for it.

use sqlx::PgPool;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::PrincipalId;
use vauban_policy::application::port::Waivers;
use vauban_policy::domain::{Waiver, WaiverRequest, WaiverScope};
use vauban_policy::infrastructure::postgres::PostgresWaivers;
use vauban_policy_contract::PullDecision;

use crate::own_database::OwnDatabase;
use crate::unlisted_advisories::{
    AUTHORITY, REPOSITORY, critical_is_refused, holding_left_pad, maintained, pulled,
};

const WAIVED: &str = "CVE-2026-1234";

/// A distribution's record against `left-pad`, coming from `upstream`, as modified on `day`.
fn coming_from(upstream: &[&str], day: u8) -> String {
    serde_json::json!({
        "id": "DISTRIBUTION-2026-1",
        "modified": format!("2026-11-{day}T10:00:00Z"),
        "upstream": upstream,
        "affected": [{
            "package": { "ecosystem": "npm", "name": "left-pad" },
            "ranges": [{
                "type": "SEMVER",
                "events": [{ "introduced": "0" }, { "fixed": "1.0.1" }],
            }],
        }],
    })
    .to_string()
}

/// An install refusing critical findings, where [`WAIVED`] is waived before any record names it.
async fn waiving_first() -> (OwnDatabase, PgPool) {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    critical_is_refused(&pool).await;
    let now = OffsetDateTime::now_utc();
    let request = WaiverRequest {
        advisory: WAIVED.to_owned(),
        scope: WaiverScope::Repository {
            repository: REPOSITORY.to_owned(),
        },
        authority: AUTHORITY,
        justification: "Not reachable from the service".to_owned(),
        expires_at: now + Duration::days(7),
    };
    let waiver = Waiver::grant(request, now).expect("a justified waiver");
    PostgresWaivers::new(pool.clone())
        .keep(&waiver, PrincipalId::from_uuid(Uuid::now_v7()))
        .await
        .expect("the waiver is kept");
    (database, pool)
}

#[tokio::test]
async fn an_image_is_pulled_whose_only_finding_comes_from_a_cve_waived_before_its_record_was_published()
 {
    let (database, pool) = waiving_first().await;
    maintained(&database, &[coming_from(&[WAIVED], 28)], &[]);
    let image = holding_left_pad(&pool).await;

    assert_eq!(pulled(&pool, &image).await, PullDecision::Serve);
}

#[tokio::test]
async fn an_image_is_refused_whose_finding_comes_from_another_cve_too() {
    let (database, pool) = waiving_first().await;
    maintained(
        &database,
        &[coming_from(&[WAIVED, "CVE-2026-9999"], 28)],
        &[],
    );
    let image = holding_left_pad(&pool).await;

    assert!(matches!(
        pulled(&pool, &image).await,
        PullDecision::Refuse(_)
    ));
}

#[tokio::test]
async fn an_image_judged_again_is_refused_once_its_record_comes_from_another_cve_too() {
    let (database, pool) = waiving_first().await;
    maintained(&database, &[coming_from(&[WAIVED], 28)], &[]);
    let image = holding_left_pad(&pool).await;
    assert_eq!(pulled(&pool, &image).await, PullDecision::Serve);
    maintained(
        &database,
        &[coming_from(&[WAIVED, "CVE-2026-9999"], 29)],
        &[],
    );
    database.as_superuser("DELETE FROM vauban.verdict").await;

    assert!(matches!(
        pulled(&pool, &image).await,
        PullDecision::Refuse(_)
    ));
}

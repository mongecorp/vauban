use sqlx::PgPool;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use uuid::Uuid;
use vauban_identity_contract::PrincipalId;
use vauban_policy::application::port::Waivers;
use vauban_policy::domain::{Waiver, WaiverRequest, WaiverScope};
use vauban_policy::infrastructure::postgres::PostgresWaivers;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const NOW: OffsetDateTime = datetime!(2026-12-06 12:00 UTC);

/// The waiver set is one for the whole install, so these tests take turns.
static THE_WAIVER_SET: Mutex<()> = Mutex::const_new(());

async fn waivers() -> PostgresWaivers {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts");
    PostgresWaivers::new(pool)
}

fn granted_until(expires_at: OffsetDateTime) -> Waiver {
    Waiver::grant(
        WaiverRequest {
            advisory: format!("CVE-{}", Uuid::now_v7().simple()),
            scope: WaiverScope::Artefact {
                artefact: format!("sha256:{}", Uuid::now_v7().simple()),
            },
            authority: uuid::Uuid::nil(),
            justification: "Not reachable from the service".to_owned(),
            expires_at,
        },
        NOW - Duration::days(1),
    )
    .expect("a justified waiver within the cap")
}

fn alice() -> PrincipalId {
    PrincipalId::from_uuid(Uuid::now_v7())
}

#[tokio::test]
async fn keeping_a_waiver_bumps_the_waiver_set_version() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let before = waivers.current_version().await.unwrap();
    let after = waivers
        .keep(&granted_until(NOW + Duration::days(7)), alice())
        .await
        .unwrap();
    assert_eq!(after, before + 1);
}

#[tokio::test]
async fn a_kept_waiver_reads_back_with_its_scope_and_justification() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let waiver = granted_until(NOW + Duration::days(7));
    waivers.keep(&waiver, alice()).await.unwrap();
    let live = waivers.live(NOW).await.unwrap();
    assert!(live.contains(&waiver));
}

#[tokio::test]
async fn revoking_a_waiver_takes_it_out_and_bumps_the_version() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let waiver = granted_until(NOW + Duration::days(7));
    let kept = waivers.keep(&waiver, alice()).await.unwrap();
    let revoked = waivers.revoke(waiver.id, alice(), NOW).await.unwrap();
    assert_eq!(
        (revoked, waivers.live(NOW).await.unwrap().contains(&waiver)),
        (kept + 1, false)
    );
}

#[tokio::test]
async fn lapsing_takes_out_the_expired_waivers_and_bumps_the_version_once() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let expired = granted_until(NOW + Duration::hours(1));
    let kept = waivers.keep(&expired, alice()).await.unwrap();
    let later = NOW + Duration::hours(2);
    let lapsed = waivers.lapse(later).await.unwrap();
    assert_eq!(
        (
            lapsed.contains(&expired),
            waivers.current_version().await.unwrap()
        ),
        (true, kept + 1)
    );
}

#[tokio::test]
async fn lapsing_with_nothing_expired_keeps_the_version() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    waivers
        .lapse(datetime!(1970-01-01 00:00 UTC))
        .await
        .unwrap();
    let version = waivers.current_version().await.unwrap();
    waivers
        .lapse(datetime!(1970-01-01 00:00 UTC))
        .await
        .unwrap();
    assert_eq!(waivers.current_version().await.unwrap(), version);
}

#[tokio::test]
async fn waivers_expiring_within_a_window_are_listed_before_they_lapse() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let soon = granted_until(NOW + Duration::days(2));
    let later = granted_until(NOW + Duration::days(30));
    waivers.keep(&soon, alice()).await.unwrap();
    waivers.keep(&later, alice()).await.unwrap();
    let expiring = waivers
        .expiring_within(NOW, Duration::days(7))
        .await
        .unwrap();
    assert_eq!(
        (expiring.contains(&soon), expiring.contains(&later)),
        (true, false)
    );
}

use sqlx::PgPool;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;
use uuid::Uuid;
use vauban_identity_contract::PrincipalId;
use vauban_policy::application::port::{WaiverCounts, WaiverListing, WaiverRegister, Waivers};
use vauban_policy::contract::ExpiringWaivers;
use vauban_policy::domain::{RegisteredWaiver, Waiver, WaiverEnd, WaiverRequest, WaiverScope};
use vauban_policy::infrastructure::postgres::PostgresWaivers;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
/// A moment the real clock will not reach: nothing lapses a waiver these tests keep in force.
const NOW: OffsetDateTime = datetime!(2200-01-01 12:00 UTC);

/// The waiver set is one for the whole install, so these tests take turns.
static THE_WAIVER_SET: Mutex<()> = Mutex::const_new(());

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn waivers() -> PostgresWaivers {
    PostgresWaivers::new(pool().await)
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

fn granted_for(scope: WaiverScope) -> Waiver {
    Waiver::grant(
        WaiverRequest {
            advisory: format!("CVE-{}", Uuid::now_v7().simple()),
            scope,
            authority: uuid::Uuid::nil(),
            justification: "Not reachable from the service".to_owned(),
            expires_at: NOW + Duration::days(7),
        },
        NOW - Duration::days(1),
    )
    .expect("a justified waiver within the cap")
}

async fn reads_back(waiver: &Waiver) -> bool {
    let waivers = waivers().await;
    waivers.keep(waiver, alice()).await.unwrap();
    waivers.live(NOW).await.unwrap().contains(waiver)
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
async fn lapsing_takes_out_the_expired_waivers_and_moves_the_version_on() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let expired = granted_at_until(LONG_AGO, LONG_AGO + Duration::hours(1));
    let kept = waivers.keep(&expired, alice()).await.unwrap();

    waivers.lapse(LONG_AGO + Duration::hours(2)).await.unwrap();

    assert!(matches!(
        (
            registered(&waivers, &expired)
                .await
                .and_then(|registered| registered.ended),
            waivers.current_version().await.unwrap() > kept,
        ),
        (Some(WaiverEnd::Lapsed { .. }), true)
    ));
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

#[tokio::test]
async fn a_waiver_reads_back_with_the_records_its_advisory_named() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waiver = granted_until(NOW + Duration::days(30)).naming(vec![
        "GHSA-aaaa-bbbb-cccc".to_owned(),
        "DSA-5000-1".to_owned(),
    ]);

    assert!(reads_back(&waiver).await);
}

#[tokio::test]
async fn a_waiver_kept_without_its_records_reads_back_as_naming_its_own_advisory() {
    let _turn = THE_WAIVER_SET.lock().await;
    let pool = pool().await;
    let waiver =
        granted_until(NOW + Duration::days(30)).naming(vec!["GHSA-aaaa-bbbb-cccc".to_owned()]);
    PostgresWaivers::new(pool.clone())
        .keep(&waiver, alice())
        .await
        .unwrap();
    sqlx::query("UPDATE waiver SET records = NULL WHERE id = $1")
        .bind(waiver.id)
        .execute(&pool)
        .await
        .expect("a waiver as the previous release keeps it");

    let read: Vec<Vec<String>> = PostgresWaivers::new(pool)
        .live(NOW)
        .await
        .unwrap()
        .into_iter()
        .filter(|live| live.id == waiver.id)
        .map(|live| live.records)
        .collect();

    assert_eq!(read, [vec![waiver.advisory]]);
}

#[tokio::test]
async fn a_finding_waiver_reads_back_with_its_artefact_and_component() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waiver = granted_for(WaiverScope::Finding {
        artefact: format!("sha256:{}", Uuid::now_v7().simple()),
        component: "pkg:npm/left-pad@1.0.0".to_owned(),
    });
    assert!(reads_back(&waiver).await);
}

#[tokio::test]
async fn a_repository_waiver_reads_back_with_its_repository() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waiver = granted_for(WaiverScope::Repository {
        repository: format!("team/{}", Uuid::now_v7().simple()),
    });
    assert!(reads_back(&waiver).await);
}

#[tokio::test]
async fn a_component_waiver_reads_back_with_its_component() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waiver = granted_for(WaiverScope::Component {
        component: format!("pkg:npm/{}@1.0.0", Uuid::now_v7().simple()),
    });
    assert!(reads_back(&waiver).await);
}

async fn registered(waivers: &PostgresWaivers, waiver: &Waiver) -> Option<RegisteredWaiver> {
    waivers.registered(waiver.id).await.unwrap()
}

#[tokio::test]
async fn a_waiver_in_force_is_registered_without_an_end() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let waiver = granted_until(NOW + Duration::days(7));
    waivers.keep(&waiver, alice()).await.unwrap();
    assert_eq!(
        registered(&waivers, &waiver).await,
        Some(RegisteredWaiver {
            waiver,
            ended: None
        })
    );
}

#[tokio::test]
async fn a_revoked_waiver_stays_registered_with_when_it_was_revoked() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let waiver = granted_until(NOW + Duration::days(7));
    waivers.keep(&waiver, alice()).await.unwrap();
    waivers.revoke(waiver.id, alice(), NOW).await.unwrap();
    assert_eq!(
        registered(&waivers, &waiver)
            .await
            .and_then(|registered| registered.ended),
        Some(WaiverEnd::Revoked { at: NOW })
    );
}

#[tokio::test]
async fn a_lapsed_waiver_stays_registered_with_when_it_lapsed() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let waiver = granted_at_until(LONG_AGO, LONG_AGO + Duration::hours(1));
    waivers.keep(&waiver, alice()).await.unwrap();

    waivers.lapse(LONG_AGO + Duration::hours(2)).await.unwrap();

    assert!(matches!(
        registered(&waivers, &waiver)
            .await
            .and_then(|registered| registered.ended),
        Some(WaiverEnd::Lapsed { at }) if at > waiver.expires_at
    ));
}

/// A moment of its own, far past every other test's waivers and ten notices from any other
/// count's, so a count around it is this test's.
fn a_moment_of_its_own(slot: i32) -> OffsetDateTime {
    datetime!(2100-01-01 00:00 UTC) + Waiver::NOTICE * (10 * slot)
}

/// Before every other test's waivers, so lapsing up to it lapses only this test's.
const LONG_AGO: OffsetDateTime = datetime!(1900-01-01 00:00 UTC);

/// A waiver granted the day before `now`, expiring at `expires_at`.
fn granted_at_until(now: OffsetDateTime, expires_at: OffsetDateTime) -> Waiver {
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
        now - Duration::days(1),
    )
    .expect("a justified waiver within the cap")
}

#[tokio::test]
async fn counts_the_waivers_lapsing_within_the_notice() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let now = a_moment_of_its_own(1);
    let before = waivers.waivers_expiring(now).await.unwrap();

    waivers
        .keep(&granted_at_until(now, now + Duration::days(2)), alice())
        .await
        .unwrap();
    waivers
        .keep(&granted_at_until(now, now + Duration::days(30)), alice())
        .await
        .unwrap();

    assert_eq!(waivers.waivers_expiring(now).await.unwrap(), before + 1);
}

#[tokio::test]
async fn a_waiver_lapsing_exactly_at_the_end_of_the_notice_is_counted() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let now = a_moment_of_its_own(2);
    let before = waivers.waivers_expiring(now).await.unwrap();

    waivers
        .keep(&granted_at_until(now, now + Waiver::NOTICE), alice())
        .await
        .unwrap();

    assert_eq!(waivers.waivers_expiring(now).await.unwrap(), before + 1);
}

#[tokio::test]
async fn a_waiver_expiring_exactly_now_is_not_counted() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let now = a_moment_of_its_own(3);
    let before = waivers.waivers_expiring(now).await.unwrap();

    waivers
        .keep(&granted_at_until(now, now), alice())
        .await
        .unwrap();

    assert_eq!(waivers.waivers_expiring(now).await.unwrap(), before);
}

#[tokio::test]
async fn a_revoked_waiver_is_not_counted() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let now = a_moment_of_its_own(4);
    let before = waivers.waivers_expiring(now).await.unwrap();
    let waiver = granted_at_until(now, now + Duration::days(2));
    waivers.keep(&waiver, alice()).await.unwrap();

    waivers.revoke(waiver.id, alice(), now).await.unwrap();

    assert_eq!(waivers.waivers_expiring(now).await.unwrap(), before);
}

#[tokio::test]
async fn a_lapsed_waiver_is_not_counted() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let now = LONG_AGO;
    let before = waivers.waivers_expiring(now).await.unwrap();
    waivers
        .keep(&granted_at_until(now, now + Duration::days(2)), alice())
        .await
        .unwrap();

    waivers.lapse(now + Duration::days(3)).await.unwrap();

    assert_eq!(waivers.waivers_expiring(now).await.unwrap(), before);
}

#[tokio::test]
async fn reads_the_waivers_in_force_with_the_version_of_the_set_they_make() {
    let _turn = THE_WAIVER_SET.lock().await;
    let (waivers, waiver) = (waivers().await, granted_until(NOW + Duration::days(7)));
    let granted_as = waivers.keep(&waiver, alice()).await.unwrap();

    let (version, live) = waivers.current(NOW).await.unwrap();

    assert!(version >= granted_as && live.contains(&waiver));
}

/// Keeps waivers of one authority of their own: one in force, one past its expiry, one revoked.
async fn one_of_each(waivers: &PostgresWaivers) -> (Uuid, [Uuid; 3]) {
    let authority = Uuid::now_v7();
    let kept = [
        NOW + Duration::days(7),
        NOW - Duration::hours(1),
        NOW + Duration::days(9),
    ]
    .map(|expires_at| Waiver {
        authority,
        ..granted_at_until(NOW, expires_at)
    });
    for waiver in &kept {
        waivers.keep(waiver, alice()).await.unwrap();
    }
    waivers.revoke(kept[2].id, alice(), NOW).await.unwrap();
    (authority, kept.map(|waiver| waiver.id))
}

async fn listed(waivers: &PostgresWaivers, authority: Uuid, listing: WaiverListing) -> Vec<Uuid> {
    waivers
        .page(&[authority], listing, NOW, None, 10)
        .await
        .unwrap()
        .into_iter()
        .map(|kept| kept.waiver.id)
        .collect()
}

#[tokio::test]
async fn a_waiver_past_its_expiry_is_listed_with_the_ended_before_it_lapses() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let (authority, [in_force, expired, revoked]) = one_of_each(&waivers).await;

    assert_eq!(
        (
            listed(&waivers, authority, WaiverListing::InForce).await,
            listed(&waivers, authority, WaiverListing::Ended).await
        ),
        (vec![in_force], vec![revoked, expired])
    );
}

#[tokio::test]
async fn counts_the_waivers_in_force_and_those_ended_in_the_repositories_asked_about() {
    let _turn = THE_WAIVER_SET.lock().await;
    let waivers = waivers().await;
    let (authority, _) = one_of_each(&waivers).await;

    assert_eq!(
        waivers.counts(&[authority], NOW).await.unwrap(),
        WaiverCounts {
            in_force: 1,
            ended: 2
        }
    );
}

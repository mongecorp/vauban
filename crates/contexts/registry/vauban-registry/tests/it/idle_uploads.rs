//! Upload sessions left idle: maintain cancels them, their stored parts and their record.

use crate::oci::{Registry, upload_at};

use axum::http::{Method, StatusCode};
use tokio::sync::Mutex;

/// One sweep at a time: a sweep cancels every idle upload, whichever spec left it idle.
static SWEEPING: Mutex<()> = Mutex::const_new(());

async fn appended(registry: &Registry, location: &str) -> StatusCode {
    registry
        .send(Method::PATCH, location, &[], vec![7; 16])
        .await
        .status
}

#[tokio::test]
async fn cancels_an_upload_left_idle_past_a_day() {
    let _sweeping = SWEEPING.lock().await;
    let registry = Registry::start().await;
    let location = registry.start_upload().await;
    appended(&registry, &location).await;
    registry.leave_idle(&location, 25).await;

    registry.expire_idle_uploads().await;

    assert_eq!(appended(&registry, &location).await, StatusCode::NOT_FOUND);
    assert!(!registry.stores_upload(&location).await);
}

#[tokio::test]
async fn keeps_an_upload_appended_to_within_the_day() {
    let _sweeping = SWEEPING.lock().await;
    let registry = Registry::start().await;
    let location = registry.start_upload().await;
    registry.leave_idle(&location, 25).await;
    appended(&registry, &location).await;

    registry.expire_idle_uploads().await;

    assert_eq!(appended(&registry, &location).await, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn keeps_an_upload_idle_for_less_than_a_day() {
    let _sweeping = SWEEPING.lock().await;
    let registry = Registry::start().await;
    let location = registry.start_upload().await;
    registry.leave_idle(&location, 23).await;

    registry.expire_idle_uploads().await;

    assert_eq!(appended(&registry, &location).await, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn a_replayed_run_changes_nothing() {
    let _sweeping = SWEEPING.lock().await;
    let registry = Registry::start().await;
    let location = registry.start_upload().await;
    registry.leave_idle(&location, 25).await;
    registry.expire_idle_uploads().await;

    let replayed = registry.expire_idle_uploads().await;

    assert!(!replayed.contains(&upload_at(&location)));
}

#[tokio::test]
async fn cancels_an_idle_upload_whose_stored_parts_are_already_gone() {
    let _sweeping = SWEEPING.lock().await;
    let registry = Registry::start().await;
    let location = registry.start_upload().await;
    registry.leave_idle(&location, 25).await;
    registry.lose_stored_parts(&location).await;

    let cancelled = registry.expire_idle_uploads().await;

    assert!(cancelled.contains(&upload_at(&location)));
}

#[tokio::test]
async fn goes_on_sweeping_past_an_idle_upload_the_store_cannot_cancel() {
    let _sweeping = SWEEPING.lock().await;
    let registry = Registry::start().await;
    let refused = registry.start_upload().await;
    let other = registry.start_upload().await;
    registry.leave_idle(&refused, 26).await;
    registry.leave_idle(&other, 25).await;

    let sweep = registry
        .sweep_idle_uploads(&registry.refusing_to_cancel(&refused))
        .await;

    assert_eq!(
        (
            sweep.cancelled.contains(&upload_at(&other)),
            sweep
                .failures
                .iter()
                .map(|(upload, _)| *upload)
                .collect::<Vec<_>>(),
        ),
        (true, vec![upload_at(&refused)])
    );
}

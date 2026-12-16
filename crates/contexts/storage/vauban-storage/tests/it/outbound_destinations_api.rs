//! `/api/outbound-destinations`: every setting naming a destination Vauban connects to, and where
//! each leads, for whoever administers the install.

use axum::http::StatusCode;
use serde_json::{Value, json};
use vauban_storage::application::port::{OutboundSetting, OutboundSettings, OutboundUnavailable};
use vauban_storage::infrastructure::http::{OUTBOUND_DESTINATIONS, outbound_destinations_router};

use crate::operations_api_support::{Administering, SESSION, Session, get};

/// The settings as given, or none when where they lead cannot be read.
struct Configured(Option<Vec<OutboundSetting>>);

impl OutboundSettings for Configured {
    async fn settings(&self) -> Result<Vec<OutboundSetting>, OutboundUnavailable> {
        self.0
            .clone()
            .ok_or_else(|| OutboundUnavailable("the database is away".into()))
    }
}

fn configured() -> Configured {
    Configured(Some(vec![
        OutboundSetting {
            setting: "DATABASE_URL",
            destinations: vec!["db.internal:5432".to_owned()],
        },
        OutboundSetting {
            setting: "VAUBAN_S3_ENDPOINT",
            destinations: Vec::new(),
        },
    ]))
}

async fn read(
    settings: Configured,
    is_administering: bool,
    cookie: Option<&str>,
) -> (StatusCode, Value) {
    let app = outbound_destinations_router(settings, Session, Administering(is_administering));
    get(app, OUTBOUND_DESTINATIONS, cookie).await
}

#[tokio::test]
async fn names_every_outbound_setting_and_where_it_leads_to_an_install_administrator() {
    let (status, body) = read(configured(), true, Some(SESSION)).await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["settings"],
        json!([
            { "setting": "DATABASE_URL", "destinations": ["db.internal:5432"] },
            { "setting": "VAUBAN_S3_ENDPOINT", "destinations": [] },
        ])
    );
}

#[tokio::test]
async fn refuses_a_caller_who_does_not_administer_the_install() {
    let (status, body) = read(configured(), false, Some(SESSION)).await;

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["type"], "urn:vauban:problem:not-install-administrator");
}

#[tokio::test]
async fn says_where_vauban_connects_cannot_be_read_for_now_when_it_cannot() {
    let (status, body) = read(Configured(None), true, Some(SESSION)).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["type"], "urn:vauban:problem:outbound-unavailable");
}

#[tokio::test]
async fn refuses_a_request_without_a_session() {
    let (status, _) = read(configured(), true, None).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

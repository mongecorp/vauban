//! `/api/outbound-destinations`: every setting naming a destination Vauban connects to, and where
//! each leads, read-only.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::Sessions;

use super::problem::{
    Problem, administration_unknown, caller, not_administrator, problem, session_required,
};
use crate::application::port::{InstallAdministration, OutboundSetting, OutboundSettings};

pub const OUTBOUND_DESTINATIONS: &str = "/api/outbound-destinations";

/// A setting naming a destination, and where it leads as `host:port`: never credentials, a
/// path or a query; empty where it is not set.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[schema(as = OutboundSetting)]
pub struct OutboundSettingView {
    #[schema(example = "DATABASE_URL")]
    pub setting: &'static str,
    #[schema(example = json!(["db.internal:5432"]))]
    pub destinations: Vec<String>,
}

/// Every setting naming a destination Vauban connects to, and where each leads now.
#[derive(Serialize, ToSchema)]
pub struct OutboundDestinationsView {
    pub settings: Vec<OutboundSettingView>,
}

struct OutboundDestinationsApi<O, S, A> {
    settings: O,
    sessions: S,
    administration: A,
}

/// Every setting naming a destination Vauban connects to, and where each leads; only an install
/// administrator may read them.
#[utoipa::path(
    get,
    path = OUTBOUND_DESTINATIONS,
    operation_id = "list_outbound_destinations",
    tag = "operations",
    responses(
        (status = 200, description = "Every outbound setting and where it leads", body = OutboundDestinationsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "Who administers the install, or where Vauban connects, cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
async fn read<O: OutboundSettings, S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<OutboundDestinationsApi<O, S, A>>>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => return session_required("Sign in to read where Vauban connects."),
        Err(()) => return administration_unknown(),
    };
    match api.administration.is_administering(&caller).await {
        Ok(true) => {}
        Ok(false) => return not_administrator(),
        Err(_) => return administration_unknown(),
    }
    match api.settings.settings().await {
        Ok(settings) => Json(OutboundDestinationsView {
            settings: settings.into_iter().map(view_of).collect(),
        })
        .into_response(),
        Err(_) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:vauban:problem:outbound-unavailable",
            "Where Vauban connects cannot be read for now.",
        ),
    }
}

fn view_of(setting: OutboundSetting) -> OutboundSettingView {
    OutboundSettingView {
        setting: setting.setting,
        destinations: setting.destinations,
    }
}

/// The route the outbound destinations are read by.
pub fn outbound_destinations_router<O, S, A>(settings: O, sessions: S, administration: A) -> Router
where
    O: OutboundSettings + 'static,
    S: Sessions + 'static,
    A: InstallAdministration + 'static,
{
    Router::new()
        .route(OUTBOUND_DESTINATIONS, get(read::<O, S, A>))
        .with_state(Arc::new(OutboundDestinationsApi {
            settings,
            sessions,
            administration,
        }))
}

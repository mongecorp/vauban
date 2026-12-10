//! `/api/outbound-destinations`: every setting naming a destination Vauban connects to, and where
//! each leads, read-only. Assembled here from what the composition root was
//! given, as the home is.

use std::future::Future;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Action, Authorisation, Caller, Outcome, Resource, Sessions};

pub const OUTBOUND_DESTINATIONS: &str = "/api/outbound-destinations";

/// A setting naming a destination, and where it leads as `host:port`: never credentials, a
/// path or a query; empty where it is not set.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct OutboundSetting {
    #[schema(example = "DATABASE_URL")]
    pub setting: &'static str,
    #[schema(example = json!(["db.internal:5432"]))]
    pub destinations: Vec<String>,
}

/// Every setting naming a destination Vauban connects to, and where each leads now.
#[derive(Serialize, ToSchema)]
pub struct OutboundDestinationsView {
    pub settings: Vec<OutboundSetting>,
}

/// Every setting naming a destination, and where each leads now.
pub trait OutboundSettings: Send + Sync {
    fn settings(
        &self,
    ) -> impl Future<Output = Result<Vec<OutboundSetting>, OutboundUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("where Vauban connects cannot be read: {0}")]
pub struct OutboundUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Who may read where Vauban connects: whoever administers the install.
pub trait InstallAdministration: Send + Sync {
    fn is_administering(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<bool, AdministrationUndecidable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("whether the caller administers the install cannot be decided: {0}")]
pub struct AdministrationUndecidable(#[source] Box<dyn std::error::Error + Send + Sync>);

/// Who administers the install, as the authorisation port decides, within what the caller's
/// credential reaches.
pub struct AuthorisedAdministration<A> {
    authorisation: A,
}

impl<A> AuthorisedAdministration<A> {
    pub fn new(authorisation: A) -> Self {
        Self { authorisation }
    }
}

impl<A: Authorisation> InstallAdministration for AuthorisedAdministration<A> {
    async fn is_administering(&self, caller: &Caller) -> Result<bool, AdministrationUndecidable> {
        if !caller.reaches(Action::Administer, Resource::install()) {
            return Ok(false);
        }
        let decision = self
            .authorisation
            .check(caller.principal(), Action::Administer, Resource::install())
            .await
            .map_err(|error| AdministrationUndecidable(Box::new(error)))?;
        Ok(decision.outcome() == Outcome::Permitted)
    }
}

pub(crate) struct OutboundDestinationsApi<O, S, A> {
    settings: O,
    sessions: S,
    administration: A,
}

/// An RFC 9457 problem: a stable `type`, and a `detail` a person can read.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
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
pub(crate) async fn read<O: OutboundSettings, S: Sessions, A: InstallAdministration>(
    State(api): State<Arc<OutboundDestinationsApi<O, S, A>>>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&api.sessions, &headers).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to read where Vauban connects.",
            );
        }
        Err(()) => return unavailable(),
    };
    match api.administration.is_administering(&caller).await {
        Ok(true) => {}
        Ok(false) => {
            return problem(
                StatusCode::FORBIDDEN,
                "urn:vauban:problem:not-install-administrator",
                "Only an install administrator may do this.",
            );
        }
        Err(_) => return unavailable(),
    }
    match api.settings.settings().await {
        Ok(settings) => Json(OutboundDestinationsView { settings }).into_response(),
        Err(_) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:vauban:problem:outbound-unavailable",
            "Where Vauban connects cannot be read for now.",
        ),
    }
}

/// The caller a live session names; none without one, and an error when identity cannot say.
pub(crate) async fn caller(
    sessions: &impl Sessions,
    headers: &HeaderMap,
) -> Result<Option<Caller>, ()> {
    let Some(cookies) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(None);
    };
    sessions.caller(cookies).await.map_err(|_| ())
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:identity-unavailable",
        "Who administers the install cannot be decided for now.",
    )
}

pub(crate) fn problem(status: StatusCode, kind: &'static str, detail: &'static str) -> Response {
    let body = Problem {
        kind: kind.to_owned(),
        detail,
        status: status.as_u16(),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

/// The route the outbound destinations are read by, answering what the composition root was given.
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

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};
    use axum::http::{Request, StatusCode};
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use vauban_identity_contract::{Caller, IdentityError, PrincipalId, Sessions};

    use super::*;

    const SESSION: &str = "vauban_session=a-live-session";

    struct Session;

    impl Sessions for Session {
        async fn caller(&self, cookie_header: &str) -> Result<Option<Caller>, IdentityError> {
            Ok((cookie_header == SESSION)
                .then(|| Caller::unscoped(PrincipalId::from_uuid(uuid::Uuid::from_u128(7)))))
        }
    }

    struct Administering(bool);

    impl InstallAdministration for Administering {
        async fn is_administering(&self, _: &Caller) -> Result<bool, AdministrationUndecidable> {
            Ok(self.0)
        }
    }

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

    async fn get(is_administering: bool, cookie: Option<&str>) -> (StatusCode, Value) {
        get_from(configured(), is_administering, cookie).await
    }

    async fn get_from(
        settings: Configured,
        is_administering: bool,
        cookie: Option<&str>,
    ) -> (StatusCode, Value) {
        let app = outbound_destinations_router(settings, Session, Administering(is_administering));
        let mut request = Request::get(OUTBOUND_DESTINATIONS);
        if let Some(cookie) = cookie {
            request = request.header("cookie", cookie);
        }
        let response = app
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[tokio::test]
    async fn names_every_outbound_setting_and_where_it_leads_to_an_install_administrator() {
        let (status, body) = get(true, Some(SESSION)).await;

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
        let (status, body) = get(false, Some(SESSION)).await;

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["type"], "urn:vauban:problem:not-install-administrator");
    }

    #[tokio::test]
    async fn says_where_vauban_connects_cannot_be_read_for_now_when_it_cannot() {
        let (status, body) = get_from(Configured(None), true, Some(SESSION)).await;

        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["type"], "urn:vauban:problem:outbound-unavailable");
    }

    #[tokio::test]
    async fn refuses_a_request_without_a_session() {
        let (status, _) = get(true, None).await;

        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

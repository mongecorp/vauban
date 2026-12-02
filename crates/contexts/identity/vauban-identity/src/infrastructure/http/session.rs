use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::sign_up::REQUESTS as SIGN_UP_REQUESTS;
use super::{SessionApi, cookie};
use crate::application::{
    self, Passwords, Principals, Sessions, SignInAttempt, SignInError, SignInThrottle,
    SignUpSwitch, SignedInPrincipal,
};
use crate::domain::Password;

pub const PATH: &str = "/api/session";

/// The session routes' state, as every request shares it.
type Shared<P, S, H, T, U> = Arc<SessionApi<P, S, H, T, U>>;

#[derive(Deserialize, ToSchema)]
pub struct SignIn {
    #[schema(example = "alex")]
    pub name: String,
    #[schema(format = Password)]
    pub password: String,
}

/// The signed-in principal, and what it may do next.
#[derive(Serialize, ToSchema)]
pub struct SessionView {
    pub principal: SessionPrincipal,
    pub affordances: SessionAffordances,
}

#[derive(Serialize, ToSchema)]
pub struct SessionPrincipal {
    pub id: uuid::Uuid,
    #[schema(example = "alex")]
    pub name: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionAffordances {
    pub sign_out: Affordance,
}

/// No session: the problem, and what a signed-out visitor may do instead.
#[derive(Serialize, ToSchema)]
pub struct SignedOutView {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
    pub affordances: SignedOutAffordances,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignedOutAffordances {
    pub sign_in: Affordance,
    /// Offered only while sign-up is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_up: Option<Affordance>,
}

/// A transition the server offers: the request that takes it.
#[derive(Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

impl Affordance {
    pub fn post(href: impl Into<String>) -> Self {
        Self {
            method: "POST",
            href: href.into(),
        }
    }

    pub fn put(href: impl Into<String>) -> Self {
        Self {
            method: "PUT",
            href: href.into(),
        }
    }

    pub fn delete(href: impl Into<String>) -> Self {
        Self {
            method: "DELETE",
            href: href.into(),
        }
    }
}

/// An RFC 9457 problem: a stable `type`, and a `detail` a person can read.
#[derive(Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
}

impl Problem {
    pub fn new(status: StatusCode, kind: &str, detail: &'static str) -> Self {
        Self {
            kind: format!("urn:vauban:problem:{kind}"),
            detail,
            status: status.as_u16(),
        }
    }

    pub(super) fn session_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "session-required",
            "Sign in to continue.",
        )
    }

    fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity-unavailable",
            "Signing in is unavailable for now.",
        )
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).expect("a problem carries a valid status");
        (
            status,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(self),
        )
            .into_response()
    }
}

pub(super) fn view(principal: SignedInPrincipal) -> SessionView {
    SessionView {
        principal: SessionPrincipal {
            id: principal.id.as_uuid(),
            name: principal.name.to_string(),
        },
        affordances: SessionAffordances {
            sign_out: Affordance::delete(PATH),
        },
    }
}

fn refused() -> Response {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "sign-in-refused",
        "The name or the password is not right.",
    )
    .into_response()
}

/// Signs in, and sets the session cookie.
#[utoipa::path(
    post,
    path = PATH,
    tag = "session",
    request_body = SignIn,
    responses(
        (status = 201, description = "Signed in; the cookie is set", body = SessionView,
         headers(("Set-Cookie" = String, description = "The session cookie: HttpOnly, Secure, SameSite=Lax"))),
        (status = 401, description = "The name or the password is not right", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts on the name or from the client; nothing was checked",
         body = Problem, content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 503, description = "Every password check is in use", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait")))
    )
)]
pub async fn sign_in<P: Principals, S: Sessions, H: Passwords, T: SignInThrottle, U>(
    State(api): State<Shared<P, S, H, T, U>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<SignIn>,
) -> Response {
    let password = Password::new(request.password);
    let attempt = SignInAttempt {
        name: &request.name,
        password: &password,
        address: api.proxies.client(peer.ip(), &headers),
    };
    let signed_in = application::sign_in(
        &api.principals,
        &api.sessions,
        &api.passwords,
        &api.throttle,
        attempt,
    )
    .await;
    match signed_in {
        Ok(signed_in) => (
            StatusCode::CREATED,
            [(header::SET_COOKIE, cookie::set(&signed_in.secret))],
            Json(view(signed_in.principal)),
        )
            .into_response(),
        Err(SignInError::Refused) => refused(),
        Err(SignInError::Throttled(wait)) => come_back_after(
            wait,
            Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "sign-in-throttled",
                "Too many attempts. Wait before trying again.",
            ),
        ),
        Err(SignInError::Busy) => come_back_after(
            Duration::from_secs(1),
            Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "sign-in-busy",
                "Signing in is busy. Try again in a moment.",
            ),
        ),
        Err(SignInError::Store(_)) => Problem::unavailable().into_response(),
    }
}

pub(super) fn come_back_after(wait: Duration, problem: Problem) -> Response {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    ([(header::RETRY_AFTER, seconds.to_string())], problem).into_response()
}

/// The session the cookie refers to.
#[utoipa::path(
    get,
    path = PATH,
    tag = "session",
    responses(
        (status = 200, description = "The signed-in principal", body = SessionView),
        (status = 401, description = "No session, or one that has ended, and what to do instead",
         body = SignedOutView, content_type = "application/problem+json")
    )
)]
pub async fn read<P, S: Sessions, H, T, U: SignUpSwitch>(
    State(api): State<Shared<P, S, H, T, U>>,
    headers: HeaderMap,
) -> Response {
    let Some(secret) = cookie::secret_of(&headers) else {
        return signed_out(&api.sign_up).await;
    };
    match application::read_session(&api.sessions, api.lifetime, &secret).await {
        Ok(Some(principal)) => Json(view(principal)).into_response(),
        Ok(None) => signed_out(&api.sign_up).await,
        Err(_) => Problem::unavailable().into_response(),
    }
}

/// No session: `401`, with what a signed-out visitor may do instead.
async fn signed_out(sign_up: &impl SignUpSwitch) -> Response {
    let is_offered = match sign_up.opened_by().await {
        Ok(opener) => opener.is_some(),
        Err(_) => return Problem::unavailable().into_response(),
    };
    let status = StatusCode::UNAUTHORIZED;
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(SignedOutView {
            kind: "urn:vauban:problem:session-required".to_owned(),
            detail: "Sign in to continue.",
            status: status.as_u16(),
            affordances: SignedOutAffordances {
                sign_in: Affordance::post(PATH),
                sign_up: is_offered.then(|| Affordance::post(SIGN_UP_REQUESTS)),
            },
        }),
    )
        .into_response()
}

/// Signs out: the session ends everywhere, at once.
#[utoipa::path(
    delete,
    path = PATH,
    tag = "session",
    responses(
        (status = 204, description = "Signed out; the cookie is cleared"),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn sign_out<P, S: Sessions, H, T, U>(
    State(api): State<Shared<P, S, H, T, U>>,
    headers: HeaderMap,
) -> Response {
    if let Some(secret) = cookie::secret_of(&headers)
        && application::sign_out(&api.sessions, &secret).await.is_err()
    {
        return Problem::unavailable().into_response();
    }
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie::clear())],
    )
        .into_response()
}

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{SessionApi, cookie};
use crate::application::{
    self, Passwords, Principals, Sessions, SignInAttempt, SignInError, SignInThrottle,
    SignedInPrincipal,
};
use crate::domain::Password;

pub const PATH: &str = "/api/session";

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
pub async fn sign_in<P: Principals, S: Sessions, H: Passwords, T: SignInThrottle>(
    State(api): State<Arc<SessionApi<P, S, H, T>>>,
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
        (status = 401, description = "No session, or one that has ended", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn read<P: Principals, S: Sessions, H: Passwords, T: SignInThrottle>(
    State(api): State<Arc<SessionApi<P, S, H, T>>>,
    headers: HeaderMap,
) -> Response {
    let Some(secret) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    match application::read_session(&api.sessions, api.lifetime, &secret).await {
        Ok(Some(principal)) => Json(view(principal)).into_response(),
        Ok(None) => Problem::session_required().into_response(),
        Err(_) => Problem::unavailable().into_response(),
    }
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
pub async fn sign_out<P: Principals, S: Sessions, H: Passwords, T: SignInThrottle>(
    State(api): State<Arc<SessionApi<P, S, H, T>>>,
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

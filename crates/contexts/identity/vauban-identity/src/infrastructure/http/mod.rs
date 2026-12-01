//! `/api/session`: the web session the SPA signs in to (SAD §4.6.4, VADR-024).

mod client_address;
mod cookie;
mod same_origin;
mod session;

use std::sync::Arc;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::post;
use utoipa::OpenApi;

pub use client_address::{InvalidTrustedProxy, TrustedProxies};
pub use session::{Affordance, Problem, SessionAffordances, SessionPrincipal, SessionView, SignIn};

use crate::application::{Passwords, Principals, Sessions, SignInThrottle};
use crate::domain::SessionLifetime;

/// What the session routes need: where principals, sessions and attempts are kept, how long a
/// session lives, and which proxies name the client.
pub struct SessionApi<P, S, H, T> {
    principals: P,
    sessions: S,
    passwords: H,
    throttle: T,
    lifetime: SessionLifetime,
    proxies: TrustedProxies,
}

impl<P, S, H, T> SessionApi<P, S, H, T> {
    pub fn new(
        principals: P,
        sessions: S,
        passwords: H,
        throttle: T,
        lifetime: SessionLifetime,
        proxies: TrustedProxies,
    ) -> Self {
        Self {
            principals,
            sessions,
            passwords,
            throttle,
            lifetime,
            proxies,
        }
    }
}

/// Bytes of request body a session route reads: a name and a password, with room to spare.
const SIGN_IN_BODY_LIMIT: usize = 8 * 1024;

/// The session routes. The server must be run with `ConnectInfo<SocketAddr>`, which sign-in
/// throttles by.
pub fn router<P, S, H, T>(api: SessionApi<P, S, H, T>) -> Router
where
    P: Principals + 'static,
    S: Sessions + 'static,
    H: Passwords + 'static,
    T: SignInThrottle + 'static,
{
    Router::new()
        .route(
            session::PATH,
            post(session::sign_in::<P, S, H, T>)
                .get(session::read::<P, S, H, T>)
                .delete(session::sign_out::<P, S, H, T>),
        )
        .layer(DefaultBodyLimit::max(SIGN_IN_BODY_LIMIT))
        .layer(middleware::from_fn(same_origin::refuse_another_origin))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(session::sign_in, session::read, session::sign_out),
    tags((name = "session", description = "Signing in to the web interface, and out of it."))
)]
struct SessionDocument;

/// The session routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    SessionDocument::openapi()
}

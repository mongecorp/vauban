//! `/api/session`: the web session the SPA signs in to (SAD §4.6.4, VADR-024).

mod cookie;
mod same_origin;
mod session;

use std::sync::Arc;

use axum::Router;
use axum::middleware;
use axum::routing::post;
use utoipa::OpenApi;

pub use session::{Affordance, Problem, SessionAffordances, SessionPrincipal, SessionView, SignIn};

use crate::application::{Passwords, Principals, Sessions};
use crate::domain::SessionLifetime;

/// What the session routes need: where principals and sessions are kept, and how long one lives.
pub struct SessionApi<P, S, H> {
    principals: P,
    sessions: S,
    passwords: H,
    lifetime: SessionLifetime,
}

impl<P, S, H> SessionApi<P, S, H> {
    pub fn new(principals: P, sessions: S, passwords: H, lifetime: SessionLifetime) -> Self {
        Self {
            principals,
            sessions,
            passwords,
            lifetime,
        }
    }
}

pub fn router<P, S, H>(api: SessionApi<P, S, H>) -> Router
where
    P: Principals + 'static,
    S: Sessions + 'static,
    H: Passwords + 'static,
{
    Router::new()
        .route(
            session::PATH,
            post(session::sign_in::<P, S, H>)
                .get(session::read::<P, S, H>)
                .delete(session::sign_out::<P, S, H>),
        )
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

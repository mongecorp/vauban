//! `/api/session/proof`: the signed-in principal proving its session afresh (SAD VADR-035).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Audit, Authorisation};

use super::second_factors::SESSION_PROOF;
use super::session::{Problem, throttled};
use super::{SessionProofApi, cookie};
use crate::application::{
    self, OwnCredentials, Passwords, Principals, ProvingSession, SessionProof, SessionProofCheck,
    SessionProofError, Sessions, SignInThrottle, TotpFactors,
};
use crate::domain::Password;

/// The proof route's state, as every request shares it.
type Shared<S, U, W, F, T, Z, A> = State<Arc<SessionProofApi<S, U, W, F, T, Z, A>>>;

/// What proves the session: the password of a principal holding no second factor, or a current
/// code of a TOTP factor.
#[derive(Deserialize, ToSchema)]
#[serde(untagged)]
pub enum SessionProofBody {
    Password { password: String },
    TotpCode { code: String },
}

fn refused() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "session-proof-refused",
        "That does not prove it is you. Try again.",
    )
}

/// Proves the caller's session afresh, so the next five minutes need no further proof.
#[utoipa::path(
    post,
    path = SESSION_PROOF,
    tag = "session",
    request_body = SessionProofBody,
    responses(
        (status = 204, description = "Proven for the next five minutes"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The proof is not right, or not one the principal may give; or sent from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts on the name, the client or the second step", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait")))
    )
)]
pub async fn prove<
    S: Sessions,
    U: Principals,
    W: Passwords,
    F: TotpFactors,
    T: SignInThrottle,
    Z: Authorisation,
    A: Audit,
>(
    State(api): Shared<S, U, W, F, T, Z, A>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(offered): Json<SessionProofBody>,
) -> Response {
    let Some(secret) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let session = match application::read_live_session(&api.sessions, api.lifetime, &secret).await {
        Ok(Some(session)) => session,
        Ok(None) => return Problem::session_required().into_response(),
        Err(_) => return Problem::unavailable().into_response(),
    };
    let password;
    let proof = match &offered {
        SessionProofBody::Password { password: text } => {
            password = Password::new(text.clone());
            SessionProof::Password(&password)
        }
        SessionProofBody::TotpCode { code } => SessionProof::TotpCode(code),
    };
    let check = SessionProofCheck {
        sessions: &api.sessions,
        principals: &api.principals,
        passwords: &api.passwords,
        factors: &api.totp,
        keyring: &api.keyring,
        throttle: &api.throttle,
    };
    let own = OwnCredentials {
        authorisation: &api.authorisation,
        audit: &api.audit,
    };
    let proving = ProvingSession {
        session: &session,
        hash: &secret.hash(),
        address: api.proxies.client(peer.ip(), &headers),
        now: SystemTime::now(),
    };
    match application::prove_session(check, own, proving, proof).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(SessionProofError::Refused) => refused().into_response(),
        Err(SessionProofError::Throttled(wait)) => throttled(wait),
        Err(
            SessionProofError::Busy
            | SessionProofError::Store(_)
            | SessionProofError::OwnCredentials(_),
        ) => Problem::unavailable().into_response(),
    }
}

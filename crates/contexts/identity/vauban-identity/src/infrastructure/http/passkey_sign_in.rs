//! `/api/session/passkey-challenge` and `/api/session/passkey`: a pending session completed with
//! a passkey (SAD §4.6.7).

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use vauban_identity_contract::{Audit, Authorisation};

use super::session::{Affordance, Problem, SessionView, signed_in, throttled};
use super::{PasskeySignInApi, cookie};
use crate::application::{
    self, OwnCredentials, PasskeyAttempt, PasskeyCeremonies, PasskeyCeremony, Passkeys,
    PendingSessions, SecondStepError, Sessions, SignInThrottle,
};
use crate::domain::{PublicKeyCredential, RequestChallengeResponse, SessionHash};

pub const CHALLENGE: &str = "/api/session/passkey-challenge";
pub const ANSWER: &str = "/api/session/passkey";

/// The passkey routes' state, as every request shares it.
type Shared<Q, S, T, P, C, Z, A> = State<Arc<PasskeySignInApi<Q, S, T, P, C, Z, A>>>;

/// A challenge to the pending principal's passkeys: the options for `navigator.credentials.get`,
/// and where to post what it answers.
#[derive(Serialize, ToSchema)]
pub struct PasskeyChallengeView {
    #[schema(value_type = Object)]
    pub options: RequestChallengeResponse,
    pub verify: Affordance,
}

/// What `navigator.credentials.get` answered, as WebAuthn encodes it.
#[derive(Deserialize, ToSchema)]
#[serde(transparent)]
#[schema(value_type = Object)]
pub struct PasskeyAssertion(pub PublicKeyCredential);

impl<Q, S, T, P, C, Z, A> PasskeySignInApi<Q, S, T, P, C, Z, A> {
    fn ceremony<'a>(&'a self, session: &'a SessionHash) -> PasskeyCeremony<'a, C> {
        PasskeyCeremony {
            relying_party: self.relying_party.as_ref(),
            ceremonies: &self.ceremonies,
            session,
        }
    }
}

fn refused(error: SecondStepError) -> Response {
    match error {
        SecondStepError::NotPending => Problem::session_required().into_response(),
        SecondStepError::Refused => Problem::new(
            StatusCode::UNAUTHORIZED,
            "second-factor-refused",
            "The passkey did not prove it.",
        )
        .into_response(),
        SecondStepError::Throttled(wait) => throttled(wait),
        SecondStepError::PasskeysUnavailable => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "passkey-unavailable",
            "Passkeys are unavailable until the operator configures the public URL.",
        )
        .into_response(),
        SecondStepError::Store(_) | SecondStepError::OwnCredentials(_) => {
            Problem::unavailable().into_response()
        }
    }
}

/// Challenges the pending principal's passkeys; the challenge is kept for this pending session
/// alone, for five minutes.
#[utoipa::path(
    post,
    path = CHALLENGE,
    tag = "session",
    responses(
        (status = 200, description = "The challenge", body = PasskeyChallengeView),
        (status = 401, description = "No session pending, or none of its principal's passkeys to challenge",
         body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "No public URL is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn challenge<Q: PendingSessions, S, T, P: Passkeys, C: PasskeyCeremonies, Z, A>(
    State(api): Shared<Q, S, T, P, C, Z, A>,
    headers: HeaderMap,
) -> Response {
    let Some(pending) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let hash = pending.hash();
    let challenged = application::challenge_with_passkey(
        &api.pending,
        &api.passkeys,
        api.ceremony(&hash),
        &pending,
    )
    .await;
    match challenged {
        Ok(options) => Json(PasskeyChallengeView {
            options,
            verify: Affordance::post(ANSWER),
        })
        .into_response(),
        Err(error) => refused(error),
    }
}

/// Completes the pending session with a passkey's answer to its challenge.
#[utoipa::path(
    post,
    path = ANSWER,
    tag = "session",
    request_body = PasskeyAssertion,
    responses(
        (status = 201, description = "Signed in", body = SessionView,
         headers(("set-cookie" = String, description = "The session cookie, under a new secret"))),
        (status = 401, description = "No session pending, or the passkey did not prove it: no user verification, another origin, a counter gone backwards, a challenge already answered or past its time",
         body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts on the principal; the pending session has ended",
         body = Problem, content_type = "application/problem+json",
         headers(("retry-after" = u64, description = "Seconds to wait"))),
        (status = 503, description = "No public URL is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn answer<
    Q: PendingSessions,
    S: Sessions,
    T: SignInThrottle,
    P: Passkeys,
    C: PasskeyCeremonies,
    Z: Authorisation,
    A: Audit,
>(
    State(api): Shared<Q, S, T, P, C, Z, A>,
    headers: HeaderMap,
    Json(PasskeyAssertion(credential)): Json<PasskeyAssertion>,
) -> Response {
    let Some(pending) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let hash = pending.hash();
    let own = OwnCredentials {
        authorisation: &api.authorisation,
        audit: &api.audit,
    };
    let attempt = PasskeyAttempt {
        pending: &pending,
        credential: &credential,
    };
    let completed = application::complete_with_passkey(
        &api.pending,
        &api.sessions,
        &api.passkeys,
        api.ceremony(&hash),
        &api.throttle,
        own,
        attempt,
    )
    .await;
    match completed {
        Ok(session) => signed_in(session),
        Err(error) => refused(error),
    }
}

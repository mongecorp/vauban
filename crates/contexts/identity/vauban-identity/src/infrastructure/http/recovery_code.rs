//! `/api/session/recovery-code`: a pending session completed with a recovery code (SAD §4.6.7).

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Audit, Authorisation};

use super::session::{Problem, SessionView, recovered, throttled};
use super::{RecoveryApi, cookie};
use crate::application::{
    self, OwnCredentials, PendingSessions, RecoveryAttempt, RecoveryCodes, SecondStepError,
    Sessions, SignInThrottle,
};

pub const PATH: &str = "/api/session/recovery-code";

/// The recovery route's state, as every request shares it.
type Shared<Q, S, T, R, Z, A> = Arc<RecoveryApi<Q, S, T, R, Z, A>>;

#[derive(Deserialize, ToSchema)]
pub struct TypedRecoveryCode {
    #[schema(example = "abcd-efgh-ijkm-npqr")]
    pub code: String,
}

/// Completes the pending session with one of the principal's recovery codes, used up by it.
#[utoipa::path(
    post,
    path = PATH,
    tag = "session",
    request_body = TypedRecoveryCode,
    responses(
        (status = 201, description = "Signed in; the recovery code is used up", body = SessionView,
         headers(("set-cookie" = String, description = "The session cookie, under a new secret"))),
        (status = 401, description = "No session pending, or the code is not right", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts on the principal; the pending session has ended",
         body = Problem, content_type = "application/problem+json",
         headers(("retry-after" = u64, description = "Seconds to wait")))
    )
)]
pub async fn complete<
    Q: PendingSessions,
    S: Sessions,
    T: SignInThrottle,
    R: RecoveryCodes,
    Z: Authorisation,
    A: Audit,
>(
    State(api): State<Shared<Q, S, T, R, Z, A>>,
    headers: HeaderMap,
    Json(asked): Json<TypedRecoveryCode>,
) -> Response {
    let Some(pending) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let own = OwnCredentials {
        authorisation: &api.authorisation,
        audit: &api.audit,
    };
    let attempt = RecoveryAttempt {
        pending: &pending,
        code: &asked.code,
    };
    let completed = application::complete_with_recovery_code(
        &api.pending,
        &api.sessions,
        &api.codes,
        &api.throttle,
        own,
        attempt,
    )
    .await;
    match completed {
        Ok(session) => recovered(session),
        Err(SecondStepError::NotPending) => Problem::session_required().into_response(),
        Err(SecondStepError::Refused) => Problem::new(
            StatusCode::UNAUTHORIZED,
            "second-factor-refused",
            "The recovery code is not right.",
        )
        .into_response(),
        Err(SecondStepError::Throttled(wait)) => throttled(wait),
        Err(
            SecondStepError::Store(_)
            | SecondStepError::OwnCredentials(_)
            | SecondStepError::PasskeysUnavailable,
        ) => Problem::unavailable().into_response(),
    }
}

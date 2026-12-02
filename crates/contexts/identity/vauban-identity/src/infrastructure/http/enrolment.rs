//! `/api/session/enrolment`: a session pending the enrolment of the second factor the install
//! requires, completed by enrolling one (SAD §4.6.7).

use std::sync::Arc;
use std::time::SystemTime;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use vauban_identity_contract::{Audit, Authorisation};

use super::second_factors::{TotpCode, TotpEnrolmentView, refused as totp_refused};
use super::session::{self, Affordance, Problem, signed_in, throttled};
use super::{EnrolmentApi, cookie};
use crate::application::{
    self, DueEnrolmentError, DueTotpConfirmation, OwnCredentials, Passkeys, PendingSessions,
    SecondStepError, Sessions, SignInThrottle, TotpFactors,
};

pub const TOTP_CONFIRMATION: &str = "/api/session/enrolment/totp/{id}/confirmation";

/// The enrolment routes' state, as every request shares it.
type Shared<Q, S, T, F, K, Z, A> = State<Arc<EnrolmentApi<Q, S, T, F, K, Z, A>>>;

impl<Q, S, T, F, K, Z, A> EnrolmentApi<Q, S, T, F, K, Z, A> {
    fn own_credentials(&self) -> OwnCredentials<'_, Z, A> {
        OwnCredentials {
            authorisation: &self.authorisation,
            audit: &self.audit,
        }
    }
}

fn refused(error: DueEnrolmentError) -> Response {
    match error {
        DueEnrolmentError::FactorHeld => Problem::new(
            StatusCode::FORBIDDEN,
            "second-factor-held",
            "You hold a second factor already. Prove it to finish signing in.",
        )
        .into_response(),
        DueEnrolmentError::SecondStep(SecondStepError::NotPending) => {
            Problem::session_required().into_response()
        }
        DueEnrolmentError::SecondStep(SecondStepError::Throttled(wait)) => throttled(wait),
        DueEnrolmentError::Totp(error) => totp_refused(error).into_response(),
        DueEnrolmentError::SecondStep(_) | DueEnrolmentError::Store(_) => {
            Problem::unavailable().into_response()
        }
    }
}

/// Begins enrolling a TOTP factor for the principal the pending session waits for: its secret,
/// shown this once, awaiting a first code.
#[utoipa::path(
    post,
    path = session::ENROL_TOTP,
    tag = "session",
    responses(
        (status = 201, description = "The factor awaits its first code", body = TotpEnrolmentView),
        (status = 401, description = "No session is pending", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "The principal holds a second factor already, or the request came from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "No TOTP key is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn begin_totp<Q: PendingSessions, S, T, F: TotpFactors, K: Passkeys, Z, A>(
    State(api): Shared<Q, S, T, F, K, Z, A>,
    headers: HeaderMap,
) -> Response {
    let Some(pending) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let begun = application::begin_due_totp_enrolment(
        &api.pending,
        &api.totp,
        &api.passkeys,
        &api.keyring,
        &pending,
    )
    .await;
    match begun {
        Ok((principal, enrolment)) => (
            StatusCode::CREATED,
            Json(TotpEnrolmentView {
                id: enrolment.factor,
                secret: enrolment.secret.to_base32(),
                uri: enrolment.secret.to_uri(&principal.name),
                confirm: Affordance::post(
                    TOTP_CONFIRMATION.replace("{id}", &enrolment.factor.to_string()),
                ),
            }),
        )
            .into_response(),
        Err(error) => refused(error),
    }
}

/// Enrols the awaiting TOTP factor with a code its authenticator shows, which completes the
/// pending session; the cookie is set anew.
#[utoipa::path(
    post,
    path = TOTP_CONFIRMATION,
    tag = "session",
    params(("id" = uuid::Uuid, Path, description = "The factor awaiting its first code")),
    request_body = TotpCode,
    responses(
        (status = 201, description = "Enrolled and signed in; the cookie is set to a new session",
         body = session::SessionView,
         headers(("Set-Cookie" = String, description = "The session cookie: HttpOnly, Secure, SameSite=Lax"))),
        (status = 401, description = "No session is pending", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "The principal holds a second factor already, or the request came from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No factor awaits a code by that id", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "The code is not right", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts on the principal; the pending session has ended",
         body = Problem, content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait")))
    )
)]
pub async fn confirm_totp<
    Q: PendingSessions,
    S: Sessions,
    T: SignInThrottle,
    F: TotpFactors,
    K: Passkeys,
    Z: Authorisation,
    A: Audit,
>(
    State(api): Shared<Q, S, T, F, K, Z, A>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    Json(asked): Json<TotpCode>,
) -> Response {
    let Some(pending) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let confirmation = DueTotpConfirmation {
        pending: &pending,
        factor: id,
        code: &asked.code,
        now: SystemTime::now(),
    };
    let completed = application::complete_with_totp_enrolment(
        &api.pending,
        &api.sessions,
        &api.totp,
        &api.passkeys,
        &api.keyring,
        &api.throttle,
        api.own_credentials(),
        confirmation,
    )
    .await;
    match completed {
        Ok(session) => signed_in(session),
        Err(error) => refused(error),
    }
}

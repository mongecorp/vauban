//! `/api/session/enrolment`: a session pending the enrolment of the second factor the install
//! requires, completed by enrolling one.

use std::sync::Arc;
use std::time::SystemTime;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Audit, Authorisation};

use super::second_factors::{
    PasskeyCredential, PasskeyRegistrationView, TotpCode, TotpEnrolmentView, passkey_refused,
    refused as totp_refused,
};
use super::session::{self, Affordance, Problem, SessionView, signed_in_with, throttled};
use super::{EnrolmentApi, cookie};
use crate::application::{
    self, DueEnrolmentError, DueTotpConfirmation, EnrolledSession, OwnCredentials,
    PasskeyCeremonies, PasskeyCeremony, Passkeys, PendingSessions, RecoveryCodes, SecondStepError,
    Sessions, SignInThrottle, TotpFactors,
};
use crate::domain::{RecoveryCode, SessionHash};

pub const TOTP_CONFIRMATION: &str = "/api/session/enrolment/totp/{id}/confirmation";
pub const PASSKEY_REGISTRATION: &str = "/api/session/enrolment/passkey/registration";

/// The enrolment routes' state, as every request shares it.
type Shared<Q, S, T, F, K, R, Z, A, C> = State<Arc<EnrolmentApi<Q, S, T, F, K, R, Z, A, C>>>;

impl<Q, S, T, F, K, R, Z, A, C> EnrolmentApi<Q, S, T, F, K, R, Z, A, C> {
    fn ceremony<'a>(&'a self, pending: &'a SessionHash) -> PasskeyCeremony<'a, C> {
        PasskeyCeremony {
            relying_party: self.relying_party.as_ref(),
            ceremonies: &self.ceremonies,
            session: pending,
        }
    }

    fn own_credentials(&self) -> OwnCredentials<'_, Z, A> {
        OwnCredentials {
            authorisation: &self.authorisation,
            audit: &self.audit,
        }
    }
}

/// The session an enrolment completed, and the ten recovery codes issued with it, shown this once.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EnrolledSessionView {
    #[serde(flatten)]
    pub session: SessionView,
    #[schema(example = json!(["abcd-efgh-ijkm-npqr"]))]
    pub recovery_codes: Vec<String>,
}

fn enrolled_and_signed_in(enrolled: EnrolledSession) -> Response {
    let recovery_codes = enrolled
        .recovery_codes
        .iter()
        .map(RecoveryCode::to_shown)
        .collect();
    signed_in_with(enrolled.signed_in, |session| EnrolledSessionView {
        session,
        recovery_codes,
    })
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
        DueEnrolmentError::Passkey(error) => {
            passkey_refused(error, Affordance::post(session::ENROL_PASSKEY))
        }
        DueEnrolmentError::SecondStep(_)
        | DueEnrolmentError::RecoveryCodes(_)
        | DueEnrolmentError::Store(_) => Problem::unavailable().into_response(),
    }
}

/// Begins enrolling a TOTP factor for the principal the pending session waits for: its secret,
/// shown this once, awaiting a first code.
#[utoipa::path(
    post,
    path = session::ENROL_TOTP,
    operation_id = "begin_totp_enrolment",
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
pub async fn begin_totp<Q: PendingSessions, S, T, F: TotpFactors, K: Passkeys, R, Z, A, C>(
    State(api): Shared<Q, S, T, F, K, R, Z, A, C>,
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
    operation_id = "confirm_totp_enrolment",
    tag = "session",
    params(("id" = uuid::Uuid, Path, description = "The factor awaiting its first code")),
    request_body = TotpCode,
    responses(
        (status = 201, description = "Enrolled and signed in, with the first recovery codes; the cookie is set to a new session",
         body = EnrolledSessionView,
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
    R: RecoveryCodes,
    Z: Authorisation,
    A: Audit,
    C,
>(
    State(api): Shared<Q, S, T, F, K, R, Z, A, C>,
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
        &api.recovery_codes,
        &api.keyring,
        &api.throttle,
        api.own_credentials(),
        confirmation,
    )
    .await;
    match completed {
        Ok(enrolled) => enrolled_and_signed_in(enrolled),
        Err(error) => refused(error),
    }
}

/// Begins registering a passkey for the principal the pending session waits for: the options for
/// `navigator.credentials.create`, and where to answer.
#[utoipa::path(
    post,
    path = session::ENROL_PASSKEY,
    operation_id = "begin_passkey_enrolment",
    tag = "session",
    responses(
        (status = 200, description = "A registration in flight for five minutes", body = PasskeyRegistrationView),
        (status = 401, description = "No session is pending", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "The principal holds a second factor already, or the request came from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "No public URL is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn begin_passkey<
    Q: PendingSessions,
    S,
    T,
    F: TotpFactors,
    K: Passkeys,
    R,
    Z,
    A,
    C: PasskeyCeremonies,
>(
    State(api): Shared<Q, S, T, F, K, R, Z, A, C>,
    headers: HeaderMap,
) -> Response {
    let Some(pending) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let hash = pending.hash();
    let begun = application::begin_due_passkey_enrolment(
        &api.pending,
        &api.totp,
        &api.passkeys,
        api.ceremony(&hash),
        &pending,
    )
    .await;
    match begun {
        Ok(options) => Json(PasskeyRegistrationView {
            options,
            finish: Affordance::post(PASSKEY_REGISTRATION),
        })
        .into_response(),
        Err(error) => refused(error),
    }
}

/// Enrols the passkey that answers the pending session's registration, which completes the
/// session; the cookie is set anew.
#[utoipa::path(
    post,
    path = PASSKEY_REGISTRATION,
    operation_id = "finish_passkey_enrolment",
    tag = "session",
    request_body = PasskeyCredential,
    responses(
        (status = 201, description = "Enrolled and signed in, with the first recovery codes; the cookie is set to a new session",
         body = EnrolledSessionView,
         headers(("Set-Cookie" = String, description = "The session cookie: HttpOnly, Secure, SameSite=Lax"))),
        (status = 401, description = "No session is pending", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "The principal holds a second factor already, or the request came from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No registration of this session's is in flight", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "The passkey is already enrolled", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "The passkey was refused: it did not verify its user, or answered for another site",
         body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts on the principal; the pending session has ended",
         body = Problem, content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 503, description = "No public URL is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn finish_passkey<
    Q: PendingSessions,
    S: Sessions,
    T: SignInThrottle,
    F: TotpFactors,
    K: Passkeys,
    R: RecoveryCodes,
    Z: Authorisation,
    A: Audit,
    C: PasskeyCeremonies,
>(
    State(api): Shared<Q, S, T, F, K, R, Z, A, C>,
    headers: HeaderMap,
    Json(PasskeyCredential(credential)): Json<PasskeyCredential>,
) -> Response {
    let Some(pending) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let hash = pending.hash();
    let completed = application::complete_with_passkey_enrolment(
        &api.pending,
        &api.sessions,
        &api.totp,
        &api.passkeys,
        &api.recovery_codes,
        api.ceremony(&hash),
        &api.throttle,
        api.own_credentials(),
        &pending,
        &credential,
    )
    .await;
    match completed {
        Ok(enrolled) => enrolled_and_signed_in(enrolled),
        Err(error) => refused(error),
    }
}

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::passkey_sign_in::CHALLENGE as PASSKEY_CHALLENGE;
use super::provider_sign_in::PATH as PROVIDER_SIGN_IN;
use super::recovery_code::PATH as RECOVERY_CODE;
use super::second_factors::{SECOND_FACTORS, TotpCode};
use super::sign_up::REQUESTS as SIGN_UP_REQUESTS;
use super::tokens::TOKENS;
use super::{SessionApi, cookie};
use crate::application::{
    self, HeldFactorKinds, Passkeys, Passwords, PendingSessions, Principals, ReEnrolment,
    RecoveredSession, SecondFactorPolicy, SecondFactors, SecondStepError, Sessions, SignInAttempt,
    SignInError, SignInStep, SignInThrottle, SignUpSwitch, SignedIn, SignedInPrincipal,
    TotpAttempt, TotpFactors,
};
use crate::domain::Password;

pub const PATH: &str = "/api/session";
pub const TOTP: &str = "/api/session/totp";
pub const ENROL_TOTP: &str = "/api/session/enrolment/totp";
pub const ENROL_PASSKEY: &str = "/api/session/enrolment/passkey";

/// The session routes' state, as every request shares it.
type Shared<P, S, H, T, U, Q, F, K, X> = State<Arc<SessionApi<P, S, H, T, U, Q, F, K, X>>>;

#[derive(Deserialize, ToSchema)]
pub struct SignIn {
    #[schema(example = "alex")]
    pub name: String,
    #[schema(format = Password)]
    pub password: String,
}

/// The signed-in principal, and what it may do next.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub principal: SessionPrincipal,
    pub re_enrolment: Option<ReEnrolmentView>,
    pub affordances: SessionAffordances,
}

impl SessionView {
    fn inviting(self, re_enrolment: Option<ReEnrolment>) -> Self {
        Self {
            re_enrolment: re_enrolment.map(|invited| ReEnrolmentView {
                recovery_codes_left: invited.recovery_codes_left,
                second_factors: Affordance::get(SECOND_FACTORS),
            }),
            ..self
        }
    }
}

/// The session began with a recovery code: how many are left, and where to enrol a factor again.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReEnrolmentView {
    pub recovery_codes_left: u64,
    pub second_factors: Affordance,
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
    pub second_factors: Affordance,
    /// The principal's registry tokens, and where a client logs in with one.
    pub tokens: Affordance,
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
    /// Offered only when the install signs people in through an identity provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_in_with_provider: Option<Affordance>,
}

/// A session pending its second factor: it authorises nothing, and offers only what completes
/// or ends it.
#[derive(Serialize, ToSchema)]
pub struct SecondFactorDueView {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:second-factor-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
    pub affordances: SecondFactorAffordances,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecondFactorAffordances {
    /// Offered to a principal holding a TOTP factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_totp: Option<Affordance>,
    /// Offered to a principal holding a passkey: its challenge, which says where to answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub use_passkey: Option<Affordance>,
    pub use_recovery_code: Affordance,
    pub sign_out: Affordance,
}

/// A session pending the enrolment of a second factor the install requires: it authorises
/// nothing, and offers only what enrols one, which completes it, or ends it.
#[derive(Serialize, ToSchema)]
pub struct SecondFactorEnrolmentDueView {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:second-factor-enrolment-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
    pub affordances: SecondFactorEnrolmentAffordances,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecondFactorEnrolmentAffordances {
    pub enrol_totp: Affordance,
    pub enrol_passkey: Affordance,
    pub sign_out: Affordance,
}

/// What a right password leads to when the session is not yet complete.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum PendingSessionView {
    SecondFactorDue(SecondFactorDueView),
    SecondFactorEnrolmentDue(SecondFactorEnrolmentDueView),
}

/// What a request without a live session is told: to sign in, or to finish signing in.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum NoSessionView {
    SignedOut(SignedOutView),
    SecondFactorDue(SecondFactorDueView),
    SecondFactorEnrolmentDue(SecondFactorEnrolmentDueView),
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
    pub fn get(href: impl Into<String>) -> Self {
        Self {
            method: "GET",
            href: href.into(),
        }
    }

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

pub(super) fn problem_type(kind: &str) -> String {
    format!("urn:vauban:problem:{kind}")
}

impl Problem {
    pub fn new(status: StatusCode, kind: &str, detail: &'static str) -> Self {
        Self {
            kind: problem_type(kind),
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

    pub(super) fn unavailable() -> Self {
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
        re_enrolment: None,
        affordances: SessionAffordances {
            second_factors: Affordance::get(SECOND_FACTORS),
            tokens: Affordance::get(TOKENS),
            sign_out: Affordance::delete(PATH),
        },
    }
}

fn second_factor_due(status: StatusCode, held: HeldFactorKinds) -> SecondFactorDueView {
    SecondFactorDueView {
        kind: "urn:vauban:problem:second-factor-required".to_owned(),
        detail: "Prove your second factor, or type a recovery code, to finish signing in.",
        status: status.as_u16(),
        affordances: SecondFactorAffordances {
            verify_totp: held.totp.then(|| Affordance::post(TOTP)),
            use_passkey: held.passkey.then(|| Affordance::post(PASSKEY_CHALLENGE)),
            use_recovery_code: Affordance::post(RECOVERY_CODE),
            sign_out: Affordance::delete(PATH),
        },
    }
}

pub(super) fn second_factor_enrolment_due(status: StatusCode) -> SecondFactorEnrolmentDueView {
    SecondFactorEnrolmentDueView {
        kind: "urn:vauban:problem:second-factor-enrolment-required".to_owned(),
        detail: "Enrol a second factor to finish signing in.",
        status: status.as_u16(),
        affordances: SecondFactorEnrolmentAffordances {
            enrol_totp: Affordance::post(ENROL_TOTP),
            enrol_passkey: Affordance::post(ENROL_PASSKEY),
            sign_out: Affordance::delete(PATH),
        },
    }
}

/// What a pending session asks of its principal: to prove a factor it holds, or to enrol one.
fn pending_view(status: StatusCode, held: HeldFactorKinds) -> Response {
    let headers = [(header::CONTENT_TYPE, "application/problem+json")];
    if held.holds_any() {
        return (status, headers, Json(second_factor_due(status, held))).into_response();
    }
    (status, headers, Json(second_factor_enrolment_due(status))).into_response()
}

/// Signed in with a recovery code, the view inviting the principal to enrol again.
pub(super) fn recovered(recovered: RecoveredSession) -> Response {
    let re_enrolment = Some(recovered.re_enrolment);
    signed_in_with(recovered.signed_in, |view| view.inviting(re_enrolment))
}

pub(super) fn signed_in(signed_in: SignedIn) -> Response {
    signed_in_with(signed_in, |view| view)
}

/// Signed in, the session set in the cookie and answered as `answer` shapes its view.
pub(super) fn signed_in_with<B: Serialize>(
    signed_in: SignedIn,
    answer: impl FnOnce(SessionView) -> B,
) -> Response {
    (
        StatusCode::CREATED,
        [(header::SET_COOKIE, cookie::set(&signed_in.secret))],
        Json(answer(view(signed_in.principal))),
    )
        .into_response()
}

pub(super) fn throttled(wait: Duration) -> Response {
    come_back_after(
        wait,
        Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "sign-in-throttled",
            "Too many attempts. Wait before trying again.",
        ),
    )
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
        (status = 202, description = "The password is right and a second factor is due, or its enrolment; the cookie is set to a session pending it",
         body = PendingSessionView,
         headers(("Set-Cookie" = String, description = "The pending session's cookie: HttpOnly, Secure, SameSite=Lax"))),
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
pub async fn sign_in<
    P: Principals,
    S: Sessions,
    H: Passwords,
    T: SignInThrottle,
    U,
    Q: PendingSessions,
    F: TotpFactors,
    K: Passkeys,
    X: SecondFactorPolicy,
>(
    State(api): Shared<P, S, H, T, U, Q, F, K, X>,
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
        SecondFactors {
            pending: &api.pending,
            totp: &api.totp,
            passkeys: &api.passkeys,
            policy: &api.policy,
        },
        attempt,
    )
    .await;
    match signed_in {
        Ok(SignInStep::SignedIn(session)) => self::signed_in(session),
        Ok(SignInStep::SecondFactorDue(pending, held)) => (
            StatusCode::ACCEPTED,
            [(header::SET_COOKIE, cookie::set(&pending))],
            Json(second_factor_due(StatusCode::ACCEPTED, held)),
        )
            .into_response(),
        Ok(SignInStep::SecondFactorEnrolmentDue(pending)) => (
            StatusCode::ACCEPTED,
            [(header::SET_COOKIE, cookie::set(&pending))],
            Json(second_factor_enrolment_due(StatusCode::ACCEPTED)),
        )
            .into_response(),
        Err(SignInError::Refused) => refused(),
        Err(SignInError::Throttled(wait)) => throttled(wait),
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

/// Completes a session pending its second factor with a TOTP code; the cookie is set anew.
#[utoipa::path(
    post,
    path = TOTP,
    tag = "session",
    request_body = TotpCode,
    responses(
        (status = 201, description = "Signed in; the cookie is set to a new session", body = SessionView,
         headers(("Set-Cookie" = String, description = "The session cookie: HttpOnly, Secure, SameSite=Lax"))),
        (status = 401, description = "The code is not right, or no session is pending", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts on the principal; the pending session has ended",
         body = Problem, content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait")))
    )
)]
pub async fn verify_totp<
    P,
    S: Sessions,
    H,
    T: SignInThrottle,
    U,
    Q: PendingSessions,
    F: TotpFactors,
    K,
    X,
>(
    State(api): Shared<P, S, H, T, U, Q, F, K, X>,
    headers: HeaderMap,
    Json(asked): Json<TotpCode>,
) -> Response {
    let Some(pending) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let attempt = TotpAttempt {
        pending: &pending,
        code: &asked.code,
        now: SystemTime::now(),
    };
    let completed = application::complete_with_totp(
        &api.pending,
        &api.sessions,
        &api.totp,
        &api.keyring,
        &api.throttle,
        attempt,
    )
    .await;
    match completed {
        Ok(session) => signed_in(session),
        Err(SecondStepError::NotPending) => Problem::session_required().into_response(),
        Err(SecondStepError::Refused) => Problem::new(
            StatusCode::UNAUTHORIZED,
            "second-factor-refused",
            "The code is not right.",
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

pub(super) fn come_back_after(wait: Duration, problem: Problem) -> Response {
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    ([(header::RETRY_AFTER, seconds.to_string())], problem).into_response()
}

/// The session the cookie refers to.
#[utoipa::path(
    get,
    path = PATH,
    operation_id = "read_session",
    tag = "session",
    responses(
        (status = 200, description = "The signed-in principal", body = SessionView),
        (status = 401, description = "No session, one that has ended, or one pending its second factor, and what to do instead",
         body = NoSessionView, content_type = "application/problem+json")
    )
)]
pub async fn read<
    P,
    S: Sessions,
    H,
    T,
    U: SignUpSwitch,
    Q: PendingSessions,
    F: TotpFactors,
    K: Passkeys,
    X,
>(
    State(api): Shared<P, S, H, T, U, Q, F, K, X>,
    headers: HeaderMap,
) -> Response {
    let Some(secret) = cookie::secret_of(&headers) else {
        return signed_out(&api.sign_up, api.offers_provider_sign_in).await;
    };
    match application::read_live_session(&api.sessions, api.lifetime, &secret).await {
        Ok(Some(held)) => {
            return Json(view(held.principal).inviting(held.re_enrolment)).into_response();
        }
        Ok(None) => {}
        Err(_) => return Problem::unavailable().into_response(),
    }
    let principal = match application::read_pending_session(&api.pending, &secret).await {
        Ok(Some(principal)) => principal,
        Ok(None) => return signed_out(&api.sign_up, api.offers_provider_sign_in).await,
        Err(_) => return Problem::unavailable().into_response(),
    };
    let Ok(held) = application::held_factor_kinds(&api.totp, &api.passkeys, principal.id).await
    else {
        return Problem::unavailable().into_response();
    };
    pending_view(StatusCode::UNAUTHORIZED, held)
}

/// No session: `401`, with what a signed-out visitor may do instead.
async fn signed_out(sign_up: &impl SignUpSwitch, offers_provider_sign_in: bool) -> Response {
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
                sign_in_with_provider: offers_provider_sign_in
                    .then(|| Affordance::get(PROVIDER_SIGN_IN)),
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
pub async fn sign_out<P, S: Sessions, H, T, U, Q: PendingSessions, F, K, X>(
    State(api): Shared<P, S, H, T, U, Q, F, K, X>,
    headers: HeaderMap,
) -> Response {
    if let Some(secret) = cookie::secret_of(&headers)
        && application::sign_out(&api.sessions, &api.pending, &secret)
            .await
            .is_err()
    {
        return Problem::unavailable().into_response();
    }
    (
        StatusCode::NO_CONTENT,
        [(header::SET_COOKIE, cookie::clear())],
    )
        .into_response()
}

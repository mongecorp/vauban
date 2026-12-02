//! `/api/second-factors`: the signed-in principal's own second factors (SAD §4.6.7).

use std::sync::Arc;
use std::time::SystemTime;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use vauban_identity_contract::{Audit, Authorisation};

use super::session::{Affordance, Problem, throttled};
use super::{SecondFactorsApi, cookie};
use crate::application::{
    self, FreshProof, FreshProofCheck, HeldSession, OwnCredentials, ProofError, RecoveryCodes,
    RecoveryCodesError, Sessions, SignInThrottle, TotpEnrolmentError, TotpFactors,
};
use crate::domain::RecoveryCode;

pub const SECOND_FACTORS: &str = "/api/second-factors";
pub const TOTP_FACTORS: &str = "/api/second-factors/totp";
pub const TOTP_FACTOR: &str = "/api/second-factors/totp/{id}";
pub const TOTP_CONFIRMATION: &str = "/api/second-factors/totp/{id}/confirmation";
pub const RECOVERY_CODES: &str = "/api/second-factors/recovery-codes";

/// The second-factor routes' state, as every request shares it.
type Shared<S, F, Z, A, R, T> = Arc<SecondFactorsApi<S, F, Z, A, R, T>>;

/// The caller's second factors, and how to enrol another.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecondFactorsView {
    pub totp: Vec<TotpFactorView>,
    pub enrol_totp: Affordance,
    pub recovery_codes_left: u64,
    pub issue_recovery_codes: Affordance,
}

/// An enrolled TOTP factor, never its secret.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpFactorView {
    pub id: uuid::Uuid,
    /// Seconds since the Unix epoch.
    pub enrolled_at: u64,
    pub remove: Affordance,
}

/// A TOTP factor awaiting its first code, with its secret shown this once.
#[derive(Serialize, ToSchema)]
pub struct TotpEnrolmentView {
    pub id: uuid::Uuid,
    /// The secret, base32, for an authenticator app given it by hand.
    pub secret: String,
    /// The `otpauth://` URI, for an authenticator app given it as a QR code.
    pub uri: String,
    pub confirm: Affordance,
}

/// A new set of recovery codes, shown this once.
#[derive(Serialize, ToSchema)]
pub struct IssuedRecoveryCodesView {
    #[schema(example = json!(["abcd-efgh-ijkm-npqr"]))]
    pub codes: Vec<String>,
}

/// A change refused until the second factor is proven again: what proves it.
#[derive(Serialize, ToSchema)]
pub struct ProofRequiredView {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:second-factor-proof-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
    pub affordances: ProofAffordances,
}

/// Why a change to the caller's second factors was refused.
#[derive(Serialize, ToSchema)]
#[serde(untagged)]
pub enum ChangeRefusedView {
    ProofRequired(ProofRequiredView),
    AnotherOrigin(Problem),
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ProofAffordances {
    /// The same request, with a current code in its body.
    pub prove_with_totp: Affordance,
}

#[derive(Deserialize, ToSchema)]
pub struct TotpCode {
    #[schema(example = "123456")]
    pub code: String,
}

impl<S: Sessions, F, Z, A, R, T> SecondFactorsApi<S, F, Z, A, R, T> {
    /// The request's live session.
    async fn caller(&self, headers: &HeaderMap) -> Result<HeldSession, Problem> {
        let Some(secret) = cookie::secret_of(headers) else {
            return Err(Problem::session_required());
        };
        match application::read_live_session(&self.sessions, self.lifetime, &secret).await {
            Ok(Some(principal)) => Ok(principal),
            Ok(None) => Err(Problem::session_required()),
            Err(_) => Err(unavailable()),
        }
    }

    fn proofs(&self) -> FreshProofCheck<'_, F, T> {
        FreshProofCheck {
            factors: &self.totp,
            keyring: &self.keyring,
            throttle: &self.throttle,
        }
    }

    fn own_credentials(&self) -> OwnCredentials<'_, Z, A> {
        OwnCredentials {
            authorisation: &self.authorisation,
            audit: &self.audit,
        }
    }
}

fn unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity-unavailable",
        "Second factors are unavailable for now.",
    )
}

fn refused(error: TotpEnrolmentError) -> Problem {
    let (status, kind, detail) = match error {
        TotpEnrolmentError::NoKey(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "totp-unavailable",
            "One-time codes cannot be enrolled until the operator configures their keys.",
        ),
        TotpEnrolmentError::NotAwaiting => (
            StatusCode::NOT_FOUND,
            "no-such-totp-enrolment",
            "No one-time code factor of yours awaits confirmation by that id.",
        ),
        TotpEnrolmentError::WrongCode => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "totp-code-wrong",
            "The code is not right. Type the one the authenticator shows now.",
        ),
        TotpEnrolmentError::NoSuchFactor => (
            StatusCode::NOT_FOUND,
            "no-such-totp-factor",
            "You hold no one-time code factor by that id.",
        ),
        TotpEnrolmentError::Store(_)
        | TotpEnrolmentError::OwnCredentials(_)
        | TotpEnrolmentError::Proof(_) => return unavailable(),
    };
    Problem::new(status, kind, detail)
}

/// The TOTP code a request body offers as proof, if any; an empty body offers none.
fn offered_code(body: &Bytes) -> Result<Option<String>, serde_json::Error> {
    if body.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice::<TotpCode>(body).map(|offered| Some(offered.code))
}

fn malformed() -> Problem {
    Problem::new(
        StatusCode::BAD_REQUEST,
        "malformed-request",
        "The body is not a code.",
    )
}

/// The answer to a change that needs a fresh proof of the second factor, offering the same
/// request with a code.
fn unproven(error: ProofError, prove_with_totp: Affordance) -> Response {
    match error {
        ProofError::Required => (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(ChangeRefusedView::ProofRequired(ProofRequiredView {
                kind: "urn:vauban:problem:second-factor-proof-required".to_owned(),
                detail: "Type the code your authenticator shows now to confirm this change.",
                status: StatusCode::FORBIDDEN.as_u16(),
                affordances: ProofAffordances { prove_with_totp },
            })),
        )
            .into_response(),
        ProofError::Throttled(wait) => throttled(wait),
        ProofError::Store(_) => unavailable().into_response(),
    }
}

fn epoch_seconds(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn factor_href(template: &str, id: uuid::Uuid) -> String {
    template.replace("{id}", &id.to_string())
}

/// The caller's second factors.
#[utoipa::path(
    get,
    path = SECOND_FACTORS,
    tag = "second-factors",
    responses(
        (status = 200, description = "The caller's second factors, never their secrets", body = SecondFactorsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn list<S: Sessions, F: TotpFactors, Z, A, R: RecoveryCodes, T>(
    State(api): State<Shared<S, F, Z, A, R, T>>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(enrolled) = application::totp_factors(&api.totp, caller.principal.id).await else {
        return unavailable().into_response();
    };
    let Ok(recovery_codes_left) =
        application::recovery_codes_left(&api.recovery, caller.principal.id).await
    else {
        return unavailable().into_response();
    };
    let totp = enrolled
        .into_iter()
        .map(|factor| TotpFactorView {
            id: factor.id,
            enrolled_at: epoch_seconds(factor.enrolled_at),
            remove: Affordance::delete(factor_href(TOTP_FACTOR, factor.id)),
        })
        .collect();
    Json(SecondFactorsView {
        totp,
        enrol_totp: Affordance::post(TOTP_FACTORS),
        recovery_codes_left,
        issue_recovery_codes: Affordance::post(RECOVERY_CODES),
    })
    .into_response()
}

/// Begins enrolling a TOTP factor: its secret, shown this once, awaiting a first code.
#[utoipa::path(
    post,
    path = TOTP_FACTORS,
    tag = "second-factors",
    request_body(content = Option<TotpCode>,
        description = "A current code, when the caller holds a factor and its second step is not fresh"),
    responses(
        (status = 201, description = "The factor awaits its first code", body = TotpEnrolmentView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "A fresh proof of the second factor is required, or the request came from another origin",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 429, description = "Too many proofs attempted on the principal", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 503, description = "No TOTP key is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn begin_totp<S: Sessions, F: TotpFactors, Z, A, R, T: SignInThrottle>(
    State(api): State<Shared<S, F, Z, A, R, T>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(code) = offered_code(&body) else {
        return malformed().into_response();
    };
    let proof = FreshProof {
        totp_code: code.as_deref(),
        now: SystemTime::now(),
    };
    match application::begin_totp_enrolment(&api.proofs(), &caller, proof).await {
        Ok(enrolment) => (
            StatusCode::CREATED,
            Json(TotpEnrolmentView {
                id: enrolment.factor,
                secret: enrolment.secret.to_base32(),
                uri: enrolment.secret.to_uri(&caller.principal.name),
                confirm: Affordance::post(factor_href(TOTP_CONFIRMATION, enrolment.factor)),
            }),
        )
            .into_response(),
        Err(TotpEnrolmentError::Proof(error)) => unproven(error, Affordance::post(TOTP_FACTORS)),
        Err(error) => refused(error).into_response(),
    }
}

/// Enrols the awaiting TOTP factor with a code its authenticator shows.
#[utoipa::path(
    post,
    path = TOTP_CONFIRMATION,
    tag = "second-factors",
    params(("id" = uuid::Uuid, Path, description = "The factor awaiting its first code")),
    request_body = TotpCode,
    responses(
        (status = 204, description = "Enrolled"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "No factor of the caller's awaits a code by that id",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "The code is not right", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn confirm_totp<S: Sessions, F: TotpFactors, Z: Authorisation, A: Audit, R, T>(
    State(api): State<Shared<S, F, Z, A, R, T>>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    Json(asked): Json<TotpCode>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let confirmed = application::confirm_totp_enrolment(
        &api.totp,
        &api.keyring,
        api.own_credentials(),
        caller.principal.id,
        id,
        &asked.code,
        SystemTime::now(),
    )
    .await;
    match confirmed {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(error).into_response(),
    }
}

/// Removes one of the caller's TOTP factors.
#[utoipa::path(
    delete,
    path = TOTP_FACTOR,
    tag = "second-factors",
    params(("id" = uuid::Uuid, Path, description = "The factor")),
    request_body(content = Option<TotpCode>,
        description = "A current code, when the session's second step is not fresh"),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "A fresh proof of the second factor is required, or the request came from another origin",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 429, description = "Too many proofs attempted on the principal", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 404, description = "The caller holds no factor by that id", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn remove_totp<
    S: Sessions,
    F: TotpFactors,
    Z: Authorisation,
    A: Audit,
    R,
    T: SignInThrottle,
>(
    State(api): State<Shared<S, F, Z, A, R, T>>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(code) = offered_code(&body) else {
        return malformed().into_response();
    };
    let proof = FreshProof {
        totp_code: code.as_deref(),
        now: SystemTime::now(),
    };
    let removed =
        application::remove_totp_factor(&api.proofs(), api.own_credentials(), &caller, proof, id)
            .await;
    match removed {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(TotpEnrolmentError::Proof(error)) => {
            unproven(error, Affordance::delete(factor_href(TOTP_FACTOR, id)))
        }
        Err(error) => refused(error).into_response(),
    }
}

/// Issues the caller a new set of recovery codes, shown this once, in place of any before.
#[utoipa::path(
    post,
    path = RECOVERY_CODES,
    tag = "second-factors",
    request_body(content = Option<TotpCode>,
        description = "A current code, when the caller holds a factor and its second step is not fresh"),
    responses(
        (status = 201, description = "Ten recovery codes, each signing in once", body = IssuedRecoveryCodesView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "A fresh proof of the second factor is required, or the request came from another origin",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 429, description = "Too many proofs attempted on the principal", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait")))
    )
)]
pub async fn issue_recovery_codes<
    S: Sessions,
    F: TotpFactors,
    Z: Authorisation,
    A: Audit,
    R: RecoveryCodes,
    T: SignInThrottle,
>(
    State(api): State<Shared<S, F, Z, A, R, T>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(code) = offered_code(&body) else {
        return malformed().into_response();
    };
    let proof = FreshProof {
        totp_code: code.as_deref(),
        now: SystemTime::now(),
    };
    let issued = application::issue_recovery_codes(
        &api.recovery,
        &api.proofs(),
        api.own_credentials(),
        &caller,
        proof,
    )
    .await;
    match issued {
        Ok(issued) => {
            let codes = issued.iter().map(RecoveryCode::to_shown).collect();
            (StatusCode::CREATED, Json(IssuedRecoveryCodesView { codes })).into_response()
        }
        Err(RecoveryCodesError::Proof(error)) => unproven(error, Affordance::post(RECOVERY_CODES)),
        Err(_) => unavailable().into_response(),
    }
}

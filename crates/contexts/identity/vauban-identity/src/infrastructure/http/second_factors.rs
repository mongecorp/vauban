//! `/api/second-factors`: the signed-in principal's own second factors.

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

use super::passkey_sign_in::{PasskeyAssertion, PasskeyChallengeView};
use super::session::{Affordance, Problem, throttled};
use super::{SecondFactorsApi, cookie, provider_sign_in};
use crate::application::{
    self, EnrolledAs, FreshProof, FreshProofCheck, FreshProofRequired, HeldSession, OwnCredentials,
    PasskeyCeremonies, PasskeyCeremony, PasskeyEnrolmentError, Passkeys, ProofError, Proofs,
    RecoveryCodes, RecoveryCodesError, SecondFactorPolicy, SecondStepError, Sessions,
    SignInThrottle, TotpConfirmation, TotpEnrolmentError, TotpFactors,
};
use crate::domain::{
    CreationChallengeResponse, FactorName, RecoveryCode, RegisterPublicKeyCredential, SessionHash,
};

pub const SECOND_FACTORS: &str = "/api/second-factors";
pub const TOTP_FACTORS: &str = "/api/second-factors/totp";
pub const TOTP_FACTOR: &str = "/api/second-factors/totp/{id}";
pub const TOTP_FACTOR_NAME: &str = "/api/second-factors/totp/{id}/name";
pub const TOTP_CONFIRMATION: &str = "/api/second-factors/totp/{id}/confirmation";
pub const RECOVERY_CODES: &str = "/api/second-factors/recovery-codes";
pub const PASSKEYS: &str = "/api/second-factors/passkeys";
pub const PASSKEY_REGISTRATION: &str = "/api/second-factors/passkeys/registration";
pub const PASSKEY: &str = "/api/second-factors/passkeys/{id}";
pub const PASSKEY_NAME: &str = "/api/second-factors/passkeys/{id}/name";
pub const PASSKEY_PROOF_CHALLENGE: &str = "/api/second-factors/passkey-proof-challenge";
pub const PASSKEY_PROOF: &str = "/api/second-factors/passkey-proof";
pub const SESSION_PROOF: &str = "/api/session/proof";

/// The second-factor routes' state, as every request shares it.
type Shared<S, F, Z, A, R, T, P, C, X> = State<Arc<SecondFactorsApi<S, F, Z, A, R, T, P, C, X>>>;

/// The caller's second factors, and how to enrol another.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecondFactorsView {
    pub totp: Vec<TotpFactorView>,
    pub enrol_totp: Affordance,
    pub recovery_codes_left: u64,
    pub issue_recovery_codes: Affordance,
    pub passkeys: Vec<PasskeyView>,
    pub enrol_passkey: Affordance,
}

/// An enrolled passkey: never more than its name and when it was enrolled.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyView {
    pub id: uuid::Uuid,
    pub name: Option<String>,
    /// Seconds since the Unix epoch.
    pub enrolled_at: u64,
    pub rename: Affordance,
    pub remove: Affordance,
}

/// A passkey registration in flight: the options for `navigator.credentials.create`, and where
/// to post what it answers.
#[derive(Serialize, ToSchema)]
pub struct PasskeyRegistrationView {
    #[schema(value_type = Object)]
    pub options: CreationChallengeResponse,
    pub finish: Affordance,
}

/// What `navigator.credentials.create` answered, as WebAuthn encodes it.
#[derive(Deserialize, ToSchema)]
#[serde(transparent)]
#[schema(value_type = Object)]
pub struct PasskeyCredential(pub RegisterPublicKeyCredential);

/// The passkey enrolled.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EnrolledPasskeyView {
    pub id: uuid::Uuid,
    /// Issued with the caller's first factor, shown this once; null beside another.
    #[schema(example = json!(["abcd-efgh-ijkm-npqr"]))]
    pub recovery_codes: Option<Vec<String>>,
}

/// The TOTP factor confirmed.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmedTotpView {
    /// Issued with the caller's first factor, shown this once; null beside another.
    #[schema(example = json!(["abcd-efgh-ijkm-npqr"]))]
    pub recovery_codes: Option<Vec<String>>,
}

/// An enrolled TOTP factor, never its secret.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TotpFactorView {
    pub id: uuid::Uuid,
    pub name: Option<String>,
    /// Seconds since the Unix epoch.
    pub enrolled_at: u64,
    pub rename: Affordance,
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
    /// The same request, with a current code in its body; offered to a principal holding a TOTP
    /// factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prove_with_totp: Option<Affordance>,
    /// A passkey challenge whose answer proves the session's second factor for five minutes;
    /// offered to a principal holding a passkey.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prove_with_passkey: Option<Affordance>,
    /// The password, posted as proof; offered to a local principal holding no second factor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prove_with_password: Option<Affordance>,
    /// A sign-in at the identity provider, asked again; offered to a provider principal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prove_with_provider: Option<Affordance>,
}

#[derive(Deserialize, ToSchema)]
pub struct TotpCode {
    #[schema(example = "123456")]
    pub code: String,
}

/// The name a principal gives one of its second factors.
#[derive(Deserialize, ToSchema)]
pub struct FactorNameBody {
    #[schema(example = "Work laptop")]
    pub name: String,
}

impl<S: Sessions, F, Z, A, R, T, P, C, X> SecondFactorsApi<S, F, Z, A, R, T, P, C, X> {
    /// The request's live session.
    async fn caller(&self, headers: &HeaderMap) -> Result<HeldSession, Problem> {
        let Some(secret) = cookie::secret_of(headers) else {
            return Err(Problem::session_required());
        };
        match application::read_live_session(&self.sessions, self.lifetime, &secret).await {
            Ok(Some(held)) if held.is_provider_principal => Err(at_the_provider()),
            Ok(Some(held)) => Ok(held),
            Ok(None) => Err(Problem::session_required()),
            Err(_) => Err(unavailable()),
        }
    }

    fn proofs(&self) -> FreshProofCheck<'_, F, P, T> {
        FreshProofCheck {
            factors: &self.totp,
            passkeys: &self.passkeys,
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

/// The answer, kept out of every cache: it shows a secret this once.
pub(super) fn never_stored(answer: impl IntoResponse) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], answer).into_response()
}

fn shown(codes: &[RecoveryCode]) -> Vec<String> {
    codes.iter().map(RecoveryCode::to_shown).collect()
}

fn at_the_provider() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "second-factors-at-provider",
        "Your second factors are managed by your identity provider, not by Vauban.",
    )
}

fn unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity-unavailable",
        "Second factors are unavailable for now.",
    )
}

pub(super) fn refused(error: TotpEnrolmentError) -> Problem {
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
        TotpEnrolmentError::LastFactor => return last_factor(),
        TotpEnrolmentError::AnotherHeld => return another_held(),
        TotpEnrolmentError::Store(_)
        | TotpEnrolmentError::OwnCredentials(_)
        | TotpEnrolmentError::Proof(_) => return unavailable(),
    };
    Problem::new(status, kind, detail)
}

pub(super) fn another_held() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "second-factor-held",
        "You hold a second factor already. Prove it to finish signing in.",
    )
}

fn last_factor() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "last-second-factor",
        "The install requires a second factor. Enrol another before removing this one.",
    )
}

/// The TOTP code a request body offers as proof, if any; an empty body offers none.
fn offered_code(body: &Bytes) -> Result<Option<String>, serde_json::Error> {
    if body.is_empty() {
        return Ok(None);
    }
    serde_json::from_slice::<TotpCode>(body).map(|offered| Some(offered.code))
}

/// The name a request body gives a factor.
fn offered_name(body: &Bytes) -> Result<FactorName, Problem> {
    let offered = serde_json::from_slice::<FactorNameBody>(body).map_err(|_| {
        Problem::new(
            StatusCode::BAD_REQUEST,
            "malformed-request",
            "The body is not a name.",
        )
    })?;
    offered.name.parse().map_err(|_| {
        Problem::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "factor-name-invalid",
            "A name is 1 to 64 characters, none of them a control character.",
        )
    })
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
fn unproven(error: ProofError, retried: Affordance) -> Response {
    match error {
        ProofError::Required(held) => (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "application/problem+json")],
            Json(ChangeRefusedView::ProofRequired(ProofRequiredView {
                kind: "urn:vauban:problem:second-factor-proof-required".to_owned(),
                detail: "Type the code your authenticator shows now to confirm this change.",
                status: StatusCode::FORBIDDEN.as_u16(),
                affordances: ProofAffordances {
                    prove_with_totp: held.totp.then_some(retried),
                    prove_with_passkey: held
                        .passkey
                        .then(|| Affordance::post(PASSKEY_PROOF_CHALLENGE)),
                    prove_with_password: None,
                    prove_with_provider: None,
                },
            })),
        )
            .into_response(),
        ProofError::Stale(FreshProofRequired(proofs)) => fresh_proof_required(proofs),
        ProofError::Throttled(wait) => throttled(wait),
        ProofError::Store(_) => unavailable().into_response(),
    }
}

/// The answer to an action refused until the session is proven afresh, offering
/// what proves it; the action is then sent again.
pub(super) fn fresh_proof_required(proofs: Proofs) -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(ProofRequiredView {
            kind: "urn:vauban:problem:second-factor-proof-required".to_owned(),
            detail: "Prove it is you again to do this.",
            status: StatusCode::FORBIDDEN.as_u16(),
            affordances: ProofAffordances {
                prove_with_totp: proofs.totp.then(|| Affordance::post(SESSION_PROOF)),
                prove_with_passkey: proofs
                    .passkey
                    .then(|| Affordance::post(PASSKEY_PROOF_CHALLENGE)),
                prove_with_password: proofs.password.then(|| Affordance::post(SESSION_PROOF)),
                prove_with_provider: proofs
                    .provider
                    .then(|| Affordance::get(format!("{}?prompt=login", provider_sign_in::PATH))),
            },
        }),
    )
        .into_response()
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
    operation_id = "list_second_factors",
    tag = "second-factors",
    responses(
        (status = 200, description = "The caller's second factors, never their secrets", body = SecondFactorsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The principal's second factors are its identity provider's", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn list<S: Sessions, F: TotpFactors, Z, A, R: RecoveryCodes, T, P: Passkeys, C, X>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(enrolled) = application::totp_factors(&api.totp, caller.principal.id).await else {
        return unavailable().into_response();
    };
    let Ok(passkeys) = api.passkeys.enrolled(caller.principal.id).await else {
        return unavailable().into_response();
    };
    let passkeys = passkeys
        .into_iter()
        .map(|held| PasskeyView {
            id: held.id,
            name: held.name.map(|name| name.to_string()),
            enrolled_at: epoch_seconds(held.enrolled_at),
            rename: Affordance::put(factor_href(PASSKEY_NAME, held.id)),
            remove: Affordance::delete(factor_href(PASSKEY, held.id)),
        })
        .collect();
    let Ok(recovery_codes_left) =
        application::recovery_codes_left(&api.recovery, caller.principal.id).await
    else {
        return unavailable().into_response();
    };
    let totp = enrolled
        .into_iter()
        .map(|factor| TotpFactorView {
            id: factor.id,
            name: factor.name.map(|name| name.to_string()),
            enrolled_at: epoch_seconds(factor.enrolled_at),
            rename: Affordance::put(factor_href(TOTP_FACTOR_NAME, factor.id)),
            remove: Affordance::delete(factor_href(TOTP_FACTOR, factor.id)),
        })
        .collect();
    Json(SecondFactorsView {
        totp,
        enrol_totp: Affordance::post(TOTP_FACTORS),
        recovery_codes_left,
        issue_recovery_codes: Affordance::post(RECOVERY_CODES),
        passkeys,
        enrol_passkey: Affordance::post(PASSKEYS),
    })
    .into_response()
}

/// Begins enrolling a TOTP factor: its secret, shown this once, awaiting a first code.
#[utoipa::path(
    post,
    path = TOTP_FACTORS,
    operation_id = "begin_totp_second_factor",
    tag = "second-factors",
    request_body(content = Option<TotpCode>,
        description = "A current code, when the caller holds a factor and its second step is not fresh"),
    responses(
        (status = 201, description = "The factor awaits its first code", body = TotpEnrolmentView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "A fresh proof of the second factor is required, or the request came from another origin; or the principal's second factors are its identity provider's",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 429, description = "Too many proofs attempted on the principal", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 503, description = "No TOTP key is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn begin_totp<
    S: Sessions,
    F: TotpFactors,
    Z,
    A,
    R,
    T: SignInThrottle,
    P: Passkeys,
    C,
    X,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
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
    operation_id = "confirm_totp_second_factor",
    tag = "second-factors",
    params(("id" = uuid::Uuid, Path, description = "The factor awaiting its first code")),
    request_body = TotpCode,
    responses(
        (status = 201, description = "Enrolled", body = ConfirmedTotpView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin; or the principal's second factors are its identity provider's", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "No factor of the caller's awaits a code by that id",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "The code is not right", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn confirm_totp<
    S: Sessions,
    F: TotpFactors,
    Z: Authorisation,
    A: Audit,
    R,
    T,
    P,
    C,
    X,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    Json(asked): Json<TotpCode>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let confirmation = TotpConfirmation {
        principal: caller.principal.id,
        factor: id,
        code: &asked.code,
        now: SystemTime::now(),
    };
    let confirmed = application::confirm_totp_enrolment(
        &api.totp,
        &api.keyring,
        api.own_credentials(),
        confirmation,
        EnrolledAs::Any,
    )
    .await;
    match confirmed {
        Ok(issued) => {
            let recovery_codes = issued.as_deref().map(shown);
            never_stored((
                StatusCode::CREATED,
                Json(ConfirmedTotpView { recovery_codes }),
            ))
        }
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
        (status = 403, description = "A fresh proof of the second factor is required, or the request came from another origin; or the principal's second factors are its identity provider's",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 429, description = "Too many proofs attempted on the principal", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 404, description = "The caller holds no factor by that id", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "The install requires a second factor, and this is the caller's last",
         body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn remove_totp<
    S: Sessions,
    F: TotpFactors,
    Z: Authorisation,
    A: Audit,
    R,
    T: SignInThrottle,
    P: Passkeys,
    C,
    X: SecondFactorPolicy,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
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
    let removed = application::remove_totp_factor(
        &api.proofs(),
        &api.policy,
        api.own_credentials(),
        &caller,
        proof,
        id,
    )
    .await;
    match removed {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(TotpEnrolmentError::Proof(error)) => {
            unproven(error, Affordance::delete(factor_href(TOTP_FACTOR, id)))
        }
        Err(error) => refused(error).into_response(),
    }
}

/// Names one of the caller's TOTP factors.
#[utoipa::path(
    put,
    path = TOTP_FACTOR_NAME,
    tag = "second-factors",
    params(("id" = uuid::Uuid, Path, description = "The factor")),
    request_body = FactorNameBody,
    responses(
        (status = 204, description = "Named"),
        (status = 400, description = "The body is not a name", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The request came from another origin, or the principal's second factors are its identity provider's",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "The caller holds no factor by that id", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "The name is empty, too long or holds a control character", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn rename_totp<S: Sessions, F: TotpFactors, Z: Authorisation, A: Audit, R, T, P, C, X>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let name = match offered_name(&body) {
        Ok(name) => name,
        Err(problem) => return problem.into_response(),
    };
    let renamed = application::rename_totp_factor(
        &api.totp,
        api.own_credentials(),
        caller.principal.id,
        id,
        &name,
    )
    .await;
    match renamed {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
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
        (status = 403, description = "A fresh proof of the second factor is required, or the request came from another origin; or the principal's second factors are its identity provider's",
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
    P: Passkeys,
    C,
    X,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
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
            let codes = shown(&issued);
            never_stored((StatusCode::CREATED, Json(IssuedRecoveryCodesView { codes })))
        }
        Err(RecoveryCodesError::Proof(error)) => unproven(error, Affordance::post(RECOVERY_CODES)),
        Err(_) => unavailable().into_response(),
    }
}

impl<S, F, Z, A, R, T, P, C, X> SecondFactorsApi<S, F, Z, A, R, T, P, C, X> {
    fn ceremony<'a>(&'a self, session: &'a SessionHash) -> PasskeyCeremony<'a, C> {
        PasskeyCeremony {
            relying_party: self.relying_party.as_ref(),
            ceremonies: &self.ceremonies,
            session,
        }
    }
}

/// The answer to a passkey request refused; a missing proof offers `retried`.
pub(super) fn passkey_refused(error: PasskeyEnrolmentError, retried: Affordance) -> Response {
    let (status, kind, detail) = match error {
        PasskeyEnrolmentError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "passkey-unavailable",
            "Passkeys cannot be enrolled until the operator configures the public URL.",
        ),
        PasskeyEnrolmentError::NoCeremony => (
            StatusCode::NOT_FOUND,
            "no-passkey-ceremony",
            "No passkey registration of this session's is waiting. Begin again.",
        ),
        PasskeyEnrolmentError::Refused(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "passkey-refused",
            "The passkey was refused. It must verify you, and answer for this site.",
        ),
        PasskeyEnrolmentError::NoSuchPasskey => (
            StatusCode::NOT_FOUND,
            "no-such-passkey",
            "You hold no passkey by that id.",
        ),
        PasskeyEnrolmentError::LastFactor => return last_factor().into_response(),
        PasskeyEnrolmentError::AlreadyHeld => (
            StatusCode::CONFLICT,
            "passkey-already-enrolled",
            "That passkey is already enrolled.",
        ),
        PasskeyEnrolmentError::Proof(error) => {
            return unproven(error, retried);
        }
        PasskeyEnrolmentError::AnotherHeld => return another_held().into_response(),
        PasskeyEnrolmentError::Store(_) | PasskeyEnrolmentError::OwnCredentials(_) => {
            return unavailable().into_response();
        }
    };
    Problem::new(status, kind, detail).into_response()
}

/// Begins enrolling a passkey: the options for the browser, kept for this session alone for five
/// minutes.
#[utoipa::path(
    post,
    path = PASSKEYS,
    operation_id = "begin_passkey_second_factor",
    tag = "second-factors",
    request_body(content = Option<TotpCode>,
        description = "A current code, when the caller holds a factor and its second step is not fresh"),
    responses(
        (status = 200, description = "The registration in flight", body = PasskeyRegistrationView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "A fresh proof of the second factor is required, or the request came from another origin; or the principal's second factors are its identity provider's",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 429, description = "Too many proofs attempted on the principal", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 503, description = "No public URL is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn begin_passkey<
    S: Sessions,
    F: TotpFactors,
    Z,
    A,
    R,
    T: SignInThrottle,
    P: Passkeys,
    C: PasskeyCeremonies,
    X,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(secret) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let Ok(code) = offered_code(&body) else {
        return malformed().into_response();
    };
    let proof = FreshProof {
        totp_code: code.as_deref(),
        now: SystemTime::now(),
    };
    let hash = secret.hash();
    let begun =
        application::begin_passkey_enrolment(api.ceremony(&hash), &api.proofs(), &caller, proof)
            .await;
    match begun {
        Ok(options) => Json(PasskeyRegistrationView {
            options,
            finish: Affordance::post(PASSKEY_REGISTRATION),
        })
        .into_response(),
        Err(error) => passkey_refused(error, Affordance::post(PASSKEYS)),
    }
}

/// Enrols the passkey that answers this session's registration in flight.
#[utoipa::path(
    post,
    path = PASSKEY_REGISTRATION,
    operation_id = "finish_passkey_second_factor",
    tag = "second-factors",
    request_body = PasskeyCredential,
    responses(
        (status = 201, description = "Enrolled", body = EnrolledPasskeyView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin; or the principal's second factors are its identity provider's", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "No registration of this session's is in flight", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "The passkey is already enrolled", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "The passkey was refused: no user verification, another origin, a bad signature",
         body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "No public URL is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn finish_passkey<
    S: Sessions,
    F,
    Z: Authorisation,
    A: Audit,
    R,
    T,
    P: Passkeys,
    C: PasskeyCeremonies,
    X,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
    headers: HeaderMap,
    Json(PasskeyCredential(credential)): Json<PasskeyCredential>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(secret) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let hash = secret.hash();
    let enrolled = application::enrol_answered_passkey(
        api.ceremony(&hash),
        &api.passkeys,
        api.own_credentials(),
        caller.principal.id,
        &credential,
        EnrolledAs::Any,
    )
    .await;
    match enrolled {
        Ok(enrolled) => {
            let enrolled = EnrolledPasskeyView {
                id: enrolled.id,
                recovery_codes: enrolled.recovery_codes.as_deref().map(shown),
            };
            never_stored((StatusCode::CREATED, Json(enrolled)))
        }
        Err(error) => passkey_refused(error, Affordance::post(PASSKEYS)),
    }
}

/// Removes one of the caller's passkeys.
#[utoipa::path(
    delete,
    path = PASSKEY,
    tag = "second-factors",
    params(("id" = uuid::Uuid, Path, description = "The passkey")),
    request_body(content = Option<TotpCode>,
        description = "A current code, when the session's second step is not fresh"),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "A fresh proof of the second factor is required, or the request came from another origin; or the principal's second factors are its identity provider's",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 404, description = "The caller holds no passkey by that id", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "The install requires a second factor, and this is the caller's last",
         body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many proofs attempted on the principal", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait")))
    )
)]
pub async fn remove_passkey<
    S: Sessions,
    F: TotpFactors,
    Z: Authorisation,
    A: Audit,
    R,
    T: SignInThrottle,
    P: Passkeys,
    C,
    X: SecondFactorPolicy,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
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
    let removed = application::remove_passkey(
        &api.proofs(),
        &api.policy,
        api.own_credentials(),
        &caller,
        proof,
        id,
    )
    .await;
    match removed {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => passkey_refused(error, Affordance::delete(factor_href(PASSKEY, id))),
    }
}

/// Names one of the caller's passkeys.
#[utoipa::path(
    put,
    path = PASSKEY_NAME,
    tag = "second-factors",
    params(("id" = uuid::Uuid, Path, description = "The passkey")),
    request_body = FactorNameBody,
    responses(
        (status = 204, description = "Named"),
        (status = 400, description = "The body is not a name", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The request came from another origin, or the principal's second factors are its identity provider's",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "The caller holds no passkey by that id", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "The name is empty, too long or holds a control character", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn rename_passkey<S: Sessions, F, Z: Authorisation, A: Audit, R, T, P: Passkeys, C, X>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let name = match offered_name(&body) {
        Ok(name) => name,
        Err(problem) => return problem.into_response(),
    };
    let renamed = application::rename_passkey(
        &api.passkeys,
        api.own_credentials(),
        caller.principal.id,
        id,
        &name,
    )
    .await;
    match renamed {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => passkey_refused(error, Affordance::put(factor_href(PASSKEY_NAME, id))),
    }
}

fn proof_refused(error: SecondStepError) -> Response {
    match error {
        SecondStepError::Refused | SecondStepError::NotPending => Problem::new(
            StatusCode::FORBIDDEN,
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
            unavailable().into_response()
        }
    }
}

/// Challenges the caller to prove one of its passkeys again; the challenge is kept for this
/// session alone, for five minutes.
#[utoipa::path(
    post,
    path = PASSKEY_PROOF_CHALLENGE,
    tag = "second-factors",
    responses(
        (status = 200, description = "The challenge", body = PasskeyChallengeView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller holds no passkey, or the request came from another origin; or the principal's second factors are its identity provider's",
         body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "No public URL is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn challenge_passkey_proof<
    S: Sessions,
    F,
    Z,
    A,
    R,
    T,
    P: Passkeys,
    C: PasskeyCeremonies,
    X,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(secret) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let hash = secret.hash();
    let challenged =
        application::challenge_passkey_proof(&api.passkeys, api.ceremony(&hash), &caller).await;
    match challenged {
        Ok(options) => Json(PasskeyChallengeView {
            options,
            verify: Affordance::post(PASSKEY_PROOF),
        })
        .into_response(),
        Err(error) => proof_refused(error),
    }
}

/// Proves the caller's second factor afresh with a passkey's answer to this session's challenge:
/// for five minutes, nothing more is asked.
#[utoipa::path(
    post,
    path = PASSKEY_PROOF,
    tag = "second-factors",
    request_body = PasskeyAssertion,
    responses(
        (status = 204, description = "Proven for the next five minutes"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The passkey did not prove it, or the request came from another origin; or the principal's second factors are its identity provider's",
         body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "Too many proofs attempted on the principal", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 503, description = "No public URL is configured", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn prove_with_passkey<
    S: Sessions,
    F,
    Z: Authorisation,
    A: Audit,
    R,
    T: SignInThrottle,
    P: Passkeys,
    C: PasskeyCeremonies,
    X,
>(
    State(api): Shared<S, F, Z, A, R, T, P, C, X>,
    headers: HeaderMap,
    Json(PasskeyAssertion(credential)): Json<PasskeyAssertion>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(secret) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let hash = secret.hash();
    let proven = application::prove_with_passkey(
        &api.sessions,
        &api.passkeys,
        api.ceremony(&hash),
        &api.throttle,
        api.own_credentials(),
        &caller,
        &credential,
    )
    .await;
    match proven {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => proof_refused(error),
    }
}

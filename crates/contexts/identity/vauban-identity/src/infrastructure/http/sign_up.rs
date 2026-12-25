//! `/api/sign-up` and `/api/sign-up-requests`: joining by a request an administrator approves.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use vauban_identity_contract::{Audit, Authorisation, PrincipalId};

use super::invitations::{WeakPasswordProblem, name_invalid, weak_password};
use super::second_factors::{ChangeRefusedView, fresh_proof_required};
use super::session::{Affordance, Problem, come_back_after};
use super::tokens::ScopeAction;
use super::{SignUpApi, cookie};
use crate::application::{
    self, BreachedPasswords, FreshProofRequired, GrantedRepository, HeldSession, PasswordChoice,
    Passwords, RepositoryDirectory, RequestUnderReview, Sessions, SignInThrottle,
    SignUpAdministrationError, SignUpError, SignUpRequest, SignUps,
};
use crate::domain::{Password, PrincipalName};

pub const SWITCH: &str = "/api/sign-up";
pub const REQUESTS: &str = "/api/sign-up-requests";
pub const REQUEST: &str = "/api/sign-up-requests/{name}";
pub const APPROVAL: &str = "/api/sign-up-requests/{name}/approval";

/// The sign-up routes' state, as every request shares it.
type Shared<S, U, H, T, Z, A, D, B> = State<Arc<SignUpApi<S, U, H, T, Z, A, D, B>>>;

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SwitchSignUp {
    pub is_open: bool,
}

#[derive(Deserialize, ToSchema)]
pub struct RequestSignUp {
    #[schema(example = "sam")]
    pub name: String,
    #[schema(format = Password)]
    pub password: String,
}

/// Whether sign-up is open, and the requests waiting for review.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignUpRequestsView {
    pub is_open: bool,
    pub requests: Vec<SignUpRequestView>,
    /// Opens sign-up when it is closed, and closes it when it is open.
    pub switch: Affordance,
}

/// A pending request, never with its password.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SignUpRequestView {
    #[schema(example = "sam")]
    pub name: String,
    /// Seconds since the Unix epoch.
    pub requested_at: u64,
    /// What the declaration grants the name, by repository; approving gives it.
    pub granted: Vec<GrantedView>,
    pub approve: Affordance,
    pub decline: Affordance,
}

#[derive(Serialize, ToSchema)]
pub struct GrantedView {
    #[schema(example = "team/app")]
    pub repository: String,
    pub actions: Vec<ScopeAction>,
}

impl<S: Sessions, U, H, T, Z, A, D, B> SignUpApi<S, U, H, T, Z, A, D, B> {
    /// The principal the request's session belongs to.
    async fn caller(&self, headers: &HeaderMap) -> Result<PrincipalId, Problem> {
        Ok(self.held_session(headers).await?.principal.id)
    }

    /// The request's live session.
    async fn held_session(&self, headers: &HeaderMap) -> Result<HeldSession, Problem> {
        let Some(secret) = cookie::secret_of(headers) else {
            return Err(Problem::session_required());
        };
        match application::read_live_session(&self.sessions, self.lifetime, &secret).await {
            Ok(Some(held)) => Ok(held),
            Ok(None) => Err(Problem::session_required()),
            Err(_) => Err(unavailable()),
        }
    }
}

fn unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity-unavailable",
        "Sign-up is unavailable for now.",
    )
}

fn refused(error: SignUpAdministrationError) -> Response {
    let (status, kind, detail) = match error {
        SignUpAdministrationError::NotAdministrator => (
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        ),
        SignUpAdministrationError::NoSuchRequest => (
            StatusCode::NOT_FOUND,
            "no-such-sign-up-request",
            "No sign-up request is pending for that name.",
        ),
        SignUpAdministrationError::FreshProofRequired(FreshProofRequired(proofs)) => {
            return fresh_proof_required(proofs);
        }
        SignUpAdministrationError::Store(_) | SignUpAdministrationError::Authorisation(_) => {
            return unavailable().into_response();
        }
    };
    Problem::new(status, kind, detail).into_response()
}

fn epoch_seconds(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Opens or closes sign-up; only an install administrator may.
#[utoipa::path(
    put,
    path = SWITCH,
    tag = "sign-up",
    request_body = SwitchSignUp,
    responses(
        (status = 204, description = "Switched"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, sent from another origin, or the session \
         must be proven afresh", body = ChangeRefusedView, content_type = "application/problem+json")
    )
)]
pub async fn switch<S: Sessions, U: SignUps, H, T, Z: Authorisation, A: Audit, D, B>(
    State(api): Shared<S, U, H, T, Z, A, D, B>,
    headers: HeaderMap,
    Json(asked): Json<SwitchSignUp>,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let switched = application::switch_sign_up(
        &api.sign_ups,
        &api.authorisation,
        &api.audit,
        &session,
        asked.is_open,
    )
    .await;
    match switched {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(error).into_response(),
    }
}

/// Whether sign-up is open, and the requests waiting; only an install administrator may see them.
#[utoipa::path(
    get,
    path = REQUESTS,
    operation_id = "list_sign_up_requests",
    tag = "sign-up",
    responses(
        (status = 200, description = "The switch and the pending requests", body = SignUpRequestsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn list<S: Sessions, U: SignUps, H, T, Z: Authorisation, A, D: RepositoryDirectory, B>(
    State(api): Shared<S, U, H, T, Z, A, D, B>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    match application::sign_up_requests(&api.sign_ups, &api.directory, &api.authorisation, caller)
        .await
    {
        Ok((is_open, pending)) => Json(SignUpRequestsView {
            is_open,
            requests: pending.into_iter().map(listed).collect(),
            switch: Affordance::put(SWITCH),
        })
        .into_response(),
        Err(error) => refused(error).into_response(),
    }
}

fn listed(request: RequestUnderReview) -> SignUpRequestView {
    let name = request.name.to_string();
    SignUpRequestView {
        approve: Affordance::post(format!("{REQUESTS}/{name}/approval")),
        decline: Affordance::delete(format!("{REQUESTS}/{name}")),
        name,
        requested_at: epoch_seconds(request.requested_at),
        granted: request.granted.into_iter().map(granted).collect(),
    }
}

fn granted(repository: GrantedRepository) -> GrantedView {
    GrantedView {
        repository: repository.repository,
        actions: repository
            .actions
            .into_iter()
            .map(ScopeAction::from)
            .collect(),
    }
}

/// Approves a pending request; only an install administrator may.
#[utoipa::path(
    post,
    path = APPROVAL,
    tag = "sign-up",
    params(("name" = String, Path, description = "The name requested")),
    responses(
        (status = 204, description = "Approved: the principal may sign in"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, sent from another origin, or the session \
         must be proven afresh", body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 404, description = "No request is pending for that name", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn approve<S: Sessions, U: SignUps, H, T, Z: Authorisation, A: Audit, D, B>(
    State(api): Shared<S, U, H, T, Z, A, D, B>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let Ok(name) = name.parse::<PrincipalName>() else {
        return refused(SignUpAdministrationError::NoSuchRequest).into_response();
    };
    let approved = application::approve_sign_up(
        &api.sign_ups,
        &api.authorisation,
        &api.audit,
        &session,
        &name,
    )
    .await;
    match approved {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(error).into_response(),
    }
}

/// Declines a pending request, deleting it; only an install administrator may.
#[utoipa::path(
    delete,
    path = REQUEST,
    tag = "sign-up",
    params(("name" = String, Path, description = "The name requested")),
    responses(
        (status = 204, description = "Declined and deleted"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, or sent from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No request is pending for that name", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn decline<S: Sessions, U: SignUps, H, T, Z: Authorisation, A: Audit, D, B>(
    State(api): Shared<S, U, H, T, Z, A, D, B>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(name) = name.parse::<PrincipalName>() else {
        return refused(SignUpAdministrationError::NoSuchRequest).into_response();
    };
    let declined =
        application::decline_sign_up(&api.sign_ups, &api.authorisation, &api.audit, caller, &name)
            .await;
    match declined {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(error).into_response(),
    }
}

/// Files a request for an administrator to review. A name already taken is answered alike.
#[utoipa::path(
    post,
    path = REQUESTS,
    tag = "sign-up",
    request_body = RequestSignUp,
    responses(
        (status = 202, description = "Filed, for an administrator to review"),
        (status = 403, description = "Sign-up is closed, or the request was sent from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "The name is not valid, or the password is too short, too long or guessable",
         body = WeakPasswordProblem, content_type = "application/problem+json"),
        (status = 429, description = "Three requests a day from one client", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 503, description = "Too many requests wait for review, or every password check is in use",
         body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn request<
    S,
    U: SignUps,
    H: Passwords,
    T: SignInThrottle,
    Z: Authorisation,
    A: Audit,
    D,
    B: BreachedPasswords,
>(
    State(api): Shared<S, U, H, T, Z, A, D, B>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(asked): Json<RequestSignUp>,
) -> Response {
    let Ok(name) = asked.name.parse::<PrincipalName>() else {
        return name_invalid().into_response();
    };
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or_default();
    let request = SignUpRequest {
        name: &name,
        password: Password::new(asked.password),
        address: api.proxies.client(peer.ip(), &headers),
        host,
    };
    let filed = application::request_sign_up(
        &api.sign_ups,
        &PasswordChoice {
            passwords: &api.passwords,
            breaches: &api.breaches,
        },
        &api.throttle,
        &api.authorisation,
        &api.audit,
        request,
    )
    .await;
    match filed {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(SignUpError::Closed) => Problem::new(
            StatusCode::FORBIDDEN,
            "sign-up-closed",
            "Sign-up is closed. Ask an administrator for an invitation.",
        )
        .into_response(),
        Err(SignUpError::Full) => Problem::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "sign-up-full",
            "Sign-up is closed until the requests waiting are reviewed.",
        )
        .into_response(),
        Err(SignUpError::Weak(weak)) => weak_password(weak),
        Err(SignUpError::Throttled(wait)) => come_back_after(
            wait,
            Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "sign-up-throttled",
                "Too many requests from here. Try again tomorrow.",
            ),
        ),
        Err(SignUpError::Busy) => come_back_after(
            Duration::from_secs(1),
            Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "sign-up-busy",
                "Sign-up is busy. Try again in a moment.",
            ),
        ),
        Err(SignUpError::Store(_) | SignUpError::Authorisation(_)) => unavailable().into_response(),
    }
}

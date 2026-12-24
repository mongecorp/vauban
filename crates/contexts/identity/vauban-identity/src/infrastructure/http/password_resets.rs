//! `/api/password-resets` and `/api/password-reset-uses`: a forgotten password reset through a
//! link an install administrator issues and hands over.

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
use super::never_stored::never_stored;
use super::second_factors::{ChangeRefusedView, fresh_proof_required};
use super::session::{Affordance, Problem, come_back_after};
use super::{PasswordResetsApi, cookie};
use crate::application::{
    self, BreachedPasswords, FreshProofRequired, HeldSession, IssuedReset, PasswordChoice,
    PasswordResetError, PasswordResets, Passwords, PendingReset, ResetLinkError, ResetRequest,
    Sessions, SignInThrottle,
};
use crate::domain::{Password, PrincipalName};

pub const PASSWORD_RESETS: &str = "/api/password-resets";
pub const PASSWORD_RESET: &str = "/api/password-resets/{name}";
pub const PASSWORD_RESET_USES: &str = "/api/password-reset-uses";
pub const PASSWORD_RESET_LOOKUPS: &str = "/api/password-reset-lookups";

/// The reset routes' state, as every request shares it.
type Shared<S, R, H, T, Z, A, B> = State<Arc<PasswordResetsApi<S, R, H, T, Z, A, B>>>;

#[derive(Deserialize, ToSchema)]
pub struct IssueResetLink {
    #[schema(example = "jordan")]
    pub name: String,
}

/// A reset link just issued: its secret, shown this once for the administrator to hand over.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IssuedResetLinkView {
    #[schema(example = "jordan")]
    pub name: String,
    pub secret: String,
    /// The page that opens the link, the secret only in its fragment; absent where no public URL
    /// is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "https://vauban.example/reset#3q2l7Vx9mZJ0aQh8sYw1kR5nT6uE4oPd")]
    pub link: Option<String>,
    /// Seconds since the Unix epoch.
    pub expires_at: u64,
}

impl IssuedResetLinkView {
    pub fn new(name: String, issued: &IssuedReset, public_url: Option<&str>) -> Self {
        let secret = issued.secret.to_text();
        Self {
            name,
            link: public_url.map(|public_url| format!("{public_url}/reset#{secret}")),
            secret,
            expires_at: epoch_seconds(issued.expires_at),
        }
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResetLinksView {
    pub reset_links: Vec<ResetLinkView>,
    pub issue: Affordance,
}

/// A reset link waiting to be used, never with its secret.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResetLinkView {
    #[schema(example = "jordan")]
    pub name: String,
    /// Seconds since the Unix epoch.
    pub expires_at: u64,
    pub withdraw: Affordance,
}

#[derive(Deserialize, ToSchema)]
pub struct LookUpResetLink {
    pub secret: String,
}

/// Whom a live reset link is for, so the page can name them and a password manager save the new
/// password under their name.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ResetLinkFoundView {
    #[schema(example = "jordan")]
    pub name: String,
    /// Seconds since the Unix epoch.
    pub expires_at: u64,
}

#[derive(Deserialize, ToSchema)]
pub struct ResetPassword {
    pub secret: String,
    #[schema(format = Password)]
    pub password: String,
}

impl<S: Sessions, R, H, T, Z, A, B> PasswordResetsApi<S, R, H, T, Z, A, B> {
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

    async fn caller(&self, headers: &HeaderMap) -> Result<PrincipalId, Problem> {
        Ok(self.held_session(headers).await?.principal.id)
    }
}

fn unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity-unavailable",
        "Password resets are unavailable for now.",
    )
}

fn epoch_seconds(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn refused(error: ResetLinkError) -> Response {
    let (status, kind, detail) = match error {
        ResetLinkError::NotAdministrator => (
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        ),
        ResetLinkError::NoPasswordToReset => (
            StatusCode::NOT_FOUND,
            "no-password-to-reset",
            "Nobody of that name signs in with a password here.",
        ),
        ResetLinkError::NoSuchResetLink => (
            StatusCode::NOT_FOUND,
            "no-such-password-reset",
            "No reset link is waiting for that name.",
        ),
        ResetLinkError::FreshProofRequired(FreshProofRequired(proofs)) => {
            return fresh_proof_required(proofs);
        }
        ResetLinkError::Store(_) | ResetLinkError::Authorisation(_) => {
            return unavailable().into_response();
        }
    };
    Problem::new(status, kind, detail).into_response()
}

/// Issues a reset link for a person who signs in with a password, replacing any earlier one; only
/// an install administrator may. The secret is shown this once.
#[utoipa::path(
    post,
    path = PASSWORD_RESETS,
    operation_id = "issue_password_reset",
    tag = "password-resets",
    request_body = IssueResetLink,
    responses(
        (status = 201, description = "Issued; the secret is shown this once", body = IssuedResetLinkView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, sent from another origin, or the session \
         must be proven afresh", body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 404, description = "Nobody of that name signs in with a password here", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "Not a valid name", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn issue<S: Sessions, R: PasswordResets, H, T, Z: Authorisation, A: Audit, B>(
    State(api): Shared<S, R, H, T, Z, A, B>,
    headers: HeaderMap,
    Json(asked): Json<IssueResetLink>,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let Ok(name) = asked.name.parse::<PrincipalName>() else {
        return name_invalid().into_response();
    };
    let issued =
        application::issue_reset_link(&api.resets, &api.authorisation, &api.audit, &session, &name)
            .await;
    match issued {
        Ok(issued) => never_stored((
            StatusCode::CREATED,
            Json(IssuedResetLinkView::new(
                name.to_string(),
                &issued,
                api.public_url.as_deref(),
            )),
        )),
        Err(error) => refused(error),
    }
}

/// The reset links waiting to be used; only an install administrator may see them.
#[utoipa::path(
    get,
    path = PASSWORD_RESETS,
    operation_id = "list_password_resets",
    tag = "password-resets",
    responses(
        (status = 200, description = "The reset links waiting to be used", body = ResetLinksView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn list<S: Sessions, R: PasswordResets, H, T, Z: Authorisation, A, B>(
    State(api): Shared<S, R, H, T, Z, A, B>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    match application::pending_reset_links(&api.resets, &api.authorisation, caller).await {
        Ok(pending) => Json(ResetLinksView {
            reset_links: pending.into_iter().map(listed).collect(),
            issue: Affordance::post(PASSWORD_RESETS),
        })
        .into_response(),
        Err(error) => refused(error),
    }
}

fn listed(reset: PendingReset) -> ResetLinkView {
    let name = reset.name.to_string();
    ResetLinkView {
        withdraw: Affordance::delete(format!("{PASSWORD_RESETS}/{name}")),
        name,
        expires_at: epoch_seconds(reset.expires_at),
    }
}

/// Withdraws the reset link waiting for a person; only an install administrator may.
#[utoipa::path(
    delete,
    path = PASSWORD_RESET,
    operation_id = "withdraw_password_reset",
    tag = "password-resets",
    params(("name" = String, Path, description = "The person the link was issued for")),
    responses(
        (status = 204, description = "Withdrawn"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, or sent from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No reset link is waiting for that name", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn withdraw<S: Sessions, R: PasswordResets, H, T, Z: Authorisation, A: Audit, B>(
    State(api): Shared<S, R, H, T, Z, A, B>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(name) = name.parse::<PrincipalName>() else {
        return refused(ResetLinkError::NoSuchResetLink);
    };
    let withdrawn = application::withdraw_reset_link(
        &api.resets,
        &api.authorisation,
        &api.audit,
        caller,
        &name,
    )
    .await;
    match withdrawn {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(error),
    }
}

/// Names the person a live reset link is for, without using it.
#[utoipa::path(
    post,
    path = PASSWORD_RESET_LOOKUPS,
    operation_id = "look_up_password_reset",
    tag = "password-resets",
    request_body = LookUpResetLink,
    responses(
        (status = 200, description = "The person the link is for", body = ResetLinkFoundView),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "No such link, or one used, expired or withdrawn", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts from the client", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait")))
    )
)]
pub async fn look_up<S, R: PasswordResets, H, T: SignInThrottle, Z: Authorisation, A, B>(
    State(api): Shared<S, R, H, T, Z, A, B>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(asked): Json<LookUpResetLink>,
) -> Response {
    let found = application::look_up_reset_link(
        &api.resets,
        &api.throttle,
        &api.authorisation,
        &asked.secret,
        api.proxies.client(peer.ip(), &headers),
    )
    .await;
    match found {
        Ok(found) => Json(ResetLinkFoundView {
            name: found.name.to_string(),
            expires_at: epoch_seconds(found.expires_at),
        })
        .into_response(),
        Err(error) => use_refused(error),
    }
}

/// Uses a reset link: sets the password the person chooses and signs them out everywhere.
#[utoipa::path(
    post,
    path = PASSWORD_RESET_USES,
    operation_id = "reset_password",
    tag = "password-resets",
    request_body = ResetPassword,
    responses(
        (status = 204, description = "The password is set; every session of the person is ended"),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "No such link, or one used, expired or withdrawn", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "The password is too short, too long or guessable",
         body = WeakPasswordProblem, content_type = "application/problem+json"),
        (status = 429, description = "Too many attempts from the client", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait"))),
        (status = 503, description = "Every password check is in use", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u64, description = "Seconds to wait")))
    )
)]
pub async fn reset<
    S,
    R: PasswordResets,
    H: Passwords,
    T: SignInThrottle,
    Z: Authorisation,
    A: Audit,
    B: BreachedPasswords,
>(
    State(api): Shared<S, R, H, T, Z, A, B>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(asked): Json<ResetPassword>,
) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or_default();
    let request = ResetRequest {
        secret: &asked.secret,
        password: Password::new(asked.password),
        address: api.proxies.client(peer.ip(), &headers),
        host,
    };
    let reset = application::reset_password(
        &api.resets,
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
    match reset {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => use_refused(error),
    }
}

/// Why a reset link could not be looked up or used: one answer for every link that no longer
/// works.
fn use_refused(error: PasswordResetError) -> Response {
    match error {
        PasswordResetError::Invalid => Problem::new(
            StatusCode::NOT_FOUND,
            "password-reset-invalid",
            "This reset link no longer works: it was used, withdrawn or it expired. Ask an install \
             administrator for a new one.",
        )
        .into_response(),
        PasswordResetError::Weak(weak) => weak_password(weak),
        PasswordResetError::Throttled(wait) => come_back_after(
            wait,
            Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "password-reset-throttled",
                "Too many attempts. Wait before trying again.",
            ),
        ),
        PasswordResetError::Busy => come_back_after(
            Duration::from_secs(1),
            Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "password-reset-busy",
                "Resetting is busy. Try again in a moment.",
            ),
        ),
        PasswordResetError::Store(_) | PasswordResetError::Authorisation(_) => {
            unavailable().into_response()
        }
    }
}

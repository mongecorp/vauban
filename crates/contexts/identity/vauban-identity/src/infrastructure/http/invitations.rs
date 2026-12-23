//! `/api/invitations` and `/api/invitation-acceptances`: joining by an administrator's
//! invitation.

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

use super::never_stored::never_stored;
use super::second_factors::{ChangeRefusedView, fresh_proof_required};
use super::session::{
    Affordance, Problem, SecondFactorEnrolmentDueView, SessionView, come_back_after,
    second_factor_enrolment_due, view,
};
use super::{InvitationsApi, cookie};
use crate::application::{
    self, Acceptance, AcceptanceError, Accepted, BreachedPasswords, FreshProofRequired,
    HeldSession, InvitationError, Invitations, PasswordChoice, Passwords, PendingInvitation,
    PendingSessions, RequiredEnrolment, SecondFactorPolicy, Sessions, SignInThrottle,
};
use crate::domain::{
    LONGEST_PASSWORD, Password, PrincipalName, SHORTEST_CHOSEN_PASSWORD, WeakPassword,
};

pub const INVITATIONS: &str = "/api/invitations";
pub const INVITATION: &str = "/api/invitations/{name}";
pub const ACCEPTANCES: &str = "/api/invitation-acceptances";

/// The invitation routes' state, as every request shares it.
type Shared<S, I, H, T, Z, A, B, Q, X> = State<Arc<InvitationsApi<S, I, H, T, Z, A, B, Q, X>>>;

#[derive(Deserialize, ToSchema)]
pub struct Invite {
    #[schema(example = "sam")]
    pub name: String,
}

/// An invitation just issued: its secret, shown this once for the administrator to pass on.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct IssuedInvitationView {
    #[schema(example = "sam")]
    pub name: String,
    pub secret: String,
    /// The page that opens the invitation, the secret only in its fragment; absent where no
    /// public URL is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "https://vauban.example/join#3q2l7Vx9mZJ0aQh8sYw1kR5nT6uE4oPd")]
    pub link: Option<String>,
    /// Seconds since the Unix epoch.
    pub expires_at: u64,
    pub accept: Affordance,
}

#[derive(Serialize, ToSchema)]
pub struct InvitationsView {
    pub invitations: Vec<InvitationView>,
    pub invite: Affordance,
}

/// A pending invitation, never with its secret.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct InvitationView {
    #[schema(example = "sam")]
    pub name: String,
    /// Seconds since the Unix epoch.
    pub expires_at: u64,
    pub withdraw: Affordance,
}

#[derive(Deserialize, ToSchema)]
pub struct AcceptInvitation {
    pub secret: String,
    #[schema(format = Password)]
    pub password: String,
}

/// A chosen password refused: the rule it failed, and what the estimator suggests.
#[derive(Serialize, ToSchema)]
pub struct WeakPasswordProblem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:password-guessable")]
    pub kind: String,
    pub detail: String,
    pub status: u16,
    pub suggestions: Vec<String>,
}

impl<S, I, H, T, Z, A, B, Q, X> InvitationsApi<S, I, H, T, Z, A, B, Q, X>
where
    S: Sessions,
{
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
        "Invitations are unavailable for now.",
    )
}

fn epoch_seconds(at: SystemTime) -> u64 {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn refused(error: InvitationError) -> Response {
    let (status, kind, detail) = match error {
        InvitationError::NotAdministrator => (
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        ),
        InvitationError::NameTaken => (StatusCode::CONFLICT, "name-taken", "That name is taken."),
        InvitationError::NoSuchInvitation => (
            StatusCode::NOT_FOUND,
            "no-such-invitation",
            "No invitation is pending for that name.",
        ),
        InvitationError::FreshProofRequired(FreshProofRequired(proofs)) => {
            return fresh_proof_required(proofs);
        }
        InvitationError::Store(_) | InvitationError::Authorisation(_) => {
            return unavailable().into_response();
        }
    };
    Problem::new(status, kind, detail).into_response()
}

pub(super) fn name_invalid() -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "name-invalid",
        "A name uses only lowercase letters, digits, dots, underscores and hyphens, starting with a letter or a digit.",
    )
}

/// Invites a person; only an install administrator may. The secret is shown this once.
#[utoipa::path(
    post,
    path = INVITATIONS,
    tag = "invitations",
    request_body = Invite,
    responses(
        (status = 201, description = "Invited; the secret is shown this once", body = IssuedInvitationView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, sent from another origin, or the session \
         must be proven afresh", body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 409, description = "That name is taken", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not a valid name", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn invite<S: Sessions, I: Invitations, H, T, Z: Authorisation, A: Audit, B, Q, X>(
    State(api): Shared<S, I, H, T, Z, A, B, Q, X>,
    headers: HeaderMap,
    Json(asked): Json<Invite>,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let Ok(name) = asked.name.parse::<PrincipalName>() else {
        return name_invalid().into_response();
    };
    let issued = application::invite(
        &api.invitations,
        &api.authorisation,
        &api.audit,
        &session,
        &name,
    )
    .await;
    match issued {
        Ok(issued) => never_stored((
            StatusCode::CREATED,
            Json(IssuedInvitationView {
                name: name.to_string(),
                link: api
                    .public_url
                    .as_ref()
                    .map(|public_url| format!("{public_url}/join#{}", issued.secret.to_text())),
                secret: issued.secret.to_text(),
                expires_at: epoch_seconds(SystemTime::now() + crate::domain::INVITATION_LIFETIME),
                accept: Affordance::post(ACCEPTANCES),
            }),
        )),
        Err(error) => refused(error).into_response(),
    }
}

/// The invitations not yet accepted; only an install administrator may see them.
#[utoipa::path(
    get,
    path = INVITATIONS,
    operation_id = "list_invitations",
    tag = "invitations",
    responses(
        (status = 200, description = "The pending invitations", body = InvitationsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn list<S: Sessions, I: Invitations, H, T, Z: Authorisation, A, B, Q, X>(
    State(api): Shared<S, I, H, T, Z, A, B, Q, X>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    match application::pending_invitations(&api.invitations, &api.authorisation, caller).await {
        Ok(pending) => Json(InvitationsView {
            invitations: pending.into_iter().map(listed).collect(),
            invite: Affordance::post(INVITATIONS),
        })
        .into_response(),
        Err(error) => refused(error).into_response(),
    }
}

fn listed(invitation: PendingInvitation) -> InvitationView {
    let name = invitation.name.to_string();
    InvitationView {
        withdraw: Affordance::delete(format!("{INVITATIONS}/{name}")),
        name,
        expires_at: epoch_seconds(invitation.expires_at),
    }
}

/// Withdraws an invitation, deleting the principal it was issued for; only an install
/// administrator may.
#[utoipa::path(
    delete,
    path = INVITATION,
    tag = "invitations",
    params(("name" = String, Path, description = "The person invited")),
    responses(
        (status = 204, description = "Withdrawn"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, or sent from another origin",
         body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No invitation is pending for that name", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn withdraw<S: Sessions, I: Invitations, H, T, Z: Authorisation, A: Audit, B, Q, X>(
    State(api): Shared<S, I, H, T, Z, A, B, Q, X>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(name) = name.parse::<PrincipalName>() else {
        return refused(InvitationError::NoSuchInvitation).into_response();
    };
    let withdrawn = application::withdraw_invitation(
        &api.invitations,
        &api.authorisation,
        &api.audit,
        caller,
        &name,
    )
    .await;
    match withdrawn {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(error).into_response(),
    }
}

/// Accepts an invitation with the password the person chooses, and signs them in.
#[utoipa::path(
    post,
    path = ACCEPTANCES,
    tag = "invitations",
    request_body = AcceptInvitation,
    responses(
        (status = 201, description = "Joined and signed in; the cookie is set", body = SessionView,
         headers(("Set-Cookie" = String, description = "The session cookie: HttpOnly, Secure, SameSite=Lax"))),
        (status = 202, description = "Joined; the install requires a second factor, and the cookie is set to a session pending its enrolment",
         body = SecondFactorEnrolmentDueView,
         headers(("Set-Cookie" = String, description = "The pending session's cookie: HttpOnly, Secure, SameSite=Lax"))),
        (status = 403, description = "Sent from another origin", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "No such invitation, or one used, expired or withdrawn", body = Problem,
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
pub async fn accept<
    S: Sessions,
    I: Invitations,
    H: Passwords,
    T: SignInThrottle,
    Z: Authorisation,
    A: Audit,
    B: BreachedPasswords,
    Q: PendingSessions,
    X: SecondFactorPolicy,
>(
    State(api): Shared<S, I, H, T, Z, A, B, Q, X>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(asked): Json<AcceptInvitation>,
) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|host| host.to_str().ok())
        .unwrap_or_default();
    let acceptance = Acceptance {
        secret: &asked.secret,
        password: Password::new(asked.password),
        address: api.proxies.client(peer.ip(), &headers),
        host,
    };
    let accepted = application::accept_invitation(
        &api.invitations,
        &api.sessions,
        RequiredEnrolment {
            pending: &api.pending,
            policy: &api.policy,
        },
        &PasswordChoice {
            passwords: &api.passwords,
            breaches: &api.breaches,
        },
        &api.throttle,
        &api.authorisation,
        &api.audit,
        acceptance,
    )
    .await;
    match accepted {
        Ok(Accepted::SignedIn(signed_in)) => (
            StatusCode::CREATED,
            [(header::SET_COOKIE, cookie::set(&signed_in.secret))],
            Json(view(signed_in.principal)),
        )
            .into_response(),
        Ok(Accepted::SecondFactorEnrolmentDue(pending)) => (
            StatusCode::ACCEPTED,
            [(header::SET_COOKIE, cookie::set(&pending))],
            Json(second_factor_enrolment_due(StatusCode::ACCEPTED)),
        )
            .into_response(),
        Err(AcceptanceError::Invalid) => Problem::new(
            StatusCode::NOT_FOUND,
            "invitation-invalid",
            "This invitation cannot be accepted: it was used, withdrawn or has expired.",
        )
        .into_response(),
        Err(AcceptanceError::Weak(weak)) => weak_password(weak),
        Err(AcceptanceError::Throttled(wait)) => come_back_after(
            wait,
            Problem::new(
                StatusCode::TOO_MANY_REQUESTS,
                "invitation-throttled",
                "Too many attempts. Wait before trying again.",
            ),
        ),
        Err(AcceptanceError::Busy) => come_back_after(
            Duration::from_secs(1),
            Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "invitation-busy",
                "Joining is busy. Try again in a moment.",
            ),
        ),
        Err(AcceptanceError::Store(_) | AcceptanceError::Authorisation(_)) => {
            unavailable().into_response()
        }
    }
}

pub(super) fn weak_password(weak: WeakPassword) -> Response {
    let kind = match &weak {
        WeakPassword::TooShort => "password-too-short",
        WeakPassword::TooLong => "password-too-long",
        WeakPassword::Guessable { .. } => "password-guessable",
        WeakPassword::Breached => "password-breached",
    };
    let detail = match &weak {
        WeakPassword::TooShort => format!(
            "Too short: at least {SHORTEST_CHOSEN_PASSWORD} characters. A few words you will remember work well."
        ),
        WeakPassword::TooLong => {
            format!("Too long: at most {LONGEST_PASSWORD} bytes. A shorter password will do.")
        }
        WeakPassword::Guessable { .. } => {
            "This password would be among the first an attacker tries.".to_owned()
        }
        WeakPassword::Breached => {
            "This password appears in a known data breach. Choose another.".to_owned()
        }
    };
    let suggestions = match weak {
        WeakPassword::Guessable { suggestions } => suggestions,
        WeakPassword::TooShort | WeakPassword::TooLong | WeakPassword::Breached => Vec::new(),
    };
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(WeakPasswordProblem {
            kind: format!("urn:vauban:problem:{kind}"),
            detail,
            status: StatusCode::UNPROCESSABLE_ENTITY.as_u16(),
            suggestions,
        }),
    )
        .into_response()
}

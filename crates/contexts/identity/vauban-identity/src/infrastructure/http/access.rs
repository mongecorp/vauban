//! `/api/principals/{name}/access`: an administrator ending a person's access, and restoring it.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Audit, Authorisation};

use super::never_stored::never_stored;
use super::password_resets::IssuedResetLinkView;
use super::second_factors::{ChangeRefusedView, fresh_proof_required};
use super::session::Problem;
use super::{AccessApi, cookie};
use crate::application::{
    self, AccessError, FreshProofRequired, HeldSession, Passwords, PersonAccess, Sessions,
};

pub const PATH: &str = "/api/principals/{name}/access";

/// The access routes' state, as every request shares it.
type Shared<S, X, H, Z, A> = State<Arc<AccessApi<S, X, H, Z, A>>>;

/// A person given access again.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RestoredAccessView {
    /// The link they choose a new password through; absent for a person who signs in through the
    /// identity provider.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_link: Option<IssuedResetLinkView>,
}

impl<S: Sessions, X, H, Z, A> AccessApi<S, X, H, Z, A> {
    async fn held_session(&self, headers: &HeaderMap) -> Result<HeldSession, Problem> {
        let Some(secret) = cookie::secret_of(headers) else {
            return Err(Problem::session_required());
        };
        match application::read_live_session(&self.sessions, self.lifetime, &secret).await {
            Ok(Some(held)) => Ok(held),
            Ok(None) => Err(Problem::session_required()),
            Err(_) => Err(Problem::unavailable()),
        }
    }
}

/// Ends a person's access: their sessions end, their tokens are revoked, and they can no longer
/// sign in. Their name stays theirs.
#[utoipa::path(
    delete,
    path = PATH,
    operation_id = "end_access",
    tag = "principals",
    params(("name" = String, Path, description = "The person whose access ends")),
    responses(
        (status = 204, description = "Their access has ended"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install, sent this from another origin, \
         or must prove its session afresh", body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 404, description = "No person of that name", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "The caller's own access, or access already ended", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn end<S: Sessions, X: PersonAccess, H, Z: Authorisation, A: Audit>(
    State(api): Shared<S, X, H, Z, A>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let ended =
        application::end_access(&api.access, &api.authorisation, &api.audit, &session, &name).await;
    match ended {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(error),
    }
}

/// Gives a person access again; the tokens revoked when it ended stay revoked. A person who signs
/// in with a password chooses a new one through the link answered, shown this once.
#[utoipa::path(
    put,
    path = PATH,
    operation_id = "restore_access",
    tag = "principals",
    params(("name" = String, Path, description = "The person whose access is restored")),
    responses(
        (status = 200, description = "Their access is restored", body = RestoredAccessView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install, sent this from another origin, \
         or must prove its session afresh", body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 404, description = "No person of that name", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "Their access has not ended", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn restore<S: Sessions, X: PersonAccess, H: Passwords, Z: Authorisation, A: Audit>(
    State(api): Shared<S, X, H, Z, A>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let restored = application::restore_access(
        &api.access,
        &api.passwords,
        &api.authorisation,
        &api.audit,
        &session,
        &name,
    )
    .await;
    match restored {
        Ok(issued) => never_stored(Json(RestoredAccessView {
            reset_link: issued
                .map(|issued| IssuedResetLinkView::new(name, &issued, api.public_url.as_deref())),
        })),
        Err(error) => refused(error),
    }
}

fn refused(error: AccessError) -> Response {
    let (status, kind, detail) = match error {
        AccessError::NotAdministrator => (
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        ),
        AccessError::OwnAccess => (
            StatusCode::CONFLICT,
            "own-access",
            "Nobody ends their own access. Ask another install administrator.",
        ),
        AccessError::NoSuchPerson => (
            StatusCode::NOT_FOUND,
            "no-such-person",
            "No person has that name.",
        ),
        AccessError::AlreadyEnded => (
            StatusCode::CONFLICT,
            "access-already-ended",
            "This person's access has already ended.",
        ),
        AccessError::NotEnded => (
            StatusCode::CONFLICT,
            "access-not-ended",
            "This person's access has not ended.",
        ),
        AccessError::FreshProofRequired(FreshProofRequired(proofs)) => {
            return fresh_proof_required(proofs);
        }
        AccessError::Busy | AccessError::Store(_) | AccessError::Authorisation(_) => {
            return Problem::unavailable().into_response();
        }
    };
    Problem::new(status, kind, detail).into_response()
}

//! `/api/principals/{name}/second-factors`: an administrator resetting a principal's second
//! factors (SAD §4.6.7).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use vauban_identity_contract::{Audit, Authorisation};

use super::second_factors::{ChangeRefusedView, fresh_proof_required};
use super::session::Problem;
use super::{SecondFactorResetApi, cookie};
use crate::application::{
    self, FreshProofRequired, Principals, ResetError, SecondFactorReset, Sessions,
};

pub const PATH: &str = "/api/principals/{name}/second-factors";

/// The reset route's state, as every request shares it.
type Shared<S, P, X, Z, A> = Arc<SecondFactorResetApi<S, P, X, Z, A>>;

/// Removes every second factor and recovery code the named principal holds, and ends its
/// sessions.
#[utoipa::path(
    delete,
    path = PATH,
    tag = "second-factors",
    params(("name" = String, Path, description = "The principal whose second factors are reset")),
    responses(
        (status = 204, description = "Reset; the principal's sessions have ended"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install, sent this from another origin, \
         or must prove its session afresh", body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 404, description = "No principal of that name", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn reset<S: Sessions, P: Principals, X: SecondFactorReset, Z: Authorisation, A: Audit>(
    State(api): State<Shared<S, P, X, Z, A>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some(secret) = cookie::secret_of(&headers) else {
        return Problem::session_required().into_response();
    };
    let session = match application::read_live_session(&api.sessions, api.lifetime, &secret).await {
        Ok(Some(session)) => session,
        Ok(None) => return Problem::session_required().into_response(),
        Err(_) => return Problem::unavailable().into_response(),
    };
    let reset = application::reset_second_factors(
        &api.principals,
        &api.resets,
        &api.authorisation,
        &api.audit,
        &session,
        &name,
    )
    .await;
    match reset {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(ResetError::NotAdministrator) => Problem::new(
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        )
        .into_response(),
        Err(ResetError::NoSuchPrincipal) => Problem::new(
            StatusCode::NOT_FOUND,
            "no-such-principal",
            "No principal has that name.",
        )
        .into_response(),
        Err(ResetError::FreshProofRequired(FreshProofRequired(proofs))) => {
            fresh_proof_required(proofs)
        }
        Err(ResetError::Store(_) | ResetError::Authorisation(_)) => {
            Problem::unavailable().into_response()
        }
    }
}

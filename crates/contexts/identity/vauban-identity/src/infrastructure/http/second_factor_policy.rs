//! `/api/second-factor-policy`: whether the install requires a second factor of every local
//! principal, or leaves it to each.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use vauban_identity_contract::{Audit, Authorisation};

use super::second_factors::{ChangeRefusedView, fresh_proof_required};
use super::session::{Affordance, Problem};
use super::{SecondFactorPolicyApi, cookie};
use crate::application::{
    self, FreshProofRequired, HeldSession, SecondFactorPolicyError, SecondFactorPolicySwitch,
    Sessions, SignedInPrincipal,
};

pub const PATH: &str = "/api/second-factor-policy";

/// The policy route's state, as every request shares it.
type Shared<S, X, Z, A> = State<Arc<SecondFactorPolicyApi<S, X, Z, A>>>;

/// The install's second-factor policy, and how to change it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SecondFactorPolicyView {
    /// Required of every local principal, or left to each.
    pub is_required: bool,
    pub change: Affordance,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSecondFactorPolicy {
    pub is_required: bool,
}

impl<S: Sessions, X, Z, A> SecondFactorPolicyApi<S, X, Z, A> {
    /// The principal of the request's live session.
    async fn caller(&self, headers: &HeaderMap) -> Result<SignedInPrincipal, Problem> {
        Ok(self.held_session(headers).await?.principal)
    }

    /// The request's live session.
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

fn refused(error: SecondFactorPolicyError) -> Response {
    match error {
        SecondFactorPolicyError::NotAdministrator => Problem::new(
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        )
        .into_response(),
        SecondFactorPolicyError::FreshProofRequired(FreshProofRequired(proofs)) => {
            fresh_proof_required(proofs)
        }
        SecondFactorPolicyError::Store(_) | SecondFactorPolicyError::Authorisation(_) => {
            Problem::unavailable().into_response()
        }
    }
}

/// Whether the install requires a second factor of every local principal.
#[utoipa::path(
    get,
    path = PATH,
    operation_id = "read_second_factor_policy",
    tag = "second-factors",
    responses(
        (status = 200, description = "The policy", body = SecondFactorPolicyView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn read<S: Sessions, X: SecondFactorPolicySwitch, Z: Authorisation, A>(
    State(api): Shared<S, X, Z, A>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    match application::second_factor_policy(&api.policy, &api.authorisation, caller.id).await {
        Ok(is_required) => Json(SecondFactorPolicyView {
            is_required,
            change: Affordance::put(PATH),
        })
        .into_response(),
        Err(error) => refused(error).into_response(),
    }
}

/// Requires a second factor of every local principal, or leaves it to each; audited.
#[utoipa::path(
    put,
    path = PATH,
    tag = "second-factors",
    request_body = ChangeSecondFactorPolicy,
    responses(
        (status = 204, description = "Changed, or already so"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, sent from another origin, or the session \
         must be proven afresh", body = ChangeRefusedView, content_type = "application/problem+json")
    )
)]
pub async fn change<S: Sessions, X: SecondFactorPolicySwitch, Z: Authorisation, A: Audit>(
    State(api): Shared<S, X, Z, A>,
    headers: HeaderMap,
    Json(asked): Json<ChangeSecondFactorPolicy>,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let changed = application::change_second_factor_policy(
        &api.policy,
        &api.authorisation,
        &api.audit,
        &session,
        asked.is_required,
    )
    .await;
    match changed {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refused(error).into_response(),
    }
}

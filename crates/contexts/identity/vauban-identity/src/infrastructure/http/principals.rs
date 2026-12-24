//! `/api/principals`: the install's principals, by name, for an administrator to act on (UX
//! §5.10 Settings,).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use vauban_identity_contract::Authorisation;

use super::session::{Affordance, Problem};
use super::{PrincipalsApi, cookie};
use crate::application::{
    self, ListedPrincipal, PrincipalDirectory, PrincipalListingError, PrincipalPage, Sessions,
};
use crate::domain::PrincipalName;

pub const PATH: &str = "/api/principals";

/// The principals route's state, as every request shares it.
type Shared<S, D, Z> = Arc<PrincipalsApi<S, D, Z>>;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalsQuery {
    /// Only the people whose access has ended, when `true`.
    #[serde(default)]
    pub access_ended: bool,
    /// The page to answer, as a previous answer's `next` names it.
    pub after: Option<String>,
}

/// A page of the install's principals, by name, and how to read the next.
#[derive(Serialize, ToSchema)]
pub struct PrincipalsView {
    pub principals: Vec<PrincipalView>,
    /// Absent on the last page.
    pub next: Option<Affordance>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalView {
    #[schema(example = "jordan")]
    pub name: String,
    /// `person` or `service`.
    #[schema(example = "person")]
    pub kind: &'static str,
    /// Whether an administrator ended this person's access.
    pub access_ended: bool,
    pub affordances: PrincipalAffordances,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalAffordances {
    /// Removes a person's second factors and recovery codes; a service account has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_factors: Option<Affordance>,
    /// Issues a reset link for a person who signs in here with a password, sent with their name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issue_reset_link: Option<Affordance>,
    /// What a person's access holds, where it may be ended or restored.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub held_access: Option<Affordance>,
    /// Ends a person's access; absent for the caller's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_access: Option<Affordance>,
    /// Gives a person whose access ended access again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restore_access: Option<Affordance>,
}

/// The install's principals, a page at a time; only an install administrator may list them.
#[utoipa::path(
    get,
    path = PATH,
    operation_id = "list_principals",
    tag = "principals",
    params(PrincipalsQuery),
    responses(
        (status = 200, description = "A page of principals, by name", body = PrincipalsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller does not administer the install", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "Principals cannot be read for now", body = Problem,
         content_type = "application/problem+json")
    )
)]
pub async fn list<S: Sessions, D: PrincipalDirectory, Z: Authorisation>(
    State(api): State<Shared<S, D, Z>>,
    Query(query): Query<PrincipalsQuery>,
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
    let page = application::list_principals(
        &api.directory,
        &api.authorisation,
        session.principal.id,
        query.after.as_deref(),
        query.access_ended,
    )
    .await;
    match page {
        Ok(page) => {
            Json(view_of(page, &session.principal.name, query.access_ended)).into_response()
        }
        Err(PrincipalListingError::NotAdministrator) => Problem::new(
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        )
        .into_response(),
        Err(PrincipalListingError::Store(_) | PrincipalListingError::Authorisation(_)) => {
            Problem::unavailable().into_response()
        }
    }
}

fn view_of(page: PrincipalPage, caller: &PrincipalName, is_ended_only: bool) -> PrincipalsView {
    PrincipalsView {
        principals: page
            .principals
            .into_iter()
            .map(|principal| principal_view(principal, caller))
            .collect(),
        next: page
            .next_after
            .map(|after| Affordance::get(next_page(&after, is_ended_only))),
    }
}

fn next_page(after: &str, is_ended_only: bool) -> String {
    if is_ended_only {
        format!("{PATH}?accessEnded=true&after={after}")
    } else {
        format!("{PATH}?after={after}")
    }
}

fn principal_view(principal: ListedPrincipal, caller: &PrincipalName) -> PrincipalView {
    let name = principal.name.to_string();
    let access = super::access::PATH.replace("{name}", &name);
    let can_restore_access = principal.has_access_ended && !principal.is_service_account;
    let can_end_access =
        !principal.is_service_account && !principal.has_access_ended && principal.name != *caller;
    let reset_factors = (!principal.is_service_account)
        .then(|| Affordance::delete(super::second_factor_reset::PATH.replace("{name}", &name)));
    PrincipalView {
        kind: if principal.is_service_account {
            "service"
        } else {
            "person"
        },
        name,
        access_ended: principal.has_access_ended,
        affordances: PrincipalAffordances {
            reset_factors,
            issue_reset_link: principal
                .signs_in_with_a_password
                .then(|| Affordance::post(super::password_resets::PASSWORD_RESETS)),
            held_access: (can_end_access || can_restore_access).then(|| Affordance::get(&access)),
            end_access: can_end_access.then(|| Affordance::delete(&access)),
            restore_access: can_restore_access.then(|| Affordance::put(&access)),
        },
    }
}

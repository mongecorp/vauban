//! `/api/repository-enforcement/{name}`: what enforcing policy on a repository would refuse,
//! enforcing it, and no longer enforcing it.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::Sessions;
use vauban_policy_contract::{Impact, ImpactPreview};

use super::repositories::{Problem, caller, problem, unavailable, unknown};
use crate::application::port::{AuditTrail, PolicySetting, Repositories, RepositoryReading};
use crate::application::{Enforcing, disable_enforcement, enable_enforcement, enforcement_impact};
use crate::domain::RepositoryName;

pub(super) const REPOSITORY_ENFORCEMENT_ROOT: &str = "/api/repository-enforcement";
const REPOSITORY_ENFORCEMENT: &str = "/api/repository-enforcement/{*name}";

/// What the enforcement routes answer from.
pub struct EnforcementApi<R, A, P, V, T, S> {
    repositories: R,
    reading: A,
    setting: P,
    preview: V,
    trail: T,
    sessions: S,
}

impl<R, A, P, V, T, S> EnforcementApi<R, A, P, V, T, S> {
    pub fn new(repositories: R, reading: A, setting: P, preview: V, trail: T, sessions: S) -> Self {
        Self {
            repositories,
            reading,
            setting,
            preview,
            trail,
            sessions,
        }
    }
}

type Shared<R, A, P, V, T, S> = State<Arc<EnforcementApi<R, A, P, V, T, S>>>;

#[derive(Debug, Serialize, ToSchema)]
pub struct RuleCountView {
    #[schema(example = "no-critical")]
    rule: String,
    artefacts: u64,
}

/// What enforcing policy would do to what the repository holds now. `pulledRecently`, `released`
/// and `neither` split `refused`, each refused artefact counted once, in that order.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EnforcementImpactView {
    /// The advisory set the artefacts were judged against.
    advisory_set: i64,
    judged: u64,
    refused: u64,
    refused_by_rule: Vec<RuleCountView>,
    /// Served without a verdict, as a pull fails open: never counted as refused.
    served_unevaluated: u64,
    /// Refused and pulled in the last seven days; absent when the pulls could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pulled_recently: Option<u64>,
    released: u64,
    neither: u64,
}

impl From<Impact> for EnforcementImpactView {
    fn from(impact: Impact) -> Self {
        Self {
            advisory_set: impact.advisory_set,
            judged: impact.judged,
            refused: impact.refused,
            refused_by_rule: impact
                .refused_by_rule
                .into_iter()
                .map(|counted| RuleCountView {
                    rule: counted.rule,
                    artefacts: counted.artefacts,
                })
                .collect(),
            served_unevaluated: impact.served_unevaluated,
            pulled_recently: impact.pulled_recently,
            released: impact.released,
            neither: impact.neither,
        }
    }
}

/// One answer for a repository whose declaration names its enforcement, whichever way.
fn declared() -> Response {
    problem(
        StatusCode::CONFLICT,
        "urn:vauban:problem:enforcement-declared",
        "This repository's configuration says whether it enforces policy; change it there.",
    )
}

fn not_permitted() -> Response {
    problem(
        StatusCode::FORBIDDEN,
        "urn:vauban:problem:policy-setting-refused",
        "You may not set this repository's policy.",
    )
}

#[utoipa::path(
    get,
    path = "/api/repository-enforcement/{name}",
    operation_id = "preview_repository_enforcement",
    tag = "repositories",
    params(("name" = String, Path, description = "The repository's name, slashes and all")),
    responses(
        (status = 200, description = "What enforcing policy would refuse among what the repository holds now", body = EnforcementImpactView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller may not set the repository's policy", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The repository's configuration says whether it enforces policy", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No repository the caller may read is declared under this name", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The impact cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn preview<R, A, P, V, T, S>(
    State(api): Shared<R, A, P, V, T, S>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response
where
    R: Repositories,
    A: RepositoryReading,
    P: PolicySetting,
    V: ImpactPreview,
    T: AuditTrail,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let Ok(name) = name.parse::<RepositoryName>() else {
        return unknown();
    };
    let previewed = enforcement_impact(
        &api.repositories,
        &api.reading,
        &api.setting,
        &api.preview,
        &caller,
        &name,
    )
    .await;
    match previewed {
        Ok(Enforcing::Answered(impact)) => {
            Json(EnforcementImpactView::from(impact)).into_response()
        }
        Ok(Enforcing::NotPermitted) => not_permitted(),
        Ok(Enforcing::Declared) => declared(),
        Ok(Enforcing::Unknown) => unknown(),
        Err(error) => {
            tracing::error!(%error, "the impact of enforcing policy could not be read");
            unavailable()
        }
    }
}

#[utoipa::path(
    put,
    path = "/api/repository-enforcement/{name}",
    operation_id = "enable_repository_enforcement",
    tag = "repositories",
    params(("name" = String, Path, description = "The repository's name, slashes and all")),
    responses(
        (status = 204, description = "The repository enforces policy on every pull"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller may not set the repository's policy", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The repository's configuration says whether it enforces policy", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No repository the caller may read is declared under this name", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Repositories cannot be changed for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn enable<R, A, P, V, T, S>(
    State(api): Shared<R, A, P, V, T, S>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response
where
    R: Repositories,
    A: RepositoryReading,
    P: PolicySetting,
    V: ImpactPreview,
    T: AuditTrail,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let Ok(name) = name.parse::<RepositoryName>() else {
        return unknown();
    };
    let enabled = enable_enforcement(
        &api.repositories,
        &api.reading,
        &api.setting,
        &api.trail,
        &caller,
        &name,
    )
    .await;
    match enabled {
        Ok(Enforcing::Answered(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Enforcing::NotPermitted) => not_permitted(),
        Ok(Enforcing::Declared) => declared(),
        Ok(Enforcing::Unknown) => unknown(),
        Err(error) => {
            tracing::error!(%error, "enforcement could not be enabled");
            unavailable()
        }
    }
}

#[utoipa::path(
    delete,
    path = "/api/repository-enforcement/{name}",
    operation_id = "disable_repository_enforcement",
    tag = "repositories",
    params(("name" = String, Path, description = "The repository's name, slashes and all")),
    responses(
        (status = 204, description = "The repository no longer enforces policy"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller may not set the repository's policy", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No repository the caller may read is declared under this name", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The repository's configuration says whether it enforces policy", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Repositories cannot be changed for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn disable<R, A, P, V, T, S>(
    State(api): Shared<R, A, P, V, T, S>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response
where
    R: Repositories,
    A: RepositoryReading,
    P: PolicySetting,
    V: ImpactPreview,
    T: AuditTrail,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let Ok(name) = name.parse::<RepositoryName>() else {
        return unknown();
    };
    let disabled = disable_enforcement(
        &api.repositories,
        &api.reading,
        &api.setting,
        &api.trail,
        &caller,
        &name,
    )
    .await;
    match disabled {
        Ok(Enforcing::Answered(())) => StatusCode::NO_CONTENT.into_response(),
        Ok(Enforcing::NotPermitted) => not_permitted(),
        Ok(Enforcing::Declared) => declared(),
        Ok(Enforcing::Unknown) => unknown(),
        Err(error) => {
            tracing::error!(%error, "enforcement could not be disabled");
            unavailable()
        }
    }
}

pub fn repository_enforcement_router<R, A, P, V, T, S>(
    api: EnforcementApi<R, A, P, V, T, S>,
) -> Router
where
    R: Repositories + 'static,
    A: RepositoryReading + 'static,
    P: PolicySetting + 'static,
    V: ImpactPreview + 'static,
    T: AuditTrail + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(
            REPOSITORY_ENFORCEMENT,
            get(preview::<R, A, P, V, T, S>)
                .put(enable::<R, A, P, V, T, S>)
                .delete(disable::<R, A, P, V, T, S>),
        )
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(paths(preview, enable, disable))]
struct EnforcementDocument;

/// The enforcement routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    EnforcementDocument::openapi()
}

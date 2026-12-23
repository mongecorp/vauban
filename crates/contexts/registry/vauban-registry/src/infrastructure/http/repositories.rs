//! `/api/repositories`: the repositories a person may read, flat and filtered, and one
//! repository's settings.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, OpenApi, ToSchema};
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Caller, Sessions};
use vauban_policy_contract::{POLICY, inherited_rules_of};

use super::ecosystem::EcosystemView;
use super::enforcement::REPOSITORY_ENFORCEMENT_ROOT;
use crate::application::port::{PolicySetting, Repositories, RepositoryReading, RepositoryUsage};
use crate::application::{
    ListedRepository, RepositorySettings, readable_repositories, readable_repository,
};
use crate::domain::{
    Repository, RepositoryFilter, RepositoryKind, RepositoryName, Upstream, UpstreamStanding,
};

pub const REPOSITORIES: &str = "/api/repositories";
const REPOSITORY: &str = "/api/repositories/{*name}";

/// What the repository routes answer from.
pub struct RepositoriesApi<R, A, P, U, S> {
    repositories: R,
    reading: A,
    setting: P,
    usage: U,
    sessions: S,
}

impl<R, A, P, U, S> RepositoriesApi<R, A, P, U, S> {
    pub fn new(repositories: R, reading: A, setting: P, usage: U, sessions: S) -> Self {
        Self {
            repositories,
            reading,
            setting,
            usage,
            sessions,
        }
    }
}

type Shared<R, A, P, U, S> = State<Arc<RepositoriesApi<R, A, P, U, S>>>;

/// A transition the server offers: the request that takes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryLinks {
    #[serde(rename = "self")]
    own: Affordance,
    /// What enforcing policy would refuse: offered with `enableEnforcement`.
    #[serde(skip_serializing_if = "Option::is_none")]
    enforcement_impact: Option<Affordance>,
    /// Making the repository enforce policy: offered to who may set its policy, until it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    enable_enforcement: Option<Affordance>,
    /// Making the repository stop enforcing policy: offered to who may set its policy, while it
    /// does.
    #[serde(skip_serializing_if = "Option::is_none")]
    disable_enforcement: Option<Affordance>,
    /// The policy to adjust before enabling enforcement: offered with `enableEnforcement`.
    #[serde(skip_serializing_if = "Option::is_none")]
    adjust_policy: Option<Affordance>,
    /// The rules of the policy in force the repository inherits: offered on its settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    inherited_rules: Option<Affordance>,
}

/// One repository in the list.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RepositorySummaryView {
    #[schema(example = "released/app")]
    name: String,
    #[schema(example = "local")]
    kind: &'static str,
    ecosystem: EcosystemView,
    is_enforcement_enabled: bool,
    /// No longer declared: kept as it was, read-only, until declared again.
    is_retired: bool,
    /// A remote repository's upstream.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "registry-1.docker.io/library")]
    upstream: Option<String>,
    /// A remote's upstream standing; absent for another kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_standing: Option<UpstreamStandingView>,
    /// A virtual repository's members the caller may read, locals before remotes, as a pull
    /// resolves through them.
    resolution_order: Vec<String>,
    /// How many of a virtual repository's members the caller may not read, and so are not named.
    withheld_members: usize,
    links: RepositoryLinks,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoriesView {
    repositories: Vec<RepositorySummaryView>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryRetentionView {
    #[serde(skip_serializing_if = "Option::is_none")]
    keep_days: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keep_last: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryQuotaView {
    limit_bytes: u64,
    used_bytes: u64,
}

/// One repository's settings.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RepositoryView {
    #[schema(example = "released/app")]
    name: String,
    #[schema(example = "local")]
    kind: &'static str,
    ecosystem: EcosystemView,
    is_enforcement_enabled: bool,
    /// Whether the repository's configuration says if it enforces policy, which the screen then
    /// cannot switch.
    is_enforcement_declared: bool,
    /// The permission the caller lacks to switch its enforcement from the screen; absent when
    /// they may, or when its configuration names its enforcement.
    #[serde(skip_serializing_if = "Option::is_none")]
    enforcement_switch_needs: Option<MissingPermission>,
    /// No longer declared: kept as it was, read-only, until declared again.
    is_retired: bool,
    is_immutable: bool,
    retention: RepositoryRetentionView,
    /// Absent without a quota.
    #[serde(skip_serializing_if = "Option::is_none")]
    quota: Option<RepositoryQuotaView>,
    /// A remote repository's upstream.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "registry-1.docker.io/library")]
    upstream: Option<String>,
    /// A virtual repository's members the caller may read, locals before remotes, as a pull
    /// resolves through them.
    resolution_order: Vec<String>,
    /// How many of a virtual repository's members the caller may not read, and so are not named.
    withheld_members: usize,
    /// A remote's upstream standing; absent for another kind.
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_standing: Option<UpstreamStandingView>,
    links: RepositoryLinks,
}

/// A permission the caller lacks on the repository.
#[derive(Debug, Serialize, ToSchema)]
pub enum MissingPermission {
    #[serde(rename = "set-policy")]
    SetPolicy,
}

/// Whether a remote's upstream answered when last asked: `unasked` before any pull through it,
/// `reachable`, or `servingFromCache` once it failed, since `since`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamStandingView {
    #[schema(example = "servingFromCache")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "2026-12-01T09:00:00Z")]
    since: Option<String>,
}

impl From<UpstreamStanding> for UpstreamStandingView {
    fn from(standing: UpstreamStanding) -> Self {
        let (kind, since) = match standing {
            UpstreamStanding::Unasked => ("unasked", None),
            UpstreamStanding::Reachable { since } => ("reachable", Some(since)),
            UpstreamStanding::ServingFromCache { since } => ("servingFromCache", Some(since)),
        };
        Self {
            kind,
            since: since.map(|at| at.format(&Rfc3339).expect("a recorded time is RFC 3339")),
        }
    }
}

/// The filters of the list, each left out to admit every repository.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// `local`, `remote` or `virtual`.
    kind: Option<String>,
    /// `oci` or `npm`.
    ecosystem: Option<String>,
    /// `enabled` or `disabled`.
    enforcement: Option<String>,
    /// The start of the names listed, such as `released/`.
    prefix: Option<String>,
}

impl ListQuery {
    /// The filter the query names, or the name of each criterion that names nothing known.
    fn filter(self) -> Result<RepositoryFilter, Vec<&'static str>> {
        let kind = parsed(self.kind, kind_from);
        let ecosystem = parsed(self.ecosystem, ecosystem_from);
        let enforcement = parsed(self.enforcement, enforcement_from);
        let refused = [
            ("kind", kind.is_none()),
            ("ecosystem", ecosystem.is_none()),
            ("enforcement", enforcement.is_none()),
        ]
        .into_iter()
        .filter_map(|(name, is_refused)| is_refused.then_some(name))
        .collect();
        let (Some(kind), Some(ecosystem), Some(is_enforcement_enabled)) =
            (kind, ecosystem, enforcement)
        else {
            return Err(refused);
        };
        Ok(RepositoryFilter {
            kind,
            ecosystem,
            is_enforcement_enabled,
            name_prefix: self.prefix,
        })
    }
}

/// A criterion left out admits everything; one given must name something known.
fn parsed<T>(text: Option<String>, parse: fn(&str) -> Option<T>) -> Option<Option<T>> {
    match text {
        None => Some(None),
        Some(text) => parse(&text).map(Some),
    }
}

fn kind_from(text: &str) -> Option<RepositoryKind> {
    match text {
        "local" => Some(RepositoryKind::Local),
        "remote" => Some(RepositoryKind::Remote),
        "virtual" => Some(RepositoryKind::Virtual),
        _ => None,
    }
}

fn ecosystem_from(text: &str) -> Option<Ecosystem> {
    text.parse().ok()
}

fn enforcement_from(text: &str) -> Option<bool> {
    match text {
        "enabled" => Some(true),
        "disabled" => Some(false),
        _ => None,
    }
}

fn kind_text(kind: RepositoryKind) -> &'static str {
    match kind {
        RepositoryKind::Local => "local",
        RepositoryKind::Remote => "remote",
        RepositoryKind::Virtual => "virtual",
    }
}

fn links(repository: &Repository) -> RepositoryLinks {
    RepositoryLinks {
        own: Affordance {
            method: "GET",
            href: format!("{REPOSITORIES}/{}", repository.name()),
        },
        enforcement_impact: None,
        enable_enforcement: None,
        adjust_policy: None,
        disable_enforcement: None,
        inherited_rules: None,
    }
}

fn settings_links(settings: &RepositorySettings) -> RepositoryLinks {
    let repository = &settings.repository;
    let links = if settings.can_enable_enforcement {
        enforcement_links(repository)
    } else if settings.can_disable_enforcement {
        RepositoryLinks {
            disable_enforcement: Some(Affordance {
                method: "DELETE",
                href: format!("{REPOSITORY_ENFORCEMENT_ROOT}/{}", repository.name()),
            }),
            ..links(repository)
        }
    } else {
        links(repository)
    };
    RepositoryLinks {
        inherited_rules: Some(Affordance {
            method: "GET",
            href: inherited_rules_of(&repository.name().to_string()),
        }),
        ..links
    }
}

fn enforcement_links(repository: &Repository) -> RepositoryLinks {
    let href = format!("{REPOSITORY_ENFORCEMENT_ROOT}/{}", repository.name());
    RepositoryLinks {
        enforcement_impact: Some(Affordance {
            method: "GET",
            href: href.clone(),
        }),
        enable_enforcement: Some(Affordance {
            method: "PUT",
            href,
        }),
        adjust_policy: Some(Affordance {
            method: "GET",
            href: POLICY.to_owned(),
        }),
        ..links(repository)
    }
}

impl From<ListedRepository> for RepositorySummaryView {
    fn from(listed: ListedRepository) -> Self {
        let repository = listed.repository;
        Self {
            links: links(&repository),
            name: repository.name().to_string(),
            kind: kind_text(repository.kind()),
            ecosystem: repository.ecosystem().into(),
            is_enforcement_enabled: repository.is_enforcement_enabled(),
            is_retired: repository.is_retired(),
            upstream: repository.upstream().map(Upstream::shown),
            upstream_standing: listed.upstream_standing.map(UpstreamStandingView::from),
            resolution_order: names_of(&listed.resolution_order),
            withheld_members: listed.withheld_members,
        }
    }
}

fn names_of(repositories: &[RepositoryName]) -> Vec<String> {
    repositories.iter().map(ToString::to_string).collect()
}

impl From<RepositorySettings> for RepositoryView {
    fn from(settings: RepositorySettings) -> Self {
        let links = settings_links(&settings);
        let repository = settings.repository;
        let rules = repository.rules();
        Self {
            links,
            name: repository.name().to_string(),
            kind: kind_text(repository.kind()),
            ecosystem: repository.ecosystem().into(),
            is_enforcement_enabled: repository.is_enforcement_enabled(),
            is_enforcement_declared: rules.enforcement.is_some(),
            enforcement_switch_needs: settings
                .is_set_policy_missing_to_switch
                .then_some(MissingPermission::SetPolicy),
            is_retired: repository.is_retired(),
            is_immutable: rules.is_immutable,
            retention: RepositoryRetentionView {
                keep_days: rules.keep_days,
                keep_last: rules.keep_last,
            },
            quota: rules.quota.map(|limit_bytes| RepositoryQuotaView {
                limit_bytes,
                used_bytes: settings.used_bytes.unwrap_or_default(),
            }),
            upstream: repository.upstream().map(Upstream::shown),
            resolution_order: names_of(&settings.resolution_order),
            withheld_members: settings.withheld_members,
            upstream_standing: settings.upstream_standing.map(UpstreamStandingView::from),
        }
    }
}

/// An RFC 9457 problem: a stable `type`, and a `detail` a person can read.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:session-required")]
    pub kind: String,
    pub detail: &'static str,
    pub status: u16,
}

/// A list refused: a problem that names, when they are what it refused, the filters it does not have.
#[derive(Debug, Serialize, ToSchema)]
pub struct ListRefusedProblem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:repository-filter-invalid")]
    pub kind: &'static str,
    pub detail: &'static str,
    pub status: u16,
    /// Each query parameter refused, by its name in the address; absent when no filter was refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = json!(["kind"]))]
    pub filters: Option<Vec<&'static str>>,
}

pub(super) fn list_refused(
    kind: &'static str,
    detail: &'static str,
    filters: Option<Vec<&'static str>>,
) -> Response {
    let body = ListRefusedProblem {
        kind,
        detail,
        status: StatusCode::BAD_REQUEST.as_u16(),
        filters,
    };
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

pub(super) fn problem(status: StatusCode, kind: &'static str, detail: &'static str) -> Response {
    let body = Problem {
        kind: kind.to_owned(),
        detail,
        status: status.as_u16(),
    };
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

fn session_required() -> Response {
    problem(
        StatusCode::UNAUTHORIZED,
        "urn:vauban:problem:session-required",
        "Sign in to continue.",
    )
}

fn filter_invalid(refused: Vec<&'static str>) -> Response {
    list_refused(
        "urn:vauban:problem:repository-filter-invalid",
        "Filter by kind local, remote or virtual, ecosystem oci, npm or maven, and enforcement enabled or disabled.",
        Some(refused),
    )
}

/// One answer for a repository never declared and one the caller may not read.
pub(super) fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:repository-unknown",
        "No repository you may read is declared under this name.",
    )
}

pub(super) fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:repositories-unavailable",
        "Repositories cannot be read for now.",
    )
}

/// Why a request names no principal.
pub(super) enum Unidentified {
    NoSession,
    Unavailable,
}

impl IntoResponse for Unidentified {
    fn into_response(self) -> Response {
        match self {
            Self::NoSession => session_required(),
            Self::Unavailable => unavailable(),
        }
    }
}

/// Who the session names.
pub(super) async fn caller(
    sessions: &impl Sessions,
    headers: &HeaderMap,
) -> Result<Caller, Unidentified> {
    let Some(cookies) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return Err(Unidentified::NoSession);
    };
    match sessions.caller(cookies).await {
        Ok(Some(caller)) => Ok(caller),
        Ok(None) => Err(Unidentified::NoSession),
        Err(error) => {
            tracing::error!(%error, "the caller of the repositories could not be told");
            Err(Unidentified::Unavailable)
        }
    }
}

#[utoipa::path(
    get,
    path = REPOSITORIES,
    operation_id = "list_repositories",
    tag = "repositories",
    params(ListQuery),
    responses(
        (status = 200, description = "The repositories the caller may read, by name", body = RepositoriesView),
        (status = 400, description = "A filter names no kind, ecosystem or enforcement state; each refused is named", body = ListRefusedProblem, content_type = "application/problem+json"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Repositories cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn list<R, A, P, U, S>(
    State(api): Shared<R, A, P, U, S>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Response
where
    R: Repositories,
    A: RepositoryReading,
    P: PolicySetting,
    U: RepositoryUsage,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let filter = match query.filter() {
        Ok(filter) => filter,
        Err(refused) => return filter_invalid(refused),
    };
    match readable_repositories(&api.repositories, &api.reading, &caller, &filter).await {
        Ok(listed) => Json(RepositoriesView {
            repositories: listed
                .into_iter()
                .map(RepositorySummaryView::from)
                .collect(),
        })
        .into_response(),
        Err(error) => {
            tracing::error!(%error, "the repositories could not be listed");
            unavailable()
        }
    }
}

#[utoipa::path(
    get,
    path = "/api/repositories/{name}",
    operation_id = "read_repository",
    tag = "repositories",
    params(("name" = String, Path, description = "The repository's name, slashes and all")),
    responses(
        (status = 200, description = "The repository's settings", body = RepositoryView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No repository the caller may read is declared under this name", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Repositories cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<R, A, P, U, S>(
    State(api): Shared<R, A, P, U, S>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response
where
    R: Repositories,
    A: RepositoryReading,
    P: PolicySetting,
    U: RepositoryUsage,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let Ok(name) = name.parse::<RepositoryName>() else {
        return unknown();
    };
    match readable_repository(
        &api.repositories,
        &api.reading,
        &api.usage,
        &api.setting,
        &caller,
        &name,
    )
    .await
    {
        Ok(Some(settings)) => Json(RepositoryView::from(settings)).into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "a repository could not be read");
            unavailable()
        }
    }
}

pub fn repositories_router<R, A, P, U, S>(api: RepositoriesApi<R, A, P, U, S>) -> Router
where
    R: Repositories + 'static,
    A: RepositoryReading + 'static,
    P: PolicySetting + 'static,
    U: RepositoryUsage + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(REPOSITORIES, get(list::<R, A, P, U, S>))
        .route(REPOSITORY, get(read::<R, A, P, U, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(list, read),
    tags((name = "repositories", description = "The repositories a person may read, flat and filtered, and one repository's settings."))
)]
struct RepositoriesDocument;

/// The repository routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    RepositoriesDocument::openapi()
}

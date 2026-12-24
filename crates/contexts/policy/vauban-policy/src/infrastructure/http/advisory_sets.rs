//! `/api/advisory-sets/{version}/changes`: what an advisory set changed, and what it did to the
//! released artefacts the caller may read (UX's Advisory set screen).

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::Sessions;
use vauban_intel::contract::AdvisorySetChanges;
use vauban_long_reads::stopped;

use super::denials::{Affordance, DENIAL, Problem, caller, problem};
use crate::application::port::{DenialAccess, Denials, Reevaluations};
use crate::application::{AdvisorySetReport, BecameNonCompliantArtefact, report_advisory_set};

pub const ADVISORY_SET_CHANGES: &str = "/api/advisory-sets/{version}/changes";

/// What the advisory-set routes answer from.
pub struct AdvisorySetChangesApi<C, R, D, A, S> {
    changes: C,
    reevaluations: R,
    denials: D,
    access: A,
    sessions: S,
}

impl<C, R, D, A, S> AdvisorySetChangesApi<C, R, D, A, S> {
    pub fn new(changes: C, reevaluations: R, denials: D, access: A, sessions: S) -> Self {
        Self {
            changes,
            reevaluations,
            denials,
            access,
            sessions,
        }
    }
}

type Shared<C, R, D, A, S> = State<Arc<AdvisorySetChangesApi<C, R, D, A, S>>>;

#[derive(Debug, Serialize, ToSchema)]
pub struct AdvisorySetChangedAdvisoryView {
    #[schema(example = "npm")]
    feed: String,
    #[schema(example = "GHSA-0000-0000-0001")]
    id: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct BecameNonCompliantLinks {
    /// The refusal's permanent address.
    denial: Affordance,
}

/// A released artefact refused under this set, where its latest earlier verdict did not refuse it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BecameNonCompliantView {
    #[schema(example = "releases/app")]
    repository: String,
    artefact_digest: String,
    #[schema(example = "no-critical")]
    rule: String,
    /// The refusal's permanent reference, as its denial page is reached by.
    #[schema(example = "dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6")]
    denial_reference: String,
    links: BecameNonCompliantLinks,
}

/// What an advisory set changed, and the released artefacts that became non-compliant under it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AdvisorySetChangesView {
    advisory_set: i64,
    /// The set committed before it: 0 before the first.
    previous: i64,
    /// The first 100 it changed, by feed and id.
    changed_advisories: Vec<AdvisorySetChangedAdvisoryView>,
    /// How many advisories it changed in all.
    #[schema(example = 41350)]
    changed_advisory_count: u64,
    /// Released artefacts only: every other verdict is judged when it is asked for.
    became_non_compliant: Vec<BecameNonCompliantView>,
}

impl From<AdvisorySetReport> for AdvisorySetChangesView {
    fn from(report: AdvisorySetReport) -> Self {
        Self {
            advisory_set: report.advisory_set,
            previous: report.previous,
            changed_advisories: report
                .changed
                .into_iter()
                .map(|changed| AdvisorySetChangedAdvisoryView {
                    feed: changed.feed,
                    id: changed.id,
                })
                .collect(),
            changed_advisory_count: report.changed_count,
            became_non_compliant: report
                .became_non_compliant
                .into_iter()
                .map(BecameNonCompliantView::from)
                .collect(),
        }
    }
}

impl From<BecameNonCompliantArtefact> for BecameNonCompliantView {
    fn from(became: BecameNonCompliantArtefact) -> Self {
        let href = DENIAL.replace("{reference}", became.denial.reference.as_str());
        Self {
            repository: became.repository,
            artefact_digest: became.artefact_digest,
            rule: became.denial.rule,
            denial_reference: became.denial.reference.as_str().to_owned(),
            links: BecameNonCompliantLinks {
                denial: Affordance {
                    method: "GET",
                    href,
                },
            },
        }
    }
}

fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:advisory-set-unknown",
        "No advisory set was committed under this version.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:advisory-sets-unavailable",
        "Advisory sets cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = ADVISORY_SET_CHANGES,
    operation_id = "read_advisory_set_changes",
    tag = "advisory-sets",
    params(("version" = i64, Path, description = "The advisory set's version")),
    responses(
        (status = 200, description = "What the set changed, and what it did to released artefacts", body = AdvisorySetChangesView),
        (status = 404, description = "No advisory set was committed under this version", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Advisory sets cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn changes<C, R, D, A, S>(
    State(api): Shared<C, R, D, A, S>,
    Path(version): Path<i64>,
    headers: HeaderMap,
) -> Response
where
    C: AdvisorySetChanges,
    R: Reevaluations,
    D: Denials,
    A: DenialAccess,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let report = report_advisory_set(
        &api.changes,
        &api.reevaluations,
        &api.denials,
        &api.access,
        &caller,
        version,
    )
    .await;
    match report {
        Ok(Some(report)) => Json(AdvisorySetChangesView::from(report)).into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "an advisory set could not be read");
            stopped(&error).unwrap_or_else(unavailable)
        }
    }
}

pub fn advisory_set_changes_router<C, R, D, A, S>(
    api: AdvisorySetChangesApi<C, R, D, A, S>,
) -> Router
where
    C: AdvisorySetChanges + 'static,
    R: Reevaluations + 'static,
    D: Denials + 'static,
    A: DenialAccess + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ADVISORY_SET_CHANGES, get(changes::<C, R, D, A, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(changes),
    tags((name = "advisory-sets", description = "What an advisory set changed, and what it did to released artefacts."))
)]
pub(super) struct AdvisorySetsDocument;

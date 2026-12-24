//! `/api/artefacts/{digest}/findings`: the advisories that affect what an artefact the caller may
//! read is made of.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use utoipa::ToSchema;
use vauban_identity_contract::{Caller, Sessions};
use vauban_long_reads::stopped;
use vauban_registry::contract::ArtefactPlacements;
use vauban_storage::contract::Digest;

use super::advisory_feeds::{Problem, caller, problem};
use crate::application::port::{AdvisoryReference, CveOfAdvisories, FeedsNoLongerSynced};
use crate::application::{FindingsRead, artefact_findings};
use crate::contract::{
    ArtefactFindings, BaseScore, ComparedComponents, Comparison, PublishedFinding,
};

pub const ARTEFACT_FINDINGS: &str = "/api/artefacts/{digest}/findings";

/// What the findings route answers from: where the caller may read the artefact, its findings,
/// how many of its components they answer for, the CVEs they are about, and who is calling.
pub struct ArtefactFindingsApi<P, F, C, A, S> {
    placements: P,
    findings: F,
    compared: C,
    about: A,
    sessions: S,
}

impl<P, F, C, A, S> ArtefactFindingsApi<P, F, C, A, S> {
    pub fn new(placements: P, findings: F, compared: C, about: A, sessions: S) -> Self {
        Self {
            placements,
            findings,
            compared,
            about,
            sessions,
        }
    }
}

type Shared<P, F, C, A, S> = State<Arc<ArtefactFindingsApi<P, F, C, A, S>>>;

#[derive(Debug, Serialize, ToSchema)]
pub struct ArtefactFindingsView {
    /// Absent where no component is recorded of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<ComparisonView>,
    findings: Vec<FindingView>,
}

/// How many components the artefact holds, each at each path, and how many of them were not compared
/// with any advisory: the install holds none for their ecosystem, or for their distribution's release.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ComparisonView {
    #[schema(example = 101)]
    components: u64,
    #[schema(example = 101)]
    uncompared: u64,
    /// What those come from, as people name it, where Vauban knows a name for it.
    #[schema(example = json!(["Ubuntu"]))]
    uncompared_systems: Vec<String>,
}

impl From<Comparison> for ComparisonView {
    fn from(comparison: Comparison) -> Self {
        Self {
            components: comparison.components,
            uncompared: comparison.uncompared,
            uncompared_systems: comparison.uncompared_systems,
        }
    }
}

/// An advisory that affects a component at one path of the artefact.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FindingView {
    #[schema(example = "GHSA-7fh5-64p2-3v2j")]
    advisory: String,
    #[schema(example = "GHSA")]
    feed: String,
    /// The CVE its advisory is about; absent when it is about several, or its feed names none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "CVE-2023-42363")]
    cve: Option<String>,
    #[schema(example = "pkg:npm/rxjs@7.8.1")]
    component: String,
    #[schema(example = "app/node_modules/rxjs/package.json")]
    path: String,
    /// As the feed states it; absent when it states none.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "HIGH")]
    severity: Option<String>,
    /// The highest CVSS base score its advisory states, as policy judges by; absent when none is.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 7.5)]
    score: Option<f64>,
    /// Whether its advisory states a score; absent until the score is read.
    #[serde(skip_serializing_if = "Option::is_none")]
    is_score_stated: Option<bool>,
    /// The first version that fixes it; absent when none is published.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "7.8.2")]
    fixed_version: Option<String>,
    /// False where the component's version or the advisory's bounds could not be ordered: the
    /// advisory may affect it.
    is_version_compared: bool,
    /// False where its feed is no longer synced: it still counts in the verdict, and nothing updates
    /// it.
    is_feed_synced: bool,
}

impl FindingView {
    fn about(cve: Option<String>, is_feed_synced: bool, finding: PublishedFinding) -> Self {
        Self {
            is_feed_synced,
            cve,
            advisory: finding.advisory,
            feed: finding.feed,
            component: finding.component,
            path: finding.path,
            severity: finding.severity,
            score: finding.scoring.stated().map(BaseScore::value),
            is_score_stated: finding.scoring.is_stated(),
            fixed_version: finding.fixed_version,
            is_version_compared: finding.is_version_compared,
        }
    }
}

fn findings_said(read: FindingsRead) -> Vec<FindingView> {
    let (cves, no_longer_synced) = (read.cves, read.feeds_no_longer_synced);
    read.findings
        .into_iter()
        .map(|finding| {
            let advisory = AdvisoryReference {
                feed: finding.feed.clone(),
                id: finding.advisory.clone(),
            };
            let is_feed_synced = !no_longer_synced.contains(&finding.feed);
            FindingView::about(cves.get(&advisory).cloned(), is_feed_synced, finding)
        })
        .collect()
}

/// One answer for an artefact never held and one the caller may read nowhere.
fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:artefact-unknown",
        "No artefact you may read is known under this name.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:findings-unavailable",
        "The artefact's findings cannot be read for now.",
    )
}

#[utoipa::path(
    get,
    path = ARTEFACT_FINDINGS,
    operation_id = "read_artefact_findings",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "The advisories that affect what the artefact is made of", body = ArtefactFindingsView),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The findings cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, F, C, A, S>(
    State(api): Shared<P, F, C, A, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements,
    F: ArtefactFindings,
    C: ComparedComponents,
    A: CveOfAdvisories + FeedsNoLongerSynced,
    S: Sessions,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let caller = caller.unwrap_or_else(Caller::anonymous);
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    match artefact_findings(
        &api.placements,
        &api.findings,
        &api.compared,
        &api.about,
        &caller,
        &digest,
    )
    .await
    {
        Ok(Some(read)) => Json(ArtefactFindingsView {
            comparison: read.comparison.clone().map(ComparisonView::from),
            findings: findings_said(read),
        })
        .into_response(),
        Ok(None) => unknown(),
        Err(error) => stopped(&error).unwrap_or_else(unavailable),
    }
}

pub fn artefact_findings_router<P, F, C, A, S>(api: ArtefactFindingsApi<P, F, C, A, S>) -> Router
where
    P: ArtefactPlacements + 'static,
    F: ArtefactFindings + 'static,
    C: ComparedComponents + 'static,
    A: CveOfAdvisories + FeedsNoLongerSynced + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACT_FINDINGS, get(read::<P, F, C, A, S>))
        .with_state(Arc::new(api))
}

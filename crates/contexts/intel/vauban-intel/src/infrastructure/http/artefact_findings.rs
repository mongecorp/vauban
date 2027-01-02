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
use vauban_registry::contract::{ArtefactPlacements, ImagesOfIndexes};
use vauban_storage::contract::Digest;

use super::advisory_feeds::{Problem, caller, problem};
use super::findings_register::Affordance;
use crate::application::port::{AdvisoryReference, CveOfAdvisories, FeedsNoLongerSynced};
use crate::application::{FindingsRead, ImageRead, artefact_findings};
use crate::contract::{
    ArtefactFindings, BaseScore, ComparedComponents, Comparison, PublishedFinding,
};

pub const ARTEFACT_FINDINGS: &str = "/api/artefacts/{digest}/findings";

/// What the findings route answers from: where the caller may read the artefact, the images it lists, its findings,
/// how many of its components they answer for, the CVEs they are about, and who is calling.
pub struct ArtefactFindingsApi<P, L, F, C, A, S> {
    placements: P,
    images: L,
    findings: F,
    compared: C,
    about: A,
    sessions: S,
}

impl<P, L, F, C, A, S> ArtefactFindingsApi<P, L, F, C, A, S> {
    pub fn new(placements: P, images: L, findings: F, compared: C, about: A, sessions: S) -> Self {
        Self {
            placements,
            images,
            findings,
            compared,
            about,
            sessions,
        }
    }
}

type Shared<P, L, F, C, A, S> = State<Arc<ArtefactFindingsApi<P, L, F, C, A, S>>>;

#[derive(Debug, Serialize, ToSchema)]
pub struct ArtefactFindingsView {
    /// Absent where no component is recorded of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<ComparisonView>,
    /// Its own; a multi-arch image has none, and each image it lists has its own.
    findings: Vec<FindingView>,
    /// The images it lists, each with its findings, in its order; absent unless it is a multi-arch
    /// image.
    #[serde(skip_serializing_if = "Option::is_none")]
    images: Option<Vec<ImageFindingsView>>,
}

/// An image a multi-arch image lists, and the advisories that affect what it is made of.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImageFindingsView {
    #[schema(example = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e")]
    digest: String,
    /// Absent when the multi-arch image names no platform for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "linux/arm64/v8")]
    platform: Option<String>,
    /// Whether a repository the caller may read holds it. Nothing is analysed of one not held, and
    /// it has no findings here.
    is_held: bool,
    /// Absent where no component is recorded of it.
    #[serde(skip_serializing_if = "Option::is_none")]
    comparison: Option<ComparisonView>,
    findings: Vec<FindingView>,
    links: ImageFindingsLinks,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ImageFindingsLinks {
    /// The image itself; absent while no repository the caller may read holds it.
    #[serde(rename = "self", skip_serializing_if = "Option::is_none")]
    own: Option<Affordance>,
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

impl From<FindingsRead> for ArtefactFindingsView {
    fn from(read: FindingsRead) -> Self {
        let (cves, no_longer_synced) = (read.cves, read.feeds_no_longer_synced);
        let said = |findings: Vec<PublishedFinding>| -> Vec<FindingView> {
            let said = findings.into_iter().map(|finding| {
                let advisory = AdvisoryReference {
                    feed: finding.feed.clone(),
                    id: finding.advisory.clone(),
                };
                let is_feed_synced = !no_longer_synced.contains(&finding.feed);
                FindingView::about(cves.get(&advisory).cloned(), is_feed_synced, finding)
            });
            said.collect()
        };
        let image_said = |read: ImageRead| ImageFindingsView {
            links: ImageFindingsLinks {
                own: read.image.is_held.then(|| Affordance {
                    method: "GET",
                    href: format!("/api/artefacts/{}", read.image.digest),
                }),
            },
            digest: read.image.digest.to_string(),
            platform: read.image.platform.map(|platform| platform.to_string()),
            is_held: read.image.is_held,
            comparison: read.comparison.map(ComparisonView::from),
            findings: said(read.findings),
        };
        Self {
            comparison: read.comparison.map(ComparisonView::from),
            findings: said(read.findings),
            images: read
                .images
                .map(|images| images.into_iter().map(image_said).collect()),
        }
    }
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
pub async fn read<P, L, F, C, A, S>(
    State(api): Shared<P, L, F, C, A, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: ArtefactPlacements,
    L: ImagesOfIndexes,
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
        &api.images,
        &api.findings,
        &api.compared,
        &api.about,
        &caller,
        &digest,
    )
    .await
    {
        Ok(Some(read)) => Json(ArtefactFindingsView::from(read)).into_response(),
        Ok(None) => unknown(),
        Err(error) => stopped(&error).unwrap_or_else(unavailable),
    }
}

pub fn artefact_findings_router<P, L, F, C, A, S>(
    api: ArtefactFindingsApi<P, L, F, C, A, S>,
) -> Router
where
    P: ArtefactPlacements + 'static,
    L: ImagesOfIndexes + 'static,
    F: ArtefactFindings + 'static,
    C: ComparedComponents + 'static,
    A: CveOfAdvisories + FeedsNoLongerSynced + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACT_FINDINGS, get(read::<P, L, F, C, A, S>))
        .with_state(Arc::new(api))
}

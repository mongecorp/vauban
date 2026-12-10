//! `/api/artefacts`: one artefact by its digest, where the caller may read it, and a tag resolved
//! to the digest it points at.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, OpenApi, ToSchema};
use vauban_identity_contract::Sessions;
use vauban_policy_contract::{verdicts_of, waivers_of};
use vauban_storage::contract::Digest;

use super::repositories::{Affordance, Problem, caller, problem, unavailable};
use crate::application::ReadablePlacements;
use crate::application::port::{Placements, Repositories, RepositoryReading};
use crate::contract::{ArtefactPlacements, Placement};

pub const ARTEFACTS: &str = "/api/artefacts";
pub const ARTEFACT: &str = "/api/artefacts/{digest}";

/// What the artefact routes answer from.
pub struct ArtefactsApi<P, R, A, S> {
    placements: ReadablePlacements<P, R, A>,
    /// Where the composition root says an artefact's composition is answered.
    composition_of: fn(&str) -> String,
    /// Where the composition root says an artefact's findings are answered.
    findings_of: fn(&str) -> String,
    sessions: S,
}

impl<P, R, A, S> ArtefactsApi<P, R, A, S> {
    pub fn new(
        placements: ReadablePlacements<P, R, A>,
        composition_of: fn(&str) -> String,
        findings_of: fn(&str) -> String,
        sessions: S,
    ) -> Self {
        Self {
            placements,
            composition_of,
            findings_of,
            sessions,
        }
    }
}

type Shared<P, R, A, S> = State<Arc<ArtefactsApi<P, R, A, S>>>;

/// Where the artefact is held.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactPlacementView {
    #[schema(example = "released/app")]
    repository: String,
    tags: Vec<String>,
    /// Held by a repository declared immutable.
    is_released: bool,
    #[schema(example = "2026-12-01T09:00:00Z")]
    pushed_at: String,
    links: ArtefactPlacementLinks,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactPlacementLinks {
    /// The released repositories the caller may promote it into from here.
    promotion_targets: Affordance,
}

/// What may be read about the artefact; each other link is offered by the context that answers it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactLinks {
    #[serde(rename = "self")]
    own: Affordance,
    /// Its verdict in each repository the caller may read.
    #[serde(skip_serializing_if = "Option::is_none")]
    verdicts: Option<Affordance>,
    /// The waivers in force over its findings.
    #[serde(skip_serializing_if = "Option::is_none")]
    waivers: Option<Affordance>,
    /// What it is made of.
    #[serde(skip_serializing_if = "Option::is_none")]
    composition: Option<Affordance>,
    /// The advisories that affect what it is made of.
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<Affordance>,
}

/// One artefact, as the caller may read it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ArtefactView {
    #[schema(example = "sha256:4f2a9c0e7b1d3a5f6e8c9b0a1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e")]
    digest: String,
    #[schema(example = "application/vnd.oci.image.manifest.v1+json")]
    media_type: String,
    /// Each repository the caller may read that holds it, by name.
    placements: Vec<ArtefactPlacementView>,
    links: ArtefactLinks,
}

impl ArtefactView {
    fn of(
        digest: &Digest,
        placements: Vec<Placement>,
        composition_of: fn(&str) -> String,
        findings_of: fn(&str) -> String,
    ) -> Self {
        Self {
            digest: digest.to_string(),
            media_type: placements
                .first()
                .map(|placement| placement.media_type.clone())
                .unwrap_or_default(),
            placements: placements
                .into_iter()
                .map(|placement| ArtefactPlacementView {
                    links: ArtefactPlacementLinks {
                        promotion_targets: Affordance {
                            method: "GET",
                            href: format!(
                                "{ARTEFACTS}/{digest}/promotion-targets?from={}",
                                placement.repository
                            ),
                        },
                    },
                    repository: placement.repository,
                    tags: placement.tags,
                    is_released: placement.is_released,
                    pushed_at: placement
                        .pushed_at
                        .format(&Rfc3339)
                        .expect("a recorded time is RFC 3339"),
                })
                .collect(),
            links: ArtefactLinks {
                own: Affordance {
                    method: "GET",
                    href: format!("{ARTEFACTS}/{digest}"),
                },
                verdicts: Some(Affordance {
                    method: "GET",
                    href: verdicts_of(&digest.to_string()),
                }),
                waivers: Some(Affordance {
                    method: "GET",
                    href: waivers_of(&digest.to_string()),
                }),
                composition: Some(Affordance {
                    method: "GET",
                    href: composition_of(&digest.to_string()),
                }),
                findings: Some(Affordance {
                    method: "GET",
                    href: findings_of(&digest.to_string()),
                }),
            },
        }
    }
}

/// A tag to resolve to the digest it points at.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TagQuery {
    /// The repository's name, slashes and all.
    repository: String,
    tag: String,
}

/// One answer for an artefact never held and one the caller may read nowhere.
fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:artefact-unknown",
        "No artefact you may read is known under this name.",
    )
}

#[utoipa::path(
    get,
    path = "/api/artefacts/{digest}",
    operation_id = "read_artefact",
    tag = "artefacts",
    params(("digest" = String, Path, description = "The artefact's digest, `sha256:` and all")),
    responses(
        (status = 200, description = "The artefact, where the caller may read it", body = ArtefactView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No artefact the caller may read is known under this digest", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Artefacts cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, R, A, S>(
    State(api): Shared<P, R, A, S>,
    Path(digest): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: Placements,
    R: Repositories,
    A: RepositoryReading,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let Ok(digest) = digest.parse::<Digest>() else {
        return unknown();
    };
    match api.placements.readable(&caller, &digest).await {
        Ok(placements) if placements.is_empty() => unknown(),
        Ok(placements) => Json(ArtefactView::of(
            &digest,
            placements,
            api.composition_of,
            api.findings_of,
        ))
        .into_response(),
        Err(error) => {
            tracing::error!(%error, "an artefact could not be read");
            unavailable()
        }
    }
}

#[utoipa::path(
    get,
    path = ARTEFACTS,
    operation_id = "resolve_tag",
    tag = "artefacts",
    params(TagQuery),
    responses(
        (status = 303, description = "The artefact the tag points at, at its digest's address"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No tag the caller may read is known under this name", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Artefacts cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn resolve<P, R, A, S>(
    State(api): Shared<P, R, A, S>,
    Query(query): Query<TagQuery>,
    headers: HeaderMap,
) -> Response
where
    P: Placements,
    R: Repositories,
    A: RepositoryReading,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    match api
        .placements
        .resolve(&caller, &query.repository, &query.tag)
        .await
    {
        Ok(Some(digest)) => (
            StatusCode::SEE_OTHER,
            [(header::LOCATION, format!("{ARTEFACTS}/{digest}"))],
        )
            .into_response(),
        Ok(None) => unknown(),
        Err(error) => {
            tracing::error!(%error, "a tag could not be resolved");
            unavailable()
        }
    }
}

pub fn artefacts_router<P, R, A, S>(api: ArtefactsApi<P, R, A, S>) -> Router
where
    P: Placements + 'static,
    R: Repositories + 'static,
    A: RepositoryReading + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(ARTEFACTS, get(resolve::<P, R, A, S>))
        .route(ARTEFACT, get(read::<P, R, A, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(read, resolve),
    tags((name = "artefacts", description = "One artefact by its digest, where the caller may read it."))
)]
struct ArtefactsDocument;

/// The artefact routes as the API document describes them.
pub fn openapi() -> utoipa::openapi::OpenApi {
    ArtefactsDocument::openapi()
}

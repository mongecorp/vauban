//! `/api/artefacts/{digest}/promotion-targets` and `…/promotion-preview`: where the caller may
//! promote an artefact it reads, and what policy would decide of that promotion now, recording
//! nothing.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use utoipa::{IntoParams, OpenApi, ToSchema};
use vauban_identity_contract::Sessions;
use vauban_policy_contract::{PromotionPreview, Refusal};
use vauban_storage::contract::Digest;

use super::listed_image::{ListedImageView, reason_said};
use super::promotions::PROMOTIONS;
use super::repositories::{Affordance, Problem, caller, problem};
use crate::application::port::{PromotedImages, Promoting, Repositories};
use crate::application::{Foreseen, PromotionPreviewError, PromotionPreviews, Reach};
use crate::contract::ArtefactPlacements;

pub use crate::contract::PROMOTION_TARGETS;
pub const PROMOTION_PREVIEW: &str = "/api/artefacts/{digest}/promotion-preview";

/// What the promotion preview answers from, and who is calling.
pub struct ArtefactPromotionApi<L, R, M, I, G, S> {
    previews: PromotionPreviews<L, R, M, I, G>,
    sessions: S,
}

impl<L, R, M, I, G, S> ArtefactPromotionApi<L, R, M, I, G, S> {
    pub fn new(
        placements: L,
        repositories: R,
        promoting: M,
        images: I,
        preview: G,
        sessions: S,
    ) -> Self {
        Self {
            previews: PromotionPreviews {
                placements,
                repositories,
                promoting,
                images,
                preview,
            },
            sessions,
        }
    }
}

type Shared<L, R, M, I, G, S> = State<Arc<ArtefactPromotionApi<L, R, M, I, G, S>>>;

/// The repository the artefact would come from.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TargetsQuery {
    /// A repository holding the artefact that the caller may read.
    from: Option<String>,
}

/// The repository the artefact would come from, and the one it would go to.
#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PreviewQuery {
    /// A repository holding the artefact that the caller may read.
    from: Option<String>,
    /// A released repository the caller may promote into.
    to: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionTargetsView {
    targets: Vec<PromotionTargetView>,
    /// Why none is a target, when the caller may promote only into repositories that cannot be.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(
        example = "Only a repository declared immutable can be promoted into. None of the other repositories you have the right to promote into is declared immutable."
    )]
    explanation: Option<&'static str>,
}

/// A released repository the caller may promote the artefact into.
#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionTargetView {
    #[schema(example = "releases/app")]
    repository: String,
    links: PromotionTargetLinks,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionTargetLinks {
    /// What policy would decide of promoting it there.
    preview: Affordance,
    /// The promotion itself, its body prefilled but for the tag; absent into a repository no
    /// longer declared.
    #[serde(skip_serializing_if = "Option::is_none")]
    promote: Option<PromoteAffordance>,
}

/// The promotion request to send, filled with all it needs but the tag.
#[derive(Debug, Serialize, ToSchema)]
pub struct PromoteAffordance {
    #[schema(example = "POST")]
    method: &'static str,
    #[schema(example = "/api/promotions")]
    href: &'static str,
    prefill: PromotionPrefill,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionPrefill {
    #[schema(example = "team/app")]
    source: String,
    #[schema(example = "releases/app")]
    target: String,
    #[schema(example = "sha256:0d5f…")]
    digest: String,
}

/// What policy would decide of the promotion now. A preview is never a refusal recorded.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PromotionPreviewView {
    #[schema(example = "team/app")]
    from: String,
    #[schema(example = "releases/app")]
    to: String,
    /// `promotable` or `refused`.
    #[schema(example = "refused")]
    decision: &'static str,
    /// The rule and finding a promotion would be refused for.
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal: Option<ForeseenRefusalView>,
    /// Why it would be refused when it cannot be judged: `composition-unknown`,
    /// `composition-not-recorded`, `findings-not-matched`, `attachments-not-read`, `composition-given-up`,
    /// `matching-given-up`, `composition-partial`, `provenance-unverifiable`,
    /// `policy-inputs-unavailable`, `lists-no-image`, `lists-what-is-no-image`,
    /// `lists-what-is-too-large`, `attestation-too-large`, `attestations-too-large`,
    /// `lists-what-is-not-held`, `nests-too-deep` or `lists-too-many`.
    #[serde(skip_serializing_if = "Option::is_none")]
    unevaluable: Option<&'static str>,
    /// The image a multi-arch image lists that is behind it; absent when it is the artefact
    /// itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<ListedImageView>,
    /// Every image it lists that its repository does not hold.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    missing: Vec<ListedImageView>,
    /// How large what is too large may be, in bytes: one attestation, or all of them together.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = 268_435_456)]
    read_at_most: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ForeseenRefusalView {
    #[schema(example = "no-critical")]
    rule: String,
    /// Who last changed the rule, as kept: a principal's id, or a name such as `vauban`.
    rule_author: String,
    /// The name that author signs in with now; absent when their principal was removed or the
    /// name could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "operator")]
    rule_author_name: Option<String>,
    /// RFC 3339.
    rule_modified_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    advisory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
}

impl From<Refusal> for ForeseenRefusalView {
    fn from(refusal: Refusal) -> Self {
        Self {
            rule: refusal.rule,
            rule_author: refusal.rule_author,
            rule_author_name: refusal.rule_author_name,
            rule_modified_at: refusal
                .rule_modified_at
                .format(&Rfc3339)
                .expect("a recorded time is RFC 3339"),
            advisory: refusal.advisory,
            component: refusal.component,
            path: refusal.path,
        }
    }
}

fn preview_view(from: String, to: String, foreseen: Foreseen) -> PromotionPreviewView {
    let view = PromotionPreviewView {
        from,
        to,
        decision: "refused",
        refusal: None,
        unevaluable: None,
        image: None,
        missing: Vec::new(),
        read_at_most: None,
    };
    match foreseen {
        Foreseen::Promotable => PromotionPreviewView {
            decision: "promotable",
            ..view
        },
        Foreseen::Refused(refusal, listed) => PromotionPreviewView {
            refusal: Some(refusal.into()),
            image: listed.map(Into::into),
            ..view
        },
        Foreseen::Unjudgeable(why) => PromotionPreviewView {
            unevaluable: Some(reason_said(why.reason)),
            image: why.listed.map(Into::into),
            missing: why.missing.into_iter().map(Into::into).collect(),
            read_at_most: why.reason.read_at_most(),
            ..view
        },
    }
}

fn targets_view(digest: &Digest, from: &str, reach: Reach) -> PromotionTargetsView {
    let explanation = (reach.targets.is_empty() && reach.has_unreleased).then_some(
        "Only a repository declared immutable can be promoted into. None of the other repositories you have the right to promote into is declared immutable.",
    );
    PromotionTargetsView {
        explanation,
        targets: reach
            .targets
            .into_iter()
            .map(|target| {
                let repository = target.name().to_string();
                let promote = (!target.is_retired()).then(|| PromoteAffordance {
                    method: "POST",
                    href: PROMOTIONS,
                    prefill: PromotionPrefill {
                        source: from.to_owned(),
                        target: repository.clone(),
                        digest: digest.to_string(),
                    },
                });
                PromotionTargetView {
                    links: PromotionTargetLinks {
                        preview: Affordance {
                            method: "GET",
                            href: format!(
                                "/api/artefacts/{digest}/promotion-preview?from={from}&to={repository}"
                            ),
                        },
                        promote,
                    },
                    repository,
                }
            })
            .collect(),
    }
}

/// One answer for an artefact, source or target the caller may not reach and one never known.
fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:promotion-unknown",
        "No artefact you may promote from there, or into there, is known under this name.",
    )
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:promotion-preview-unavailable",
        "What a promotion would decide cannot be told for now.",
    )
}

fn failed(error: PromotionPreviewError) -> Response {
    tracing::error!(%error, "a promotion could not be previewed");
    unavailable()
}

#[utoipa::path(
    get,
    path = PROMOTION_TARGETS,
    operation_id = "list_promotion_targets",
    tag = "artefacts",
    params(
        ("digest" = String, Path, description = "The artefact's digest, `sha256:` and all"),
        TargetsQuery
    ),
    responses(
        (status = 200, description = "The released repositories the caller may promote the artefact into", body = PromotionTargetsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No artefact the caller may read is known in `from`", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Access could not be asked", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn targets<L, R, M, I, G, S>(
    State(api): Shared<L, R, M, I, G, S>,
    Path(digest): Path<String>,
    Query(query): Query<TargetsQuery>,
    headers: HeaderMap,
) -> Response
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
    I: PromotedImages,
    G: PromotionPreview,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let (Ok(digest), Some(from)) = (digest.parse::<Digest>(), query.from) else {
        return unknown();
    };
    match api.previews.targets(&caller, &digest, &from).await {
        Ok(Some(targets)) => Json(targets_view(&digest, &from, targets)).into_response(),
        Ok(None) => unknown(),
        Err(error) => failed(error),
    }
}

#[utoipa::path(
    get,
    path = PROMOTION_PREVIEW,
    operation_id = "preview_promotion",
    tag = "artefacts",
    params(
        ("digest" = String, Path, description = "The artefact's digest, `sha256:` and all"),
        PreviewQuery
    ),
    responses(
        (status = 200, description = "What policy would decide of the promotion now", body = PromotionPreviewView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No artefact the caller may promote from `from` into `to` is known", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Policy or access could not be asked", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn preview<L, R, M, I, G, S>(
    State(api): Shared<L, R, M, I, G, S>,
    Path(digest): Path<String>,
    Query(query): Query<PreviewQuery>,
    headers: HeaderMap,
) -> Response
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
    I: PromotedImages,
    G: PromotionPreview,
    S: Sessions,
{
    let caller = match caller(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refusal) => return refusal.into_response(),
    };
    let (Ok(digest), Some(from), Some(to)) = (digest.parse::<Digest>(), query.from, query.to)
    else {
        return unknown();
    };
    match api.previews.preview(&caller, &digest, &from, &to).await {
        Ok(Some(foreseen)) => Json(preview_view(from, to, foreseen)).into_response(),
        Ok(None) => unknown(),
        Err(error) => failed(error),
    }
}

pub fn artefact_promotion_router<L, R, M, I, G, S>(
    api: ArtefactPromotionApi<L, R, M, I, G, S>,
) -> Router
where
    L: ArtefactPlacements + 'static,
    R: Repositories + 'static,
    M: Promoting + 'static,
    I: PromotedImages + 'static,
    G: PromotionPreview + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(PROMOTION_TARGETS, get(targets::<L, R, M, I, G, S>))
        .route(PROMOTION_PREVIEW, get(preview::<L, R, M, I, G, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(paths(targets, preview))]
struct PromotionPreviewDocument;

pub fn openapi() -> utoipa::openapi::OpenApi {
    PromotionPreviewDocument::openapi()
}

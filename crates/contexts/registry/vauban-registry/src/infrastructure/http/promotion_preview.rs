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
use vauban_policy_contract::{PromotionDecision, PromotionPreview, Refusal, Unevaluable};
use vauban_storage::contract::Digest;

use super::promotions::PROMOTIONS;
use super::repositories::{Affordance, Problem, caller, problem};
use crate::application::port::{Promoting, Repositories};
use crate::application::{PromotionPreviewError, PromotionPreviews};
use crate::contract::ArtefactPlacements;
use crate::domain::Repository;

pub use crate::contract::PROMOTION_TARGETS;
pub const PROMOTION_PREVIEW: &str = "/api/artefacts/{digest}/promotion-preview";

/// What the promotion preview answers from, and who is calling.
pub struct ArtefactPromotionApi<L, R, M, G, S> {
    previews: PromotionPreviews<L, R, M, G>,
    sessions: S,
}

impl<L, R, M, G, S> ArtefactPromotionApi<L, R, M, G, S> {
    pub fn new(placements: L, repositories: R, promoting: M, preview: G, sessions: S) -> Self {
        Self {
            previews: PromotionPreviews {
                placements,
                repositories,
                promoting,
                preview,
            },
            sessions,
        }
    }
}

type Shared<L, R, M, G, S> = State<Arc<ArtefactPromotionApi<L, R, M, G, S>>>;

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
    /// Why it would be refused when it cannot be judged yet: `composition-unknown`,
    /// `composition-not-recorded`, `findings-not-matched`, `composition-given-up`,
    /// `matching-given-up`, `composition-partial`, `provenance-unverifiable` or
    /// `policy-inputs-unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    unevaluable: Option<&'static str>,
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

fn reason(unevaluable: Unevaluable) -> &'static str {
    match unevaluable {
        Unevaluable::CompositionUnknown => "composition-unknown",
        Unevaluable::CompositionNotRecorded => "composition-not-recorded",
        Unevaluable::FindingsNotMatched => "findings-not-matched",
        Unevaluable::CompositionGivenUp => "composition-given-up",
        Unevaluable::MatchingGivenUp => "matching-given-up",
        Unevaluable::CompositionPartial => "composition-partial",
        Unevaluable::ProvenanceUnverifiable => "provenance-unverifiable",
        Unevaluable::PolicyInputsUnavailable => "policy-inputs-unavailable",
    }
}

fn preview_view(
    from: String,
    to: String,
    decision: PromotionDecision,
) -> Option<PromotionPreviewView> {
    let (decision, refusal, unevaluable) = match decision {
        PromotionDecision::Promote => ("promotable", None, None),
        PromotionDecision::Refuse(refusal) => ("refused", Some(refusal.into()), None),
        PromotionDecision::RefuseUnevaluable(why) => ("refused", None, Some(reason(why))),
        PromotionDecision::RefuseUnavailable => return None,
    };
    Some(PromotionPreviewView {
        from,
        to,
        decision,
        refusal,
        unevaluable,
    })
}

fn targets_view(digest: &Digest, from: &str, targets: Vec<Repository>) -> PromotionTargetsView {
    PromotionTargetsView {
        targets: targets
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
pub async fn targets<L, R, M, G, S>(
    State(api): Shared<L, R, M, G, S>,
    Path(digest): Path<String>,
    Query(query): Query<TargetsQuery>,
    headers: HeaderMap,
) -> Response
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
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
pub async fn preview<L, R, M, G, S>(
    State(api): Shared<L, R, M, G, S>,
    Path(digest): Path<String>,
    Query(query): Query<PreviewQuery>,
    headers: HeaderMap,
) -> Response
where
    L: ArtefactPlacements,
    R: Repositories,
    M: Promoting,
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
        Ok(Some(decision)) => match preview_view(from, to, decision) {
            Some(view) => Json(view).into_response(),
            None => unavailable(),
        },
        Ok(None) => unknown(),
        Err(error) => failed(error),
    }
}

pub fn artefact_promotion_router<L, R, M, G, S>(api: ArtefactPromotionApi<L, R, M, G, S>) -> Router
where
    L: ArtefactPlacements + 'static,
    R: Repositories + 'static,
    M: Promoting + 'static,
    G: PromotionPreview + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(PROMOTION_TARGETS, get(targets::<L, R, M, G, S>))
        .route(PROMOTION_PREVIEW, get(preview::<L, R, M, G, S>))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(paths(targets, preview))]
struct PromotionPreviewDocument;

pub fn openapi() -> utoipa::openapi::OpenApi {
    PromotionPreviewDocument::openapi()
}

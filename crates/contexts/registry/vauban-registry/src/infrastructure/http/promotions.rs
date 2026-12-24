//! `/api/promotions`: an artefact asked into another repository, through policy.

use std::borrow::Cow;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::{EXCHANGE_THE_SECRET, Sessions, is_token_secret};
use vauban_policy_contract::{PromotionGate, Refusal, Unevaluable};

use crate::application::port::{
    Asking, AuditTrail, JsonDocuments, Manifests, PromotedImages, Repositories, RepositoryAccess,
};
use crate::application::{PromoteArtefact, Promotion, PromotionError, PromotionRequest};

use super::listed_image::{ListedImageView, reason_said};
use super::repositories::caller;
use crate::domain::{ListedManifest, RepositoryName, Unjudgeable, UnjudgeableReason};

pub const PROMOTIONS: &str = "/api/promotions";

/// What the promotion route answers from.
pub type Promotions<R, M, I, T, A, G, D> = PromoteArtefact<R, M, I, T, A, G, D>;

/// The promotions, and the sessions that name a person promoting from Vauban's own pages.
pub struct PromotionsApi<R, M, I, T, A, G, D, S> {
    promotions: Promotions<R, M, I, T, A, G, D>,
    sessions: S,
}

type Shared<R, M, I, T, A, G, D, S> = State<Arc<PromotionsApi<R, M, I, T, A, G, D, S>>>;

/// An artefact to move from `source` into `target`, tagged `tag` there.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PromotionBody {
    #[schema(example = "team/app")]
    source: String,
    #[schema(example = "releases/app")]
    target: String,
    #[schema(example = "sha256:0d5f…")]
    digest: String,
    #[schema(example = "1.4.2")]
    tag: String,
}

/// A transition the server offers: the request that takes it.
#[derive(Debug, Serialize, ToSchema)]
pub struct Affordance {
    #[schema(example = "DELETE")]
    pub method: &'static str,
    #[schema(example = "/api/session")]
    pub href: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotedLinks {
    /// The artefact as its target serves it.
    manifest: Affordance,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotedView {
    links: PromotedLinks,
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

#[derive(Debug, Serialize, ToSchema)]
pub struct PromotionRefusalLinks {
    /// The refusal's permanent address.
    denial: Affordance,
}

/// A promotion policy refused: the rule that fired, the finding behind it, who set the rule and
/// when.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PromotionRefusedProblem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:promotion-refused")]
    kind: &'static str,
    detail: &'static str,
    status: u16,
    #[schema(example = "dn_0190f3a2b7c84d1e9f00a1b2c3d4e5f6")]
    reference: String,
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
    /// What a pull of it from the target is told beyond its rule, and what clears it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "It is unsigned.")]
    explanation: Option<String>,
    /// The image a multi-arch image lists that is behind it; absent when it is the artefact
    /// itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    image: Option<ListedImageView>,
    links: PromotionRefusalLinks,
}

/// A promotion refused because the artefact cannot be judged.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PromotionUnevaluableProblem {
    #[serde(rename = "type")]
    #[schema(example = "urn:vauban:problem:promotion-unevaluable")]
    kind: &'static str,
    detail: Cow<'static, str>,
    status: u16,
    #[schema(example = "composition-unknown")]
    reason: &'static str,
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

#[utoipa::path(
    post,
    path = PROMOTIONS,
    operation_id = "promote_artefact",
    tag = "promotions",
    request_body = PromotionBody,
    responses(
        (status = 201, description = "The artefact is in its target, under its tag", body = PromotedView),
        (status = 400, description = "A name, digest or tag that is not well formed", body = Problem, content_type = "application/problem+json"),
        (status = 401, description = "A bearer token that names nobody, a token's secret sent as one (`token-not-exchanged`: exchange it at /v2/token), or no session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Policy refused the artefact for its target", body = PromotionRefusedProblem, content_type = "application/problem+json"),
        (status = 404, description = "No artefact the caller may promote is known there", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "The tag is held on another artefact in an immutable target, the target is full, or it is no longer declared", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Policy or access could not be asked, or an image it lists is still being fetched, so nothing is promoted", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn promote<R, M, I, T, A, G, D, S>(
    State(api): Shared<R, M, I, T, A, G, D, S>,
    headers: HeaderMap,
    Json(body): Json<PromotionBody>,
) -> Response
where
    R: Repositories,
    M: Manifests,
    I: PromotedImages,
    T: AuditTrail,
    A: RepositoryAccess,
    G: PromotionGate,
    D: JsonDocuments,
    S: Sessions,
{
    let Some(request) = request(&body) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "promotion-invalid",
            "The source, target, digest or tag is not well formed.",
        );
    };
    let has_session_cookie = headers.contains_key(header::COOKIE);
    let caller = match bearer(&headers) {
        None if has_session_cookie => match caller(&api.sessions, &headers).await {
            Ok(caller) => caller,
            Err(unidentified) => return unidentified.into_response(),
        },
        token => match api.promotions.access.caller(token).await {
            Asking::As(caller) => caller,
            Asking::Nobody if token.is_some_and(is_token_secret) => {
                return problem(
                    StatusCode::UNAUTHORIZED,
                    "token-not-exchanged",
                    EXCHANGE_THE_SECRET,
                );
            }
            Asking::Nobody => {
                return problem(
                    StatusCode::UNAUTHORIZED,
                    "token-invalid",
                    "The bearer token names nobody: it expired, was revoked, or is not this install's.",
                );
            }
            Asking::Undecidable => return unavailable(),
        },
    };
    match api.promotions.promote(&caller, &request).await {
        Ok(Promotion::Promoted) => promoted(&request),
        Ok(Promotion::Refused(refusal, listed)) => refused(refusal, listed),
        Ok(Promotion::Unjudgeable(why)) => unjudgeable(why, &request.source),
        Err(error) => failed(error),
    }
}

fn request(body: &PromotionBody) -> Option<PromotionRequest> {
    Some(PromotionRequest {
        source: body.source.parse().ok()?,
        target: body.target.parse().ok()?,
        digest: body.digest.parse().ok()?,
        tag: body.tag.parse().ok()?,
    })
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
}

fn promoted(request: &PromotionRequest) -> Response {
    let href = format!("/v2/{}/manifests/{}", request.target, request.digest);
    let view = PromotedView {
        links: PromotedLinks {
            manifest: Affordance {
                method: "GET",
                href,
            },
        },
    };
    (StatusCode::CREATED, Json(view)).into_response()
}

fn refused(refusal: Refusal, listed: Option<ListedManifest>) -> Response {
    let href = format!("/api/denials/{}", refusal.reference.as_str());
    let status = StatusCode::FORBIDDEN;
    let body = PromotionRefusedProblem {
        kind: "urn:vauban:problem:promotion-refused",
        detail: "Policy refuses this artefact for the target repository.",
        status: status.as_u16(),
        reference: refusal.reference.as_str().to_owned(),
        rule: refusal.rule,
        rule_author: refusal.rule_author,
        rule_author_name: refusal.rule_author_name,
        rule_modified_at: refusal
            .rule_modified_at
            .format(&Rfc3339)
            .expect("a kept instant renders as RFC 3339"),
        advisory: refusal.advisory,
        component: refusal.component,
        path: refusal.path,
        explanation: refusal.explanation.map(String::from),
        image: listed.map(Into::into),
        links: PromotionRefusalLinks {
            denial: Affordance {
                method: "GET",
                href,
            },
        },
    };
    problem_response(status, body)
}

/// Seconds after which a promotion is worth asking again while an image is being fetched.
const FETCHED_SHORTLY: &str = "10";

fn unjudgeable(why: Unjudgeable, source: &RepositoryName) -> Response {
    let is_being_fetched = matches!(
        why.reason,
        UnjudgeableReason::BeingFetched | UnjudgeableReason::TooManyFetchesWaiting
    );
    let detail = unjudgeable_said(&why, source);
    let (status, kind) = match is_being_fetched {
        true => (
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:vauban:problem:promotion-fetching",
        ),
        false => (
            StatusCode::FORBIDDEN,
            "urn:vauban:problem:promotion-unevaluable",
        ),
    };
    let body = PromotionUnevaluableProblem {
        kind,
        detail,
        status: status.as_u16(),
        reason: reason_said(why.reason),
        image: why.listed.map(Into::into),
        missing: why.missing.into_iter().map(Into::into).collect(),
        read_at_most: why.reason.read_at_most(),
    };
    let mut response = problem_response(status, body);
    if is_being_fetched {
        let shortly = header::HeaderValue::from_static(FETCHED_SHORTLY);
        response.headers_mut().insert(header::RETRY_AFTER, shortly);
    }
    response
}

/// Why nothing was promoted, saying "yet" only of what ends without anyone acting.
fn unjudgeable_said(why: &Unjudgeable, source: &RepositoryName) -> Cow<'static, str> {
    let is_one = why.missing.len() == 1;
    match (why.reason, is_one) {
        (UnjudgeableReason::BeingFetched, true) => {
            "An image it lists is still being fetched from its upstream, so it is not promoted yet. Try again in a moment.".into()
        }
        (UnjudgeableReason::BeingFetched, false) => {
            "Images it lists are still being fetched from its upstream, so it is not promoted yet. Try again in a moment.".into()
        }
        (UnjudgeableReason::TooManyFetchesWaiting, _) => {
            "Too many images are waiting to be fetched from upstreams, so it is not promoted yet. Try again in a moment.".into()
        }
        (UnjudgeableReason::CouldNotBeFetched, true) => {
            "An image it lists could not be fetched from its upstream, so it is not promoted.".into()
        }
        (UnjudgeableReason::CouldNotBeFetched, false) => {
            "Images it lists could not be fetched from its upstream, so it is not promoted.".into()
        }
        (UnjudgeableReason::ListsWhatIsNotHeld, true) => {
            format!("An image it lists is not held by {source}, so it is not promoted.").into()
        }
        (UnjudgeableReason::ListsWhatIsNotHeld, false) => {
            format!("Images it lists are not held by {source}, so it is not promoted.").into()
        }
        (
            UnjudgeableReason::Unevaluable(
                Unevaluable::CompositionNotRecorded
                | Unevaluable::FindingsNotMatched
                | Unevaluable::AttachmentsNotRead
                | Unevaluable::PolicyInputsUnavailable,
            ),
            _,
        ) => "The artefact cannot be judged yet, so it is not promoted.".into(),
        (UnjudgeableReason::AttestationTooLarge, _) => {
            "An attestation it lists is too large to be read, so it is not promoted.".into()
        }
        (UnjudgeableReason::AttestationsTooLarge, _) => {
            "Its attestations are too large to be read together, so it is not promoted.".into()
        }
        _ => "The artefact cannot be judged, so it is not promoted.".into(),
    }
}

fn failed(error: PromotionError) -> Response {
    match error {
        PromotionError::NotFound => problem(
            StatusCode::NOT_FOUND,
            "promotion-unknown",
            "No artefact you may promote is known there.",
        ),
        PromotionError::TagImmutable(_) => problem(
            StatusCode::CONFLICT,
            "tag-immutable",
            "The target is immutable and holds this tag on another artefact.",
        ),
        PromotionError::QuotaExceeded => problem(
            StatusCode::CONFLICT,
            "quota-exceeded",
            "The promotion would take the target past its quota.",
        ),
        PromotionError::TargetRetired => problem(
            StatusCode::CONFLICT,
            "repository-retired",
            "The target is no longer declared and is kept read-only.",
        ),
        error => {
            tracing::error!(%error, "an artefact could not be promoted");
            unavailable()
        }
    }
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "promotions-unavailable",
        "Promotion cannot be decided for now, so nothing is promoted.",
    )
}

fn problem(status: StatusCode, kind: &str, detail: &'static str) -> Response {
    let body = Problem {
        kind: format!("urn:vauban:problem:{kind}"),
        detail,
        status: status.as_u16(),
    };
    problem_response(status, body)
}

fn problem_response(status: StatusCode, body: impl Serialize) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(body),
    )
        .into_response()
}

pub fn promotions_router<R, M, I, T, A, G, D, S>(
    promotions: Promotions<R, M, I, T, A, G, D>,
    sessions: S,
) -> Router
where
    R: Repositories + 'static,
    M: Manifests + 'static,
    I: PromotedImages + 'static,
    T: AuditTrail + 'static,
    A: RepositoryAccess + 'static,
    G: PromotionGate + 'static,
    D: JsonDocuments + 'static,
    S: Sessions + 'static,
{
    Router::new()
        .route(PROMOTIONS, post(promote::<R, M, I, T, A, G, D, S>))
        .with_state(Arc::new(PromotionsApi {
            promotions,
            sessions,
        }))
}

#[derive(OpenApi)]
#[openapi(
    paths(promote),
    tags((name = "promotions", description = "An artefact moved into another repository when policy, judging it there, lets it."))
)]
struct PromotionsDocument;

/// The promotion route as the API document describes it.
pub fn openapi() -> utoipa::openapi::OpenApi {
    PromotionsDocument::openapi()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn says_to_try_again_when_too_much_waits_to_be_fetched() {
        let why = Unjudgeable {
            reason: UnjudgeableReason::TooManyFetchesWaiting,
            listed: None,
            missing: Vec::new(),
        };

        let response = unjudgeable(why, &"team/app".parse().expect("a repository name"));

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().contains_key(header::RETRY_AFTER));
        assert_eq!(
            answered(UnjudgeableReason::TooManyFetchesWaiting).await["detail"],
            "Too many images are waiting to be fetched from upstreams, so it is not promoted yet. Try again in a moment."
        );
    }

    async fn answered(reason: UnjudgeableReason) -> serde_json::Value {
        let why = Unjudgeable {
            reason,
            listed: None,
            missing: Vec::new(),
        };
        let source = "team/app".parse().expect("a repository name");
        let body = unjudgeable(why, &source).into_body();
        let bytes = axum::body::to_bytes(body, usize::MAX).await;
        serde_json::from_slice(&bytes.expect("a body")).expect("a problem")
    }

    #[tokio::test]
    async fn says_how_large_attestations_too_large_to_be_read_may_be() {
        for (reason, detail, read_at_most) in [
            (
                UnjudgeableReason::AttestationTooLarge,
                "An attestation it lists is too large to be read, so it is not promoted.",
                268_435_456,
            ),
            (
                UnjudgeableReason::AttestationsTooLarge,
                "Its attestations are too large to be read together, so it is not promoted.",
                1_073_741_824_u64,
            ),
        ] {
            let answer = answered(reason).await;

            assert_eq!(
                (&answer["detail"], &answer["readAtMost"]),
                (&detail.into(), &read_at_most.into())
            );
        }
    }
}

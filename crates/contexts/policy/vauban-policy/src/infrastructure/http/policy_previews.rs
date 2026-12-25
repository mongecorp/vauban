//! `/api/policy-previews`: what a draft policy would refuse across every declared repository,
//! started at once and judged a page at a time, read at the preview's own address.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;
use vauban_identity_contract::{Caller, PrincipalNames, Sessions};

use super::denials::{Affordance, Problem, caller, problem};
use super::policy::{PolicyRuleView, rules_of, unreadable};
use crate::application::port::{PreviewDraft, ReachedRepositories, RepositoryNames, WaiverAccess};
use crate::application::{
    AuthorNames, DraftImpact, DraftPreviewError, ReadableRefusals, author_names, authors_of,
    readable_refusals, undeclared_among,
};
use crate::domain::holds_comments;

pub const POLICY_PREVIEWS: &str = "/api/policy-previews";
pub const POLICY_PREVIEW: &str = "/api/policy-previews/{preview}";

/// Larger than any policy a person writes.
pub(super) const DRAFT_LIMIT: usize = 64 * 1024;

/// What the policy-preview routes answer from.
pub struct PolicyPreviewsApi<P, S, N, R, A> {
    preview: P,
    sessions: S,
    names: N,
    repositories: R,
    access: A,
}

impl<P, S, N, R, A> PolicyPreviewsApi<P, S, N, R, A> {
    pub fn new(preview: P, sessions: S, names: N, repositories: R, access: A) -> Self {
        Self {
            preview,
            sessions,
            names,
            repositories,
            access,
        }
    }
}

type Shared<P, S, N, R, A> = State<Arc<PolicyPreviewsApi<P, S, N, R, A>>>;

#[derive(Debug, Serialize, ToSchema)]
pub struct RuleRefusalsView {
    #[schema(example = "no-critical")]
    rule: String,
    artefacts: u64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct RepositoryRefusalsView {
    #[schema(example = "remote/hub")]
    repository: String,
    artefacts: u64,
}

/// What the draft refuses in the repositories its reader may not read, counted together.
#[derive(Debug, Serialize, ToSchema)]
pub struct RefusedElsewhereView {
    repositories: u64,
    artefacts: u64,
}

/// What a pull would do with the artefacts the declared repositories hold judged so far, were the
/// draft in force. `pulledRecently`, `released` and `neither` split `refused`, in that order.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyPreviewView {
    advisory_set: i64,
    judged: u64,
    refused: u64,
    refused_by_rule: Vec<RuleRefusalsView>,
    /// Served without a verdict, as a pull fails open.
    served_unevaluated: u64,
    /// Refused and pulled in the last seven days; null when the pulls could not be read.
    pulled_recently: Option<u64>,
    released: u64,
    neither: u64,
    /// Each declared repository the draft refuses an artefact from that its reader may read.
    refused_by_repository: Vec<RepositoryRefusalsView>,
    /// Present when the draft refuses artefacts from repositories its reader may not read: a
    /// preview names the repositories its reader may read, and counts the others.
    #[serde(skip_serializing_if = "Option::is_none")]
    refused_elsewhere: Option<RefusedElsewhereView>,
    /// The draft's rules, as they would be put in force.
    rules: Vec<PolicyRuleView>,
    /// The names the draft's rules are disabled for that match no declared repository, so change
    /// nothing yet.
    undeclared_repositories: Vec<String>,
    /// Every holding is judged: the counts are final.
    is_complete: bool,
    /// A newer draft is previewed instead: the counts stay as they are.
    is_superseded: bool,
    /// Still being judged, yet no page has been kept for a minute; counting may still resume.
    is_stalled: bool,
    /// The draft holds comments, which the policy does not keep.
    holds_comments: bool,
    links: PolicyPreviewLinks,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyPreviewLinks {
    /// Where the preview answers what it counted so far.
    #[serde(rename = "self")]
    own: Affordance,
}

impl PolicyPreviewView {
    /// `draft` as it stands `now`.
    fn at(
        draft: DraftImpact,
        now: OffsetDateTime,
        names: &AuthorNames,
        undeclared_repositories: Vec<String>,
        refusals: ReadableRefusals,
    ) -> Self {
        let preview = draft.preview;
        let is_stalled = preview.is_stalled(now);
        let counted = preview.counted;
        Self {
            advisory_set: preview.advisory_set,
            judged: counted.judged,
            refused: counted.refused,
            refused_by_rule: counted
                .refused_by_rule
                .into_iter()
                .map(|(rule, artefacts)| RuleRefusalsView { rule, artefacts })
                .collect(),
            served_unevaluated: counted.served_unevaluated,
            pulled_recently: counted.pulled_recently,
            released: counted.released,
            neither: counted.neither,
            refused_by_repository: refusals
                .named
                .into_iter()
                .map(|(repository, artefacts)| RepositoryRefusalsView {
                    repository,
                    artefacts,
                })
                .collect(),
            refused_elsewhere: refusals.elsewhere.map(|(repositories, artefacts)| {
                RefusedElsewhereView {
                    repositories,
                    artefacts,
                }
            }),
            rules: rules_of(&draft.rules, names),
            undeclared_repositories,
            is_complete: preview.is_complete,
            is_superseded: preview.is_superseded,
            is_stalled,
            holds_comments: holds_comments(&preview.draft),
            links: PolicyPreviewLinks {
                own: Affordance {
                    method: "GET",
                    href: address_of(preview.id),
                },
            },
        }
    }
}

fn address_of(preview: Uuid) -> String {
    POLICY_PREVIEW.replace("{preview}", &preview.to_string())
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:policy-preview-unavailable",
        "The draft cannot be previewed for now.",
    )
}

fn unknown() -> Response {
    problem(
        StatusCode::NOT_FOUND,
        "urn:vauban:problem:policy-preview-unknown",
        "No preview is known at this address.",
    )
}

fn refusal(error: DraftPreviewError) -> Response {
    match error {
        DraftPreviewError::Refused => problem(
            StatusCode::FORBIDDEN,
            "urn:vauban:problem:policy-change-forbidden",
            "Only whoever may set policy may preview a draft of it.",
        ),
        DraftPreviewError::Invalid(invalid) => unreadable(&invalid),
        DraftPreviewError::Unavailable(error) => {
            tracing::error!(%error, "a draft policy could not be previewed");
            unavailable()
        }
    }
}

/// The preview as `caller` may be told it `now`; none while what it names cannot be looked up.
async fn said_of<P, S, N, R, A>(
    api: &PolicyPreviewsApi<P, S, N, R, A>,
    caller: &Caller,
    impact: DraftImpact,
    now: OffsetDateTime,
) -> Option<PolicyPreviewView>
where
    N: PrincipalNames,
    R: ReachedRepositories + RepositoryNames,
    A: WaiverAccess,
{
    let names = author_names(&api.names, authors_of(&impact.rules)).await;
    let undeclared = undeclared_among(&api.repositories, &impact.rules).await;
    let refused = impact.preview.counted.refused_by_repository.clone();
    let refusals = readable_refusals(&api.repositories, &api.access, caller, refused).await;
    Some(PolicyPreviewView::at(
        impact,
        now,
        &names.ok()?,
        undeclared.ok()?,
        refusals.ok()?,
    ))
}

/// Starts previewing a draft policy, sent as the text an export gives; no policy is put in force.
#[utoipa::path(
    post,
    path = POLICY_PREVIEWS,
    operation_id = "preview_policy_draft",
    tag = "policy-previews",
    request_body(content = String, content_type = "text/plain", description = "The draft policy's text"),
    responses(
        (status = 202, description = "The preview started, nothing counted yet; it answers at its Location", body = PolicyPreviewView,
            headers(("Location" = String, description = "The preview's own address"))),
        (status = 403, description = "The caller may not set policy", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "The draft is larger than any policy"),
        (status = 422, description = "The draft is not a policy Vauban can read", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The preview cannot be started for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn start<P, S, N, R, A>(
    State(api): Shared<P, S, N, R, A>,
    headers: HeaderMap,
    draft: String,
) -> Response
where
    P: PreviewDraft,
    S: Sessions,
    N: PrincipalNames,
    R: ReachedRepositories + RepositoryNames,
    A: WaiverAccess,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let now = OffsetDateTime::now_utc();
    match api.preview.start(&caller, &draft, now).await {
        Ok(impact) => {
            let Some(view) = said_of(&api, &caller, impact, now).await else {
                return unavailable();
            };
            let location = view.links.own.href.clone();
            (
                StatusCode::ACCEPTED,
                [(header::LOCATION, location)],
                Json(view),
            )
                .into_response()
        }
        Err(error) => refusal(error),
    }
}

/// What a preview counted so far, and whether it is complete.
#[utoipa::path(
    get,
    path = POLICY_PREVIEW,
    operation_id = "read_policy_preview",
    tag = "policy-previews",
    params(("preview" = String, Path, description = "The preview, as its address names it")),
    responses(
        (status = 200, description = "What the draft would refuse among what is judged so far", body = PolicyPreviewView),
        (status = 403, description = "The caller may not set policy", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No preview is known at this address", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The preview cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, S, N, R, A>(
    State(api): Shared<P, S, N, R, A>,
    Path(preview): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: PreviewDraft,
    S: Sessions,
    N: PrincipalNames,
    R: ReachedRepositories + RepositoryNames,
    A: WaiverAccess,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let Ok(preview) = preview.parse::<Uuid>() else {
        return unknown();
    };
    match api.preview.read(&caller, preview).await {
        Ok(Some(impact)) => match said_of(&api, &caller, impact, OffsetDateTime::now_utc()).await {
            Some(view) => Json(view).into_response(),
            None => unavailable(),
        },
        Ok(None) => unknown(),
        Err(error) => refusal(error),
    }
}

pub fn policy_previews_router<P, S, N, R, A>(api: PolicyPreviewsApi<P, S, N, R, A>) -> Router
where
    P: PreviewDraft + 'static,
    S: Sessions + 'static,
    N: PrincipalNames + 'static,
    R: ReachedRepositories + RepositoryNames + 'static,
    A: WaiverAccess + 'static,
{
    Router::new()
        .route(POLICY_PREVIEWS, post(start::<P, S, N, R, A>))
        .route(POLICY_PREVIEW, get(read::<P, S, N, R, A>))
        .layer(DefaultBodyLimit::max(DRAFT_LIMIT))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(start, read),
    tags((name = "policy-previews", description = "What a draft policy would refuse, were it in force."))
)]
pub(super) struct PolicyPreviewsDocument;

//! `/api/policy-previews`: what a draft policy would refuse across every declared repository,
//! previewed one at a time within a time bound, and kept nowhere.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::{PrincipalNames, Sessions};

use super::denials::{Problem, caller, problem};
use super::policy::{PolicyRuleView, rules_of};
use crate::application::port::PreviewDraft;
use crate::application::{AuthorNames, DraftImpact, DraftPreviewError, author_names};

pub const POLICY_PREVIEWS: &str = "/api/policy-previews";

/// How long a preview may judge before it is abandoned.
pub const PREVIEW_TIME_BOUND: Duration = Duration::from_secs(60);

/// Larger than any policy a person writes.
pub(super) const DRAFT_LIMIT: usize = 64 * 1024;

/// What the policy-preview route answers from.
pub struct PolicyPreviewsApi<P, S, N> {
    preview: P,
    sessions: S,
    names: N,
    time_bound: Duration,
    running: Semaphore,
}

impl<P, S, N> PolicyPreviewsApi<P, S, N> {
    pub fn new(preview: P, sessions: S, names: N, time_bound: Duration) -> Self {
        Self {
            preview,
            sessions,
            names,
            time_bound,
            running: Semaphore::new(1),
        }
    }
}

type Shared<P, S, N> = State<Arc<PolicyPreviewsApi<P, S, N>>>;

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

/// What a pull would do with every artefact the declared repositories hold, were the draft in
/// force. `pulledRecently`, `released` and `neither` split `refused`, in that order.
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
    /// Each declared repository the draft refuses an artefact from.
    refused_by_repository: Vec<RepositoryRefusalsView>,
    /// The draft's rules, as they would be put in force.
    rules: Vec<PolicyRuleView>,
}

impl PolicyPreviewView {
    fn of(draft: DraftImpact, names: &AuthorNames) -> Self {
        let impact = draft.impact;
        Self {
            advisory_set: impact.advisory_set,
            judged: impact.judged,
            refused: impact.refused,
            refused_by_rule: impact
                .refused_by_rule
                .into_iter()
                .map(|count| RuleRefusalsView {
                    rule: count.rule,
                    artefacts: count.artefacts,
                })
                .collect(),
            served_unevaluated: impact.served_unevaluated,
            pulled_recently: impact.pulled_recently,
            released: impact.released,
            neither: impact.neither,
            rules: rules_of(&draft.rules, names),
            refused_by_repository: draft
                .refused_by_repository
                .into_iter()
                .map(|count| RepositoryRefusalsView {
                    repository: count.repository,
                    artefacts: count.artefacts,
                })
                .collect(),
        }
    }
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:policy-preview-unavailable",
        "The draft cannot be previewed for now.",
    )
}

fn busy(time_bound: Duration) -> Response {
    let seconds = time_bound.as_secs() + u64::from(time_bound.subsec_nanos() > 0);
    let mut answer = problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:policy-preview-busy",
        "Another draft is being previewed; retry once it is done.",
    );
    answer.headers_mut().insert(
        header::RETRY_AFTER,
        seconds
            .to_string()
            .parse()
            .expect("digits are a header value"),
    );
    answer
}

fn refusal(error: DraftPreviewError) -> Response {
    match error {
        DraftPreviewError::Refused => problem(
            StatusCode::FORBIDDEN,
            "urn:vauban:problem:policy-change-forbidden",
            "Only whoever may set policy may preview a draft of it.",
        ),
        DraftPreviewError::Invalid(_) => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "urn:vauban:problem:policy-unreadable",
            "The draft is not a policy Vauban can read.",
        ),
        DraftPreviewError::Unavailable(error) => {
            tracing::error!(%error, "a draft policy could not be previewed");
            unavailable()
        }
    }
}

/// Previews a draft policy, sent as the text an export gives; nothing is kept.
#[utoipa::path(
    post,
    path = POLICY_PREVIEWS,
    operation_id = "preview_policy_draft",
    tag = "policy-previews",
    request_body(content = String, content_type = "text/plain", description = "The draft policy's text"),
    responses(
        (status = 200, description = "What the draft would refuse, were it in force", body = PolicyPreviewView),
        (status = 403, description = "The caller may not set policy", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "The draft is larger than any policy"),
        (status = 422, description = "The draft is not a policy Vauban can read", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "Another draft is being previewed, the preview outlasted its time bound, or an input cannot be read", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn preview<P, S, N>(
    State(api): Shared<P, S, N>,
    headers: HeaderMap,
    draft: String,
) -> Response
where
    P: PreviewDraft,
    S: Sessions,
    N: PrincipalNames,
{
    let Ok(caller) = caller(&api.sessions, &headers).await else {
        return unavailable();
    };
    let Ok(_running) = api.running.try_acquire() else {
        return busy(api.time_bound);
    };
    let previewed = tokio::time::timeout(
        api.time_bound,
        api.preview.of(&caller, &draft, OffsetDateTime::now_utc()),
    )
    .await;
    match previewed {
        Ok(Ok(impact)) => match author_names(&api.names, &impact.rules).await {
            Ok(names) => Json(PolicyPreviewView::of(impact, &names)).into_response(),
            Err(error) => {
                tracing::error!(%error, "the authors of a draft could not be named");
                unavailable()
            }
        },
        Ok(Err(error)) => refusal(error),
        Err(_) => problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "urn:vauban:problem:policy-preview-too-long",
            "The preview took longer than it may and was abandoned.",
        ),
    }
}

pub fn policy_previews_router<P, S, N>(api: PolicyPreviewsApi<P, S, N>) -> Router
where
    P: PreviewDraft + 'static,
    S: Sessions + 'static,
    N: PrincipalNames + 'static,
{
    Router::new()
        .route(POLICY_PREVIEWS, post(preview::<P, S, N>))
        .layer(DefaultBodyLimit::max(DRAFT_LIMIT))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(preview),
    tags((name = "policy-previews", description = "What a draft policy would refuse, were it in force."))
)]
pub(super) struct PolicyPreviewsDocument;

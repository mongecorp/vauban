//! `/api/policy`: the policy in force, read with its rules and who last changed each, and
//! replaced by a draft only over the version it was read at.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};
use vauban_identity_contract::{
    Audit, Authorisation, Caller, PrincipalId, PrincipalNames, Sessions,
};

use super::denials::{Affordance, Problem, caller, problem};
use super::policy_previews::{DRAFT_LIMIT, POLICY_PREVIEWS};
use crate::application::port::{InheritedPolicies, Policies, ReachedRepositories};
use crate::application::{
    AuthorNames, PolicyChangeError, PolicyInForce, PolicySaved, author_names, authors_of,
    change_policy, policy_in_force, rules_inherited_by,
};
use crate::domain::{AuthoredRule, InvalidPolicy};

pub use vauban_policy_contract::POLICY;
const INHERITED_BY: &str = "/api/policy/repositories/{*name}";

/// What the policy route answers from.
pub struct PolicyApi<P, Z, A, S, N, R> {
    policies: P,
    authorisation: Z,
    audit: A,
    sessions: S,
    names: N,
    repositories: R,
}

/// What the route on the rules a repository inherits answers from.
pub struct InheritedRulesApi<P, R, S, N> {
    pub policies: P,
    pub repositories: R,
    pub sessions: S,
    pub names: N,
}

impl<P, Z, A, S, N, R> PolicyApi<P, Z, A, S, N, R> {
    pub fn new(
        policies: P,
        authorisation: Z,
        audit: A,
        sessions: S,
        names: N,
        repositories: R,
    ) -> Self {
        Self {
            policies,
            authorisation,
            audit,
            sessions,
            names,
            repositories,
        }
    }
}

type Shared<P, Z, A, S, N, R> = State<Arc<PolicyApi<P, Z, A, S, N, R>>>;

#[derive(Debug, Serialize, ToSchema)]
pub struct RuleParameterView {
    #[schema(example = "minimum")]
    name: String,
    #[schema(example = "critical")]
    value: String,
}

/// One rule: what it asks of an artefact, and who last changed it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRuleView {
    #[schema(example = "worst-findings")]
    id: String,
    #[schema(example = "severity_threshold")]
    kind: String,
    parameters: Vec<RuleParameterView>,
    /// The name who last changed the rule signs in with now, or a name such as `vauban`; absent
    /// when their principal was removed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "operator")]
    author_name: Option<String>,
    #[schema(example = "2026-12-01T09:00:00Z")]
    modified_at: String,
    /// Repositories that do not inherit the rule.
    disabled_for: Vec<String>,
}

impl PolicyRuleView {
    fn of(authored: &AuthoredRule, names: &AuthorNames) -> Self {
        let mut fields = match serde_json::to_value(&authored.rule) {
            Ok(serde_json::Value::Object(fields)) => fields,
            _ => serde_json::Map::new(),
        };
        let kind = match fields.remove("kind") {
            Some(serde_json::Value::String(kind)) => kind,
            _ => String::new(),
        };
        Self {
            id: authored.id.clone(),
            kind,
            parameters: fields
                .into_iter()
                .filter_map(|(name, value)| {
                    worded(&value).map(|value| RuleParameterView { name, value })
                })
                .collect(),
            author_name: names.of(&authored.author),
            modified_at: rfc3339(authored.modified_at),
            disabled_for: authored.disabled_for.clone(),
        }
    }
}

/// A rule's setting as a person reads it; none when it is left unset.
fn worded(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::Null => None,
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Array(items) => Some(
            items
                .iter()
                .filter_map(worded)
                .collect::<Vec<_>>()
                .join(", "),
        ),
        other => Some(other.to_string()),
    }
}

fn rfc3339(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).expect("a policy's dates are RFC 3339")
}

pub(super) fn rules_of(rules: &[AuthoredRule], names: &AuthorNames) -> Vec<PolicyRuleView> {
    rules
        .iter()
        .map(|rule| PolicyRuleView::of(rule, names))
        .collect()
}

/// What the caller may do with the policy; empty for who may not set it.
#[derive(Debug, Default, Serialize, ToSchema)]
pub struct PolicyAffordances {
    /// What a draft would refuse, were it in force.
    #[serde(skip_serializing_if = "Option::is_none")]
    preview: Option<Affordance>,
    /// Putting a draft in force, over the version read.
    #[serde(skip_serializing_if = "Option::is_none")]
    save: Option<Affordance>,
}

/// The policy in force. Its version is also the answer's `ETag`, which a save names in `If-Match`.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyView {
    version: i64,
    rules: Vec<PolicyRuleView>,
    /// The policy as text, as an export gives it and a save takes it.
    text: String,
    /// The names rules are disabled for that match no declared repository, so change nothing yet; left
    /// out for a caller who may not change the policy.
    #[serde(skip_serializing_if = "Option::is_none")]
    undeclared_repositories: Option<Vec<String>>,
    affordances: PolicyAffordances,
}

impl From<PolicyInForce> for PolicyView {
    fn from(in_force: PolicyInForce) -> Self {
        let affordances = if in_force.can_change {
            PolicyAffordances {
                preview: Some(Affordance {
                    method: "POST",
                    href: POLICY_PREVIEWS.to_owned(),
                }),
                save: Some(Affordance {
                    method: "PUT",
                    href: POLICY.to_owned(),
                }),
            }
        } else {
            PolicyAffordances::default()
        };
        Self {
            version: in_force.version,
            rules: rules_of(in_force.policy.rules(), &in_force.author_names),
            text: in_force.author_names.text_of(&in_force.policy),
            undeclared_repositories: in_force.undeclared,
            affordances,
        }
    }
}

fn tagged(version: i64) -> HeaderValue {
    format!("\"{version}\"")
        .parse()
        .expect("a quoted number is a header value")
}

/// The version an `If-Match` names; none when it names no version.
fn version_named(headers: &HeaderMap) -> Option<Option<i64>> {
    let named = headers.get(header::IF_MATCH)?;
    Some(
        named
            .to_str()
            .ok()
            .and_then(|tag| tag.strip_prefix('"')?.strip_suffix('"')?.parse().ok()),
    )
}

/// Why a request names no one signed in.
enum Unidentified {
    SignedOut,
    Unavailable,
}

impl IntoResponse for Unidentified {
    fn into_response(self) -> Response {
        match self {
            Self::SignedOut => problem(
                StatusCode::UNAUTHORIZED,
                "urn:vauban:problem:session-required",
                "Sign in to continue.",
            ),
            Self::Unavailable => unavailable(),
        }
    }
}

/// The caller the session names.
async fn signed_in(sessions: &impl Sessions, headers: &HeaderMap) -> Result<Caller, Unidentified> {
    match caller(sessions, headers).await {
        Ok(caller) if caller.principal() != PrincipalId::ANONYMOUS => Ok(caller),
        Ok(_) => Err(Unidentified::SignedOut),
        Err(()) => Err(Unidentified::Unavailable),
    }
}

fn unavailable() -> Response {
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "urn:vauban:problem:policy-unavailable",
        "The policy cannot be read or changed for now.",
    )
}

/// Refuses a draft that is not a policy, saying what could not be read and where.
pub(super) fn unreadable(invalid: &InvalidPolicy) -> Response {
    problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        "urn:vauban:problem:policy-unreadable",
        format!("The draft is not a policy Vauban can read: {invalid}."),
    )
}

fn refusal(error: PolicyChangeError) -> Response {
    match error {
        PolicyChangeError::Refused => problem(
            StatusCode::FORBIDDEN,
            "urn:vauban:problem:policy-change-forbidden",
            "Only whoever may set policy may change it.",
        ),
        PolicyChangeError::Stale => problem(
            StatusCode::PRECONDITION_FAILED,
            "urn:vauban:problem:policy-changed-meanwhile",
            "The policy changed since this draft was read; read it again.",
        ),
        PolicyChangeError::Invalid(invalid) => unreadable(&invalid),
        error => {
            tracing::error!(%error, "the policy could not be read or changed");
            unavailable()
        }
    }
}

#[utoipa::path(
    get,
    path = POLICY,
    operation_id = "read_policy",
    tag = "policy",
    responses(
        (status = 200, description = "The policy in force; its version is the ETag", body = PolicyView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The policy cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn read<P, Z, A, S, N, R>(
    State(api): Shared<P, Z, A, S, N, R>,
    headers: HeaderMap,
) -> Response
where
    P: Policies,
    Z: Authorisation,
    A: Audit,
    S: Sessions,
    N: PrincipalNames,
    R: ReachedRepositories,
{
    let caller = match signed_in(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    match policy_in_force(
        &api.policies,
        &api.authorisation,
        &api.names,
        &api.repositories,
        &caller,
    )
    .await
    {
        Ok(in_force) => {
            let etag = tagged(in_force.version);
            ([(header::ETAG, etag)], Json(PolicyView::from(in_force))).into_response()
        }
        Err(error) => refusal(error),
    }
}

#[utoipa::path(
    put,
    path = POLICY,
    operation_id = "change_policy",
    tag = "policy",
    params(("If-Match" = String, Header, description = "The ETag of the policy the draft was read over")),
    request_body(content = String, content_type = "text/plain", description = "The draft policy's text"),
    responses(
        (status = 200, description = "The draft changes nothing the policy keeps: the version in force stays, and is the ETag", body = PolicyUnchangedView),
        (status = 204, description = "The draft is in force as a new version, which is the ETag"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "The caller may not set policy", body = Problem, content_type = "application/problem+json"),
        (status = 412, description = "The policy changed since the draft was read", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "The draft is larger than any policy"),
        (status = 422, description = "The draft is not a policy Vauban can read", body = Problem, content_type = "application/problem+json"),
        (status = 428, description = "The request names no version the draft was read over", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The policy cannot be changed for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn change<P, Z, A, S, N, R>(
    State(api): Shared<P, Z, A, S, N, R>,
    headers: HeaderMap,
    draft: String,
) -> Response
where
    P: Policies,
    Z: Authorisation,
    A: Audit,
    S: Sessions,
{
    let caller = match signed_in(&api.sessions, &headers).await {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let Some(named) = version_named(&headers) else {
        return problem(
            StatusCode::PRECONDITION_REQUIRED,
            "urn:vauban:problem:policy-version-required",
            "Name the version this draft was read over in If-Match.",
        );
    };
    let Some(read) = named else {
        return refusal(PolicyChangeError::Stale);
    };
    let changed = change_policy(
        &api.policies,
        &api.authorisation,
        &api.audit,
        &caller,
        &draft,
        read,
        OffsetDateTime::now_utc(),
    )
    .await;
    match changed {
        Ok(PolicySaved::Superseded(version)) => {
            (StatusCode::NO_CONTENT, [(header::ETAG, tagged(version))]).into_response()
        }
        Ok(PolicySaved::Unchanged(version)) => (
            [(header::ETAG, tagged(version))],
            Json(PolicyUnchangedView { version }),
        )
            .into_response(),
        Err(error) => refusal(error),
    }
}

/// A draft that changes nothing the policy keeps, such as a comment: no version is made.
#[derive(Debug, Serialize, ToSchema)]
pub struct PolicyUnchangedView {
    /// The version that stays in force.
    version: i64,
}

/// The rules of the policy in force a repository inherits.
#[derive(Debug, Serialize, ToSchema)]
pub struct InheritedRulesView {
    rules: Vec<PolicyRuleView>,
}

#[utoipa::path(
    get,
    path = "/api/policy/repositories/{name}",
    operation_id = "read_inherited_rules",
    tag = "policy",
    params(("name" = String, Path, description = "The repository's name, slashes and all")),
    responses(
        (status = 200, description = "The rules of the policy in force the repository inherits", body = InheritedRulesView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "The policy cannot be read for now", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn inherited<P, R, S, N>(
    State(api): State<Arc<InheritedRulesApi<P, R, S, N>>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Response
where
    P: InheritedPolicies,
    R: ReachedRepositories,
    S: Sessions,
    N: PrincipalNames,
{
    if let Err(refused) = signed_in(&api.sessions, &headers).await {
        return refused.into_response();
    }
    let rules = match rules_inherited_by(&api.policies, &api.repositories, &name).await {
        Ok(rules) => rules,
        Err(error) => return refusal(error),
    };
    match author_names(&api.names, authors_of(&rules)).await {
        Ok(names) => Json(InheritedRulesView {
            rules: rules_of(&rules, &names),
        })
        .into_response(),
        Err(error) => refusal(error.into()),
    }
}

pub fn inherited_rules_router<P, R, S, N>(api: InheritedRulesApi<P, R, S, N>) -> Router
where
    P: InheritedPolicies + 'static,
    R: ReachedRepositories + 'static,
    S: Sessions + 'static,
    N: PrincipalNames + 'static,
{
    Router::new()
        .route(INHERITED_BY, get(inherited::<P, R, S, N>))
        .with_state(Arc::new(api))
}

pub fn policy_router<P, Z, A, S, N, R>(api: PolicyApi<P, Z, A, S, N, R>) -> Router
where
    P: Policies + 'static,
    Z: Authorisation + 'static,
    A: Audit + 'static,
    S: Sessions + 'static,
    N: PrincipalNames + 'static,
    R: ReachedRepositories + 'static,
{
    Router::new()
        .route(
            POLICY,
            get(read::<P, Z, A, S, N, R>).put(change::<P, Z, A, S, N, R>),
        )
        .layer(DefaultBodyLimit::max(DRAFT_LIMIT))
        .with_state(Arc::new(api))
}

#[derive(OpenApi)]
#[openapi(
    paths(read, change, inherited),
    tags((name = "policy", description = "The policy in force, read and replaced over the version read."))
)]
pub(super) struct PolicyDocument;

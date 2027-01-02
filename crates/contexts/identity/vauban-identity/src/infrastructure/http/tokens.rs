//! `/api/tokens` and `/api/service-accounts`: what registry clients sign in with.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use vauban_identity_contract::{Action, Audit, Authorisation, PrincipalId, Reach, Resource};

use super::invitations::name_invalid;
use super::never_stored::never_stored;
use super::second_factors::{ChangeRefusedView, fresh_proof_required};
use super::session::{Affordance, Problem};
use super::{TokensApi, cookie};
use crate::application::{
    self, FreshProofRequired, HeldSession, HeldToken, ListedServiceAccount, Principals,
    RepositoryDirectory, Sessions, TokenError, TokenRequest, Tokens,
};
use crate::domain::{
    ClientEcosystem, PrincipalName, RegistryHost, RepositoryShape, TokenKind, TokenScope,
};

pub const TOKENS: &str = "/api/tokens";
pub const TOKEN: &str = "/api/tokens/{id}";
pub const TOKEN_REACH: &str = "/api/tokens/reach";
pub const SERVICE_ACCOUNTS: &str = "/api/service-accounts";
pub const SERVICE_TOKENS: &str = "/api/service-accounts/{name}/tokens";
pub const SERVICE_TOKEN: &str = "/api/service-accounts/{name}/tokens/{id}";

/// The token routes' state, as every request shares it.
type Shared<S, P, K, Z, A, D> = Arc<TokensApi<S, P, K, Z, A, D>>;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// An action a token's scope may name, as the API spells it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScopeAction {
    Read,
    Write,
    Promote,
    Administer,
    Waive,
    SetPolicy,
}

impl From<ScopeAction> for Action {
    fn from(action: ScopeAction) -> Self {
        match action {
            ScopeAction::Read => Self::Read,
            ScopeAction::Write => Self::Write,
            ScopeAction::Promote => Self::Promote,
            ScopeAction::Administer => Self::Administer,
            ScopeAction::Waive => Self::Waive,
            ScopeAction::SetPolicy => Self::SetPolicy,
        }
    }
}

impl From<Action> for ScopeAction {
    fn from(action: Action) -> Self {
        match action {
            Action::Read => Self::Read,
            Action::Write => Self::Write,
            Action::Promote => Self::Promote,
            Action::Administer => Self::Administer,
            Action::Waive => Self::Waive,
            Action::SetPolicy => Self::SetPolicy,
        }
    }
}

/// One repository and one action a token reaches.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScopeEntry {
    #[schema(example = "team-a/api")]
    pub repository: String,
    pub action: ScopeAction,
}

/// A token to mint: it must expire, and may be narrowed to some repositories and actions.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct MintToken {
    #[schema(example = "jordan-laptop")]
    pub name: String,
    #[schema(example = 90, minimum = 1, maximum = 366)]
    pub expires_in_days: u64,
    /// Absent, the token reaches everything its owner may do.
    pub scope: Option<Vec<ScopeEntry>>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokenView {
    pub id: uuid::Uuid,
    pub name: String,
    #[schema(example = "personal")]
    pub kind: &'static str,
    /// Absent when the token reaches everything its owner may do.
    pub scope: Option<Vec<ScopeEntry>>,
    #[schema(example = "2027-03-01T09:30:00Z")]
    pub expires_at: String,
    pub revoked_at: Option<String>,
    /// Whether it is the one the access declaration takes from its account's Secret.
    pub is_declared: bool,
    pub affordances: TokenAffordances,
}

#[derive(Serialize, ToSchema)]
pub struct TokenAffordances {
    /// Present while the token is live.
    pub revoke: Option<Affordance>,
}

/// A token just minted, and its secret: shown this once and never again.
#[derive(Serialize, ToSchema)]
pub struct MintedTokenView {
    pub token: TokenView,
    pub secret: String,
}

#[derive(Serialize, ToSchema)]
pub struct TokensView {
    pub tokens: Vec<TokenView>,
    /// The declared repositories the account may read or write.
    pub reachable: Vec<ReachableView>,
    pub affordances: TokensAffordances,
}

/// The caller's own tokens, where a client logs in with one, and what it may reach there.
#[derive(Serialize, ToSchema)]
pub struct PersonalTokensView {
    pub tokens: Vec<TokenView>,
    /// Where a registry client logs in, from the install's public URL; null when it names none.
    #[schema(example = "vauban.example")]
    pub registry: Option<String>,
    /// The declared repositories the caller may read or write.
    pub reachable: Vec<ReachableView>,
    pub affordances: TokensAffordances,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ReachableView {
    #[schema(example = "team-a/api")]
    pub repository: String,
    pub actions: Vec<ScopeAction>,
    pub ecosystem: ClientEcosystemView,
    pub kind: RepositoryKindView,
    /// Where this ecosystem's client is pointed at for the repository, from the install's public
    /// URL; null for OCI, whose clients log in to `registry`, or when the install names none.
    #[schema(example = "https://vauban.example/npm/team-a/")]
    pub client_url: Option<String>,
    /// A virtual repository's members its owner may read and the token would not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreached_members: Option<Vec<String>>,
    /// How many of a virtual repository's members its owner may not read, and so are not named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withheld_members: Option<usize>,
    /// A local repository in service the token may read and write, where its clients publish.
    pub can_publish: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ClientEcosystemView {
    Oci,
    Npm,
    Maven,
    Cargo,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum RepositoryKindView {
    Local,
    Remote,
    Virtual,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TokensAffordances {
    pub mint: Affordance,
    /// What a personal token would reach under a scope, before it is minted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preview_reach: Option<Affordance>,
}

/// A scope to preview a token's reach under.
#[derive(Deserialize, ToSchema)]
pub struct PreviewReach {
    /// Absent, the token would reach everything its owner may do.
    pub scope: Option<Vec<ScopeEntry>>,
}

/// The declared repositories a token would read or write.
#[derive(Serialize, ToSchema)]
pub struct TokenReachView {
    pub reachable: Vec<ReachableView>,
}

#[derive(Deserialize, ToSchema)]
pub struct CreateServiceAccount {
    #[schema(example = "ci-releases")]
    pub name: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccountsView {
    pub service_accounts: Vec<ServiceAccountView>,
    /// The names the access declaration no longer lists, whose tokens are refused.
    pub out_of_use: Vec<String>,
    pub affordances: ServiceAccountsAffordances,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccountView {
    pub name: String,
    /// Whether the access declaration lists it, which taken off the list goes out of use.
    pub is_declared: bool,
    pub affordances: ServiceAccountAffordances,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccountAffordances {
    pub mint_token: Affordance,
    pub tokens: Affordance,
}

#[derive(Serialize, ToSchema)]
pub struct ServiceAccountsAffordances {
    pub create: Affordance,
}

/// An instant as RFC 3339, in UTC.
fn rfc3339(at: SystemTime) -> String {
    time::OffsetDateTime::from(at)
        .format(&time::format_description::well_known::Rfc3339)
        .expect("an instant after the Unix epoch formats as RFC 3339")
}

fn kind(kind: TokenKind) -> &'static str {
    match kind {
        TokenKind::Personal => "personal",
        TokenKind::Service => "service",
    }
}

fn session_required() -> Problem {
    Problem::new(
        StatusCode::UNAUTHORIZED,
        "session-required",
        "Sign in to continue.",
    )
}

fn unavailable() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity-unavailable",
        "Tokens are unavailable for now.",
    )
}

fn refused(error: TokenError) -> Response {
    let (status, kind, detail) = match error {
        TokenError::Invalid(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "token-invalid",
            "A token expires within a year, and its scope names declared repositories.",
        ),
        TokenError::NameTaken => (
            StatusCode::CONFLICT,
            "token-name-taken",
            "A token of that name is already held, or was.",
        ),
        TokenError::NotAdministrator => (
            StatusCode::FORBIDDEN,
            "not-install-administrator",
            "Only an install administrator may do this.",
        ),
        TokenError::NoSuchServiceAccount(_) => (
            StatusCode::NOT_FOUND,
            "no-such-service-account",
            "No service account has that name.",
        ),
        TokenError::FreshProofRequired(FreshProofRequired(proofs)) => {
            return fresh_proof_required(proofs);
        }
        TokenError::Refused | TokenError::Store(_) | TokenError::Authorisation(_) => {
            return unavailable().into_response();
        }
    };
    Problem::new(status, kind, detail).into_response()
}

fn invalid() -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "token-invalid",
        "A token expires within a year, and its scope names declared repositories.",
    )
}

fn token_name_invalid() -> Problem {
    Problem::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "token-name-invalid",
        "A token's name is 1 to 64 lowercase letters, digits, dots, underscores or hyphens, starting with a letter or a digit.",
    )
}

impl<S, P, K, Z, A, D> TokensApi<S, P, K, Z, A, D>
where
    S: Sessions,
    D: RepositoryDirectory,
{
    /// The principal the request's session belongs to.
    async fn caller(&self, headers: &HeaderMap) -> Result<PrincipalId, Problem> {
        Ok(self.held_session(headers).await?.principal.id)
    }

    /// The request's live session.
    async fn held_session(&self, headers: &HeaderMap) -> Result<HeldSession, Problem> {
        let Some(secret) = cookie::secret_of(headers) else {
            return Err(session_required());
        };
        match application::read_live_session(&self.sessions, self.lifetime, &secret).await {
            Ok(Some(held)) => Ok(held),
            Ok(None) => Err(session_required()),
            Err(_) => Err(unavailable()),
        }
    }

    async fn request(&self, asked: MintToken) -> Result<TokenRequest, Problem> {
        let name = asked.name.parse().map_err(|_| token_name_invalid())?;
        let scope = match asked.scope {
            None => TokenScope::Everything,
            Some(entries) => {
                let mut pairs = Vec::new();
                for entry in entries {
                    let id = self
                        .directory
                        .id_of(&entry.repository)
                        .await
                        .map_err(|_| unavailable())?
                        .ok_or_else(invalid)?;
                    pairs.push((Resource::repository(id), Action::from(entry.action)));
                }
                TokenScope::Only(pairs)
            }
        };
        Ok(TokenRequest {
            name,
            scope,
            lifetime: DAY * u32::try_from(asked.expires_in_days).unwrap_or(u32::MAX),
        })
    }

    async fn view(
        &self,
        token: HeldToken,
        revoke_href: Option<String>,
    ) -> Result<TokenView, Problem> {
        let scope = match token.scope {
            TokenScope::Everything => None,
            TokenScope::Only(pairs) => {
                let mut entries = Vec::new();
                for (resource, action) in pairs {
                    let Some(id) = resource.repository_id() else {
                        continue;
                    };
                    let repository = self
                        .directory
                        .name_of(id)
                        .await
                        .map_err(|_| unavailable())?
                        .unwrap_or_else(|| id.to_string());
                    entries.push(ScopeEntry {
                        repository,
                        action: action.into(),
                    });
                }
                Some(entries)
            }
        };
        let is_live = token.revoked_at.is_none();
        Ok(TokenView {
            id: token.id,
            name: token.name.to_string(),
            kind: kind(token.kind),
            scope,
            expires_at: rfc3339(token.expires_at),
            revoked_at: token.revoked_at.map(rfc3339),
            is_declared: token.is_declared,
            affordances: TokenAffordances {
                revoke: revoke_href.filter(|_| is_live).map(Affordance::delete),
            },
        })
    }
}

/// The caller's own tokens, revoked ones included.
#[utoipa::path(
    get,
    path = TOKENS,
    operation_id = "list_tokens",
    tag = "tokens",
    responses(
        (status = 200, description = "The caller's tokens, never their secrets", body = PersonalTokensView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn list<S: Sessions, P, K: Tokens, Z: Reach, A, D: RepositoryDirectory>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(held) = application::tokens_of(&api.tokens, caller).await else {
        return unavailable().into_response();
    };
    let mut tokens = Vec::new();
    for token in held {
        let href = TOKEN.replace("{id}", &token.id.to_string());
        match api.view(token, Some(href)).await {
            Ok(view) => tokens.push(view),
            Err(problem) => return problem.into_response(),
        }
    }
    let Ok(reachable) =
        application::reachable_repositories(&api.directory, &api.authorisation, caller).await
    else {
        return unavailable().into_response();
    };
    let origin = api.registry.as_ref().map(RegistryHost::origin);
    Json(PersonalTokensView {
        tokens,
        registry: api.registry.as_ref().map(ToString::to_string),
        reachable: reachable
            .into_iter()
            .map(|reachable| ReachableView::of(reachable, origin))
            .collect(),
        affordances: TokensAffordances {
            mint: Affordance::post(TOKENS),
            preview_reach: Some(Affordance::post(TOKEN_REACH)),
        },
    })
    .into_response()
}

impl ReachableView {
    /// `reachable` as a client set up under the public `origin` meets it.
    fn of(reachable: application::Reachable, origin: Option<&str>) -> Self {
        let is_virtual = reachable.shape == RepositoryShape::Virtual;
        Self {
            can_publish: reachable.can_publish(),
            client_url: origin.and_then(|origin| {
                reachable
                    .ecosystem
                    .client_url(origin, &reachable.repository)
            }),
            ecosystem: match reachable.ecosystem {
                ClientEcosystem::Oci => ClientEcosystemView::Oci,
                ClientEcosystem::Npm => ClientEcosystemView::Npm,
                ClientEcosystem::Maven => ClientEcosystemView::Maven,
                ClientEcosystem::Cargo => ClientEcosystemView::Cargo,
            },
            kind: match reachable.shape {
                RepositoryShape::Local => RepositoryKindView::Local,
                RepositoryShape::Remote => RepositoryKindView::Remote,
                RepositoryShape::Virtual => RepositoryKindView::Virtual,
            },
            unreached_members: is_virtual.then_some(reachable.unreached_members),
            withheld_members: is_virtual.then_some(reachable.withheld_members),
            actions: reachable
                .actions
                .into_iter()
                .map(ScopeAction::from)
                .collect(),
            repository: reachable.repository,
        }
    }
}

/// What a personal token would reach under a scope, before it is minted.
#[utoipa::path(
    post,
    path = TOKEN_REACH,
    tag = "tokens",
    request_body = PreviewReach,
    responses(
        (status = 200, description = "The declared repositories the token would read or write", body = TokenReachView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn preview_reach<S: Sessions, P, K, Z: Reach, A, D: RepositoryDirectory>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
    Json(asked): Json<PreviewReach>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Ok(reachable) =
        application::reachable_repositories(&api.directory, &api.authorisation, caller).await
    else {
        return unavailable().into_response();
    };
    let scope: Option<Vec<_>> = asked.scope.map(|entries| {
        entries
            .into_iter()
            .map(|entry| (entry.repository, Action::from(entry.action)))
            .collect()
    });
    let reach = application::token_reach(reachable, scope.as_deref());
    let origin = api.registry.as_ref().map(RegistryHost::origin);
    Json(TokenReachView {
        reachable: reach
            .into_iter()
            .map(|reachable| ReachableView::of(reachable, origin))
            .collect(),
    })
    .into_response()
}

/// Mints a personal token; its secret is in this answer and nowhere else, ever.
#[utoipa::path(
    post,
    path = TOKENS,
    tag = "tokens",
    request_body = MintToken,
    responses(
        (status = 201, description = "Minted; the secret is shown this once", body = MintedTokenView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Sent from another origin, or the session must be proven afresh",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 409, description = "A token of that name is held, or was", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "A name outside the naming rule, no expiry within a year, or a scope naming no declared repository", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn mint<S: Sessions, P, K: Tokens, Z: Authorisation, A: Audit, D: RepositoryDirectory>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
    Json(asked): Json<MintToken>,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let request = match api.request(asked).await {
        Ok(request) => request,
        Err(problem) => return problem.into_response(),
    };
    let minted = application::mint_personal_token(
        &api.tokens,
        &api.authorisation,
        &api.audit,
        &session,
        request,
    )
    .await;
    match minted {
        Ok(minted) => {
            let href = TOKEN.replace("{id}", &minted.token.id.to_string());
            answer_minted(&api, minted, Some(href)).await
        }
        Err(error) => refused(error).into_response(),
    }
}

async fn answer_minted<S: Sessions, P, K, Z, A, D: RepositoryDirectory>(
    api: &TokensApi<S, P, K, Z, A, D>,
    minted: application::MintedToken,
    revoke_href: Option<String>,
) -> Response {
    match api.view(minted.token, revoke_href).await {
        Ok(token) => never_stored((
            StatusCode::CREATED,
            Json(MintedTokenView {
                token,
                secret: minted.secret.to_text(),
            }),
        )),
        Err(problem) => problem.into_response(),
    }
}

/// Revokes one of the caller's live tokens; it stays listed, as revoked.
#[utoipa::path(
    delete,
    path = TOKEN,
    operation_id = "revoke_token",
    tag = "tokens",
    params(("id" = uuid::Uuid, Path, description = "The token")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No live token of the caller's has that id", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn revoke<S: Sessions, P, K: Tokens, Z, A, D: RepositoryDirectory>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
    Path(id): Path<uuid::Uuid>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    match application::revoke_token(&api.tokens, caller, id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => Problem::new(
            StatusCode::NOT_FOUND,
            "no-such-token",
            "No live token of yours has that id.",
        )
        .into_response(),
        Err(_) => unavailable().into_response(),
    }
}

fn service_account_view(account: ListedServiceAccount) -> ServiceAccountView {
    let name = account.name.to_string();
    let tokens = SERVICE_TOKENS.replace("{name}", &name);
    ServiceAccountView {
        name,
        is_declared: account.is_declared,
        affordances: ServiceAccountAffordances {
            mint_token: Affordance::post(tokens.clone()),
            tokens: Affordance::get(tokens),
        },
    }
}

/// The service accounts; only an install administrator may list them.
#[utoipa::path(
    get,
    path = SERVICE_ACCOUNTS,
    tag = "tokens",
    responses(
        (status = 200, description = "The service accounts", body = ServiceAccountsView),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn list_service_accounts<
    S: Sessions,
    P: Principals,
    K,
    Z: Authorisation,
    A,
    D: RepositoryDirectory,
>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    match application::service_accounts(&api.principals, &api.authorisation, caller).await {
        Ok(accounts) => {
            let (in_use, out_of_use): (Vec<_>, Vec<_>) =
                accounts.into_iter().partition(|account| account.is_in_use);
            Json(ServiceAccountsView {
                service_accounts: in_use.into_iter().map(service_account_view).collect(),
                out_of_use: out_of_use
                    .into_iter()
                    .map(|account| account.name.to_string())
                    .collect(),
                affordances: ServiceAccountsAffordances {
                    create: Affordance::post(SERVICE_ACCOUNTS),
                },
            })
            .into_response()
        }
        Err(error) => refused(error).into_response(),
    }
}

/// Creates a service account: a principal that holds grants and tokens, and never signs in.
#[utoipa::path(
    post,
    path = SERVICE_ACCOUNTS,
    tag = "tokens",
    request_body = CreateServiceAccount,
    responses(
        (status = 201, description = "Created"),
        (status = 401, description = "No session", body = Problem, content_type = "application/problem+json"),
        (status = 403, description = "Not an install administrator, or the session must be proven afresh",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 409, description = "The name is taken", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Not a valid name", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn create_service_account<
    S: Sessions,
    P: Principals,
    K,
    Z: Authorisation,
    A: Audit,
    D: RepositoryDirectory,
>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
    Json(asked): Json<CreateServiceAccount>,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let Ok(name) = asked.name.parse::<PrincipalName>() else {
        return name_invalid().into_response();
    };
    let created = application::create_service_account(
        &api.principals,
        &api.authorisation,
        &api.audit,
        &session,
        &name,
    )
    .await;
    match created {
        Ok(true) => StatusCode::CREATED.into_response(),
        Ok(false) => {
            Problem::new(StatusCode::CONFLICT, "name-taken", "That name is taken.").into_response()
        }
        Err(error) => refused(error).into_response(),
    }
}

/// Mints a token for a service account; only an install administrator may.
#[utoipa::path(
    post,
    path = SERVICE_TOKENS,
    tag = "tokens",
    params(("name" = String, Path, description = "The service account")),
    request_body = MintToken,
    responses(
        (status = 201, description = "Minted; the secret is shown this once", body = MintedTokenView),
        (status = 403, description = "Not an install administrator, or the session must be proven afresh",
         body = ChangeRefusedView, content_type = "application/problem+json"),
        (status = 404, description = "No such service account", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "A token of that name is held, or was", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "A name outside the naming rule, no expiry within a year, or a scope naming no declared repository", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn mint_service_token<
    S: Sessions,
    P: Principals,
    K: Tokens,
    Z: Authorisation,
    A: Audit,
    D: RepositoryDirectory,
>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
    Path(account): Path<String>,
    Json(asked): Json<MintToken>,
) -> Response {
    let session = match api.held_session(&headers).await {
        Ok(session) => session,
        Err(problem) => return problem.into_response(),
    };
    let Some(account) = service_account(&account) else {
        return no_such_service_account();
    };
    let request = match api.request(asked).await {
        Ok(request) => request,
        Err(problem) => return problem.into_response(),
    };
    let minted = application::mint_service_token(
        &api.principals,
        &api.tokens,
        &api.authorisation,
        &api.audit,
        &session,
        &account,
        request,
    )
    .await;
    match minted {
        Ok(minted) => {
            let href = service_token_href(&account, minted.token.id);
            answer_minted(&api, minted, Some(href)).await
        }
        Err(error) => refused(error).into_response(),
    }
}

fn service_account(name: &str) -> Option<PrincipalName> {
    name.parse().ok()
}

fn no_such_service_account() -> Response {
    Problem::new(
        StatusCode::NOT_FOUND,
        "no-such-service-account",
        "No service account has that name.",
    )
    .into_response()
}

fn service_token_href(account: &PrincipalName, id: uuid::Uuid) -> String {
    SERVICE_TOKEN
        .replace("{name}", &account.to_string())
        .replace("{id}", &id.to_string())
}

/// A service account's tokens; only an install administrator may list them.
#[utoipa::path(
    get,
    path = SERVICE_TOKENS,
    tag = "tokens",
    params(("name" = String, Path, description = "The service account")),
    responses(
        (status = 200, description = "The account's tokens, never their secrets", body = TokensView),
        (status = 403, description = "Not an install administrator", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such service account", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn list_service_tokens<
    S: Sessions,
    P: Principals,
    K: Tokens,
    Z: Authorisation + Reach,
    A,
    D: RepositoryDirectory,
>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
    Path(account): Path<String>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(account) = service_account(&account) else {
        return no_such_service_account();
    };
    let owned = application::service_tokens(
        &api.principals,
        &api.tokens,
        &api.directory,
        &api.authorisation,
        caller,
        &account,
    )
    .await;
    let owned = match owned {
        Ok(owned) => owned,
        Err(error) => return refused(error).into_response(),
    };
    let mut tokens = Vec::new();
    for token in owned.held {
        let href = service_token_href(&account, token.id);
        match api.view(token, Some(href)).await {
            Ok(view) => tokens.push(view),
            Err(problem) => return problem.into_response(),
        }
    }
    let origin = api.registry.as_ref().map(RegistryHost::origin);
    Json(TokensView {
        tokens,
        reachable: owned
            .reachable
            .into_iter()
            .map(|reachable| ReachableView::of(reachable, origin))
            .collect(),
        affordances: TokensAffordances {
            mint: Affordance::post(SERVICE_TOKENS.replace("{name}", &account.to_string())),
            preview_reach: None,
        },
    })
    .into_response()
}

/// Revokes a service account's live token; only an install administrator may.
#[utoipa::path(
    delete,
    path = SERVICE_TOKEN,
    tag = "tokens",
    params(
        ("name" = String, Path, description = "The service account"),
        ("id" = uuid::Uuid, Path, description = "The token")
    ),
    responses(
        (status = 204, description = "Revoked"),
        (status = 403, description = "Not an install administrator", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such live token", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn revoke_service_token<
    S: Sessions,
    P: Principals,
    K: Tokens,
    Z: Authorisation,
    A,
    D: RepositoryDirectory,
>(
    State(api): State<Shared<S, P, K, Z, A, D>>,
    headers: HeaderMap,
    Path((account, id)): Path<(String, uuid::Uuid)>,
) -> Response {
    let caller = match api.caller(&headers).await {
        Ok(caller) => caller,
        Err(problem) => return problem.into_response(),
    };
    let Some(account) = service_account(&account) else {
        return no_such_service_account();
    };
    let revoked = application::revoke_service_token(
        &api.principals,
        &api.tokens,
        &api.authorisation,
        caller,
        &account,
        id,
    )
    .await;
    match revoked {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => Problem::new(
            StatusCode::NOT_FOUND,
            "no-such-token",
            "No live token has that id.",
        )
        .into_response(),
        Err(error) => refused(error).into_response(),
    }
}

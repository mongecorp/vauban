use std::collections::HashSet;
use std::time::Duration;

use vauban_identity_contract::{
    Action, Audit, Authorisation, AuthorisationError, Decision, Outcome, PrincipalId, Reach,
    Resource,
};

use super::{
    DeclaredMember, DeclaredRepository, FreshProofRequired, HeldSession, HeldToken,
    IdentityStoreError, ListedServiceAccount, Principals, RepositoryDirectory, Tokens,
    arrivals::record_received, fresh_session::refuse_unless_fresh,
};
use crate::domain::{
    ClientEcosystem, InvalidToken, PrincipalName, RepositoryShape, TokenKind, TokenName,
    TokenScope, TokenSecret, TokenTerms,
};

/// A token just minted, with the secret shown this once.
#[derive(Debug)]
pub struct MintedToken {
    pub token: HeldToken,
    pub secret: TokenSecret,
}

/// A declared repository the principal may reach, and what it may do there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reachable {
    pub repository: String,
    pub actions: Vec<Action>,
    pub ecosystem: ClientEcosystem,
    pub shape: RepositoryShape,
    /// A virtual repository's members its owner may read, in resolution order.
    pub readable_members: Vec<DeclaredMember>,
    /// Of those, the ones a token would not read.
    pub unreached_members: Vec<String>,
    /// How many of a virtual repository's members its owner may not read, never named.
    pub withheld_members: usize,
    /// Still named by the declaration; one no longer named is kept read-only.
    pub is_in_service: bool,
}

impl Reachable {
    /// A local repository in service the token may read and write: where a client publishes.
    pub fn can_publish(&self) -> bool {
        self.shape == RepositoryShape::Local
            && self.is_in_service
            && self.actions.contains(&Action::Read)
            && self.actions.contains(&Action::Write)
    }
}

/// A service account's tokens, and the declared repositories it may reach.
pub struct ServiceTokens {
    pub held: Vec<HeldToken>,
    pub reachable: Vec<Reachable>,
}

/// What a token is asked to be.
pub struct TokenRequest {
    pub name: TokenName,
    pub scope: TokenScope,
    pub lifetime: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error(transparent)]
    Invalid(#[from] InvalidToken),
    #[error("a token of that name is already held")]
    NameTaken,
    #[error("only an install administrator may do this")]
    NotAdministrator,
    #[error("no service account is named `{0}`")]
    NoSuchServiceAccount(PrincipalName),
    #[error("writing its own credentials was refused")]
    Refused,
    #[error(transparent)]
    FreshProofRequired(#[from] FreshProofRequired),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// Mints a personal token for the principal asking.
pub async fn mint_personal_token(
    tokens: &impl Tokens,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    request: TokenRequest,
) -> Result<MintedToken, TokenError> {
    let owner = session.principal.id;
    let decision = authorisation
        .check(owner, Action::Write, Resource::principal(owner))
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(TokenError::Refused);
    }
    refuse_unless_fresh(session, &decision, audit).await?;
    mint(tokens, owner, TokenKind::Personal, request).await
}

/// Mints a token for a service account; only an install administrator may.
pub async fn mint_service_token(
    principals: &impl Principals,
    tokens: &impl Tokens,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    account: &PrincipalName,
    request: TokenRequest,
) -> Result<MintedToken, TokenError> {
    let decision = administering(authorisation, session.principal.id).await?;
    refuse_unless_fresh(session, &decision, audit).await?;
    let owner = principals
        .service_in_use(account)
        .await?
        .ok_or_else(|| TokenError::NoSuchServiceAccount(account.clone()))?;
    mint(tokens, owner, TokenKind::Service, request).await
}

async fn mint(
    tokens: &impl Tokens,
    owner: PrincipalId,
    kind: TokenKind,
    request: TokenRequest,
) -> Result<MintedToken, TokenError> {
    let terms = TokenTerms::new(owner, request.name, kind, request.scope, request.lifetime)?;
    let secret = TokenSecret::generate();
    let token = tokens
        .mint(&terms, &secret.hash())
        .await?
        .ok_or(TokenError::NameTaken)?;
    Ok(MintedToken { token, secret })
}

pub async fn tokens_of(
    tokens: &impl Tokens,
    owner: PrincipalId,
) -> Result<Vec<HeldToken>, IdentityStoreError> {
    tokens.owned_by(owner).await
}

/// Revokes one of the principal's own live tokens; answers whether there was one.
pub async fn revoke_token(
    tokens: &impl Tokens,
    owner: PrincipalId,
    token: uuid::Uuid,
) -> Result<bool, IdentityStoreError> {
    tokens.revoke(owner, token).await
}

/// A service account's tokens and what it reaches; only an install administrator may see them.
pub async fn service_tokens(
    principals: &impl Principals,
    tokens: &impl Tokens,
    directory: &impl RepositoryDirectory,
    authorisation: &(impl Authorisation + Reach),
    caller: PrincipalId,
    account: &PrincipalName,
) -> Result<ServiceTokens, TokenError> {
    let owner = service_account(principals, authorisation, caller, account).await?;
    Ok(ServiceTokens {
        held: tokens.owned_by(owner).await?,
        reachable: reachable_repositories(directory, authorisation, owner).await?,
    })
}

/// Revokes a service account's live token; only an install administrator may.
pub async fn revoke_service_token(
    principals: &impl Principals,
    tokens: &impl Tokens,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
    account: &PrincipalName,
    token: uuid::Uuid,
) -> Result<bool, TokenError> {
    let owner = service_account(principals, authorisation, caller, account).await?;
    Ok(tokens.revoke(owner, token).await?)
}

async fn service_account(
    principals: &impl Principals,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
    account: &PrincipalName,
) -> Result<PrincipalId, TokenError> {
    administering(authorisation, caller).await?;
    principals
        .service_in_use(account)
        .await?
        .ok_or_else(|| TokenError::NoSuchServiceAccount(account.clone()))
}

/// Creates a service account; only an install administrator may. Answers whether the name was
/// free.
pub async fn create_service_account(
    principals: &impl Principals,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    name: &PrincipalName,
) -> Result<bool, TokenError> {
    let decision = administering(authorisation, session.principal.id).await?;
    refuse_unless_fresh(session, &decision, audit).await?;
    let Some(arrival) = principals.create_service(name).await? else {
        return Ok(false);
    };
    record_received(audit, &decision, arrival).await;
    Ok(true)
}

pub async fn service_accounts(
    principals: &impl Principals,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Vec<ListedServiceAccount>, TokenError> {
    administering(authorisation, caller).await?;
    Ok(principals.services().await?)
}

async fn administering(
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Decision, TokenError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(TokenError::NotAdministrator);
    }
    Ok(decision)
}

/// What a token would reach: of what its owner reaches, only what its scope names, if it names any,
/// and of a virtual repository's members, those it names reading.
pub fn token_reach(
    reachable: Vec<Reachable>,
    scope: Option<&[(String, Action)]>,
) -> Vec<Reachable> {
    let Some(scope) = scope else {
        return reachable;
    };
    let names = |repository: &str, action: Action| {
        scope
            .iter()
            .any(|(named, named_action)| named == repository && *named_action == action)
    };
    reachable
        .into_iter()
        .filter_map(|reachable| {
            let actions: Vec<_> = reachable
                .actions
                .iter()
                .copied()
                .filter(|action| names(&reachable.repository, *action))
                .collect();
            let unreached_members = reachable
                .readable_members
                .iter()
                .filter(|member| !names(&member.authority_name, Action::Read))
                .map(|member| member.name.clone())
                .collect();
            (!actions.is_empty()).then_some(Reachable {
                actions,
                unreached_members,
                ..reachable
            })
        })
        .collect()
}

/// The declared repositories the principal may read or write, by name, as reached on each
/// repository's authority.
pub async fn reachable_repositories(
    directory: &impl RepositoryDirectory,
    reach: &impl Reach,
    principal: PrincipalId,
) -> Result<Vec<Reachable>, TokenError> {
    let mut declared = directory.declared().await?;
    declared.sort_by(|left, right| left.name.cmp(&right.name));
    let readable: HashSet<_> = reach
        .reached(principal, Action::Read)
        .await?
        .into_iter()
        .collect();
    let writable: HashSet<_> = reach
        .reached(principal, Action::Write)
        .await?
        .into_iter()
        .collect();
    let mut reachable = Vec::new();
    for repository in declared {
        let actions: Vec<_> = [(Action::Read, &readable), (Action::Write, &writable)]
            .into_iter()
            .filter(|(_, reached)| reached.contains(&repository.id))
            .map(|(action, _)| action)
            .collect();
        if actions.is_empty() || is_retired_virtual(&repository) {
            continue;
        }
        let (readable_members, withheld): (Vec<_>, Vec<_>) = repository
            .members
            .into_iter()
            .partition(|member| readable.contains(&member.authority));
        reachable.push(Reachable {
            repository: repository.name,
            actions,
            ecosystem: repository.ecosystem,
            shape: repository.shape,
            readable_members,
            unreached_members: Vec::new(),
            withheld_members: withheld.len(),
            is_in_service: repository.is_in_service,
        });
    }
    Ok(reachable)
}

fn is_retired_virtual(repository: &DeclaredRepository) -> bool {
    repository.shape == RepositoryShape::Virtual && !repository.is_in_service
}

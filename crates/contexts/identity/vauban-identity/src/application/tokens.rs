use std::time::Duration;

use vauban_identity_contract::{
    Action, Audit, Authorisation, AuthorisationError, Decision, Outcome, PrincipalId, Resource,
};

use super::{
    FreshProofRequired, HeldSession, HeldToken, IdentityStoreError, Principals,
    RepositoryDirectory, Tokens, fresh_session::refuse_unless_fresh,
};
use crate::domain::{
    InvalidToken, PrincipalName, TokenKind, TokenName, TokenScope, TokenSecret, TokenTerms,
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
        .service_named(account)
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

/// A service account's tokens; only an install administrator may see them.
pub async fn service_tokens(
    principals: &impl Principals,
    tokens: &impl Tokens,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
    account: &PrincipalName,
) -> Result<Vec<HeldToken>, TokenError> {
    let owner = service_account(principals, authorisation, caller, account).await?;
    Ok(tokens.owned_by(owner).await?)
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
        .service_named(account)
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
    Ok(principals.create_service(name).await?)
}

pub async fn service_accounts(
    principals: &impl Principals,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Vec<PrincipalName>, TokenError> {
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

/// The declared repositories the principal may read or write, by name, as the authorisation port
/// decides on each repository's authority (D-45).
pub async fn reachable_repositories(
    directory: &impl RepositoryDirectory,
    authorisation: &impl Authorisation,
    principal: PrincipalId,
) -> Result<Vec<Reachable>, TokenError> {
    let mut declared = directory.declared().await?;
    declared.sort_by(|left, right| left.1.cmp(&right.1));
    let mut reachable = Vec::new();
    for (authority, repository) in declared {
        let mut actions = Vec::new();
        for action in [Action::Read, Action::Write] {
            let decision = authorisation
                .check(principal, action, Resource::repository(authority))
                .await?;
            if decision.outcome() == Outcome::Permitted {
                actions.push(action);
            }
        }
        if !actions.is_empty() {
            reachable.push(Reachable {
                repository,
                actions,
            });
        }
    }
    Ok(reachable)
}

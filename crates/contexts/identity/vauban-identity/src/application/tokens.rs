use std::time::Duration;

use vauban_identity_contract::{
    Action, Authorisation, AuthorisationError, Outcome, PrincipalId, Resource,
};

use super::{HeldToken, IdentityStoreError, Principals, Tokens};
use crate::domain::{
    InvalidToken, PrincipalName, TokenKind, TokenName, TokenScope, TokenSecret, TokenTerms,
};

/// A token just minted, with the secret shown this once.
#[derive(Debug)]
pub struct MintedToken {
    pub token: HeldToken,
    pub secret: TokenSecret,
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
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// Mints a personal token for the principal asking.
pub async fn mint_personal_token(
    tokens: &impl Tokens,
    owner: PrincipalId,
    request: TokenRequest,
) -> Result<MintedToken, TokenError> {
    mint(tokens, owner, TokenKind::Personal, request).await
}

/// Mints a token for a service account; only an install administrator may.
pub async fn mint_service_token(
    principals: &impl Principals,
    tokens: &impl Tokens,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
    account: &PrincipalName,
    request: TokenRequest,
) -> Result<MintedToken, TokenError> {
    let owner = service_account(principals, authorisation, caller, account).await?;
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
    caller: PrincipalId,
    name: &PrincipalName,
) -> Result<bool, TokenError> {
    administering(authorisation, caller).await?;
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
) -> Result<(), TokenError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(TokenError::NotAdministrator);
    }
    Ok(())
}

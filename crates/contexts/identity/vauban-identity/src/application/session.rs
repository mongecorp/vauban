use vauban_identity_contract::PrincipalId;

use super::{IdentityStoreError, Passwords, Principals, Sessions};
use crate::domain::{Password, PrincipalName, SessionLifetime, SessionSecret};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedInPrincipal {
    pub id: PrincipalId,
    pub name: PrincipalName,
}

#[derive(Debug)]
pub struct SignedIn {
    pub secret: SessionSecret,
    pub principal: SignedInPrincipal,
}

#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    /// The same refusal for an unknown principal and a wrong password.
    #[error("the name or the password is not right")]
    Refused,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
}

pub async fn sign_in(
    principals: &impl Principals,
    sessions: &impl Sessions,
    passwords: &impl Passwords,
    name: &PrincipalName,
    password: &Password,
) -> Result<SignedIn, SignInError> {
    let credential = principals.credential(name).await?;
    let stored = credential.as_ref().map(|held| &held.password);
    let is_verified = passwords.verify(password, stored).await;
    let Some(credential) = credential.filter(|_| is_verified) else {
        return Err(SignInError::Refused);
    };
    let secret = SessionSecret::generate();
    sessions.open(&secret.hash(), credential.principal).await?;
    Ok(SignedIn {
        secret,
        principal: SignedInPrincipal {
            id: credential.principal,
            name: name.clone(),
        },
    })
}

/// The principal a live session belongs to; a session past its lifetime is closed and is none.
pub async fn read_session(
    sessions: &impl Sessions,
    lifetime: SessionLifetime,
    secret: &SessionSecret,
) -> Result<Option<SignedInPrincipal>, IdentityStoreError> {
    let hash = secret.hash();
    let Some(held) = sessions.find(&hash).await? else {
        return Ok(None);
    };
    if !lifetime.is_live(held.age, held.idle) {
        sessions.close(&hash).await?;
        return Ok(None);
    }
    if lifetime.is_due_for_extension(held.idle) {
        sessions.extend(&hash).await?;
    }
    Ok(Some(held.principal))
}

pub async fn sign_out(
    sessions: &impl Sessions,
    secret: &SessionSecret,
) -> Result<(), IdentityStoreError> {
    sessions.close(&secret.hash()).await
}

/// The operator's principal, created at startup unless it exists; an existing one is untouched.
pub async fn bootstrap_principal(
    principals: &impl Principals,
    passwords: &impl Passwords,
    name: &PrincipalName,
    password: &Password,
) -> Result<bool, IdentityStoreError> {
    let hash = passwords.hash(password).await?;
    principals.create(name, &hash).await
}

use vauban_identity_contract::PrincipalId;

use super::{HeldSession, IdentityStoreError, Passwords, PendingSessions, Principals, Sessions};
use crate::domain::{Password, PrincipalName, SessionLifetime, SessionSecret};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedInPrincipal {
    pub id: PrincipalId,
    pub name: PrincipalName,
}

/// The principal a live session belongs to; a session past its lifetime is closed and is none.
pub async fn read_session(
    sessions: &impl Sessions,
    lifetime: SessionLifetime,
    secret: &SessionSecret,
) -> Result<Option<SignedInPrincipal>, IdentityStoreError> {
    let held = read_live_session(sessions, lifetime, secret).await?;
    Ok(held.map(|held| held.principal))
}

/// The live session the secret opens, as kept; one past its lifetime is closed and none.
pub async fn read_live_session(
    sessions: &impl Sessions,
    lifetime: SessionLifetime,
    secret: &SessionSecret,
) -> Result<Option<HeldSession>, IdentityStoreError> {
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
    Ok(Some(held))
}

/// Ends the session the secret opens, live or pending its second factor.
pub async fn sign_out(
    sessions: &impl Sessions,
    pending: &impl PendingSessions,
    secret: &SessionSecret,
) -> Result<(), IdentityStoreError> {
    sessions.close(&secret.hash()).await?;
    pending.close(&secret.hash()).await
}

/// The operator's principal, created at startup unless it exists; an existing one is untouched.
pub async fn bootstrap_principal(
    principals: &impl Principals,
    passwords: &impl Passwords,
    name: &PrincipalName,
    password: &Password,
) -> Result<bool, IdentityStoreError> {
    let hash = passwords
        .hash(password)
        .await
        .map_err(|busy| IdentityStoreError(busy.to_string()))?;
    principals.create(name, &hash).await
}

/// Closes the sessions nobody will read again, so ended ones do not wait for a request.
pub async fn close_ended_sessions(
    sessions: &impl Sessions,
    lifetime: SessionLifetime,
) -> Result<u64, IdentityStoreError> {
    sessions.close_ended(lifetime).await
}

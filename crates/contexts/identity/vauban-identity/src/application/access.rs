use std::time::SystemTime;

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, Outcome,
    PrincipalId, Reach, Resource,
};

use super::{
    FreshProofRequired, HeldSession, IdentityStoreError, IssuedReset, Passwords, PasswordsBusy,
    PersonAccess, RepositoryDirectory, fresh_session::refuse_unless_fresh,
};
use crate::domain::{Password, PrincipalName, ResetSecret, SessionLifetime};

#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    #[error("only an install administrator may do this")]
    NotAdministrator,
    #[error("nobody ends their own access")]
    OwnAccess,
    #[error("no person of that name")]
    NoSuchPerson,
    #[error("the person's access has already ended")]
    AlreadyEnded,
    #[error("the person's access has not ended")]
    NotEnded,
    #[error("every password check is in use")]
    Busy,
    #[error(transparent)]
    FreshProofRequired(#[from] FreshProofRequired),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

impl From<PasswordsBusy> for AccessError {
    fn from(_: PasswordsBusy) -> Self {
        Self::Busy
    }
}

/// A person given access again, and until when the reset link issued with it may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoredAccess {
    pub principal: PrincipalId,
    /// None for a person who signs in through the provider.
    pub reset_expires_at: Option<SystemTime>,
}

/// The live sessions and tokens a person's access holds, and how they sign in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldAccess {
    pub principal: PrincipalId,
    pub sessions: u64,
    pub tokens: u64,
    /// With a password here, not through the provider.
    pub signs_in_with_a_password: bool,
}

/// What ending a person's access would stop, and the repositories they administer, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessAtStake {
    pub sessions: u64,
    pub tokens: u64,
    pub administered_repositories: Vec<String>,
    pub signs_in_with_a_password: bool,
}

/// What ending the named person's access would stop; only an install administrator may ask.
pub async fn access_at_stake(
    access: &impl PersonAccess,
    directory: &impl RepositoryDirectory,
    authorisation: &(impl Authorisation + Reach),
    caller: PrincipalId,
    lifetime: SessionLifetime,
    name: &str,
) -> Result<AccessAtStake, AccessError> {
    administering(authorisation, caller).await?;
    let name: PrincipalName = name.parse().map_err(|_| AccessError::NoSuchPerson)?;
    let held = access
        .held_by(&name, lifetime)
        .await?
        .ok_or(AccessError::NoSuchPerson)?;
    let administered = authorisation
        .reached(held.principal, Action::Administer)
        .await?;
    let mut administered_repositories: Vec<String> = directory
        .declared()
        .await?
        .into_iter()
        .filter(|repository| administered.contains(&repository.id))
        .map(|repository| repository.name)
        .collect();
    administered_repositories.sort_unstable();
    Ok(AccessAtStake {
        sessions: held.sessions,
        tokens: held.tokens,
        administered_repositories,
        signs_in_with_a_password: held.signs_in_with_a_password,
    })
}

/// Ends the named person's access: their sessions end, their tokens are revoked, and they can no
/// longer sign in; only another install administrator, proven afresh, may.
pub async fn end_access(
    access: &impl PersonAccess,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    name: &str,
) -> Result<(), AccessError> {
    let decision = administering_afresh(authorisation, audit, session).await?;
    let name: PrincipalName = name.parse().map_err(|_| AccessError::NoSuchPerson)?;
    if name == session.principal.name {
        return Err(AccessError::OwnAccess);
    }
    let person = access.end(&name, session.principal.id).await?;
    record(audit, &decision, AuditCode::AccessEnded, person).await;
    Ok(())
}

/// Gives the named person access again. One who signs in with a password does so through the
/// reset link this answers, and never with the password they had.
pub async fn restore_access(
    access: &impl PersonAccess,
    passwords: &impl Passwords,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    name: &str,
) -> Result<Option<IssuedReset>, AccessError> {
    let decision = administering_afresh(authorisation, audit, session).await?;
    let name: PrincipalName = name.parse().map_err(|_| AccessError::NoSuchPerson)?;
    let nobody_s = Password::new(ResetSecret::generate().to_text());
    let password = passwords.hash(&nobody_s).await?;
    let secret = ResetSecret::generate();
    let restored = access
        .restore(&name, session.principal.id, &password, &secret.hash())
        .await?;
    let person = restored.principal;
    record(audit, &decision, AuditCode::AccessRestored, person).await;
    let Some(expires_at) = restored.reset_expires_at else {
        return Ok(None);
    };
    record(audit, &decision, AuditCode::PasswordResetIssued, person).await;
    Ok(Some(IssuedReset {
        principal: person,
        secret,
        expires_at,
    }))
}

async fn administering_afresh(
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
) -> Result<Decision, AccessError> {
    let decision = administering(authorisation, session.principal.id).await?;
    refuse_unless_fresh(session, &decision, audit).await?;
    Ok(decision)
}

async fn administering(
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Decision, AccessError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(AccessError::NotAdministrator);
    }
    Ok(decision)
}

/// Records the event; an audit write never fails the action that produced it.
async fn record(audit: &impl Audit, decision: &Decision, code: AuditCode, principal: PrincipalId) {
    let event = AuditEvent {
        code,
        artefact: None,
        principal: Some(principal),
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    if let Err(error) = audit.record(decision, event).await {
        tracing::error!(%error, code = code.code(), "an event could not be audited");
    }
}

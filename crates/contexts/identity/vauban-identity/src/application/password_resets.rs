use core::net::IpAddr;
use std::time::{Duration, SystemTime};

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, Outcome,
    PrincipalId, Resource,
};

use super::{
    BreachedPasswords, ChoiceError, FreshProofRequired, HeldSession, IdentityStoreError,
    PasswordChoice, PasswordResets, Passwords, PendingReset, SignInThrottle,
    fresh_session::refuse_unless_fresh,
};
use crate::domain::{
    ADDRESS_POLICY, Password, PrincipalName, RESET_LINK_LIFETIME, ResetSecret, ThrottleKey,
    WeakPassword,
};

/// A reset link just issued, with the secret shown this once.
#[derive(Debug)]
pub struct IssuedReset {
    pub principal: PrincipalId,
    pub secret: ResetSecret,
    /// As the store keeps it, the time it is refused from.
    pub expires_at: SystemTime,
}

#[derive(Debug, thiserror::Error)]
pub enum ResetLinkError {
    #[error("only an install administrator may do this")]
    NotAdministrator,
    #[error("nobody of that name signs in with a password here")]
    NoPasswordToReset,
    #[error("no reset link is waiting for that name")]
    NoSuchResetLink,
    #[error(transparent)]
    FreshProofRequired(#[from] FreshProofRequired),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// Issues a reset link for the person of that name who signs in with a password, replacing any
/// earlier one; only an install administrator, proven afresh, may.
pub async fn issue_reset_link(
    resets: &impl PasswordResets,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    name: &PrincipalName,
) -> Result<IssuedReset, ResetLinkError> {
    let caller = session.principal.id;
    let decision = administering(authorisation, caller).await?;
    refuse_unless_fresh(session, &decision, audit).await?;
    let secret = ResetSecret::generate();
    let (principal, expires_at) = resets
        .issue(name, caller, &secret.hash(), RESET_LINK_LIFETIME)
        .await?
        .ok_or(ResetLinkError::NoPasswordToReset)?;
    record(audit, &decision, AuditCode::PasswordResetIssued, principal).await;
    Ok(IssuedReset {
        principal,
        secret,
        expires_at,
    })
}

/// The reset links not yet used; only an install administrator may see them.
pub async fn pending_reset_links(
    resets: &impl PasswordResets,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Vec<PendingReset>, ResetLinkError> {
    administering(authorisation, caller).await?;
    Ok(resets.pending().await?)
}

/// Withdraws the reset link waiting for that name; only an install administrator may.
pub async fn withdraw_reset_link(
    resets: &impl PasswordResets,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    caller: PrincipalId,
    name: &PrincipalName,
) -> Result<(), ResetLinkError> {
    let decision = administering(authorisation, caller).await?;
    let principal = resets
        .withdraw(name)
        .await?
        .ok_or(ResetLinkError::NoSuchResetLink)?;
    record(
        audit,
        &decision,
        AuditCode::PasswordResetWithdrawn,
        principal,
    )
    .await;
    Ok(())
}

/// Deletes the reset links nobody used in time.
pub async fn forget_expired_password_resets(
    resets: &impl PasswordResets,
) -> Result<u64, IdentityStoreError> {
    resets.forget_expired().await
}

/// A reset as it arrived: the secret as presented, the password chosen, the client it came from,
/// and the host it was sent to.
pub struct ResetRequest<'a> {
    pub secret: &'a str,
    pub password: Password,
    pub address: IpAddr,
    pub host: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum PasswordResetError {
    /// The same refusal for an unknown, used, expired or withdrawn link.
    #[error("this reset link no longer works")]
    Invalid,
    #[error(transparent)]
    Weak(#[from] WeakPassword),
    #[error("too many attempts; try again in {} seconds", .0.as_secs())]
    Throttled(Duration),
    #[error("every password check is in use")]
    Busy,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

impl From<ChoiceError> for PasswordResetError {
    fn from(error: ChoiceError) -> Self {
        match error {
            ChoiceError::Weak(weak) => Self::Weak(weak),
            ChoiceError::Busy(_) => Self::Busy,
        }
    }
}

/// Whom a live reset link is for, and until when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResetLinkFound {
    pub name: PrincipalName,
    pub expires_at: SystemTime,
}

/// Names the person a live reset link is for, without using it. Each attempt counts against the
/// same guesses as using a link, and every link that no longer works gets the same refusal.
pub async fn look_up_reset_link(
    resets: &impl PasswordResets,
    throttle: &impl SignInThrottle,
    authorisation: &impl Authorisation,
    secret: &str,
    address: IpAddr,
) -> Result<ResetLinkFound, PasswordResetError> {
    let address = ThrottleKey::for_address(address);
    if let Some(wait) = throttle.attempt(&address, &ADDRESS_POLICY).await? {
        return Err(PasswordResetError::Throttled(wait));
    }
    let secret = ResetSecret::from_text(secret).ok_or(PasswordResetError::Invalid)?;
    let reset = resets
        .open(&secret.hash())
        .await?
        .ok_or(PasswordResetError::Invalid)?;
    let decision = authorisation
        .check(reset.issued_by, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(PasswordResetError::Invalid);
    }
    throttle.refund(&address).await?;
    Ok(ResetLinkFound {
        name: reset.name,
        expires_at: reset.expires_at,
    })
}

/// Uses a reset link: sets the chosen password and signs the person out everywhere, leaving their
/// second factors and API tokens as they are; recorded as the person setting their own password.
/// It holds only while whoever issued it still administers the install.
pub async fn reset_password(
    resets: &impl PasswordResets,
    choice: &PasswordChoice<'_, impl Passwords, impl BreachedPasswords>,
    throttle: &impl SignInThrottle,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    request: ResetRequest<'_>,
) -> Result<(), PasswordResetError> {
    let address = ThrottleKey::for_address(request.address);
    if let Some(wait) = throttle.attempt(&address, &ADDRESS_POLICY).await? {
        return Err(PasswordResetError::Throttled(wait));
    }
    let secret = ResetSecret::from_text(request.secret).ok_or(PasswordResetError::Invalid)?;
    let reset = resets
        .open(&secret.hash())
        .await?
        .ok_or(PasswordResetError::Invalid)?;
    let decision = authorisation
        .check(reset.issued_by, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        record(
            audit,
            &decision,
            AuditCode::PasswordResetUsed,
            reset.principal,
        )
        .await;
        return Err(PasswordResetError::Invalid);
    }
    throttle.refund(&address).await?;
    let own = authorisation
        .check(
            reset.principal,
            Action::Write,
            Resource::principal(reset.principal),
        )
        .await?;
    if own.outcome() != Outcome::Permitted {
        return Err(PasswordResetError::Invalid);
    }
    let name = reset.name.to_string();
    let own_words = [name.as_str(), request.host];
    let hash = choice.accept(request.password, &own_words).await?;
    if !resets.reset(&secret.hash(), &hash).await? {
        return Err(PasswordResetError::Invalid);
    }
    record(audit, &own, AuditCode::PasswordResetUsed, reset.principal).await;
    tracing::info!(
        principal = %reset.principal.as_uuid(),
        client = %request.address,
        "a password was set through a reset link"
    );
    Ok(())
}

async fn administering(
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Decision, ResetLinkError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(ResetLinkError::NotAdministrator);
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

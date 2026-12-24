use core::net::IpAddr;
use std::time::Duration;

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, Outcome,
    PrincipalId, Resource,
};

use super::{
    BreachedPasswords, ChoiceError, Filing, FreshProofRequired, HeldSession, IdentityStoreError,
    PasswordChoice, Passwords, PendingRequest, SignInThrottle, SignUps, arrivals::record_received,
    fresh_session::refuse_unless_fresh,
};
use crate::domain::{
    PENDING_SIGN_UP_CEILING, Password, PrincipalName, SIGN_UP_POLICY, SIGN_UP_REQUEST_LIFETIME,
    ThrottleKey, WeakPassword,
};

#[derive(Debug, thiserror::Error)]
pub enum SignUpAdministrationError {
    #[error("only an install administrator may do this")]
    NotAdministrator,
    #[error("no sign-up request is pending for that name")]
    NoSuchRequest,
    #[error(transparent)]
    FreshProofRequired(#[from] FreshProofRequired),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// Opens or closes sign-up; only an install administrator may.
pub async fn switch_sign_up(
    sign_ups: &impl SignUps,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    is_open: bool,
) -> Result<(), SignUpAdministrationError> {
    let decision = administering(authorisation, session.principal.id).await?;
    refuse_unless_fresh(session, &decision, audit).await?;
    if is_open {
        sign_ups.open(session.principal.id).await?;
    } else {
        sign_ups.close().await?;
    }
    Ok(())
}

/// Whether sign-up is open, and the requests waiting; only an install administrator may see them.
pub async fn sign_up_requests(
    sign_ups: &impl SignUps,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<(bool, Vec<PendingRequest>), SignUpAdministrationError> {
    administering(authorisation, caller).await?;
    let is_open = sign_ups.opened_by().await?.is_some();
    Ok((is_open, sign_ups.pending().await?))
}

/// Approves a pending request, activating its principal; only an install administrator may.
pub async fn approve_sign_up(
    sign_ups: &impl SignUps,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    name: &PrincipalName,
) -> Result<(), SignUpAdministrationError> {
    let decision = administering(authorisation, session.principal.id).await?;
    refuse_unless_fresh(session, &decision, audit).await?;
    let arrival = sign_ups
        .approve(name)
        .await?
        .ok_or(SignUpAdministrationError::NoSuchRequest)?;
    record(
        audit,
        &decision,
        AuditCode::SignUpApproved,
        arrival.principal,
    )
    .await;
    record_received(audit, &decision, arrival).await;
    Ok(())
}

/// Declines a pending request, deleting its principal; only an install administrator may.
pub async fn decline_sign_up(
    sign_ups: &impl SignUps,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    caller: PrincipalId,
    name: &PrincipalName,
) -> Result<(), SignUpAdministrationError> {
    let decision = administering(authorisation, caller).await?;
    let principal = sign_ups
        .decline(name)
        .await?
        .ok_or(SignUpAdministrationError::NoSuchRequest)?;
    record(audit, &decision, AuditCode::SignUpDeclined, principal).await;
    Ok(())
}

/// Deletes the requests nobody reviewed in time, with their principals.
pub async fn forget_expired_sign_up_requests(
    sign_ups: &impl SignUps,
) -> Result<u64, IdentityStoreError> {
    sign_ups.forget_older_than(SIGN_UP_REQUEST_LIFETIME).await
}

/// A sign-up as it arrived: the name and password chosen, the client it came from, and the host
/// it was sent to.
pub struct SignUpRequest<'a> {
    pub name: &'a PrincipalName,
    pub password: Password,
    pub address: IpAddr,
    pub host: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum SignUpError {
    /// Off, or opened by someone who no longer administers the install.
    #[error("sign-up is closed")]
    Closed,
    #[error("sign-up is closed until pending requests are reviewed")]
    Full,
    #[error(transparent)]
    Weak(#[from] WeakPassword),
    #[error("too many requests; try again in {} seconds", .0.as_secs())]
    Throttled(Duration),
    #[error("every password check is in use")]
    Busy,
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

impl From<ChoiceError> for SignUpError {
    fn from(error: ChoiceError) -> Self {
        match error {
            ChoiceError::Weak(weak) => Self::Weak(weak),
            ChoiceError::Busy(_) => Self::Busy,
        }
    }
}

/// Files a request for an administrator to review. A name already taken is answered alike and
/// files nothing, so a request never tells which names exist.
pub async fn request_sign_up(
    sign_ups: &impl SignUps,
    choice: &PasswordChoice<'_, impl Passwords, impl BreachedPasswords>,
    throttle: &impl SignInThrottle,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    request: SignUpRequest<'_>,
) -> Result<(), SignUpError> {
    let opener = sign_ups.opened_by().await?.ok_or(SignUpError::Closed)?;
    let decision = authorisation
        .check(opener, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(SignUpError::Closed);
    }
    let client = ThrottleKey::for_sign_up_from(request.address);
    if let Some(wait) = throttle.attempt(&client, &SIGN_UP_POLICY).await? {
        return Err(SignUpError::Throttled(wait));
    }
    let filed = file(sign_ups, choice, &request).await;
    if matches!(
        filed,
        Err(SignUpError::Weak(_) | SignUpError::Busy | SignUpError::Full)
    ) {
        throttle.refund(&client).await?;
    }
    if let Filing::Filed(principal) = filed? {
        record(audit, &decision, AuditCode::SignUpRequested, principal).await;
    }
    Ok(())
}

async fn file(
    sign_ups: &impl SignUps,
    choice: &PasswordChoice<'_, impl Passwords, impl BreachedPasswords>,
    request: &SignUpRequest<'_>,
) -> Result<Filing, SignUpError> {
    let name = request.name.to_string();
    let hash = choice
        .accept(request.password.clone(), &[name.as_str(), request.host])
        .await?;
    match sign_ups
        .file(request.name, &hash, PENDING_SIGN_UP_CEILING)
        .await?
    {
        Filing::Full => Err(SignUpError::Full),
        filing => Ok(filing),
    }
}

async fn administering(
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Decision, SignUpAdministrationError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(SignUpAdministrationError::NotAdministrator);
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

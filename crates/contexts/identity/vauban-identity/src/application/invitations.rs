use core::net::IpAddr;
use std::time::Duration;

use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, Outcome,
    PrincipalId, Resource,
};

use super::{
    BreachedPasswords, ChoiceError, FreshProofRequired, HeldSession, IdentityStoreError,
    Invitations, PasswordChoice, Passwords, PendingInvitation, PendingSessions, SecondFactorPolicy,
    Sessions, SignInThrottle, SignedIn, SignedInPrincipal, arrivals::record_received,
    fresh_session::refuse_unless_fresh,
};
use crate::domain::{
    ADDRESS_POLICY, INVITATION_LIFETIME, InvitationSecret, Password, PrincipalName, SessionSecret,
    ThrottleKey, WeakPassword,
};

/// An invitation just issued, with the secret shown this once.
#[derive(Debug)]
pub struct IssuedInvitation {
    pub principal: PrincipalId,
    pub secret: InvitationSecret,
}

#[derive(Debug, thiserror::Error)]
pub enum InvitationError {
    #[error("only an install administrator may do this")]
    NotAdministrator,
    #[error("that name is taken")]
    NameTaken,
    #[error("no invitation is pending for that name")]
    NoSuchInvitation,
    #[error(transparent)]
    FreshProofRequired(#[from] FreshProofRequired),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// Invites a person by name; only an install administrator may.
pub async fn invite(
    invitations: &impl Invitations,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    name: &PrincipalName,
) -> Result<IssuedInvitation, InvitationError> {
    let caller = session.principal.id;
    let decision = administering(authorisation, caller).await?;
    refuse_unless_fresh(session, &decision, audit).await?;
    let secret = InvitationSecret::generate();
    let principal = invitations
        .issue(name, caller, &secret.hash(), INVITATION_LIFETIME)
        .await?
        .ok_or(InvitationError::NameTaken)?;
    record(audit, &decision, AuditCode::InvitationIssued, principal).await;
    Ok(IssuedInvitation { principal, secret })
}

/// The invitations not yet accepted; only an install administrator may see them.
pub async fn pending_invitations(
    invitations: &impl Invitations,
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Vec<PendingInvitation>, InvitationError> {
    administering(authorisation, caller).await?;
    Ok(invitations.pending().await?)
}

/// Withdraws an invitation, deleting the principal it was issued for; only an install
/// administrator may.
pub async fn withdraw_invitation(
    invitations: &impl Invitations,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    caller: PrincipalId,
    name: &PrincipalName,
) -> Result<(), InvitationError> {
    let decision = administering(authorisation, caller).await?;
    let principal = invitations
        .withdraw(name)
        .await?
        .ok_or(InvitationError::NoSuchInvitation)?;
    record(audit, &decision, AuditCode::InvitationWithdrawn, principal).await;
    Ok(())
}

/// Deletes the invitations nobody accepted in time, with their principals.
pub async fn forget_expired_invitations(
    invitations: &impl Invitations,
) -> Result<u64, IdentityStoreError> {
    invitations.forget_expired().await
}

/// An acceptance as it arrived: the secret as presented, the password chosen, the client it came
/// from, and the host it was sent to.
pub struct Acceptance<'a> {
    pub secret: &'a str,
    pub password: Password,
    pub address: IpAddr,
    pub host: &'a str,
}

#[derive(Debug, thiserror::Error)]
pub enum AcceptanceError {
    /// The same refusal for an unknown, used, expired or withdrawn invitation.
    #[error("this invitation cannot be accepted")]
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

impl From<ChoiceError> for AcceptanceError {
    fn from(error: ChoiceError) -> Self {
        match error {
            ChoiceError::Weak(weak) => Self::Weak(weak),
            ChoiceError::Busy(_) => Self::Busy,
        }
    }
}

/// Where an acceptance finds whether the install requires a second factor, and keeps the session
/// pending its enrolment.
pub struct RequiredEnrolment<'a, Q, X> {
    pub pending: &'a Q,
    pub policy: &'a X,
}

/// Where an accepted invitation leads: a session, or one pending the enrolment of the second
/// factor the install requires.
#[derive(Debug)]
pub enum Accepted {
    SignedIn(SignedIn),
    SecondFactorEnrolmentDue(SessionSecret),
}

/// Accepts an invitation: sets the chosen password, activates the principal and signs it in,
/// pending the enrolment of a second factor while the install requires one. It holds only while
/// whoever issued it still administers the install.
#[allow(clippy::too_many_arguments)]
pub async fn accept_invitation(
    invitations: &impl Invitations,
    sessions: &impl Sessions,
    enrolment: RequiredEnrolment<'_, impl PendingSessions, impl SecondFactorPolicy>,
    choice: &PasswordChoice<'_, impl Passwords, impl BreachedPasswords>,
    throttle: &impl SignInThrottle,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    acceptance: Acceptance<'_>,
) -> Result<Accepted, AcceptanceError> {
    let address = ThrottleKey::for_address(acceptance.address);
    if let Some(wait) = throttle.attempt(&address, &ADDRESS_POLICY).await? {
        return Err(AcceptanceError::Throttled(wait));
    }
    let secret = InvitationSecret::from_text(acceptance.secret).ok_or(AcceptanceError::Invalid)?;
    let invitation = invitations
        .open(&secret.hash())
        .await?
        .ok_or(AcceptanceError::Invalid)?;
    let decision = authorisation
        .check(
            invitation.invited_by,
            Action::Administer,
            Resource::install(),
        )
        .await?;
    if decision.outcome() != Outcome::Permitted {
        record(
            audit,
            &decision,
            AuditCode::InvitationAccepted,
            invitation.principal,
        )
        .await;
        return Err(AcceptanceError::Invalid);
    }
    throttle.refund(&address).await?;
    let name = invitation.name.to_string();
    let own_words = [name.as_str(), acceptance.host];
    let hash = choice.accept(acceptance.password, &own_words).await?;
    let arrival = invitations
        .accept(&secret.hash(), &hash)
        .await?
        .ok_or(AcceptanceError::Invalid)?;
    record(
        audit,
        &decision,
        AuditCode::InvitationAccepted,
        invitation.principal,
    )
    .await;
    record_received(audit, &decision, arrival).await;
    let session = SessionSecret::generate();
    if enrolment.policy.is_required().await? {
        enrolment
            .pending
            .open(&session.hash(), invitation.principal)
            .await?;
        return Ok(Accepted::SecondFactorEnrolmentDue(session));
    }
    sessions.open(&session.hash(), invitation.principal).await?;
    Ok(Accepted::SignedIn(SignedIn {
        secret: session,
        principal: SignedInPrincipal {
            id: invitation.principal,
            name: invitation.name,
        },
    }))
}

async fn administering(
    authorisation: &impl Authorisation,
    caller: PrincipalId,
) -> Result<Decision, InvitationError> {
    let decision = authorisation
        .check(caller, Action::Administer, Resource::install())
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(InvitationError::NotAdministrator);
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

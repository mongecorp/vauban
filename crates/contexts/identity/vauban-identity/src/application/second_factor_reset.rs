use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Outcome, Resource,
};

use super::{
    FreshProofRequired, HeldSession, IdentityStoreError, Principals, SecondFactorReset,
    fresh_session::refuse_unless_fresh,
};
use crate::domain::PrincipalName;

#[derive(Debug, thiserror::Error)]
pub enum ResetError {
    #[error("only an install administrator may reset a principal's second factors")]
    NotAdministrator,
    #[error("no principal of that name")]
    NoSuchPrincipal,
    #[error(transparent)]
    FreshProofRequired(#[from] FreshProofRequired),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// An administrator resets the named principal's second factors, which ends its sessions.
pub async fn reset_second_factors(
    principals: &impl Principals,
    resets: &impl SecondFactorReset,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    session: &HeldSession,
    name: &str,
) -> Result<(), ResetError> {
    let decision = authorisation
        .check(
            session.principal.id,
            Action::Administer,
            Resource::install(),
        )
        .await?;
    if decision.outcome() != Outcome::Permitted {
        return Err(ResetError::NotAdministrator);
    }
    refuse_unless_fresh(session, &decision, audit).await?;
    let name: PrincipalName = name.parse().map_err(|_| ResetError::NoSuchPrincipal)?;
    let principal = principals
        .named(&name)
        .await?
        .ok_or(ResetError::NoSuchPrincipal)?;
    resets.reset(principal).await?;
    let event = AuditEvent {
        code: AuditCode::SecondFactorsReset,
        artefact: None,
        principal: Some(principal),
        waiver: None,
        token: None,
        package: None,
        tag: None,
        version: None,
    };
    if let Err(error) = audit.record(&decision, event).await {
        tracing::error!(%error, "a second-factor reset could not be audited");
    }
    Ok(())
}

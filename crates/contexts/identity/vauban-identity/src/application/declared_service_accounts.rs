use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, PrincipalId,
    Resource,
};

use super::{Arrival, IdentityStoreError, arrivals::record_received};
use crate::domain::PrincipalName;

/// What declaring a service account came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeclaredServiceAccount {
    Created(Arrival),
    /// Created by hand before, or listed again after it was out of use.
    TakenOver(PrincipalId),
    Unchanged,
    HeldByAPerson,
}

/// The service accounts a declaration lists, kept apart from those created by hand.
pub trait DeclaredServiceAccounts: Send + Sync {
    /// Those of `names` a person holds, invited or waiting for approval included.
    fn held_by_people(
        &self,
        names: &[PrincipalName],
    ) -> impl Future<Output = Result<Vec<PrincipalName>, IdentityStoreError>> + Send;

    /// Keeps the service account as a declared one in use, creating it if need be. One listed again
    /// gets none of its former tokens back.
    fn declare(
        &self,
        name: &PrincipalName,
    ) -> impl Future<Output = Result<DeclaredServiceAccount, IdentityStoreError>> + Send;

    /// Ends the access of every declared service account `names` leaves out, and revokes its tokens.
    fn end_beyond(
        &self,
        names: &[PrincipalName],
    ) -> impl Future<Output = Result<Vec<(PrincipalId, PrincipalName)>, IdentityStoreError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum ServiceAccountsError {
    #[error(
        "the access declaration lists `{0}` as a service account, a name a person holds; nothing applied"
    )]
    HeldByAPerson(PrincipalName),
    #[error(transparent)]
    Store(#[from] IdentityStoreError),
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
}

/// The service accounts a declaration brought into its keeping, and those it took out of use.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ServiceAccountsApplied {
    pub declared: Vec<PrincipalName>,
    pub ended: Vec<PrincipalName>,
}

/// Refuses `names` if a person holds one of them.
pub async fn refuse_names_people_hold(
    accounts: &impl DeclaredServiceAccounts,
    names: &[PrincipalName],
) -> Result<(), ServiceAccountsError> {
    match accounts.held_by_people(names).await?.into_iter().next() {
        Some(name) => Err(ServiceAccountsError::HeldByAPerson(name)),
        None => Ok(()),
    }
}

/// Has the declared service accounts be `names`: each is in use, and any other is taken out of it.
/// Each change is accounted for.
pub async fn declare_service_accounts(
    accounts: &impl DeclaredServiceAccounts,
    authorisation: &impl Authorisation,
    audit: &impl Audit,
    names: &[PrincipalName],
) -> Result<ServiceAccountsApplied, ServiceAccountsError> {
    let decision = authorisation
        .check(PrincipalId::SYSTEM, Action::Administer, Resource::install())
        .await?;
    let mut applied = ServiceAccountsApplied::default();
    for name in names {
        let account = match accounts.declare(name).await? {
            DeclaredServiceAccount::Unchanged => continue,
            DeclaredServiceAccount::HeldByAPerson => {
                return Err(ServiceAccountsError::HeldByAPerson(name.clone()));
            }
            DeclaredServiceAccount::TakenOver(account) => account,
            DeclaredServiceAccount::Created(arrival) => {
                record_received(audit, &decision, arrival).await;
                arrival.principal
            }
        };
        record(audit, &decision, AuditCode::ServiceAccountDeclared, account).await;
        applied.declared.push(name.clone());
    }
    for (account, name) in accounts.end_beyond(names).await? {
        record(audit, &decision, AuditCode::AccessEnded, account).await;
        applied.ended.push(name);
    }
    Ok(applied)
}

/// Records the event; an audit write never fails the declaration.
async fn record(audit: &impl Audit, decision: &Decision, code: AuditCode, account: PrincipalId) {
    let event = AuditEvent {
        code,
        artefact: None,
        principal: Some(account),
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

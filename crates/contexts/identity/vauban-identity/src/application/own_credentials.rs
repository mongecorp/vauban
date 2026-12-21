use vauban_identity_contract::{
    Action, Audit, AuditCode, AuditEvent, Authorisation, AuthorisationError, Decision, Outcome,
    PrincipalId, Resource,
};

/// Where a principal's change to its own credentials is decided and recorded.
pub struct OwnCredentials<'a, Z, A> {
    pub authorisation: &'a Z,
    pub audit: &'a A,
}

impl<Z, A> Clone for OwnCredentials<'_, Z, A> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Z, A> Copy for OwnCredentials<'_, Z, A> {}

#[derive(Debug, thiserror::Error)]
pub enum OwnCredentialsError {
    #[error(transparent)]
    Authorisation(#[from] AuthorisationError),
    /// Authorisation refused a principal writing its own credentials, which its rule permits.
    #[error("writing its own credentials was refused")]
    Refused,
}

impl<Z: Authorisation, A: Audit> OwnCredentials<'_, Z, A> {
    pub(super) async fn decide(
        &self,
        principal: PrincipalId,
    ) -> Result<Decision, OwnCredentialsError> {
        let decision = self
            .authorisation
            .check(principal, Action::Write, Resource::principal(principal))
            .await?;
        if decision.outcome() != Outcome::Permitted {
            return Err(OwnCredentialsError::Refused);
        }
        Ok(decision)
    }

    /// Records the event about the principal itself; an audit write never fails the action that
    /// produced it.
    pub(super) async fn record(&self, decision: &Decision, code: AuditCode) {
        let event = AuditEvent {
            code,
            artefact: None,
            principal: Some(decision.actor()),
            waiver: None,
            token: None,
            package: None,
            tag: None,
            version: None,
        };
        if let Err(error) = self.audit.record(decision, event).await {
            tracing::error!(%error, code = code.code(), "an event could not be audited");
        }
    }
}

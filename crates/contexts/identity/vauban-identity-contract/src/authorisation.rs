use std::future::Future;

use crate::{Action, Decision, PrincipalId, Resource};

/// *May they?*, answered in one place, whichever adapter is wired.
pub trait Authorisation: Send + Sync {
    fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> impl Future<Output = Result<Decision, AuthorisationError>> + Send;

    /// The decision `check` reaches for each of `resources`, in the order asked.
    fn check_among(
        &self,
        actor: PrincipalId,
        action: Action,
        resources: &[Resource],
    ) -> impl Future<Output = Result<Vec<Decision>, AuthorisationError>> + Send {
        async move {
            let mut decisions = Vec::with_capacity(resources.len());
            for resource in resources {
                decisions.push(self.check(actor, action, *resource).await?);
            }
            Ok(decisions)
        }
    }
}

/// The repositories whose grants let the actor take the action: what to show, never what to
/// decide on, and blind to what a rule permits without a grant.
pub trait Reach: Send + Sync {
    fn reached(
        &self,
        actor: PrincipalId,
        action: Action,
    ) -> impl Future<Output = Result<Vec<uuid::Uuid>, AuthorisationError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum AuthorisationError {
    #[error("authorisation is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

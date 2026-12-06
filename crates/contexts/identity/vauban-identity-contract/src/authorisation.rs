use std::future::Future;

use crate::{Action, Decision, PrincipalId, Resource};

/// *May they?*, answered in one place, whichever adapter is wired (SAD §4.6).
pub trait Authorisation: Send + Sync {
    fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> impl Future<Output = Result<Decision, AuthorisationError>> + Send;
}

/// The repositories whose grants let the actor take the action: what to show, never what to
/// decide on, and blind to what a rule permits without a grant (D-50).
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

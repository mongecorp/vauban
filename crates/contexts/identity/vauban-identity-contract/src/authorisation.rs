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

#[derive(Debug, thiserror::Error)]
pub enum AuthorisationError {
    #[error("authorisation is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

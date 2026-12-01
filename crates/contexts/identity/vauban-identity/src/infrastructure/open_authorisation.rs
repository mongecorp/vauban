//! Authorisation that permits everything, standing in until grants decide (4.5).

use vauban_identity_contract::{
    Action, Authorisation, AuthorisationError, Decision, PrincipalId, Resource,
};

/// Permits every check: the registry it serves is off unless an operator turns it on.
pub struct OpenAuthorisation;

impl Authorisation for OpenAuthorisation {
    async fn check(
        &self,
        actor: PrincipalId,
        action: Action,
        resource: Resource,
    ) -> Result<Decision, AuthorisationError> {
        Ok(Decision::permitted(actor, action, resource))
    }
}

#[cfg(test)]
mod tests {
    use vauban_identity_contract::Outcome;

    use super::*;

    #[tokio::test]
    async fn permits_whoever_asks_for_whatever_on_any_repository() {
        let resource = Resource::repository(uuid::Uuid::now_v7());
        let decision = OpenAuthorisation
            .check(PrincipalId::ANONYMOUS, Action::Administer, resource)
            .await
            .unwrap();
        assert_eq!(decision.outcome(), Outcome::Permitted);
        assert_eq!(decision.actor(), PrincipalId::ANONYMOUS);
        assert_eq!(decision.resource(), resource);
    }
}

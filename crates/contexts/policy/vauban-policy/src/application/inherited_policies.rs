use super::port::{Policies, PoliciesError, RepositoryNames};
use crate::domain::Policy;

/// The policy as repositories inherit it: knowing the declared ones where a rule is disabled for any.
pub struct InheritedPolicies<P, N> {
    pub policies: P,
    pub names: N,
}

impl<P: Policies, N: RepositoryNames> Policies for InheritedPolicies<P, N> {
    async fn current(&self) -> Result<(i64, Policy), PoliciesError> {
        let (version, policy) = self.policies.current().await?;
        if !policy.exempts_repositories() {
            return Ok((version, policy));
        }
        let declared = self.names.declared().await;
        let declared = declared.map_err(|error| PoliciesError::Unavailable(Box::new(error)))?;
        Ok((version, policy.knowing(declared)))
    }

    async fn current_version(&self) -> Result<i64, PoliciesError> {
        self.policies.current_version().await
    }

    async fn supersede(&self, superseded: i64, policy: &Policy) -> Result<i64, PoliciesError> {
        self.policies.supersede(superseded, policy).await
    }
}

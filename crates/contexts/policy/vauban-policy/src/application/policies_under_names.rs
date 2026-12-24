use super::port::{InheritedPolicies, Policies, PoliciesError, RepositoryNames};
use crate::domain::InheritedPolicy;

/// The policy in force beside the declared repositories' names, read only where a rule is disabled for
/// one.
pub struct PoliciesUnderNames<P, N> {
    pub policies: P,
    pub names: N,
}

impl<P: Policies, N: RepositoryNames> InheritedPolicies for PoliciesUnderNames<P, N> {
    async fn current(&self) -> Result<(i64, InheritedPolicy), PoliciesError> {
        let (version, policy) = self.policies.current().await?;
        let declared = match policy.exempts_repositories() {
            true => self.names.declared().await,
            false => Ok(Vec::new()),
        };
        let declared = declared.map_err(|error| PoliciesError::Unavailable(Box::new(error)))?;
        Ok((version, InheritedPolicy::new(policy, declared)))
    }
}

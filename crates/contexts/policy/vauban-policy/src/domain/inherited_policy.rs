use std::collections::HashMap;

use uuid::Uuid;

use super::Policy;

/// A policy, and the declared repositories that inherit it, by id: what says which rules hold where.
#[derive(Debug, Clone, PartialEq)]
pub struct InheritedPolicy {
    policy: Policy,
    declared: HashMap<Uuid, String>,
}

impl InheritedPolicy {
    pub fn new(policy: Policy, declared: impl IntoIterator<Item = (Uuid, String)>) -> Self {
        Self {
            policy,
            declared: declared.into_iter().collect(),
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The rules inherited by `repository`, reached under the declared one `authority`: neither those
    /// disabled for it nor those disabled for the declared one.
    pub fn by_reached(&self, repository: &str, authority: Uuid) -> Policy {
        let declared = self.declared.get(&authority).map(String::as_str);
        self.policy
            .except_disabled_for(&[repository, declared.unwrap_or(repository)])
    }

    /// The rules a repository declared as `name` inherits, or would.
    pub fn by_declared(&self, name: &str) -> Policy {
        self.policy.except_disabled_for(&[name])
    }
}

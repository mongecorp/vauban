use serde::{Deserialize, Serialize};

/// The outbox topic of [`RepositoryTrustChanged`].
pub const REPOSITORY_TRUST_CHANGED: &str = "repository_trust.changed";

/// A repository declared anew whom it trusts to sign: what it holds is judged again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryTrustChanged {
    pub repository: String,
}

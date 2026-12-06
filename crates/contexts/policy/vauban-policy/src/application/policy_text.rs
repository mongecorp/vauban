use time::OffsetDateTime;

use super::port::{Policies, PoliciesError};
use crate::domain::InvalidPolicy;

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    #[error(transparent)]
    Invalid(#[from] InvalidPolicy),
    #[error(transparent)]
    Policies(#[from] PoliciesError),
}

/// The policy as text, for review in Git (VFR-16).
pub async fn export_policy(policies: &impl Policies) -> Result<String, PoliciesError> {
    let (_, policy) = policies.current().await?;
    Ok(policy.to_text())
}

/// Puts `text` in force, as a new version only if it changes the policy.
pub async fn import_policy(
    policies: &impl Policies,
    text: &str,
    importer: &str,
    at: OffsetDateTime,
) -> Result<i64, ImportError> {
    let (version, current) = policies.current().await?;
    let imported = current.import(text, importer, at)?;
    if imported == current {
        return Ok(version);
    }
    Ok(policies.supersede(version, &imported).await?)
}

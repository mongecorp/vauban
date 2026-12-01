use vauban_storage::contract::Digest;

use super::port::{AuditTrail, Manifests, ManifestsError, Repositories, RepositoriesError};
use crate::domain::{RepositoryName, expired};

#[derive(Debug, thiserror::Error)]
pub enum RetentionError {
    #[error(transparent)]
    Repositories(#[from] RepositoriesError),
    #[error(transparent)]
    Manifests(#[from] ManifestsError),
}

/// Deletes from every repository the manifests its retention rules no longer keep, accounting for
/// each one; answers what it deleted (VFR-6).
pub async fn apply_retention(
    repositories: &impl Repositories,
    manifests: &impl Manifests,
    trail: &impl AuditTrail,
) -> Result<Vec<(RepositoryName, Digest)>, RetentionError> {
    let mut deleted = Vec::new();
    for repository in repositories.retained().await? {
        let held = manifests.held(repository.name()).await?;
        for digest in expired(repository.rules(), held) {
            if manifests.delete(repository.name(), &digest).await? {
                trail.manifest_expired(&repository, &digest).await;
                deleted.push((repository.name().clone(), digest));
            }
        }
    }
    Ok(deleted)
}

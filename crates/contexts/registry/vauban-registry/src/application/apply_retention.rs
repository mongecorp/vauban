use std::time::Duration;

use time::OffsetDateTime;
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

/// Deletes from every repository in service the manifests its retention rules no longer keep,
/// accounting for each one; answers what it deleted. A retired repository is kept as it is, and a
/// manifest pushed within `grace` that nothing lists or tags yet is kept as part of a push.
pub async fn apply_retention(
    repositories: &impl Repositories,
    manifests: &impl Manifests,
    trail: &impl AuditTrail,
    grace: Duration,
) -> Result<Vec<(RepositoryName, Digest)>, RetentionError> {
    let mut deleted = Vec::new();
    let retained = repositories.retained().await?;
    for repository in retained.iter().filter(|kept| !kept.is_retired()) {
        let read_at = OffsetDateTime::now_utc();
        let held = manifests.held(repository.name()).await?;
        for digest in expired(grace, repository.rules(), held) {
            if manifests
                .expire(repository.name(), &digest, read_at)
                .await?
            {
                trail.manifest_expired(repository, &digest).await;
                deleted.push((repository.name().clone(), digest));
            }
        }
    }
    Ok(deleted)
}

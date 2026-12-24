use std::collections::HashSet;
use std::time::Duration;

use time::OffsetDateTime;
use vauban_storage::contract::Digest;

use super::port::{AuditTrail, Expiry, Manifests, ManifestsError, Repositories, RepositoriesError};
use crate::domain::{HeldManifest, RepositoryName, expired};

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
        let mut expiring = Expiring::read_at(OffsetDateTime::now_utc());
        let held = manifests.held(repository.name()).await?;
        for manifest in expired(grace, repository.rules(), &held) {
            let digest = &manifest.digest;
            if expiring
                .expire(manifests, repository.name(), manifest)
                .await?
            {
                trail.manifest_expired(repository, digest).await;
                deleted.push((repository.name().clone(), digest.clone()));
            }
        }
    }
    Ok(deleted)
}

/// What a repository no longer keeps, deleted one manifest at a time, each before what is attached
/// to it.
pub struct Expiring {
    read_at: OffsetDateTime,
    /// Those that came to matter since the repository was read.
    kept: HashSet<Digest>,
}

impl Expiring {
    pub fn read_at(read_at: OffsetDateTime) -> Self {
        Self {
            read_at,
            kept: HashSet::new(),
        }
    }

    /// Deletes `manifest`, unless it came to matter or is attached to one that did; answers whether
    /// it did.
    pub async fn expire(
        &mut self,
        manifests: &impl Manifests,
        repository: &RepositoryName,
        manifest: &HeldManifest,
    ) -> Result<bool, ManifestsError> {
        let is_attached_to_a_kept_one =
            manifest.attached_to.iter().any(|to| self.kept.contains(to));
        let expiry = if is_attached_to_a_kept_one {
            Expiry::Kept
        } else {
            manifests
                .expire(repository, &manifest.digest, self.read_at)
                .await?
        };
        if expiry == Expiry::Kept {
            self.kept.insert(manifest.digest.clone());
        }
        Ok(expiry == Expiry::Expired)
    }
}

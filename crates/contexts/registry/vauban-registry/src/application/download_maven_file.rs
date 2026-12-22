use std::sync::Arc;

use vauban_identity_contract::Caller;
use vauban_policy_contract::{Enforcement, PullDecision, Refusal, Undecided};
use vauban_storage::contract::{Blob, BlobStore};

use super::port::{MavenFiles, Repositories, RepositoryAccess};
use super::read_package_versions::{PackageReadingUnavailable, readable, unavailable};
use crate::domain::{KeptMavenFile, MavenChecksum, MavenCoordinates, Repository, RepositoryName};

/// Downloads the Maven files the repositories hold, as far as a caller may read them and policy
/// lets their release pass.
pub struct MavenDownload<R, G, F, S, E> {
    pub repositories: R,
    pub access: G,
    pub files: F,
    pub store: Arc<S>,
    pub enforcement: E,
}

/// What a download of a Maven file comes to.
pub enum MavenDownloaded {
    Served(Blob),
    Refused(Box<Refusal>),
    /// Policy has not decided its release yet; a retry may pass.
    Undecided(Undecided),
    /// Alike for a repository nobody declared, one the caller may not read and a file it does
    /// not hold.
    NotKept,
}

impl<R, G, F, S, E> MavenDownload<R, G, F, S, E>
where
    R: Repositories,
    G: RepositoryAccess,
    F: MavenFiles,
    S: BlobStore,
    E: Enforcement,
{
    /// The file `coordinates` names in `repository`, served as far as policy lets its release
    /// pass where the repository enforces it.
    pub async fn file(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<MavenDownloaded, PackageReadingUnavailable> {
        let Some(kept) = readable(&self.repositories, &self.access, caller, repository).await?
        else {
            return Ok(MavenDownloaded::NotKept);
        };
        let Some(file) = self.kept(repository, coordinates).await? else {
            return Ok(MavenDownloaded::NotKept);
        };
        if let Some(stopped) = self.judged(&kept, coordinates).await? {
            return Ok(stopped);
        }
        let blob = self.store.get(&file.digest).await.map_err(unavailable)?;
        Ok(blob.map_or(MavenDownloaded::NotKept, MavenDownloaded::Served))
    }

    /// The file `coordinates` names in `repository`, as a HEAD tells it: policy is not asked.
    pub async fn head(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<KeptMavenFile>, PackageReadingUnavailable> {
        if readable(&self.repositories, &self.access, caller, repository)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        self.kept(repository, coordinates).await
    }

    /// The checksum by `algorithm` of the file `coordinates` names in `repository`, served
    /// unjudged: it carries none of the file's bytes.
    pub async fn checksum(
        &self,
        caller: &Caller,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
        algorithm: MavenChecksum,
    ) -> Result<Option<String>, PackageReadingUnavailable> {
        let file = self.head(caller, repository, coordinates).await?;
        Ok(file.map(|file| file.checksums.by(algorithm).to_owned()))
    }

    async fn kept(
        &self,
        repository: &RepositoryName,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<KeptMavenFile>, PackageReadingUnavailable> {
        self.files
            .kept(repository, coordinates)
            .await
            .map_err(unavailable)
    }

    /// What policy stops a download of a file of the release `coordinates` belongs to with, by
    /// the verdict on its main jar, where the repository enforces it; none where it may be
    /// served, a release with no main jar included.
    async fn judged(
        &self,
        repository: &Repository,
        coordinates: &MavenCoordinates,
    ) -> Result<Option<MavenDownloaded>, PackageReadingUnavailable> {
        if !repository.is_enforcement_enabled() {
            return Ok(None);
        }
        let name = repository.name();
        let Some(main_jar) = self.kept(name, &coordinates.main_jar()).await? else {
            return Ok(None);
        };
        let decision = self
            .enforcement
            .on_pull(
                &name.to_string(),
                repository.authority().as_uuid(),
                &main_jar.digest,
                &main_jar.deployed_at,
            )
            .await;
        if let Some(undecided) = decision.undecided() {
            match undecided {
                Undecided::BeingEvaluated => {}
                Undecided::GivenUp(step) => {
                    tracing::warn!(repository = %name, digest = %main_jar.digest, ?step, "download refused as evaluating the release was given up on");
                }
                Undecided::PolicyUnavailable => {
                    tracing::warn!(repository = %name, digest = %main_jar.digest, "download refused as policy cannot be asked");
                }
            }
            return Ok(Some(MavenDownloaded::Undecided(undecided)));
        }
        match decision {
            PullDecision::Refuse(refusal) => Ok(Some(MavenDownloaded::Refused(Box::new(refusal)))),
            PullDecision::ServeUnevaluated => {
                tracing::warn!(repository = %name, digest = %main_jar.digest, "download served unevaluated");
                Ok(None)
            }
            PullDecision::Serve
            | PullDecision::RefuseUnjudged
            | PullDecision::RefuseCompositionNotRecorded
            | PullDecision::RefuseGivenUp(_)
            | PullDecision::RefuseUnavailable => Ok(None),
        }
    }
}

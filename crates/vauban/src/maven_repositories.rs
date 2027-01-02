//! The registry's declared repositories, as the Maven protocol reads them, deploys into and
//! downloads from.

use tokio::io::AsyncRead;
use vauban_ecosystem::application::port::{
    ArtifactVersions, FoundMavenRepository, MavenDeployRefused, MavenDeployed, MavenDeployments,
    MavenDownloads, MavenDownloadsUnavailable, MavenFileDownload, MavenRepositories,
    MavenRepositoriesUnavailable, MavenRepository,
};
use vauban_ecosystem::contract::Ecosystem;
use vauban_ecosystem::domain::{
    ChecksumAlgorithm, MavenPath, MavenPlugin, SnapshotFile, SnapshotVersions,
};
use vauban_identity_contract::{Authorisation, Caller, Reach};
use vauban_policy_contract::{Enforcement, EvaluationStep, Undecided};
use vauban_registry::application::port::{
    AuditTrail, MavenFiles, MavenUpstream, RemoteMavenVersions, Repositories, RepositoryAccess,
    RepositoryReading,
};
use vauban_registry::application::{
    ChecksumRefused, DeployRefused, Deployed, MavenDeployment, MavenDownload, MavenDownloaded,
    PackageReadingUnavailable,
};
use vauban_registry::domain::{
    self as registry, MavenChecksum, MavenCoordinates, RepositoryName, UnjudgedRelease,
};
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;
use vauban_registry::infrastructure::postgres::PostgresRepositories;
use vauban_storage::contract::{BlobStore, BlobUploads};

/// The Maven repositories the registry declared, and whether a caller may read each.
pub struct RegistryMavenRepositories<Z> {
    repositories: PostgresRepositories,
    reading: AuthorisedReading<Z>,
}

impl<Z> RegistryMavenRepositories<Z> {
    pub fn new(repositories: PostgresRepositories, authorisation: Z) -> Self {
        Self {
            repositories,
            reading: AuthorisedReading::new(authorisation),
        }
    }
}

impl<Z: Authorisation + Reach> MavenRepositories for RegistryMavenRepositories<Z> {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<FoundMavenRepository>, MavenRepositoriesUnavailable> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let found = self.repositories.find(&name).await.map_err(unavailable)?;
        let Some(repository) = found.filter(|found| found.ecosystem() == Ecosystem::Maven) else {
            return Ok(None);
        };
        let may_read = self
            .reading
            .may_read(caller, repository.authority())
            .await
            .map_err(unavailable)?;
        Ok(Some(match may_read {
            true => FoundMavenRepository::Readable(MavenRepository {
                name: name.to_string(),
            }),
            false => FoundMavenRepository::Unreadable,
        }))
    }
}

/// Maven files, deployed as the registry deploys any.
pub struct RegistryMavenDeployments<R, G, U, F>(pub MavenDeployment<R, G, U, F>);

impl<R, G, U, F> MavenDeployments for RegistryMavenDeployments<R, G, U, F>
where
    R: Repositories,
    G: RepositoryAccess,
    U: BlobUploads,
    F: MavenFiles,
{
    async fn deploy(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
        body: impl AsyncRead + Unpin + Send,
    ) -> Result<MavenDeployed, MavenDeployRefused> {
        let deployed = self
            .0
            .deploy(caller, &named(repository)?, coordinates(file), body)
            .await
            .map_err(refused)?;
        Ok(match deployed {
            Deployed::Held => MavenDeployed::Created,
            Deployed::AlreadyHeld => MavenDeployed::AlreadyHeld,
        })
    }

    async fn verify(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
        algorithm: ChecksumAlgorithm,
        stated: Option<String>,
    ) -> Result<(), MavenDeployRefused> {
        let verified = self
            .0
            .verify(
                caller,
                &named(repository)?,
                &coordinates(file),
                checksum(algorithm),
                stated.as_deref(),
            )
            .await;
        match verified {
            Ok(()) => Ok(()),
            Err(ChecksumRefused::Refused(refusal)) => Err(refused(refusal)),
            Err(ChecksumRefused::NotDeployed) => Err(MavenDeployRefused::NotDeployed),
            Err(ChecksumRefused::Mismatch | ChecksumRefused::Withdrawn) => {
                Err(MavenDeployRefused::Mismatch)
            }
        }
    }

    async fn may_deploy(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
    ) -> Result<(), MavenDeployRefused> {
        self.0
            .may_deploy(caller, &named(repository)?)
            .await
            .map_err(refused)
    }
}

/// Maven files, downloaded as the registry downloads any.
pub struct RegistryMavenDownloads<R, G, F, S, E, U, K, T>(
    pub MavenDownload<R, G, F, S, E, U, K, T>,
);

impl<R, G, F, S, E, U, K, T> MavenDownloads for RegistryMavenDownloads<R, G, F, S, E, U, K, T>
where
    R: Repositories,
    G: RepositoryAccess,
    F: MavenFiles,
    S: BlobStore + BlobUploads,
    E: Enforcement,
    U: MavenUpstream,
    K: RemoteMavenVersions,
    T: AuditTrail,
{
    async fn file(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
    ) -> Result<MavenFileDownload, MavenDownloadsUnavailable> {
        let downloaded = self
            .0
            .file(caller, &readable_name(repository)?, &coordinates(file))
            .await
            .map_err(download_unavailable)?;
        Ok(match downloaded {
            MavenDownloaded::Served(blob) => MavenFileDownload::Served {
                size: blob.size,
                content: blob.content,
            },
            MavenDownloaded::Refused(refusal) => MavenFileDownload::Refused {
                rule: refusal.rule,
                denial: refusal.reference.as_str().to_owned(),
                explanation: refusal.explanation.map(String::from),
            },
            MavenDownloaded::Unjudgeable(UnjudgedRelease::NoMainArchive) => {
                MavenFileDownload::WithoutMainArchive
            }
            MavenDownloaded::Unjudgeable(UnjudgedRelease::SeveralMainArchives) => {
                MavenFileDownload::WithSeveralMainArchives
            }
            MavenDownloaded::NotKept => MavenFileDownload::NotKept,
            MavenDownloaded::Undecided(undecided) => undecided_file(undecided),
        })
    }

    async fn size(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
    ) -> Result<Option<u64>, MavenDownloadsUnavailable> {
        let kept = self
            .0
            .head(caller, &readable_name(repository)?, &coordinates(file))
            .await
            .map_err(download_unavailable)?;
        Ok(kept.map(|kept| kept.size))
    }

    async fn checksum(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        file: &MavenPath,
        algorithm: ChecksumAlgorithm,
    ) -> Result<Option<String>, MavenDownloadsUnavailable> {
        self.0
            .checksum(
                caller,
                &readable_name(repository)?,
                &coordinates(file),
                checksum(algorithm),
            )
            .await
            .map_err(download_unavailable)
    }

    async fn artifact_versions(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        group: &str,
        artifact: &str,
    ) -> Result<Option<ArtifactVersions>, MavenDownloadsUnavailable> {
        let held = self
            .0
            .artifact_versions(caller, &readable_name(repository)?, group, artifact)
            .await
            .map_err(download_unavailable)?;
        Ok(held.map(|held| ArtifactVersions {
            versions: held.versions,
            plugins: held.plugins.into_iter().map(plugin).collect(),
            last_updated: held.last_updated,
        }))
    }

    async fn snapshot_versions(
        &self,
        caller: &Caller,
        repository: &MavenRepository,
        group: &str,
        artifact: &str,
        version: &str,
    ) -> Result<Option<SnapshotVersions>, MavenDownloadsUnavailable> {
        let stated = self
            .0
            .snapshot_versions(
                caller,
                &readable_name(repository)?,
                group,
                artifact,
                version,
            )
            .await
            .map_err(download_unavailable)?;
        Ok(stated.map(|stated| SnapshotVersions {
            timestamp: stated.newest.timestamp,
            build_number: stated.newest.build_number,
            files: stated
                .files
                .into_iter()
                .map(|file| SnapshotFile {
                    classifier: file.coordinates.classifier,
                    extension: file.coordinates.extension,
                    version: file.coordinates.version,
                    updated: file.deployed_at,
                })
                .collect(),
            last_updated: stated.last_updated,
        }))
    }
}

/// The file Maven is answered while policy has not decided its release, asked again when policy
/// says.
fn undecided_file(undecided: Undecided) -> MavenFileDownload {
    match undecided {
        Undecided::BeingEvaluated => MavenFileDownload::BeingEvaluated {
            retry_after: undecided.retry_after(),
        },
        Undecided::GivenUp(EvaluationStep::Composition) => MavenFileDownload::CompositionGivenUp,
        Undecided::GivenUp(EvaluationStep::Matching) => MavenFileDownload::MatchingGivenUp,
        Undecided::PolicyUnavailable => MavenFileDownload::PolicyUnavailable {
            retry_after: undecided.retry_after(),
        },
    }
}

fn readable_name(
    repository: &MavenRepository,
) -> Result<RepositoryName, MavenDownloadsUnavailable> {
    repository
        .name
        .parse()
        .map_err(|error| MavenDownloadsUnavailable::Unavailable(Box::new(error)))
}

fn download_unavailable(failed: PackageReadingUnavailable) -> MavenDownloadsUnavailable {
    match failed {
        PackageReadingUnavailable::UpstreamFailed(upstream) => {
            MavenDownloadsUnavailable::UpstreamFailed(upstream)
        }
        PackageReadingUnavailable::UpstreamLimited { retry_after } => {
            MavenDownloadsUnavailable::UpstreamLimited { retry_after }
        }
        PackageReadingUnavailable::PastQuota => MavenDownloadsUnavailable::PastQuota,
        unavailable => MavenDownloadsUnavailable::Unavailable(Box::new(unavailable)),
    }
}

fn named(repository: &MavenRepository) -> Result<RepositoryName, MavenDeployRefused> {
    repository
        .name
        .parse()
        .map_err(|error| MavenDeployRefused::Unavailable(Box::new(error)))
}

fn coordinates(file: &MavenPath) -> MavenCoordinates {
    MavenCoordinates {
        group: file.group.clone(),
        artifact: file.artifact.clone(),
        version: file.version.clone(),
        classifier: file.classifier.clone(),
        extension: file.extension.clone(),
    }
}

fn plugin(listed: registry::MavenPlugin) -> MavenPlugin {
    MavenPlugin {
        prefix: listed.prefix,
        artifact_id: listed.artifact_id,
        name: listed.name,
    }
}

fn checksum(algorithm: ChecksumAlgorithm) -> MavenChecksum {
    match algorithm {
        ChecksumAlgorithm::Sha1 => MavenChecksum::Sha1,
        ChecksumAlgorithm::Md5 => MavenChecksum::Md5,
        ChecksumAlgorithm::Sha256 => MavenChecksum::Sha256,
        ChecksumAlgorithm::Sha512 => MavenChecksum::Sha512,
    }
}

/// A refusal as the protocol answers it; a repository nobody declared, as one the caller may not
/// deploy to.
fn refused(refusal: DeployRefused) -> MavenDeployRefused {
    match refusal {
        DeployRefused::UnknownRepository(_) | DeployRefused::NotPermitted(_) => {
            MavenDeployRefused::NotPermitted
        }
        DeployRefused::Retired(_) => MavenDeployRefused::Retired,
        DeployRefused::Virtual(name) => MavenDeployRefused::Virtual(name.to_string()),
        DeployRefused::Remote(name) => MavenDeployRefused::Remote(name.to_string()),
        DeployRefused::Taken => MavenDeployRefused::Taken,
        DeployRefused::QuotaExceeded => MavenDeployRefused::QuotaExceeded,
        DeployRefused::TooLarge => MavenDeployRefused::TooLarge,
        DeployRefused::Unavailable(error) => MavenDeployRefused::Unavailable(error),
    }
}

fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> MavenRepositoriesUnavailable {
    MavenRepositoriesUnavailable(Box::new(error))
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;
    use uuid::Uuid;
    use vauban_identity::application::{Holder, LocalAuthorisation, declare_repository_grants};
    use vauban_identity::infrastructure::postgres::PostgresGrants;
    use vauban_identity_contract::{Action, Resource};

    use super::*;

    const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

    async fn pool() -> PgPool {
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
        PgPool::connect(&url)
            .await
            .expect("the migrated database `just up` starts")
    }

    /// A repository of `ecosystem`, kept as a declaration keeps it, that anyone may read or
    /// nobody.
    async fn kept(pool: &PgPool, ecosystem: &str, is_readable_by_anyone: bool) -> String {
        let grants = match is_readable_by_anyone {
            true => vec![(Action::Read, Holder::Anyone)],
            false => Vec::new(),
        };
        let (id, name) = (Uuid::now_v7(), format!("java/{}", Uuid::now_v7().simple()));
        sqlx::query(
            "INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
             VALUES ($1, $2, 'local', $3, false)",
        )
        .bind(id)
        .bind(&name)
        .bind(ecosystem)
        .execute(pool)
        .await
        .expect("a repository is insertable");
        declare_repository_grants(
            &PostgresGrants::new(pool.clone()),
            Resource::repository(id),
            &grants,
        )
        .await
        .expect("the grants are declared");
        name
    }

    async fn found(pool: &PgPool, name: &str) -> Option<FoundMavenRepository> {
        RegistryMavenRepositories::new(
            PostgresRepositories::new(pool.clone()),
            LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        )
        .find(&Caller::anonymous(), name)
        .await
        .expect("the repositories answer")
    }

    #[test]
    fn answers_each_refusal_of_a_deployment_as_the_protocol_names_it() {
        let name: RepositoryName = "java/app".parse().expect("a name");
        let answers = [
            refused(DeployRefused::UnknownRepository(name.clone())),
            refused(DeployRefused::NotPermitted(name.clone())),
            refused(DeployRefused::Retired(name.clone())),
            refused(DeployRefused::Virtual(name.clone())),
            refused(DeployRefused::Remote(name)),
            refused(DeployRefused::Taken),
            refused(DeployRefused::QuotaExceeded),
            refused(DeployRefused::TooLarge),
        ]
        .map(|answer| format!("{answer:?}"));

        assert_eq!(
            answers,
            [
                "NotPermitted",
                "NotPermitted",
                "Retired",
                "Virtual(\"java/app\")",
                "Remote(\"java/app\")",
                "Taken",
                "QuotaExceeded",
                "TooLarge",
            ]
            .map(str::to_owned)
        );
    }

    #[tokio::test]
    async fn finds_a_maven_repository_the_caller_may_read() {
        let pool = pool().await;
        let name = kept(&pool, "maven", true).await;

        assert_eq!(
            found(&pool, &name).await,
            Some(FoundMavenRepository::Readable(MavenRepository { name }))
        );
    }

    #[tokio::test]
    async fn finds_a_maven_repository_the_caller_may_not_read_as_unreadable() {
        let pool = pool().await;
        let name = kept(&pool, "maven", false).await;

        assert_eq!(
            found(&pool, &name).await,
            Some(FoundMavenRepository::Unreadable)
        );
    }

    #[tokio::test]
    async fn finds_alike_no_repository_nobody_declared_and_none_of_another_ecosystem() {
        let pool = pool().await;
        let npm = kept(&pool, "npm", true).await;

        assert_eq!(
            (
                found(&pool, "java/undeclared").await,
                found(&pool, &npm).await
            ),
            (None, None)
        );
    }

    #[test]
    fn maps_being_evaluated_to_a_file_being_evaluated_with_its_retry_after() {
        assert!(matches!(
            undecided_file(Undecided::BeingEvaluated),
            MavenFileDownload::BeingEvaluated { retry_after } if retry_after == Some(std::time::Duration::from_secs(5))
        ));
    }

    #[test]
    fn maps_an_evaluation_given_up_on_to_a_file_given_up_at_that_step() {
        assert!(matches!(
            undecided_file(Undecided::GivenUp(EvaluationStep::Composition)),
            MavenFileDownload::CompositionGivenUp
        ));
        assert!(matches!(
            undecided_file(Undecided::GivenUp(EvaluationStep::Matching)),
            MavenFileDownload::MatchingGivenUp
        ));
    }

    #[test]
    fn maps_policy_unavailable_to_a_file_policy_unavailable_with_its_retry_after() {
        assert!(matches!(
            undecided_file(Undecided::PolicyUnavailable),
            MavenFileDownload::PolicyUnavailable { retry_after } if retry_after == Some(std::time::Duration::from_secs(30))
        ));
    }
}

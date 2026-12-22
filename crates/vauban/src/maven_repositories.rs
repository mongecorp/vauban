//! The registry's declared repositories, as the Maven protocol reads them.

use tokio::io::AsyncRead;
use vauban_ecosystem::application::port::{
    FoundMavenRepository, MavenDeployRefused, MavenDeployments, MavenRepositories,
    MavenRepositoriesUnavailable, MavenRepository,
};
use vauban_ecosystem::contract::Ecosystem;
use vauban_ecosystem::domain::{ChecksumAlgorithm, MavenPath};
use vauban_identity_contract::{Authorisation, Caller, Reach};
use vauban_registry::application::port::{
    MavenFiles, Repositories, RepositoryAccess, RepositoryReading,
};
use vauban_registry::application::{ChecksumRefused, DeployRefused, MavenDeployment};
use vauban_registry::domain::{MavenChecksum, MavenCoordinates, RepositoryName};
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;
use vauban_registry::infrastructure::postgres::PostgresRepositories;
use vauban_storage::contract::BlobUploads;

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
    ) -> Result<(), MavenDeployRefused> {
        self.0
            .deploy(caller, &named(repository)?, coordinates(file), body)
            .await
            .map_err(refused)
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
        DeployRefused::NotLocal(_) => MavenDeployRefused::NotLocal,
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
    use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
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
            &PostgresPrincipals::new(pool.clone()),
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
            refused(DeployRefused::NotLocal(name)),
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
                "NotLocal",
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
}

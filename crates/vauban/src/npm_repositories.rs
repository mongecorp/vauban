//! The registry's declared repositories, as the npm protocol reads and publishes into them.

use std::collections::BTreeMap;

use vauban_ecosystem::application::port::{
    DeprecateRefused, FoundRepository, NpmPackages, NpmPackagesUnavailable, NpmRepositories,
    NpmRepositoriesUnavailable, NpmRepository, NpmTarball, PublishRefused, TagRefused,
};
use vauban_ecosystem::contract::Ecosystem;
use vauban_ecosystem::domain::{Deprecation, NpmVersion, Publication, TagName};
use vauban_identity_contract::{Authorisation, Caller, Reach};
use vauban_policy_contract::{Enforcement, EvaluationStep, Undecided};
use vauban_registry::application::port::{
    AuditTrail, PackageUpstream, PackageVersions, Repositories, RepositoryAccess,
    RepositoryReading, UpstreamPackuments, Writing,
};
use vauban_registry::application::{
    DeprecationRefused, Downloaded, PackageDeprecation, PackageDownload, PackagePublication,
    PackageReading, PackageReadingUnavailable, PackageTagging, PublishRefused as Refused,
    TaggingRefused,
};
use vauban_registry::domain::PublishedVersion;
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;
use vauban_registry::infrastructure::postgres::PostgresRepositories;
use vauban_storage::contract::BlobStore;

/// The npm repositories the registry declared, as far as a caller may read them.
pub struct RegistryNpmRepositories<Z> {
    repositories: PostgresRepositories,
    reading: AuthorisedReading<Z>,
}

impl<Z> RegistryNpmRepositories<Z> {
    pub fn new(repositories: PostgresRepositories, authorisation: Z) -> Self {
        Self {
            repositories,
            reading: AuthorisedReading::new(authorisation),
        }
    }
}

impl<Z: Authorisation + Reach> NpmRepositories for RegistryNpmRepositories<Z> {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<FoundRepository>, NpmRepositoriesUnavailable> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let found = self.repositories.find(&name).await.map_err(unavailable)?;
        let Some(repository) = found.filter(|found| found.ecosystem() == Ecosystem::Npm) else {
            return Ok(None);
        };
        let may_read = self
            .reading
            .may_read(caller, repository.authority())
            .await
            .map_err(unavailable)?;
        Ok(Some(match may_read {
            true => FoundRepository::Readable(NpmRepository {
                name: name.to_string(),
            }),
            false => FoundRepository::Unreadable,
        }))
    }

    async fn writable(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<bool, NpmRepositoriesUnavailable> {
        let Ok(name) = name.parse() else {
            return Ok(false);
        };
        let found = self.repositories.find(&name).await.map_err(unavailable)?;
        let Some(repository) = found.filter(|found| found.ecosystem() == Ecosystem::Npm) else {
            return Ok(false);
        };
        self.reading
            .may_write(caller, repository.authority())
            .await
            .map_err(unavailable)
    }
}

/// npm packages, published, read and tagged as the registry does it for any package version.
pub struct RegistryNpmPackages<R, G, S, V, E, T, U, K> {
    pub publication: PackagePublication<R, G, S, V, T>,
    pub reading: PackageReading<R, G, V, U, K>,
    pub download: PackageDownload<R, G, V, S, E, U, K, T>,
    pub tagging: PackageTagging<R, G, V, T>,
    pub deprecation: PackageDeprecation<R, G, V, T>,
}

impl<R, G, S, V, E, T, U, K> NpmPackages for RegistryNpmPackages<R, G, S, V, E, T, U, K>
where
    R: Repositories,
    G: RepositoryAccess,
    S: BlobStore,
    V: PackageVersions,
    E: Enforcement,
    T: AuditTrail,
    U: PackageUpstream,
    K: UpstreamPackuments,
{
    async fn publish(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        publication: Publication,
    ) -> Result<(), PublishRefused> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| PublishRefused::Unavailable(Box::new(error)))?;
        let published = PublishedVersion {
            package: publication.package,
            version: publication.version,
            tarball: publication.tarball,
            integrity: publication.integrity.as_str().to_owned(),
            metadata: publication.metadata,
            tags: publication.tags,
        };
        self.publication
            .publish(caller, &repository, published)
            .await
            .map_err(|refused| match refused {
                Refused::NotPermitted(_) => PublishRefused::NotPermitted,
                Refused::Retired(_) => PublishRefused::Retired,
                Refused::NotLocal(_) => PublishRefused::NotLocal,
                Refused::VersionTaken { .. } => PublishRefused::VersionTaken,
                Refused::QuotaExceeded => PublishRefused::QuotaExceeded,
                other => PublishRefused::Unavailable(Box::new(other)),
            })
    }

    async fn versions(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
    ) -> Result<Vec<NpmVersion>, NpmPackagesUnavailable> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| NpmPackagesUnavailable::Unavailable(Box::new(error)))?;
        let kept = self
            .reading
            .versions(caller, &repository, package)
            .await
            .map_err(npm_unavailable)?;
        Ok(kept
            .into_iter()
            .map(|kept| NpmVersion {
                version: kept.version,
                metadata: kept.metadata,
                integrity: kept.integrity,
                published_at: kept.published_at,
                deprecated: kept.deprecated,
            })
            .collect())
    }

    async fn tarball(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        version: &str,
    ) -> Result<NpmTarball, NpmPackagesUnavailable> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| NpmPackagesUnavailable::Unavailable(Box::new(error)))?;
        let downloaded = self
            .download
            .tarball(caller, &repository, package, version)
            .await
            .map_err(npm_unavailable)?;
        Ok(npm_tarball(downloaded))
    }

    async fn tarball_head(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        version: &str,
    ) -> Result<NpmTarball, NpmPackagesUnavailable> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| NpmPackagesUnavailable::Unavailable(Box::new(error)))?;
        let headed = self
            .download
            .head(caller, &repository, package, version)
            .await
            .map_err(npm_unavailable)?;
        Ok(npm_tarball(headed))
    }

    async fn tags(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
    ) -> Result<BTreeMap<String, String>, NpmPackagesUnavailable> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| NpmPackagesUnavailable::Unavailable(Box::new(error)))?;
        self.reading
            .tags(caller, &repository, package)
            .await
            .map_err(npm_unavailable)
    }

    async fn deprecate(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        deprecation: &Deprecation,
    ) -> Result<(), DeprecateRefused> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| DeprecateRefused::Unavailable(Box::new(error)))?;
        self.deprecation
            .deprecate(
                caller,
                &repository,
                &deprecation.package,
                &deprecation.versions,
            )
            .await
            .map_err(deprecate_refused)
    }

    async fn set_tag(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        tag: &TagName,
        version: &str,
    ) -> Result<(), TagRefused> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| TagRefused::Unavailable(Box::new(error)))?;
        self.tagging
            .set(caller, &repository, package, tag.as_str(), version)
            .await
            .map_err(tag_refused)
    }

    async fn remove_tag(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        tag: &TagName,
    ) -> Result<(), TagRefused> {
        let repository = repository
            .name
            .parse()
            .map_err(|error| TagRefused::Unavailable(Box::new(error)))?;
        self.tagging
            .remove(caller, &repository, package, tag.as_str())
            .await
            .map_err(tag_refused)
    }
}

/// The registry's reading failure as npm answers it: an upstream's apart from Vauban's own.
fn npm_unavailable(failed: PackageReadingUnavailable) -> NpmPackagesUnavailable {
    match failed {
        PackageReadingUnavailable::UpstreamFailed(upstream) => {
            NpmPackagesUnavailable::UpstreamFailed(upstream)
        }
        PackageReadingUnavailable::UpstreamTooLarge(error) => {
            NpmPackagesUnavailable::UpstreamTooLarge(Box::new(error))
        }
        PackageReadingUnavailable::UpstreamLimited { retry_after } => {
            NpmPackagesUnavailable::UpstreamLimited { retry_after }
        }
        PackageReadingUnavailable::PastQuota => NpmPackagesUnavailable::PastQuota,
        unavailable => NpmPackagesUnavailable::Unavailable(Box::new(unavailable)),
    }
}

fn tag_refused(refused: TaggingRefused) -> TagRefused {
    match refused {
        TaggingRefused::NotPermitted(_) => TagRefused::NotPermitted,
        TaggingRefused::Retired(_) => TagRefused::Retired,
        TaggingRefused::NotLocal(_) => TagRefused::NotLocal,
        TaggingRefused::VersionNotKept => TagRefused::VersionNotKept,
        TaggingRefused::TagNotKept => TagRefused::TagNotKept,
        other => TagRefused::Unavailable(Box::new(other)),
    }
}

fn deprecate_refused(refused: DeprecationRefused) -> DeprecateRefused {
    match refused {
        DeprecationRefused::NotPermitted(_) => DeprecateRefused::NotPermitted,
        DeprecationRefused::Retired(_) => DeprecateRefused::Retired,
        DeprecationRefused::NotLocal(_) => DeprecateRefused::NotLocal,
        other => DeprecateRefused::Unavailable(Box::new(other)),
    }
}

fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> NpmRepositoriesUnavailable {
    NpmRepositoriesUnavailable(Box::new(error))
}

/// What the npm protocol answers for a download as it came out.
fn npm_tarball(downloaded: Downloaded) -> NpmTarball {
    match downloaded {
        Downloaded::Served(blob) => NpmTarball::Served {
            size: blob.size,
            content: blob.content,
        },
        Downloaded::Refused(refusal) => NpmTarball::Refused {
            rule: refusal.rule,
            denial: refusal.reference.as_str().to_owned(),
            explanation: refusal.explanation.map(String::from),
        },
        Downloaded::NotKept => NpmTarball::NotKept,
        Downloaded::Undecided(undecided) => undecided_tarball(undecided),
    }
}

/// The tarball npm is answered while policy has not decided it, asked again when policy says.
fn undecided_tarball(undecided: Undecided) -> NpmTarball {
    match undecided {
        Undecided::BeingEvaluated => NpmTarball::BeingEvaluated {
            retry_after: undecided.retry_after(),
        },
        Undecided::GivenUp(EvaluationStep::Composition) => NpmTarball::CompositionGivenUp,
        Undecided::GivenUp(EvaluationStep::Matching) => NpmTarball::MatchingGivenUp,
        Undecided::PolicyUnavailable => NpmTarball::PolicyUnavailable {
            retry_after: undecided.retry_after(),
        },
    }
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
        let (id, name) = (Uuid::now_v7(), format!("npm/{}", Uuid::now_v7().simple()));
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

    fn npm_repositories(pool: &PgPool) -> impl NpmRepositories {
        RegistryNpmRepositories::new(
            PostgresRepositories::new(pool.clone()),
            LocalAuthorisation::new(PostgresGrants::new(pool.clone())),
        )
    }

    async fn found(pool: &PgPool, name: &str) -> Option<FoundRepository> {
        npm_repositories(pool)
            .find(&Caller::anonymous(), name)
            .await
            .expect("the repositories answer")
    }

    async fn writable(pool: &PgPool, name: &str) -> bool {
        npm_repositories(pool)
            .writable(&Caller::anonymous(), name)
            .await
            .expect("the repositories answer")
    }

    #[tokio::test]
    async fn finds_an_npm_repository_the_caller_may_read() {
        let pool = pool().await;
        let name = kept(&pool, "npm", true).await;

        assert_eq!(
            found(&pool, &name).await,
            Some(FoundRepository::Readable(NpmRepository { name }))
        );
    }

    #[tokio::test]
    async fn finds_an_npm_repository_the_caller_may_not_read_as_unreadable() {
        let pool = pool().await;
        let unreadable = kept(&pool, "npm", false).await;

        assert_eq!(
            found(&pool, &unreadable).await,
            Some(FoundRepository::Unreadable)
        );
    }

    #[tokio::test]
    async fn finds_alike_no_repository_nobody_declared_and_no_oci_one() {
        let pool = pool().await;
        let oci = kept(&pool, "oci", true).await;

        assert_eq!(
            (
                found(&pool, "npm/undeclared").await,
                found(&pool, &oci).await
            ),
            (None, None)
        );
    }

    #[tokio::test]
    async fn refuses_a_write_to_an_npm_repository_nobody_may_write() {
        let pool = pool().await;
        let readable_only = kept(&pool, "npm", true).await;

        assert!(!writable(&pool, &readable_only).await);
    }

    #[tokio::test]
    async fn refuses_a_write_alike_to_an_unnamed_repository_no_repository_and_an_oci_one() {
        let pool = pool().await;
        let oci = kept(&pool, "oci", true).await;

        assert!(!writable(&pool, "Not A Name").await);
        assert!(!writable(&pool, "npm/undeclared").await);
        assert!(!writable(&pool, &oci).await);
    }

    #[test]
    fn maps_being_evaluated_to_a_tarball_being_evaluated_with_its_retry_after() {
        assert!(matches!(
            undecided_tarball(Undecided::BeingEvaluated),
            NpmTarball::BeingEvaluated { retry_after } if retry_after == Some(std::time::Duration::from_secs(5))
        ));
    }

    #[test]
    fn maps_an_evaluation_given_up_on_to_a_tarball_given_up_at_that_step() {
        assert!(matches!(
            undecided_tarball(Undecided::GivenUp(EvaluationStep::Composition)),
            NpmTarball::CompositionGivenUp
        ));
        assert!(matches!(
            undecided_tarball(Undecided::GivenUp(EvaluationStep::Matching)),
            NpmTarball::MatchingGivenUp
        ));
    }

    #[test]
    fn maps_policy_unavailable_to_a_tarball_policy_unavailable_with_its_retry_after() {
        assert!(matches!(
            undecided_tarball(Undecided::PolicyUnavailable),
            NpmTarball::PolicyUnavailable { retry_after } if retry_after == Some(std::time::Duration::from_secs(30))
        ));
    }
}

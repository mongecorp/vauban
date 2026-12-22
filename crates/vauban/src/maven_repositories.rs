//! The registry's declared repositories, as the Maven protocol reads them.

use vauban_ecosystem::application::port::{
    FoundMavenRepository, MavenRepositories, MavenRepositoriesUnavailable, MavenRepository,
};
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Authorisation, Caller, Reach};
use vauban_registry::application::port::{Repositories, RepositoryReading};
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;
use vauban_registry::infrastructure::postgres::PostgresRepositories;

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

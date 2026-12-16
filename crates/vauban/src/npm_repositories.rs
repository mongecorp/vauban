//! The registry's declared repositories, as the npm protocol reads them.

use vauban_ecosystem::application::port::{
    NpmRepositories, NpmRepositoriesUnavailable, NpmRepository,
};
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Authorisation, Caller, Reach};
use vauban_registry::application::port::{Repositories, RepositoryReading};
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;
use vauban_registry::infrastructure::postgres::PostgresRepositories;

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
    ) -> Result<Option<NpmRepository>, NpmRepositoriesUnavailable> {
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
        Ok(may_read.then(|| NpmRepository {
            name: name.to_string(),
        }))
    }
}

fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> NpmRepositoriesUnavailable {
    NpmRepositoriesUnavailable(Box::new(error))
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
            &PostgresPrincipals::new(pool.clone()),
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

    async fn found(pool: &PgPool, name: &str) -> Option<NpmRepository> {
        npm_repositories(pool)
            .find(&Caller::anonymous(), name)
            .await
            .expect("the repositories answer")
    }

    #[tokio::test]
    async fn finds_an_npm_repository_the_caller_may_read() {
        let pool = pool().await;
        let name = kept(&pool, "npm", true).await;

        assert_eq!(found(&pool, &name).await, Some(NpmRepository { name }));
    }

    #[tokio::test]
    async fn finds_alike_no_repository_nobody_declared_none_the_caller_may_not_read_and_no_oci_one()
    {
        let pool = pool().await;
        let unreadable = kept(&pool, "npm", false).await;
        let oci = kept(&pool, "oci", true).await;

        assert_eq!(
            (
                found(&pool, "npm/undeclared").await,
                found(&pool, &unreadable).await,
                found(&pool, &oci).await,
            ),
            (None, None, None)
        );
    }
}

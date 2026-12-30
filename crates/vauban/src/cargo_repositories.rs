//! The registry's declared repositories, as the Cargo protocol reads them.

use vauban_ecosystem::application::port::{
    CargoRepositories, CargoRepositoriesUnavailable, CargoRepository, FoundCargoRepository,
};
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Authorisation, Caller, Reach};
use vauban_registry::application::port::{Repositories, RepositoryReading};
use vauban_registry::infrastructure::authorised_reading::AuthorisedReading;
use vauban_registry::infrastructure::postgres::PostgresRepositories;

/// The Cargo repositories the registry declared, as far as a caller may read them.
pub struct RegistryCargoRepositories<Z> {
    repositories: PostgresRepositories,
    reading: AuthorisedReading<Z>,
}

impl<Z> RegistryCargoRepositories<Z> {
    pub fn new(repositories: PostgresRepositories, authorisation: Z) -> Self {
        Self {
            repositories,
            reading: AuthorisedReading::new(authorisation),
        }
    }
}

impl<Z: Authorisation + Reach> CargoRepositories for RegistryCargoRepositories<Z> {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<FoundCargoRepository>, CargoRepositoriesUnavailable> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let found = self.repositories.find(&name).await.map_err(unavailable)?;
        let Some(repository) = found.filter(|found| found.ecosystem() == Ecosystem::Cargo) else {
            return Ok(None);
        };
        let may_read = self
            .reading
            .may_read(caller, repository.authority())
            .await
            .map_err(unavailable)?;
        Ok(Some(match may_read {
            true => FoundCargoRepository::Readable(CargoRepository {
                name: name.to_string(),
            }),
            false => FoundCargoRepository::Unreadable,
        }))
    }
}

fn unavailable(
    error: impl std::error::Error + Send + Sync + 'static,
) -> CargoRepositoriesUnavailable {
    CargoRepositoriesUnavailable(Box::new(error))
}

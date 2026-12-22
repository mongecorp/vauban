//! The registry's declared repositories, as the other contexts look them up.

use vauban_identity::application::{IdentityStoreError, RepositoryDirectory};
use vauban_policy::application::port::{RepositoryNames, RepositoryNamesError};
use vauban_provenance::application::port::{RepositoriesUnavailable, RepositoryAuthorities};
use vauban_registry::application::port::{Repositories, RepositoriesError};
use vauban_registry::domain::RepositoryId;
use vauban_registry::infrastructure::postgres::PostgresRepositories;

/// The registry's declared repositories, as the names a token's scope may give.
pub struct DeclaredRepositories(pub PostgresRepositories);

impl RepositoryDirectory for DeclaredRepositories {
    async fn id_of(&self, name: &str) -> Result<Option<uuid::Uuid>, IdentityStoreError> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let found = self.0.find(&name).await.map_err(directory_error)?;
        Ok(found
            .filter(|repository| repository.declared_by().is_none())
            .map(|repository| repository.id().as_uuid()))
    }

    async fn name_of(&self, id: uuid::Uuid) -> Result<Option<String>, IdentityStoreError> {
        let name = self
            .0
            .name_of(RepositoryId::from_uuid(id))
            .await
            .map_err(directory_error)?;
        Ok(name.map(|name| name.to_string()))
    }

    async fn declared(&self) -> Result<Vec<(uuid::Uuid, String)>, IdentityStoreError> {
        let declared = self.0.declared().await.map_err(directory_error)?;
        Ok(declared
            .into_iter()
            .map(|(id, name)| (id.as_uuid(), name.to_string()))
            .collect())
    }
}

impl RepositoryAuthorities for DeclaredRepositories {
    async fn authority_named(
        &self,
        name: &str,
    ) -> Result<Option<uuid::Uuid>, RepositoriesUnavailable> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let found = self
            .0
            .find(&name)
            .await
            .map_err(|error| RepositoriesUnavailable(Box::new(error)))?;
        Ok(found
            .filter(|repository| repository.declared_by().is_none())
            .map(|repository| repository.id().as_uuid()))
    }
}

impl RepositoryNames for DeclaredRepositories {
    async fn declared(&self) -> Result<Vec<(uuid::Uuid, String)>, RepositoryNamesError> {
        let declared = self
            .0
            .declared()
            .await
            .map_err(|error| RepositoryNamesError(Box::new(error)))?;
        Ok(declared
            .into_iter()
            .map(|(id, name)| (id.as_uuid(), name.to_string()))
            .collect())
    }
}

fn directory_error(error: RepositoriesError) -> IdentityStoreError {
    IdentityStoreError(error.to_string())
}

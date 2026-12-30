//! The registry's declared repositories, as the other contexts look them up.

use vauban_ecosystem::contract::Ecosystem;
use vauban_identity::application::{
    DeclaredMember, DeclaredRepository, IdentityStoreError, RepositoryDirectory,
};
use vauban_identity::domain::{ClientEcosystem, RepositoryShape};
use vauban_policy::application::port::{
    ReachedRepositories, RepositoryNames, RepositoryNamesError,
};
use vauban_provenance::application::port::{
    RepositoriesUnavailable, RepositoryAuthorities, RepositoryNames as TrustingRepositoryNames,
};
use vauban_registry::application::port::{Repositories, RepositoriesError};
use vauban_registry::application::reached;
use vauban_registry::domain::{Repository, RepositoryId, RepositoryKind, ResolutionOrder};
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

    async fn declared(&self) -> Result<Vec<DeclaredRepository>, IdentityStoreError> {
        let listed = self.0.listed().await.map_err(directory_error)?;
        Ok(listed
            .iter()
            .map(|repository| DeclaredRepository {
                id: repository.id().as_uuid(),
                name: repository.name().to_string(),
                ecosystem: client_ecosystem(repository.ecosystem()),
                shape: repository_shape(repository.kind()),
                members: members_of(&listed, repository),
                is_in_service: !repository.is_retired(),
            })
            .collect())
    }
}

/// A virtual repository's members among `listed`, in the order a pull resolves through them.
fn members_of(listed: &[Repository], repository: &Repository) -> Vec<DeclaredMember> {
    let named = repository
        .members()
        .iter()
        .filter_map(|member| listed.iter().find(|kept| kept.name() == member))
        .cloned()
        .collect();
    ResolutionOrder::new(named)
        .repositories()
        .iter()
        .map(|member| DeclaredMember {
            name: member.name().to_string(),
            authority: member.authority().as_uuid(),
            authority_name: listed
                .iter()
                .find(|kept| kept.id() == member.authority())
                .map_or_else(|| member.name().to_string(), |kept| kept.name().to_string()),
        })
        .collect()
}

fn client_ecosystem(ecosystem: Ecosystem) -> ClientEcosystem {
    match ecosystem {
        Ecosystem::Oci => ClientEcosystem::Oci,
        Ecosystem::Npm => ClientEcosystem::Npm,
        Ecosystem::Maven => ClientEcosystem::Maven,
        Ecosystem::Cargo => ClientEcosystem::Cargo,
    }
}

fn repository_shape(kind: RepositoryKind) -> RepositoryShape {
    match kind {
        RepositoryKind::Local => RepositoryShape::Local,
        RepositoryKind::Remote => RepositoryShape::Remote,
        RepositoryKind::Virtual => RepositoryShape::Virtual,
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

impl ReachedRepositories for DeclaredRepositories {
    async fn authority_of(&self, name: &str) -> Result<Option<uuid::Uuid>, RepositoryNamesError> {
        let Ok(name) = name.parse() else {
            return Ok(None);
        };
        let reached = reached(&self.0, &name).await;
        let reached = reached.map_err(|error| RepositoryNamesError(Box::new(error)))?;
        Ok(reached.map(|repository| repository.authority().as_uuid()))
    }
}

impl TrustingRepositoryNames for DeclaredRepositories {
    async fn name_of(
        &self,
        authority: uuid::Uuid,
    ) -> Result<Option<String>, RepositoriesUnavailable> {
        let name = self
            .0
            .name_of(RepositoryId::from_uuid(authority))
            .await
            .map_err(|error| RepositoriesUnavailable(Box::new(error)))?;
        Ok(name.map(|name| name.to_string()))
    }
}

fn directory_error(error: RepositoriesError) -> IdentityStoreError {
    IdentityStoreError(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(name: &str) -> Repository {
        Repository::local(name.parse().expect("a repository name"), Ecosystem::Oci)
    }

    fn remote(name: &str) -> Repository {
        let upstream = "registry-1.docker.io".parse().expect("an upstream");
        Repository::remote(
            name.parse().expect("a repository name"),
            Ecosystem::Oci,
            upstream,
        )
    }

    #[test]
    fn names_a_virtual_repository_s_members_as_a_pull_resolves_through_them_each_under_its_authority()
     {
        let (hub, team) = (remote("dockerhub"), local("team"));
        let docker = Repository::virtual_over(
            "docker".parse().expect("a repository name"),
            Ecosystem::Oci,
            vec![hub.name().clone(), team.name().clone()],
        );
        let listed = vec![docker.clone(), hub.clone(), team.clone()];

        let members: Vec<_> = members_of(&listed, &docker)
            .into_iter()
            .map(|member| (member.name, member.authority, member.authority_name))
            .collect();

        assert_eq!(
            members,
            [
                ("team".to_owned(), team.id().as_uuid(), "team".to_owned()),
                (
                    "dockerhub".to_owned(),
                    hub.id().as_uuid(),
                    "dockerhub".to_owned()
                ),
            ]
        );
    }
}

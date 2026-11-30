use vauban_ecosystem::contract::Ecosystem;

use super::RepositoryName;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RepositoryId(uuid::Uuid);

impl RepositoryId {
    pub fn from_uuid(uuid: uuid::Uuid) -> Self {
        Self(uuid)
    }

    pub fn as_uuid(&self) -> uuid::Uuid {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryKind {
    /// Hosts the artefacts pushed to it.
    Local,
}

/// A named namespace holding artefacts: the unit policy attaches to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    id: RepositoryId,
    name: RepositoryName,
    kind: RepositoryKind,
    ecosystem: Ecosystem,
    is_enforcement_enabled: bool,
}

impl Repository {
    pub fn local(name: RepositoryName, ecosystem: Ecosystem) -> Self {
        Self {
            id: RepositoryId(uuid::Uuid::now_v7()),
            name,
            kind: RepositoryKind::Local,
            ecosystem,
            is_enforcement_enabled: false,
        }
    }

    /// Rebuilds a repository already kept, exactly as it was.
    pub fn restore(
        id: RepositoryId,
        name: RepositoryName,
        kind: RepositoryKind,
        ecosystem: Ecosystem,
        is_enforcement_enabled: bool,
    ) -> Self {
        Self {
            id,
            name,
            kind,
            ecosystem,
            is_enforcement_enabled,
        }
    }

    pub fn id(&self) -> RepositoryId {
        self.id
    }

    pub fn name(&self) -> &RepositoryName {
        &self.name
    }

    pub fn kind(&self) -> RepositoryKind {
        self.kind
    }

    pub fn ecosystem(&self) -> Ecosystem {
        self.ecosystem
    }

    pub fn is_enforcement_enabled(&self) -> bool {
        self.is_enforcement_enabled
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_repository() -> Repository {
        Repository::local("library/nginx".parse().unwrap(), Ecosystem::Oci)
    }

    #[test]
    fn a_local_repository_hosts_artefacts_of_its_ecosystem_under_its_name() {
        let repository = local_repository();
        assert_eq!(repository.kind(), RepositoryKind::Local);
        assert_eq!(repository.ecosystem(), Ecosystem::Oci);
        assert_eq!(repository.name().to_string(), "library/nginx");
    }

    #[test]
    fn a_new_repository_does_not_enforce_policy() {
        assert!(!local_repository().is_enforcement_enabled());
    }

    #[test]
    fn two_repositories_never_share_an_identity() {
        assert_ne!(local_repository().id(), local_repository().id());
    }
}

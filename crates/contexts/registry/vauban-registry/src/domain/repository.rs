use vauban_ecosystem::contract::Ecosystem;

use super::{RepositoryName, RepositoryRules, Upstream};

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
    /// Pulls through from an upstream, and keeps what it pulled.
    Remote,
    /// Resolves through an ordered group of local and remote repositories.
    Virtual,
}

/// A named namespace holding artefacts: the unit policy attaches to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repository {
    id: RepositoryId,
    name: RepositoryName,
    kind: RepositoryKind,
    ecosystem: Ecosystem,
    is_enforcement_enabled: bool,
    upstream: Option<Upstream>,
    members: Vec<RepositoryName>,
    rules: RepositoryRules,
}

impl Repository {
    pub fn local(name: RepositoryName, ecosystem: Ecosystem) -> Self {
        Self {
            id: RepositoryId(uuid::Uuid::now_v7()),
            name,
            kind: RepositoryKind::Local,
            ecosystem,
            is_enforcement_enabled: false,
            upstream: None,
            members: Vec::new(),
            rules: RepositoryRules::default(),
        }
    }

    pub fn remote(name: RepositoryName, ecosystem: Ecosystem, upstream: Upstream) -> Self {
        Self {
            kind: RepositoryKind::Remote,
            upstream: Some(upstream),
            ..Self::local(name, ecosystem)
        }
    }

    pub fn virtual_over(
        name: RepositoryName,
        ecosystem: Ecosystem,
        members: Vec<RepositoryName>,
    ) -> Self {
        Self {
            kind: RepositoryKind::Virtual,
            members,
            ..Self::local(name, ecosystem)
        }
    }

    /// Rebuilds a repository already kept, exactly as it was.
    pub fn restore(
        id: RepositoryId,
        name: RepositoryName,
        kind: RepositoryKind,
        ecosystem: Ecosystem,
        is_enforcement_enabled: bool,
        upstream: Option<Upstream>,
        members: Vec<RepositoryName>,
    ) -> Self {
        Self {
            id,
            name,
            kind,
            ecosystem,
            is_enforcement_enabled,
            upstream,
            members,
            rules: RepositoryRules::default(),
        }
    }

    /// The same repository under `rules`.
    pub fn with_rules(self, rules: RepositoryRules) -> Self {
        Self { rules, ..self }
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

    /// What a remote repository pulls through from; none for a local one.
    pub fn upstream(&self) -> Option<&Upstream> {
        self.upstream.as_ref()
    }

    /// The names a virtual repository resolves through, as declared; none for another kind.
    pub fn members(&self) -> &[RepositoryName] {
        &self.members
    }

    pub fn rules(&self) -> RepositoryRules {
        self.rules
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
    fn a_remote_repository_pulls_through_from_its_upstream() {
        let upstream: Upstream = "registry-1.docker.io".parse().unwrap();
        let repository = Repository::remote(
            "dockerhub".parse().unwrap(),
            Ecosystem::Oci,
            upstream.clone(),
        );
        assert_eq!(repository.kind(), RepositoryKind::Remote);
        assert_eq!(repository.upstream(), Some(&upstream));
    }

    #[test]
    fn a_virtual_repository_groups_its_members_in_declared_order() {
        let members: Vec<RepositoryName> =
            vec!["dockerhub".parse().unwrap(), "team".parse().unwrap()];
        let repository =
            Repository::virtual_over("docker".parse().unwrap(), Ecosystem::Oci, members.clone());
        assert_eq!(repository.kind(), RepositoryKind::Virtual);
        assert_eq!(repository.members(), members);
        assert_eq!(repository.upstream(), None);
    }

    #[test]
    fn two_repositories_never_share_an_identity() {
        assert_ne!(local_repository().id(), local_repository().id());
    }
}

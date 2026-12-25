use std::fmt;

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

impl fmt::Display for RepositoryKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Local => "local",
            Self::Remote => "remote",
            Self::Virtual => "virtual",
        })
    }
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
    declared_by: Option<RepositoryId>,
    is_retired: bool,
    /// Whether the declared repository it was reached below is immutable.
    is_immutable_above: bool,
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
            declared_by: None,
            is_retired: false,
            is_immutable_above: false,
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
            declared_by: None,
            is_retired: false,
            is_immutable_above: false,
        }
    }

    /// The same repository, reached below `declared`, answering to its authority, enforcing
    /// and retired as it is.
    pub fn below(self, declared: &Repository) -> Self {
        Self {
            declared_by: Some(declared.authority()),
            is_enforcement_enabled: declared.is_enforcement_enabled,
            is_retired: declared.is_retired,
            is_immutable_above: declared.rules.is_immutable,
            ..self
        }
    }

    /// The same repository, below a declared one that is immutable or not.
    pub fn with_immutable_above(self, is_immutable_above: bool) -> Self {
        Self {
            is_immutable_above,
            ..self
        }
    }

    /// Whether its tags never follow their upstream: it is immutable, or reached below a declared
    /// repository that is.
    pub fn are_tags_immutable(&self) -> bool {
        self.rules.is_immutable || self.is_immutable_above
    }

    /// The declared repository whose grants decide who may use this one: itself, unless it was
    /// reached below a declared remote or virtual repository.
    pub fn authority(&self) -> RepositoryId {
        self.declared_by.unwrap_or(self.id)
    }

    /// The declared repository this one was reached below, if any.
    pub fn declared_by(&self) -> Option<RepositoryId> {
        self.declared_by
    }

    /// The same repository, answering to the declared one it was kept below, if any.
    pub fn with_declared_by(self, declared_by: Option<RepositoryId>) -> Self {
        Self {
            declared_by,
            ..self
        }
    }

    /// The same repository under `rules`.
    pub fn with_rules(self, rules: RepositoryRules) -> Self {
        Self { rules, ..self }
    }

    /// The same repository, retired or returned to service.
    pub fn with_retirement(self, is_retired: bool) -> Self {
        Self { is_retired, ..self }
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

    /// The upstream it fetches what it does not hold from; none once retired.
    pub fn fetches_from(&self) -> Option<&Upstream> {
        self.upstream().filter(|_| !self.is_retired)
    }

    /// The names a virtual repository resolves through, as declared; none for another kind.
    pub fn members(&self) -> &[RepositoryName] {
        &self.members
    }

    pub fn rules(&self) -> RepositoryRules {
        self.rules
    }

    /// No longer declared: kept as it was, read-only.
    pub fn is_retired(&self) -> bool {
        self.is_retired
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

    fn dockerhub() -> Repository {
        Repository::remote(
            "dockerhub".parse().unwrap(),
            Ecosystem::Oci,
            "registry-1.docker.io".parse().unwrap(),
        )
    }

    #[test]
    fn a_declared_repository_is_its_own_authority() {
        let repository = local_repository();
        assert_eq!(repository.authority(), repository.id());
    }

    #[test]
    fn a_repository_below_a_declared_one_answers_to_the_declared_one() {
        let declared = dockerhub();
        let below = Repository::remote(
            "dockerhub/library/alpine".parse().unwrap(),
            Ecosystem::Oci,
            "registry-1.docker.io/library/alpine".parse().unwrap(),
        )
        .below(&declared);
        assert_eq!(below.authority(), declared.id());
    }

    #[test]
    fn a_repository_below_one_below_answers_to_the_first_declared() {
        let declared = dockerhub();
        let middle = local_repository().below(&declared);
        assert_eq!(local_repository().below(&middle).authority(), declared.id());
    }

    #[test]
    fn a_repository_below_a_declared_one_enforces_as_the_declared_one_does() {
        let declared = Repository::restore(
            RepositoryId(uuid::Uuid::now_v7()),
            "dockerhub".parse().unwrap(),
            RepositoryKind::Remote,
            Ecosystem::Oci,
            true,
            Some("registry-1.docker.io".parse().unwrap()),
            Vec::new(),
        );
        assert!(local_repository().below(&declared).is_enforcement_enabled());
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
    fn a_retired_remote_names_its_upstream_and_fetches_nothing_from_it() {
        let upstream: Upstream = "registry-1.docker.io".parse().unwrap();
        let retired = Repository::remote(
            "dockerhub".parse().unwrap(),
            Ecosystem::Oci,
            upstream.clone(),
        )
        .with_retirement(true);
        assert_eq!(
            (retired.upstream(), retired.fetches_from()),
            (Some(&upstream), None)
        );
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

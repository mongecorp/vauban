use super::{Repository, RepositoryKind};

/// The order a virtual repository resolves through: local before remote, always, and not
/// operator-reversible (SAD T4, amendment V-G).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionOrder(Vec<Repository>);

impl ResolutionOrder {
    /// Orders the repositories a virtual one's members name, keeping the declared order within
    /// each kind; a virtual repository is never a member.
    pub fn new(candidates: Vec<Repository>) -> Self {
        let (locals, others): (Vec<_>, Vec<_>) = candidates
            .into_iter()
            .partition(|candidate| candidate.kind() == RepositoryKind::Local);
        let remotes = others
            .into_iter()
            .filter(|candidate| candidate.kind() == RepositoryKind::Remote);
        Self(locals.into_iter().chain(remotes).collect())
    }

    pub fn repositories(&self) -> &[Repository] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use vauban_ecosystem::contract::Ecosystem;

    use super::*;

    fn local(name: &str) -> Repository {
        Repository::local(name.parse().unwrap(), Ecosystem::Oci)
    }

    fn remote(name: &str) -> Repository {
        let upstream = "registry-1.docker.io".parse().unwrap();
        Repository::remote(name.parse().unwrap(), Ecosystem::Oci, upstream)
    }

    fn names(order: &ResolutionOrder) -> Vec<String> {
        order
            .repositories()
            .iter()
            .map(|repository| repository.name().to_string())
            .collect()
    }

    #[test]
    fn locals_resolve_before_remotes_whatever_order_they_were_declared_in() {
        let order = ResolutionOrder::new(vec![remote("dockerhub/app"), local("team/app")]);
        assert_eq!(names(&order), ["team/app", "dockerhub/app"]);
    }

    #[test]
    fn keeps_the_declared_order_among_repositories_of_one_kind() {
        let order = ResolutionOrder::new(vec![
            remote("quay/app"),
            local("team/app"),
            remote("dockerhub/app"),
            local("platform/app"),
        ]);
        assert_eq!(
            names(&order),
            ["team/app", "platform/app", "quay/app", "dockerhub/app"]
        );
    }

    #[test]
    fn never_resolves_through_another_virtual_repository() {
        let nested = Repository::virtual_over(
            "docker/app".parse().unwrap(),
            Ecosystem::Oci,
            vec!["team/app".parse().unwrap()],
        );
        let order = ResolutionOrder::new(vec![nested, local("team/app")]);
        assert_eq!(names(&order), ["team/app"]);
    }
}

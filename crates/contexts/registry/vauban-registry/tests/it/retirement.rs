use std::sync::Mutex;

use std::collections::HashMap;

use crate::oci::{Accounted, RecordingTrail};
use vauban_ecosystem::contract::Ecosystem;
use vauban_registry::application::port::{Repositories, RepositoriesError};
use vauban_registry::application::retire_undeclared_repositories;
use vauban_registry::domain::Upstream;
use vauban_registry::domain::{
    DeclaredKind, Repository, RepositoryDeclaration, RepositoryId, RepositoryName, RepositoryRules,
    UpstreamOutcome, UpstreamStanding,
};

fn name(text: &str) -> RepositoryName {
    text.parse().expect("a repository name")
}

fn kept(text: &str) -> Repository {
    Repository::local(name(text), Ecosystem::Oci)
}

fn declared(text: &str) -> RepositoryDeclaration {
    RepositoryDeclaration {
        name: name(text),
        kind: DeclaredKind::Local,
        ecosystem: Ecosystem::Oci,
        rules: RepositoryRules::default(),
        is_anonymous_readable: false,
        grants: Vec::new(),
    }
}

/// The repositories kept, retired or not as the use case leaves them.
struct Kept(Mutex<Vec<Repository>>);

impl Kept {
    fn holding(repositories: Vec<Repository>) -> Self {
        Self(Mutex::new(repositories))
    }

    fn is_retired(&self, text: &str) -> bool {
        self.0
            .lock()
            .expect("an unpoisoned store")
            .iter()
            .find(|kept| kept.name() == &name(text))
            .expect("kept")
            .is_retired()
    }

    fn set_retirement(&self, wanted: &RepositoryName, is_retired: bool) {
        let mut kept = self.0.lock().expect("an unpoisoned store");
        for repository in kept.iter_mut() {
            if repository.name() == wanted {
                *repository = repository.clone().with_retirement(is_retired);
            }
        }
    }
}

impl Repositories for Kept {
    async fn create(&self, _: &Repository) -> Result<(), RepositoriesError> {
        unreachable!("retirement creates nothing")
    }

    async fn find(&self, wanted: &RepositoryName) -> Result<Option<Repository>, RepositoriesError> {
        let kept = self.0.lock().expect("an unpoisoned store");
        Ok(kept.iter().find(|kept| kept.name() == wanted).cloned())
    }

    async fn retained(&self) -> Result<Vec<Repository>, RepositoriesError> {
        unreachable!("retirement applies no retention")
    }

    async fn set_rules(
        &self,
        _: &RepositoryName,
        _: RepositoryRules,
    ) -> Result<(), RepositoriesError> {
        unreachable!("retirement changes no rule")
    }

    async fn listed(&self) -> Result<Vec<Repository>, RepositoriesError> {
        Ok(self.0.lock().expect("an unpoisoned store").clone())
    }

    async fn record_upstream(
        &self,
        _: RepositoryId,
        _: UpstreamOutcome,
    ) -> Result<(), RepositoriesError> {
        unreachable!("retirement records no upstream outcome")
    }

    async fn upstream_standing(
        &self,
        _: RepositoryId,
    ) -> Result<UpstreamStanding, RepositoriesError> {
        unreachable!("retirement asks no upstream")
    }

    async fn upstream_standings(
        &self,
    ) -> Result<HashMap<RepositoryId, UpstreamStanding>, RepositoriesError> {
        unreachable!("no repository is listed here")
    }

    async fn enable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("retirement enforces nothing")
    }

    async fn disable_enforcement(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("retirement enforces nothing")
    }

    async fn retire(&self, retired: &RepositoryName) -> Result<(), RepositoriesError> {
        self.set_retirement(retired, true);
        Ok(())
    }

    async fn unretire(&self, declared: &RepositoryName) -> Result<(), RepositoriesError> {
        self.set_retirement(declared, false);
        Ok(())
    }

    async fn declare_itself(&self, _: &RepositoryName) -> Result<(), RepositoriesError> {
        unreachable!("retirement declares nothing")
    }

    async fn set_upstream(
        &self,
        _: &RepositoryName,
        _: &Upstream,
    ) -> Result<(), RepositoriesError> {
        unreachable!("no upstream is declared here")
    }

    async fn set_members(
        &self,
        _: &RepositoryName,
        _: &[RepositoryName],
    ) -> Result<(), RepositoriesError> {
        unreachable!("no members are declared here")
    }
}

#[tokio::test]
async fn retires_a_repository_its_declaration_no_longer_names() {
    let repositories = Kept::holding(vec![kept("team/app"), kept("team/old")]);
    let trail = RecordingTrail::default();

    retire_undeclared_repositories(&repositories, &trail, &[declared("team/app")])
        .await
        .unwrap();

    assert!(repositories.is_retired("team/old"));
    assert!(!repositories.is_retired("team/app"));
}

#[tokio::test]
async fn accounts_for_a_retirement_on_the_declarations_behalf() {
    let repositories = Kept::holding(vec![kept("team/old")]);
    let trail = RecordingTrail::default();

    retire_undeclared_repositories(&repositories, &trail, &[])
        .await
        .unwrap();

    assert_eq!(
        trail.accounted(),
        [Accounted::RetirementDeclared {
            repository: "team/old".to_owned(),
            is_retired: true,
        }]
    );
}

#[tokio::test]
async fn returns_a_retired_repository_to_service_once_declared_again() {
    let repositories = Kept::holding(vec![kept("team/back").with_retirement(true)]);
    let trail = RecordingTrail::default();

    retire_undeclared_repositories(&repositories, &trail, &[declared("team/back")])
        .await
        .unwrap();

    assert!(!repositories.is_retired("team/back"));
    assert_eq!(
        trail.accounted(),
        [Accounted::RetirementDeclared {
            repository: "team/back".to_owned(),
            is_retired: false,
        }]
    );
}

#[tokio::test]
async fn accounts_for_nothing_when_no_repository_changes() {
    let repositories = Kept::holding(vec![
        kept("team/app"),
        kept("team/old").with_retirement(true),
    ]);
    let trail = RecordingTrail::default();

    retire_undeclared_repositories(&repositories, &trail, &[declared("team/app")])
        .await
        .unwrap();

    assert_eq!(trail.accounted(), []);
}

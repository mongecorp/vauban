//! What a principal reaches, listed from one read per action however many repositories the
//! registry declares.

use std::sync::atomic::{AtomicUsize, Ordering};

use uuid::Uuid;
use vauban_identity::application::{
    DeclaredRepository, IdentityStoreError, RepositoryDirectory, reachable_repositories,
};
use vauban_identity::domain::{ClientEcosystem, RepositoryShape};
use vauban_identity_contract::{Action, AuthorisationError, PrincipalId, Reach};

const DECLARED: usize = 1_000;

/// A thousand declared repositories, named in the order they were declared.
struct Declared(Vec<DeclaredRepository>);

impl Declared {
    fn many() -> Self {
        Self(
            (0..DECLARED)
                .map(|index| DeclaredRepository {
                    id: Uuid::now_v7(),
                    name: format!("team/{index:04}"),
                    ecosystem: ClientEcosystem::Oci,
                    shape: RepositoryShape::Local,
                    members: Vec::new(),
                    is_in_service: true,
                })
                .collect(),
        )
    }
}

impl RepositoryDirectory for Declared {
    async fn id_of(&self, _: &str) -> Result<Option<Uuid>, IdentityStoreError> {
        Ok(None)
    }

    async fn name_of(&self, _: Uuid) -> Result<Option<String>, IdentityStoreError> {
        Ok(None)
    }

    async fn declared(&self) -> Result<Vec<DeclaredRepository>, IdentityStoreError> {
        Ok(self.0.clone())
    }
}

/// Reaches the first repository to read and the second to write, and counts how often it is asked.
struct Counted {
    readable: Uuid,
    writable: Uuid,
    asked: AtomicUsize,
}

impl Reach for Counted {
    async fn reached(
        &self,
        _: PrincipalId,
        action: Action,
    ) -> Result<Vec<Uuid>, AuthorisationError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Ok(match action {
            Action::Read => vec![self.readable],
            Action::Write => vec![self.writable],
            _ => vec![],
        })
    }
}

fn reaching(declared: &Declared) -> Counted {
    Counted {
        readable: declared.0[0].id,
        writable: declared.0[1].id,
        asked: AtomicUsize::new(0),
    }
}

#[tokio::test]
async fn lists_what_a_principal_reaches_asking_once_per_action() {
    let declared = Declared::many();
    let reach = reaching(&declared);

    reachable_repositories(&declared, &reach, PrincipalId::ANONYMOUS)
        .await
        .unwrap();

    assert_eq!(reach.asked.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn lists_each_reached_repository_by_name_with_what_it_may_do_there() {
    let declared = Declared::many();
    let reach = reaching(&declared);

    let reachable = reachable_repositories(&declared, &reach, PrincipalId::ANONYMOUS)
        .await
        .unwrap();

    let listed: Vec<_> = reachable
        .iter()
        .map(|reached| (reached.repository.as_str(), reached.actions.clone()))
        .collect();
    assert_eq!(
        listed,
        vec![
            ("team/0000", vec![Action::Read]),
            ("team/0001", vec![Action::Write])
        ]
    );
}

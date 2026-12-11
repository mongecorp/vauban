//! Where a caller may grant a waiver, listed from one reach however many repositories the
//! registry declares.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use uuid::Uuid;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_policy::application::port::{
    RepositoryNames, RepositoryNamesError, WaiverAccess, WaiverAccessError,
};
use vauban_policy::application::waivable_repositories;

const DECLARED: usize = 1_000;

/// A thousand declared repositories, named in the order they were declared.
struct Declared(Vec<(Uuid, String)>);

impl Declared {
    fn many() -> Self {
        Self(
            (0..DECLARED)
                .map(|index| (Uuid::now_v7(), format!("team/{index:04}")))
                .collect(),
        )
    }
}

impl RepositoryNames for Declared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        Ok(self.0.clone())
    }
}

/// May waive in the repositories it is given, and counts how it was asked.
struct Waiving {
    authorities: Vec<Uuid>,
    asked_one_by_one: AtomicUsize,
    asked_for_all: AtomicUsize,
}

impl Waiving {
    fn in_(authorities: Vec<Uuid>) -> Self {
        Self {
            authorities,
            asked_one_by_one: AtomicUsize::new(0),
            asked_for_all: AtomicUsize::new(0),
        }
    }
}

impl WaiverAccess for Waiving {
    async fn may_read(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        Ok(true)
    }

    async fn may_waive(&self, _: &Caller, authority: Uuid) -> Result<bool, WaiverAccessError> {
        self.asked_one_by_one.fetch_add(1, Ordering::SeqCst);
        Ok(self.authorities.contains(&authority))
    }

    async fn waivable(&self, _: &Caller) -> Result<Vec<Uuid>, WaiverAccessError> {
        self.asked_for_all.fetch_add(1, Ordering::SeqCst);
        Ok(self.authorities.clone())
    }

    async fn readable_among(
        &self,
        _: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        Ok(authorities.iter().copied().collect())
    }

    async fn waivable_among(
        &self,
        _: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        Ok(authorities
            .iter()
            .filter(|authority| self.authorities.contains(authority))
            .copied()
            .collect())
    }
}

fn someone() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(Uuid::now_v7()))
}

#[tokio::test]
async fn lists_where_the_caller_may_waive_asking_once_however_many_are_declared() {
    let declared = Declared::many();
    let access = Waiving::in_(vec![declared.0[3].0]);

    waivable_repositories(&access, &declared, &someone())
        .await
        .unwrap();

    assert_eq!(
        (
            access.asked_for_all.load(Ordering::SeqCst),
            access.asked_one_by_one.load(Ordering::SeqCst),
        ),
        (1, 0)
    );
}

#[tokio::test]
async fn lists_by_name_only_the_declared_repositories_the_caller_may_waive_in() {
    let declared = Declared::many();
    let access = Waiving::in_(vec![declared.0[7].0, declared.0[2].0, Uuid::now_v7()]);

    let waivable = waivable_repositories(&access, &declared, &someone())
        .await
        .unwrap();

    assert_eq!(waivable, vec!["team/0002", "team/0007"]);
}

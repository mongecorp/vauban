//! The register as a caller may read it, decided in one batch per question, however many
//! waivers it holds.

use std::collections::HashSet;
use std::sync::Mutex;

use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_policy::application::port::{
    RepositoryNames, RepositoryNamesError, WaiverAccess, WaiverAccessError, WaiverRegister,
    WaiversError,
};
use vauban_policy::application::readable_waivers;
use vauban_policy::domain::{RegisteredWaiver, Waiver, WaiverRequest, WaiverScope};

const NOW: OffsetDateTime = datetime!(2026-12-11 12:00 UTC);
const REPOSITORIES: usize = 10;
const WAIVERS_EACH: usize = 100;

struct Undeclared;

impl RepositoryNames for Undeclared {
    async fn declared(&self) -> Result<Vec<(Uuid, String)>, RepositoryNamesError> {
        Ok(Vec::new())
    }
}

/// A register of [`WAIVERS_EACH`] waivers in each of [`REPOSITORIES`] repositories.
struct Registered(Vec<RegisteredWaiver>);

impl Registered {
    fn many(authorities: &[Uuid]) -> Self {
        Self(
            authorities
                .iter()
                .flat_map(|authority| (0..WAIVERS_EACH).map(|_| in_force(*authority)))
                .collect(),
        )
    }
}

impl WaiverRegister for Registered {
    async fn register(&self) -> Result<Vec<RegisteredWaiver>, WaiversError> {
        Ok(self.0.clone())
    }

    async fn registered(&self, id: Uuid) -> Result<Option<RegisteredWaiver>, WaiversError> {
        Ok(self.0.iter().find(|kept| kept.waiver.id == id).cloned())
    }
}

fn in_force(authority: Uuid) -> RegisteredWaiver {
    let waiver = Waiver::grant(
        WaiverRequest {
            advisory: "CVE-2026-1234".to_owned(),
            scope: WaiverScope::Component {
                component: "pkg:npm/left-pad@1.0.0".to_owned(),
            },
            authority,
            justification: "Not reachable from the service".to_owned(),
            expires_at: NOW + Duration::days(7),
        },
        NOW,
    )
    .expect("a justified waiver within the cap");
    RegisteredWaiver {
        waiver,
        ended: None,
    }
}

/// May read and waive everywhere, and records how it was asked.
#[derive(Default)]
struct Asked {
    one_by_one: Mutex<usize>,
    together: Mutex<Vec<usize>>,
}

impl WaiverAccess for Asked {
    async fn may_read(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        *self.one_by_one.lock().expect("not poisoned") += 1;
        Ok(true)
    }

    async fn may_waive(&self, _: &Caller, _: Uuid) -> Result<bool, WaiverAccessError> {
        *self.one_by_one.lock().expect("not poisoned") += 1;
        Ok(true)
    }

    async fn waivable(&self, _: &Caller) -> Result<Vec<Uuid>, WaiverAccessError> {
        Ok(Vec::new())
    }

    async fn readable_among(
        &self,
        _: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        self.together
            .lock()
            .expect("not poisoned")
            .push(authorities.len());
        Ok(authorities.iter().copied().collect())
    }

    async fn waivable_among(
        &self,
        _: &Caller,
        authorities: &[Uuid],
    ) -> Result<HashSet<Uuid>, WaiverAccessError> {
        self.together
            .lock()
            .expect("not poisoned")
            .push(authorities.len());
        Ok(authorities.iter().copied().collect())
    }
}

#[tokio::test]
async fn lists_the_register_asking_about_each_repository_once_and_together() {
    let authorities: Vec<Uuid> = (0..REPOSITORIES).map(|_| Uuid::now_v7()).collect();
    let access = Asked::default();
    let caller = Caller::unscoped(PrincipalId::from_uuid(Uuid::now_v7()));

    readable_waivers(
        &Registered::many(&authorities),
        &access,
        &Undeclared,
        &caller,
    )
    .await
    .unwrap();

    assert_eq!(
        (
            *access.one_by_one.lock().unwrap(),
            access.together.lock().unwrap().clone()
        ),
        (0, vec![REPOSITORIES, REPOSITORIES])
    );
}

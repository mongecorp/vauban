use std::sync::Mutex;

use time::OffsetDateTime;
use time::macros::datetime;
use uuid::Uuid;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_policy::application::port::{
    DenialAccess, DenialAccessError, Denials, DenialsError, VerdictCache, VerdictCacheError,
    VerdictKeys, VerdictKeysError,
};
use vauban_policy::application::read_denial;
use vauban_policy::domain::{Denial, Verdict, VerdictKey};
use vauban_storage::contract::Digest;

const AUTHORITY: Uuid = Uuid::from_u128(42);

fn kept() -> Denial {
    Denial {
        authority: Some(AUTHORITY),
        ..Denial::mint(
            "no-critical".to_owned(),
            "alice".to_owned(),
            datetime!(2026-12-01 09:00 UTC),
        )
    }
}

/// Holds one denial under its reference.
struct Kept(Denial);

impl Denials for Kept {
    async fn find(&self, reference: &str) -> Result<Option<Denial>, DenialsError> {
        Ok((self.0.reference.as_str() == reference).then(|| self.0.clone()))
    }
}

/// Lets read whoever it is told to, and remembers the authority it was asked about.
struct Readers {
    may_read: bool,
    asked: Mutex<Vec<Option<Uuid>>>,
}

impl Readers {
    fn letting(may_read: bool) -> Self {
        Self {
            may_read,
            asked: Mutex::default(),
        }
    }
}

impl DenialAccess for Readers {
    async fn may_read(
        &self,
        _: &Caller,
        authority: Option<Uuid>,
    ) -> Result<bool, DenialAccessError> {
        self.asked
            .lock()
            .expect("the readers are not poisoned")
            .push(authority);
        Ok(self.may_read)
    }

    async fn may_waive(&self, _: &Caller, _: Uuid) -> Result<bool, DenialAccessError> {
        Ok(false)
    }
}

/// No verdict is ever judged: a denial naming no artefact is never asked about one.
struct Unjudged;

impl VerdictKeys for Unjudged {
    async fn current(
        &self,
        _: &str,
        _: uuid::Uuid,
        _: &Digest,
    ) -> Result<VerdictKey, VerdictKeysError> {
        Err(VerdictKeysError::Unavailable("never asked".into()))
    }
}

impl VerdictCache for Unjudged {
    async fn ever_judged(&self, _: &VerdictKey) -> Result<bool, VerdictCacheError> {
        Ok(false)
    }

    async fn find(&self, _: &VerdictKey) -> Result<Option<Verdict>, VerdictCacheError> {
        Ok(None)
    }

    async fn keep(
        &self,
        kept: &Verdict,
        _: Option<OffsetDateTime>,
    ) -> Result<Verdict, VerdictCacheError> {
        Ok(kept.clone())
    }
}

fn someone() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(Uuid::now_v7()))
}

#[tokio::test]
async fn a_caller_who_may_read_the_repository_reads_its_denial() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();
    let read = read_denial(
        &Kept(denial.clone()),
        &Readers::letting(true),
        &Unjudged,
        &Unjudged,
        &someone(),
        &reference,
    )
    .await
    .expect("the denials are readable");
    assert_eq!(read.map(|read| read.denial), Some(denial));
}

#[tokio::test]
async fn a_caller_who_may_not_read_the_repository_finds_nothing_as_if_it_did_not_exist() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();
    let read = read_denial(
        &Kept(denial),
        &Readers::letting(false),
        &Unjudged,
        &Unjudged,
        &someone(),
        &reference,
    )
    .await
    .expect("the denials are readable");
    assert_eq!(read, None);
}

#[tokio::test]
async fn an_unknown_reference_finds_nothing_without_asking_who_may_read() {
    let readers = Readers::letting(true);
    let read = read_denial(
        &Kept(kept()),
        &readers,
        &Unjudged,
        &Unjudged,
        &someone(),
        "dn_unknown",
    )
    .await
    .expect("the denials are readable");
    assert_eq!(
        (
            read,
            readers
                .asked
                .lock()
                .expect("the readers are not poisoned")
                .len()
        ),
        (None, 0)
    );
}

#[tokio::test]
async fn who_may_read_is_asked_of_the_authority_the_denial_was_made_under() {
    let denial = kept();
    let reference = denial.reference.as_str().to_owned();
    let readers = Readers::letting(true);
    read_denial(
        &Kept(denial),
        &readers,
        &Unjudged,
        &Unjudged,
        &someone(),
        &reference,
    )
    .await
    .expect("the denials are readable");
    assert_eq!(
        *readers.asked.lock().expect("the readers are not poisoned"),
        vec![Some(AUTHORITY)]
    );
}

//! A refused pull reaches the audit trail the first time its reader meets that refusal, and only
//! then.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sqlx::PgPool;
use vauban_ecosystem::contract::Ecosystem;
use vauban_identity_contract::{Caller, PrincipalId};
use vauban_policy_contract::DenialReference;
use vauban_registry::application::OncePerReader;
use vauban_registry::application::port::AuditTrail;
use vauban_registry::application::port::RefusalsMet;
use vauban_registry::domain::{Repository, RepositoryName, TagName, Upstream};
use vauban_registry::infrastructure::postgres::PostgresRefusalsMet;
use vauban_storage::contract::Digest;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

/// The readers each refused pull was recorded for, failing the first one where asked to.
#[derive(Clone, Default)]
struct Recorded {
    readers: Arc<Mutex<Vec<PrincipalId>>>,
    is_failing_once: Arc<AtomicBool>,
}

impl Recorded {
    fn failing_once() -> Self {
        Self {
            is_failing_once: Arc::new(AtomicBool::new(true)),
            ..Self::default()
        }
    }

    fn readers(&self) -> Vec<PrincipalId> {
        self.readers.lock().expect("an unpoisoned record").clone()
    }
}

impl AuditTrail for Recorded {
    async fn pull_refused(
        &self,
        reader: &Caller,
        _: &Repository,
        _: &Digest,
        _: &DenialReference,
    ) -> bool {
        if self.is_failing_once.swap(false, Ordering::SeqCst) {
            return false;
        }
        self.readers
            .lock()
            .expect("an unpoisoned record")
            .push(reader.principal());
        true
    }

    async fn tag_move_refused(&self, _: &Caller, _: &Repository, _: &Digest, _: &str) {}
    async fn package_tag_set(&self, _: &Caller, _: &Repository, _: &str, _: &str, _: &Digest) {}
    async fn package_republish_refused(&self, _: &Caller, _: &Repository, _: &str, _: &Digest) {}
    async fn package_tag_removed(&self, _: &Caller, _: &Repository, _: &str, _: &str, _: &Digest) {}
    async fn package_deprecated(&self, _: &Caller, _: &Repository, _: &str, _: &str, _: &Digest) {}
    async fn package_undeprecated(&self, _: &Caller, _: &Repository, _: &str, _: &str, _: &Digest) {
    }
    async fn manifest_deleted(&self, _: &Caller, _: &Repository, _: &Digest) {}
    async fn tag_followed_upstream(&self, _: &Repository, _: &TagName, _: &Digest) {}
    async fn manifest_expired(&self, _: &Repository, _: &Digest) {}
    async fn promoted(&self, _: &Caller, _: &Repository, _: &Digest) {}
    async fn promotion_refused(&self, _: &Caller, _: &Repository, _: &Digest) {}
    async fn enforcement_enabled(&self, _: &Caller, _: &Repository) {}
    async fn enforcement_disabled(&self, _: &Caller, _: &Repository) {}
    async fn enforcement_declared(&self, _: &Repository, _: bool) {}
    async fn declared_itself(&self, _: &Repository) {}
    async fn retirement_declared(&self, _: &Repository, _: bool) {}
    async fn upstream_declared(&self, _: &Repository, _: &Upstream) {}
    async fn members_declared(&self, _: &Repository, _: &[RepositoryName]) {}
}

fn repository() -> Repository {
    let name = format!("team/{}", uuid::Uuid::now_v7().simple());
    Repository::local(name.parse().expect("a repository name"), Ecosystem::Oci)
}

fn digest() -> Digest {
    format!("sha256:{}", "ab".repeat(32))
        .parse()
        .expect("a digest")
}

fn refusal() -> DenialReference {
    DenialReference::new(format!("dn_{}", uuid::Uuid::now_v7().simple()))
}

fn someone() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(uuid::Uuid::now_v7()))
}

async fn met(pool: &PgPool, trail: &Recorded, reader: &Caller, refusal: &DenialReference) {
    OncePerReader::new(trail.clone(), PostgresRefusalsMet::new(pool.clone()))
        .pull_refused(reader, &repository(), &digest(), refusal)
        .await;
}

#[tokio::test]
async fn a_refusal_a_reader_meets_twice_is_recorded_once() {
    let (pool, trail, reader, refusal) = (pool().await, Recorded::default(), someone(), refusal());

    met(&pool, &trail, &reader, &refusal).await;
    met(&pool, &trail, &reader, &refusal).await;

    assert_eq!(trail.readers(), [reader.principal()]);
}

#[tokio::test]
async fn a_refusal_two_readers_meet_is_recorded_for_each() {
    let (pool, trail, refusal) = (pool().await, Recorded::default(), refusal());
    let (one, other) = (someone(), someone());

    met(&pool, &trail, &one, &refusal).await;
    met(&pool, &trail, &other, &refusal).await;

    assert_eq!(trail.readers(), [one.principal(), other.principal()]);
}

#[tokio::test]
async fn two_refusals_a_reader_meets_are_each_recorded() {
    let (pool, trail, reader) = (pool().await, Recorded::default(), someone());

    met(&pool, &trail, &reader, &refusal()).await;
    met(&pool, &trail, &reader, &refusal()).await;

    assert_eq!(trail.readers(), [reader.principal(), reader.principal()]);
}

#[tokio::test]
async fn anonymous_readers_meeting_a_refusal_are_recorded_once_as_one_reader() {
    let (pool, trail, refusal) = (pool().await, Recorded::default(), refusal());

    met(&pool, &trail, &Caller::anonymous(), &refusal).await;
    met(&pool, &trail, &Caller::anonymous(), &refusal).await;

    assert_eq!(trail.readers(), [PrincipalId::ANONYMOUS]);
}

#[tokio::test]
async fn a_refusal_whose_record_could_not_be_written_is_recorded_when_met_again() {
    let (pool, trail, reader, refusal) =
        (pool().await, Recorded::failing_once(), someone(), refusal());

    met(&pool, &trail, &reader, &refusal).await;
    met(&pool, &trail, &reader, &refusal).await;

    assert_eq!(trail.readers(), [reader.principal()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_met_at_once_by_one_reader_many_times_is_recorded_once() {
    let (pool, trail, reader, refusal) = (pool().await, Recorded::default(), someone(), refusal());

    futures_util::future::join_all((0..8).map(|_| met(&pool, &trail, &reader, &refusal))).await;

    assert_eq!(trail.readers(), [reader.principal()]);
}

/// Marks `refusal` met by `reader` `months` whole months before the month that is now.
async fn met_months_ago(pool: &PgPool, reader: &Caller, refusal: &DenialReference, months: i32) {
    sqlx::query(
        "INSERT INTO pull_refusal_met (reader, refusal, met_at)
         VALUES ($1, $2, date_trunc('month', now()) - make_interval(months => $3) - interval '1 day')",
    )
    .bind(reader.principal().as_uuid())
    .bind(refusal.as_str())
    .bind(months)
    .execute(pool)
    .await
    .expect("the meeting is kept");
}

#[tokio::test]
async fn a_refusal_met_before_the_audit_record_kept_is_recorded_when_met_again() {
    let (pool, trail, reader, refusal) = (pool().await, Recorded::default(), someone(), refusal());
    met_months_ago(&pool, &reader, &refusal, 3).await;

    PostgresRefusalsMet::new(pool.clone())
        .forget_met_past_retention(3)
        .await
        .expect("the meetings are forgotten");
    met(&pool, &trail, &reader, &refusal).await;

    assert_eq!(trail.readers(), [reader.principal()]);
}

#[tokio::test]
async fn a_refusal_met_within_the_audit_record_kept_is_not_recorded_again() {
    let (pool, trail, reader, refusal) = (pool().await, Recorded::default(), someone(), refusal());
    met_months_ago(&pool, &reader, &refusal, 2).await;

    PostgresRefusalsMet::new(pool.clone())
        .forget_met_past_retention(3)
        .await
        .expect("the meetings are forgotten");
    met(&pool, &trail, &reader, &refusal).await;

    assert_eq!(trail.readers(), []);
}

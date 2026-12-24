//! What re-evaluation remembers in PostgreSQL: the verdicts before a set, and the released
//! artefacts that became non-compliant under it.

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::port::{
    BecameNonCompliant, JudgeArtefact, Reevaluations, VerdictCache,
};
use vauban_policy::application::{JudgingError, reevaluate_released};
use vauban_policy::contract::{BecameNonCompliantSince, NonComplianceActivity};
use vauban_policy::domain::{Denial, Verdict, VerdictKey};
use vauban_policy::infrastructure::postgres::{PostgresReevaluations, PostgresVerdictCache};
use vauban_registry::contract::Holding;
use vauban_storage::contract::Digest;

use crate::judged_later::JudgedLater;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn a_new_artefact(pool: &PgPool) -> String {
    let artefact_id = Uuid::now_v7();
    let digest = format!("sha256:{:0>64}", artefact_id.simple().to_string());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("an artefact is kept");
    digest
}

fn key(digest: &str, advisory_set_version: i64) -> VerdictKey {
    VerdictKey {
        repository: "releases/app".to_owned(),
        artefact_digest: digest.to_owned(),
        artefact_facts_version: 1,
        matched_facts_version: 0,
        provenance_revision: 0,
        policy_version: 1,
        advisory_set_version,
        waiver_set_version: 1,
        signing_indexes: String::new(),
    }
}

fn refused(key: VerdictKey) -> Verdict {
    Verdict::NonCompliant {
        key,
        denial: Box::new(Denial::mint(
            "no-critical".to_owned(),
            "alice".to_owned(),
            OffsetDateTime::now_utc(),
        )),
    }
}

async fn kept(pool: &PgPool, verdict: Verdict) {
    PostgresVerdictCache::new(pool.clone())
        .keep(&verdict, None)
        .await
        .expect("the verdict is kept");
}

async fn before(pool: &PgPool, digest: &str, advisory_set: i64) -> Option<bool> {
    PostgresReevaluations::new(pool.clone())
        .were_non_compliant_before(&[key(digest, advisory_set)])
        .await
        .expect("the record is readable")[0]
}

#[tokio::test]
async fn an_artefact_never_judged_before_has_no_earlier_verdict() {
    let pool = pool().await;
    let digest = a_new_artefact(&pool).await;
    assert_eq!(before(&pool, &digest, 9).await, None);
}

#[tokio::test]
async fn an_artefact_compliant_under_an_earlier_set_was_not_non_compliant() {
    let pool = pool().await;
    let digest = a_new_artefact(&pool).await;
    kept(
        &pool,
        Verdict::Compliant {
            key: key(&digest, 8),
        },
    )
    .await;
    assert_eq!(before(&pool, &digest, 9).await, Some(false));
}

#[tokio::test]
async fn the_latest_earlier_verdict_is_the_one_that_counts() {
    let pool = pool().await;
    let digest = a_new_artefact(&pool).await;
    kept(
        &pool,
        Verdict::Compliant {
            key: key(&digest, 6),
        },
    )
    .await;
    let refused_once_matched_again = VerdictKey {
        matched_facts_version: 1,
        ..key(&digest, 8)
    };
    kept(&pool, refused(refused_once_matched_again)).await;
    assert_eq!(before(&pool, &digest, 9).await, Some(true));
}

#[tokio::test]
async fn a_verdict_under_the_set_itself_is_not_an_earlier_one() {
    let pool = pool().await;
    let digest = a_new_artefact(&pool).await;
    kept(&pool, refused(key(&digest, 9))).await;
    assert_eq!(before(&pool, &digest, 9).await, None);
}

#[tokio::test]
async fn a_page_of_verdicts_is_answered_in_the_order_asked() {
    let pool = pool().await;
    let (refused_before, never_judged, compliant_before) = (
        a_new_artefact(&pool).await,
        a_new_artefact(&pool).await,
        a_new_artefact(&pool).await,
    );
    kept(&pool, refused(key(&refused_before, 8))).await;
    let key_before = key(&compliant_before, 8);
    kept(&pool, Verdict::Compliant { key: key_before }).await;

    let before = PostgresReevaluations::new(pool)
        .were_non_compliant_before(&[
            key(&refused_before, 9),
            key(&never_judged, 9),
            key(&compliant_before, 9),
        ])
        .await
        .expect("the record is readable");

    assert_eq!(before, vec![Some(true), None, Some(false)]);
}

#[tokio::test]
async fn an_artefact_that_became_non_compliant_is_listed_under_its_set_once() {
    let pool = pool().await;
    let digest = a_new_artefact(&pool).await;
    let verdict = refused(key(&digest, 9));
    let Verdict::NonCompliant { denial, .. } = &verdict else {
        unreachable!("a refusal")
    };
    let became = BecameNonCompliant {
        advisory_set: 9,
        repository: "releases/app".to_owned(),
        artefact_digest: digest.clone(),
        authority: Uuid::now_v7(),
        denial: denial.reference.clone(),
    };
    kept(&pool, verdict.clone()).await;
    let reevaluations = PostgresReevaluations::new(pool.clone());
    reevaluations
        .became_non_compliant(std::slice::from_ref(&became))
        .await
        .expect("it is kept");
    reevaluations
        .became_non_compliant(std::slice::from_ref(&became))
        .await
        .expect("keeping it again changes nothing");

    let listed = reevaluations
        .became_under(9)
        .await
        .expect("the record is readable");

    assert_eq!(
        listed
            .into_iter()
            .filter(|listed| listed.artefact_digest == digest)
            .collect::<Vec<_>>(),
        vec![became]
    );
}

/// Judges every artefact as the verdict it was given, as `maintain` and `work` both find it after
/// the same sync.
struct JudgedAs(Verdict);

impl JudgeArtefact for JudgedAs {
    async fn judge(
        &self,
        _: &str,
        _: Uuid,
        _: &Digest,
        _: OffsetDateTime,
        _: OffsetDateTime,
    ) -> Result<Verdict, JudgingError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn a_released_artefact_judged_by_maintain_and_by_work_became_non_compliant_once() {
    let pool = pool().await;
    let digest = a_new_artefact(&pool).await;
    kept(
        &pool,
        Verdict::Compliant {
            key: key(&digest, 8),
        },
    )
    .await;
    let refused_now = refused(VerdictKey {
        matched_facts_version: 1,
        ..key(&digest, 9)
    });
    kept(&pool, refused_now.clone()).await;
    let released = Holding {
        repository: "releases/app".to_owned(),
        authority: Uuid::now_v7(),
        is_released: true,
        digest: digest.parse().expect("a digest"),
        aged_from: OffsetDateTime::now_utc(),
    };
    let (judging, reevaluations) = (
        JudgedAs(refused_now),
        PostgresReevaluations::new(pool.clone()),
    );
    let now = OffsetDateTime::now_utc();
    reevaluate_released(
        &judging,
        &reevaluations,
        &JudgedLater::default(),
        std::slice::from_ref(&released),
        now,
    )
    .await
    .expect("maintain judges it at once");
    reevaluate_released(
        &judging,
        &reevaluations,
        &JudgedLater::default(),
        std::slice::from_ref(&released),
        now,
    )
    .await
    .expect("work judges it from the outbox");

    let listed = reevaluations
        .became_under(9)
        .await
        .expect("the record is readable");

    assert_eq!(
        listed
            .into_iter()
            .filter(|listed| listed.artefact_digest == digest)
            .count(),
        1
    );
}

/// An advisory set newer than any recorded before: versions only grow, as the clock does.
fn a_newer_advisory_set() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000)
        .expect("microseconds since the epoch fit in a bigint")
}

/// How far ahead of the clock a set stays out of reach of every set another spec numbers by it:
/// a century, in microseconds.
const AHEAD_OF_EVERY_OTHER_SPECS_SETS: i64 = 100 * 365 * 24 * 60 * 60 * 1_000_000;

/// An advisory set newer than any another spec makes, however late it runs.
fn a_set_newer_than_any_other_spec_makes() -> i64 {
    a_newer_advisory_set() + AHEAD_OF_EVERY_OTHER_SPECS_SETS
}

async fn became_under(pool: &PgPool, advisory_set: i64) {
    let digest = a_new_artefact(pool).await;
    let verdict = refused(key(&digest, advisory_set));
    let Verdict::NonCompliant { denial, .. } = &verdict else {
        unreachable!("a refusal")
    };
    let became = BecameNonCompliant {
        advisory_set,
        repository: "releases/app".to_owned(),
        artefact_digest: digest,
        authority: Uuid::now_v7(),
        denial: denial.reference.clone(),
    };
    kept(pool, verdict.clone()).await;
    PostgresReevaluations::new(pool.clone())
        .became_non_compliant(std::slice::from_ref(&became))
        .await
        .expect("it is kept");
}

async fn since(pool: &PgPool, moment: OffsetDateTime) -> BecameNonCompliantSince {
    PostgresReevaluations::new(pool.clone())
        .became_non_compliant_since(moment)
        .await
        .expect("the record is readable")
}

#[tokio::test]
async fn counts_a_released_artefact_that_became_non_compliant_since_a_moment() {
    let pool = pool().await;
    let moment = OffsetDateTime::now_utc() - time::Duration::minutes(1);
    let before = since(&pool, moment).await.artefacts;

    became_under(&pool, a_newer_advisory_set()).await;

    let after = since(&pool, moment).await.artefacts;
    assert!(after > before, "{after} after, {before} before");
}

#[tokio::test]
async fn names_the_newest_advisory_set_that_made_one_non_compliant() {
    let pool = pool().await;
    let newest = a_set_newer_than_any_other_spec_makes();

    became_under(&pool, newest).await;

    let moment = OffsetDateTime::now_utc() - time::Duration::minutes(1);
    assert_eq!(since(&pool, moment).await.latest_advisory_set, Some(newest));
}

#[tokio::test]
async fn counts_nothing_from_a_moment_still_to_come() {
    let pool = pool().await;
    became_under(&pool, a_newer_advisory_set()).await;

    let later = OffsetDateTime::now_utc() + time::Duration::days(1);
    assert_eq!(
        since(&pool, later).await,
        BecameNonCompliantSince {
            artefacts: 0,
            latest_advisory_set: None
        }
    );
}

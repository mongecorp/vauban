//! The pull gate over the real stores: the cached verdict under every input's current version
//! decides, within the pull path's budget.

#[path = "../../src/database_pool.rs"]
mod database_pool;

use crate::draft_preview::Declared;
use crate::percentile::p95;
use crate::round_trips::CountingRelay;

use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::contract::{AwaitedCompositions, ReadModelError, Uncomposed};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::infrastructure::postgres::{PostgresAdvisorySets, PostgresFindings};
use vauban_policy::application::port::{
    ArtefactEvaluation, JudgeArtefact, VerdictCache, VerdictKeys,
};
use vauban_policy::application::{
    ArtefactJudging, CurrentVerdictKeys, PoliciesUnderNames, PullEnforcement, PullLimits,
};
use vauban_policy::domain::{Denial, Verdict, VerdictKey};
use vauban_policy::infrastructure::NothingSupplied;
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresVerdictCache, PostgresVersionsInForce, PostgresWaivers,
};
use vauban_policy::infrastructure::{AnnouncedProgress, NothingVerified};
use vauban_policy_contract::{Enforcement, PullDecision};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_registry::infrastructure::postgres::PostgresPlacements;
use vauban_storage::contract::Digest;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const PULL_PATH_BUDGET: Duration = Duration::from_millis(10);
/// Each read, which indexes list the artefact among them, and the check sqlx makes of the
/// connection it gives back.
const SEVEN_READS: usize = 7 * 2;
/// The seven, and the policy a refusal reads to ask whether anything attached is still to be read.
const EIGHT_READS: usize = 8 * 2;
/// Rounds a pull has to show it once: other work on the machine only ever adds time to one.
const ROUNDS: usize = 5;
const JUDGED_WITHIN: Duration = Duration::from_millis(300);

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned())
}

async fn pool() -> PgPool {
    database_pool::database_pool()
        .connect(&database_url())
        .await
        .expect("the migrated database `just up` starts")
}

pub(crate) async fn pool_through(relay: &CountingRelay) -> PgPool {
    database_pool::database_pool()
        .max_connections(1)
        .connect(&relay.through(&database_url()))
        .await
        .expect("the migrated database `just up` starts")
}

fn keys(pool: &PgPool) -> impl VerdictKeys + use<> {
    CurrentVerdictKeys::new(
        PostgresCompositionRecords::new(pool.clone()),
        PostgresFindings::new(pool.clone()),
        PostgresProvenance::new(pool.clone()),
        PostgresPlacements::new(pool.clone()),
        PostgresAdvisorySets::new(pool.clone()),
        PostgresVersionsInForce::new(pool.clone()),
    )
}

const NO_TRUST_DECLARED: Uuid = Uuid::nil();

/// An artefact of its own, as the registry keeps one.
pub(crate) async fn an_artefact(pool: &PgPool) -> Digest {
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(Uuid::now_v7())
        .bind(&digest)
        .execute(pool)
        .await
        .expect("an artefact is kept");
    digest.parse().expect("a well-formed digest")
}

/// Judges the artefact non-compliant under the key every input gives it now.
async fn refused_now(pool: &PgPool, repository: &str, digest: &Digest) {
    let denial = Denial::mint(
        "no-critical".to_owned(),
        "alice".to_owned(),
        OffsetDateTime::now_utc(),
    );
    judged_now(pool, repository, digest, |key| Verdict::NonCompliant {
        key,
        denial: Box::new(denial),
    })
    .await;
}

/// Judges the artefact compliant under the key every input gives it now.
async fn served_now(pool: &PgPool, repository: &str, digest: &Digest) {
    judged_now(pool, repository, digest, |key| Verdict::Compliant { key }).await;
}

async fn judged_now(
    pool: &PgPool,
    repository: &str,
    digest: &Digest,
    verdict: impl FnOnce(VerdictKey) -> Verdict,
) {
    let key = keys(pool)
        .current(repository, NO_TRUST_DECLARED, digest)
        .await
        .expect("every input is readable");
    PostgresVerdictCache::new(pool.clone())
        .keep(&verdict(key), None)
        .await
        .expect("the verdict is kept");
}

/// Every artefact here is an index, whose composition is unknown: none is awaited.
struct IndexesListing;

impl AwaitedCompositions for IndexesListing {
    async fn why_uncomposed(&self, _: &Digest) -> Result<Uncomposed, ReadModelError> {
        Ok(Uncomposed::Listing)
    }
}

pub(crate) fn judging(pool: &PgPool) -> impl JudgeArtefact + ArtefactEvaluation + use<> {
    ArtefactJudging {
        keys: keys(pool),
        cache: PostgresVerdictCache::new(pool.clone()),
        compositions: PostgresCompositionRecords::new(pool.clone()),
        awaited: IndexesListing,
        findings: PostgresFindings::new(pool.clone()),
        advisory_set: PostgresAdvisorySets::new(pool.clone()),
        policies: PoliciesUnderNames {
            policies: PostgresPolicies::new(pool.clone()),
            names: Declared(Vec::new()),
        },
        waivers: PostgresWaivers::new(pool.clone()),
        provenance: NothingVerified,
        supply: NothingSupplied,
    }
}

fn enforcement(pool: &PgPool) -> impl Enforcement + use<> {
    PullEnforcement::new(
        keys(pool),
        PostgresVerdictCache::new(pool.clone()),
        Arc::new(judging(pool)),
        AnnouncedProgress(Arc::default()),
        PullLimits {
            judging: JUDGED_WITHIN,
            evaluation: Duration::ZERO,
        },
    )
}

async fn pulled(pool: &PgPool, repository: &str, digest: &Digest) -> PullDecision {
    enforcement(pool)
        .on_pull(repository, Uuid::nil(), digest, &OffsetDateTime::now_utc())
        .await
}

#[tokio::test]
async fn a_pull_is_refused_by_the_verdict_cached_under_the_current_key() {
    let pool = pool().await;
    let digest = an_artefact(&pool).await;
    refused_now(&pool, "team/app", &digest).await;
    let decision = pulled(&pool, "team/app", &digest).await;
    assert!(matches!(decision, PullDecision::Refuse(refusal) if refusal.rule == "no-critical"));
}

#[tokio::test]
async fn a_verdict_cached_for_another_repository_does_not_decide_this_one() {
    let pool = pool().await;
    let digest = an_artefact(&pool).await;
    refused_now(&pool, "team/app", &digest).await;
    let decision = pulled(&pool, "team/other", &digest).await;
    assert_eq!(decision, PullDecision::ServeUnevaluated);
}

/// The round trips one pull of `digest` takes, once the cache is warm.
async fn round_trips_of_a_pull(relay: &CountingRelay, pool: &PgPool, digest: &Digest) -> usize {
    let enforcement = enforcement(pool);
    p95_of_a_round(&enforcement, digest).await;
    let before = relay.round_trips().await;
    enforcement
        .on_pull("team/app", Uuid::nil(), digest, &OffsetDateTime::now_utc())
        .await;
    relay.round_trips().await - before
}

#[tokio::test]
async fn a_pull_served_from_the_cache_takes_no_more_round_trips_than_its_seven_reads_need() {
    let relay = CountingRelay::start();
    let pool = pool_through(&relay).await;
    let digest = an_artefact(&pool).await;
    served_now(&pool, "team/app", &digest).await;

    assert_eq!(
        round_trips_of_a_pull(&relay, &pool, &digest).await,
        SEVEN_READS
    );
}

#[tokio::test]
async fn a_pull_refused_from_the_cache_takes_no_more_round_trips_than_its_eight_reads_need() {
    let relay = CountingRelay::start();
    let pool = pool_through(&relay).await;
    let digest = an_artefact(&pool).await;
    refused_now(&pool, "team/app", &digest).await;

    assert_eq!(
        round_trips_of_a_pull(&relay, &pool, &digest).await,
        EIGHT_READS
    );
}

async fn p95_of_a_round(enforcement: &impl Enforcement, digest: &Digest) -> Duration {
    let mut took = Vec::new();
    for _ in 0..200 {
        let started = Instant::now();
        enforcement
            .on_pull("team/app", Uuid::nil(), digest, &OffsetDateTime::now_utc())
            .await;
        took.push(started.elapsed());
    }
    p95(took)
}

#[tokio::test]
async fn a_pull_is_decided_within_the_pull_path_budget() {
    let pool = pool().await;
    let digest = an_artefact(&pool).await;
    refused_now(&pool, "team/app", &digest).await;
    let enforcement = enforcement(&pool);
    let mut over = Vec::new();
    while over.len() < ROUNDS {
        let p95 = p95_of_a_round(&enforcement, &digest).await;
        if p95 < PULL_PATH_BUDGET {
            return;
        }
        over.push(p95);
    }
    panic!("p95 by round {over:?}");
}

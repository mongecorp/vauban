//! A pull where policy is enforced is decided once its artefact's composition has been matched
//! against the advisories.

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{
    AwaitedCompositions, COMPONENTS_EXTRACTED, CompositionQuality, Licence, ReadModelError,
    Uncomposed,
};
use vauban_composition::domain::{
    Component, Composition, IMAGE_MANIFESTS, Occurrence, PackageType,
};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::application::ArtefactMatching;
use vauban_intel::infrastructure::components_extracted::{ComponentsExtractedHandler, INTEL};
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisorySets, PostgresFindings, PostgresMatchingTurns,
};
use vauban_outbox::{Announcements, Worker};
use vauban_policy::application::port::Policies;
use vauban_policy::application::{
    ArtefactJudging, CurrentVerdictKeys, PoliciesUnderNames, PullEnforcement, PullLimits,
};
use vauban_policy::domain::{AuthoredRule, Policy, Rule, Severity};
use vauban_policy::infrastructure::postgres::{
    PostgresPolicies, PostgresVerdictCache, PostgresVersionsInForce, PostgresWaivers,
};
use vauban_policy::infrastructure::{AnnouncedProgress, NothingVerified};
use vauban_policy_contract::{Enforcement, EvaluationStep, PullDecision};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_storage::contract::Digest;

use crate::draft_preview::Declared;
use crate::own_database::OwnDatabase;
use vauban_policy::infrastructure::NothingSupplied;
use vauban_registry::infrastructure::postgres::PostgresPlacements;

const REPOSITORY: &str = "team/app";

/// Every artefact here is composed, so none is awaited.
struct NoneAwaited;

impl AwaitedCompositions for NoneAwaited {
    async fn why_uncomposed(&self, _: &Digest) -> Result<Uncomposed, ReadModelError> {
        Ok(Uncomposed::Never)
    }
}

type Keys = CurrentVerdictKeys<
    PostgresCompositionRecords,
    PostgresFindings,
    PostgresProvenance,
    PostgresPlacements,
    PostgresAdvisorySets,
    PostgresVersionsInForce,
>;

type Judging = ArtefactJudging<
    Keys,
    PostgresVerdictCache,
    PostgresCompositionRecords,
    NoneAwaited,
    PostgresFindings,
    PostgresAdvisorySets,
    PoliciesUnderNames<PostgresPolicies, Declared>,
    PostgresWaivers,
    NothingVerified,
    NothingSupplied,
>;

type Gate = PullEnforcement<Keys, PostgresVerdictCache, Arc<Judging>, AnnouncedProgress>;

/// The gate `serve` asks, told of progress by what it hears announced.
fn gate(pool: &PgPool, announcements: &Arc<Announcements>) -> Gate {
    let keys = || {
        CurrentVerdictKeys::new(
            PostgresCompositionRecords::new(pool.clone()),
            PostgresFindings::new(pool.clone()),
            PostgresProvenance::new(pool.clone()),
            PostgresPlacements::new(pool.clone()),
            PostgresAdvisorySets::new(pool.clone()),
            PostgresVersionsInForce::new(pool.clone()),
        )
    };
    let judging = ArtefactJudging {
        keys: keys(),
        cache: PostgresVerdictCache::new(pool.clone()),
        compositions: PostgresCompositionRecords::new(pool.clone()),
        awaited: NoneAwaited,
        findings: PostgresFindings::new(pool.clone()),
        advisory_set: PostgresAdvisorySets::new(pool.clone()),
        policies: PoliciesUnderNames {
            policies: PostgresPolicies::new(pool.clone()),
            names: Declared(Vec::new()),
        },
        waivers: PostgresWaivers::new(pool.clone()),
        provenance: NothingVerified,
        supply: NothingSupplied,
    };
    PullEnforcement::new(
        keys(),
        PostgresVerdictCache::new(pool.clone()),
        Arc::new(judging),
        AnnouncedProgress(Arc::clone(announcements)),
        PullLimits {
            judging: Duration::from_secs(10),
            evaluation: Duration::from_secs(20),
        },
    )
}

/// What a pull is answered at once.
async fn pull(pool: &PgPool, digest: &Digest) -> PullDecision {
    let gate = gate(pool, &Arc::default()).waiting_at_most(0);
    pulled(&gate, digest).await
}

async fn pulled(gate: &impl Enforcement, digest: &Digest) -> PullDecision {
    gate.on_pull(
        REPOSITORY,
        Uuid::from_u128(7),
        digest,
        &OffsetDateTime::now_utc(),
    )
    .await
}

/// Imports an npm feed holding one advisory: every `left-pad` below 1.0.1 is affected.
fn advised_against_left_pad(database: &OwnDatabase) {
    let mirror = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(mirror.path().join("npm")).expect("a feed directory");
    let file = std::fs::File::create(mirror.path().join("npm/all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    archive
        .start_file("record.json", zip::write::SimpleFileOptions::default())
        .expect("an entry");
    archive
        .write_all(
            br#"{ "id": "GHSA-1", "modified": "2026-11-30T10:00:00Z",
                  "affected": [{ "package": { "ecosystem": "npm", "name": "left-pad" },
                                 "ranges": [{ "type": "SEMVER",
                                              "events": [{ "introduced": "0" }, { "fixed": "1.0.1" }] }] }] }"#,
        )
        .expect("a record");
    archive.finish().expect("a finished archive");
    let maintained = database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", "npm")
        .env("VAUBAN_ADVISORY_MIRROR", mirror.path())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// Puts in force one rule, refusing what has a critical finding.
async fn critical_is_refused(pool: &PgPool) {
    let policies = PostgresPolicies::new(pool.clone());
    let (version, _) = policies.current().await.expect("a policy is in force");
    let refusing = Policy::new(vec![AuthoredRule {
        id: "no-critical".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::SeverityThreshold {
            minimum: Severity::Critical,
        },
    }])
    .expect("one rule");
    policies
        .supersede(version, &refusing)
        .await
        .expect("the policy is in force");
}

/// An artefact whose composition is recorded holding `left-pad` at `version`.
async fn recorded_holding_left_pad(pool: &PgPool, version: &str) -> Digest {
    let digest: Digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
        .parse()
        .expect("a well-formed digest");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(Uuid::now_v7())
        .bind(digest.to_string())
        .execute(pool)
        .await
        .expect("the artefact is kept");
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: vec![Occurrence {
            component: Component {
                package_type: PackageType::Npm,
                namespace: None,
                name: "left-pad".to_owned(),
                version: version.to_owned(),
                architecture: None,
                distro: None,
                licence: Licence::Undetermined,
                source: None,
            },
            path: "/app/node_modules/left-pad/package.json".to_owned(),
            layer: digest.clone(),
        }],
    };
    PostgresCompositionRecords::new(pool.clone())
        .record(REPOSITORY, IMAGE_MANIFESTS[0], &digest, &composition, None)
        .await
        .expect("the composition is recorded");
    digest
}

/// Parks every delivery owed to matching, or releases them as the documentation says.
async fn parked(pool: &PgPool, is_parked: bool) {
    sqlx::query(
        "INSERT INTO outbox_delivery (event_id, subscriber, topic, parked_at)
         SELECT id, $1, topic, CASE WHEN $3 THEN now() END FROM outbox WHERE topic = $2
         ON CONFLICT (event_id, subscriber) DO UPDATE
         SET parked_at = EXCLUDED.parked_at, attempts = 0",
    )
    .bind(INTEL)
    .bind(COMPONENTS_EXTRACTED)
    .bind(is_parked)
    .execute(pool)
    .await
    .expect("the deliveries are kept");
}

/// Delivers what recording asked of matching, as `work` does.
async fn matched(pool: &PgPool) {
    let matching = ArtefactMatching {
        compositions: PostgresCompositionRecords::new(pool.clone()),
        ranges: PostgresAdvisoryRanges::new(pool.clone()),
        findings: PostgresFindings::new(pool.clone()),
        turns: PostgresMatchingTurns::new(pool.clone()),
    };
    Worker::new(pool.clone(), Duration::from_secs(60))
        .subscribe(
            COMPONENTS_EXTRACTED,
            INTEL,
            ComponentsExtractedHandler::new(matching),
        )
        .deliver_next()
        .await
        .expect("the outbox is reachable");
}

#[tokio::test]
async fn a_pull_waits_for_its_artefact_to_be_matched_then_is_refused_for_what_is_found() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    advised_against_left_pad(&database);
    critical_is_refused(&pool).await;
    let affected = recorded_holding_left_pad(&pool, "1.0.0").await;

    let before = pull(&pool, &affected).await;
    matched(&pool).await;
    let after = pull(&pool, &affected).await;

    assert_eq!(before, PullDecision::RefuseUnjudged);
    assert!(matches!(after, PullDecision::Refuse(_)), "{after:?}");
}

#[tokio::test]
async fn a_pull_waits_for_its_artefact_to_be_matched_then_is_served_when_nothing_is_found() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    advised_against_left_pad(&database);
    critical_is_refused(&pool).await;
    let clean = recorded_holding_left_pad(&pool, "1.0.1").await;

    let before = pull(&pool, &clean).await;
    matched(&pool).await;
    let after = pull(&pool, &clean).await;

    assert_eq!(
        (before, after),
        (PullDecision::RefuseUnjudged, PullDecision::Serve)
    );
}

#[tokio::test]
async fn a_pull_says_its_matching_was_given_up_on_until_it_is_released_and_succeeds() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let held = recorded_holding_left_pad(&pool, "1.0.1").await;
    parked(&pool, true).await;

    let given_up = pull(&pool, &held).await;
    parked(&pool, false).await;
    matched(&pool).await;
    let released = pull(&pool, &held).await;

    assert_eq!(
        (given_up, released),
        (
            PullDecision::RefuseGivenUp(EvaluationStep::Matching),
            PullDecision::Serve
        )
    );
}

#[tokio::test]
async fn an_artefact_an_install_matched_before_the_upgrade_is_served_as_it_was() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    critical_is_refused(&pool).await;
    let held = recorded_holding_left_pad(&pool, "1.0.1").await;
    sqlx::query("DELETE FROM outbox")
        .execute(&pool)
        .await
        .expect("its events were settled long ago");

    assert_eq!(pull(&pool, &held).await, PullDecision::Serve);
}

/// Completes once the gate holds as many pulls.
async fn held(gate: &Gate, pulls: usize) {
    let holding = async {
        while !gate
            .samples()
            .iter()
            .any(|sample| sample.name == "vauban_pulls_waiting" && sample.value == pulls as f64)
        {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), holding)
        .await
        .unwrap_or_else(|_| panic!("never {pulls} pulls held"));
}

/// What as many pulls, held for `digest`, are answered once `work` matches it.
async fn answered_once_matched(
    database: &OwnDatabase,
    pulls: usize,
    digest: &Digest,
) -> Vec<PullDecision> {
    let pool = database.pool().await;
    let announcements = Arc::new(Announcements::default());
    let gate = Arc::new(gate(&pool, &announcements).judging_at_most(1));
    let url = database.app_url();
    tokio::spawn(async move {
        announcements
            .listen_until(&url, std::future::pending())
            .await
    });
    let mut answers = tokio::task::JoinSet::new();
    for _ in 0..pulls {
        let (gate, digest) = (Arc::clone(&gate), digest.clone());
        answers.spawn(async move { pulled(gate.as_ref(), &digest).await });
    }
    held(&gate, pulls).await;
    matched(&pool).await;
    answers.join_all().await
}

#[tokio::test]
async fn a_pull_held_until_its_artefact_is_matched_is_served() {
    let database = OwnDatabase::migrated().await;
    let clean = recorded_holding_left_pad(&database.pool().await, "1.0.1").await;

    let answers = answered_once_matched(&database, 1, &clean).await;

    assert_eq!(answers, [PullDecision::Serve]);
}

#[tokio::test]
async fn pulls_held_until_one_artefact_is_matched_are_all_refused_by_one_judgement() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    advised_against_left_pad(&database);
    critical_is_refused(&pool).await;
    let affected = recorded_holding_left_pad(&pool, "1.0.0").await;

    let answers = answered_once_matched(&database, 5, &affected).await;

    let minted: i64 = sqlx::query_scalar("SELECT count(*) FROM denial WHERE artefact_digest = $1")
        .bind(affected.to_string())
        .fetch_one(&pool)
        .await
        .expect("denials are kept");
    assert!(
        answers
            .iter()
            .all(|answer| matches!(answer, PullDecision::Refuse(_))),
        "{answers:?}"
    );
    assert_eq!((answers.len(), minted), (5, 1));
}

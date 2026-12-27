//! After a waiver or policy change, a change to an artefact's findings or its provenance, a matching
//! or an unknown composition, a repository beginning to enforce policy or declaring whom it trusts, `vauban work` judges again what
//! repositories that enforce policy hold, and a released artefact whose findings changed, and
//! judging it again changes nothing.

use std::process::{Child, Command};
use std::time::{Duration, Instant};

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::contract::{CompositionQuality, CompositionUndetermined, UnknownReason};
use vauban_provenance::application::port::TrustPolicies;
use vauban_provenance::application::port::{ProvenanceRecords, SignatureCheck};
use vauban_provenance::contract::{HeldUnder, ProvenanceRevisions};
use vauban_provenance::domain::{
    Assurance, ProvenanceClaim, SignatureRefusal, Signer, TrustPolicy,
};
use vauban_provenance::infrastructure::{PostgresProvenance, PostgresTrustPolicies};

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

const JUDGED_WITHIN: Duration = Duration::from_secs(60);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

fn start_work(database: &OwnDatabase) -> Running {
    Running(
        database
            .vauban("work")
            .env("VAUBAN_LISTEN", "127.0.0.1:0")
            .stdout(shown_on_failure())
            .stderr(shown_on_failure())
            .spawn()
            .expect("the vauban binary starts"),
    )
}

/// An artefact held by a repository of its own that enforces policy.
async fn held_where_policy_is_enforced(pool: &PgPool) -> (String, String) {
    held_by_a_repository_of_its_own(pool, last_in_every_page_order(), false, true).await
}

/// The same, on the first page of a re-judging that starts from no page.
async fn held_first_where_policy_is_enforced(pool: &PgPool) -> (String, String) {
    held_by_a_repository_of_its_own(pool, first_in_every_page_order(), false, true).await
}

/// An artefact released by an immutable repository of its own that does not enforce policy.
async fn released_where_policy_is_not_enforced(pool: &PgPool) -> (String, String) {
    held_by_a_repository_of_its_own(pool, last_in_every_page_order(), true, false).await
}

/// The same, on the first page of a walk over every released artefact.
async fn released_first_where_policy_is_not_enforced(pool: &PgPool) -> (String, String) {
    held_by_a_repository_of_its_own(pool, first_in_every_page_order(), true, false).await
}

/// A repository name that sorts before every other, the newest first: the first page of a
/// re-judging holds it however many artefacts the install holds.
fn first_in_every_page_order() -> String {
    format!("0rejudged/{:032x}", u128::MAX - Uuid::now_v7().as_u128())
}

/// A repository name that sorts after every other, the newest last: a page that starts at it
/// holds nothing else.
fn last_in_every_page_order() -> String {
    format!("zzrejudged/{}", Uuid::now_v7().simple())
}

async fn held_by_a_repository_of_its_own(
    pool: &PgPool,
    repository: String,
    is_immutable: bool,
    is_enforcement_enabled: bool,
) -> (String, String) {
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    let (repository_id, artefact_id) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, is_enforcement_enabled)
         VALUES ($1, $2, 'local', 'oci', $3, $4)",
    )
    .bind(repository_id)
    .bind(&repository)
    .bind(is_immutable)
    .bind(is_enforcement_enabled)
    .execute(pool)
    .await
    .expect("the repository is kept");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("the artefact is kept");
    sqlx::query(
        "INSERT INTO manifest (repository_id, artefact_id, media_type)
         VALUES ($1, $2, 'application/vnd.oci.image.index.v1+json')",
    )
    .bind(repository_id)
    .bind(artefact_id)
    .execute(pool)
    .await
    .expect("the manifest is kept");
    (repository, digest)
}

/// `left-pad@1.0.0` published into an npm repository of its own and composed: answers the repository's name and
/// the tarball's digest.
async fn npm_version_held_by_a_repository_of_its_own(
    pool: &PgPool,
    is_immutable: bool,
    is_enforcement_enabled: bool,
) -> (String, String) {
    let repository = last_in_every_page_order();
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    let (repository_id, artefact_id) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, is_enforcement_enabled)
         VALUES ($1, $2, 'local', 'npm', $3, $4)",
    )
    .bind(repository_id)
    .bind(&repository)
    .bind(is_immutable)
    .bind(is_enforcement_enabled)
    .execute(pool)
    .await
    .expect("the repository is kept");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("the artefact is kept");
    sqlx::query(
        "INSERT INTO package_version (repository_id, package, version, artefact_id, integrity,
                                      metadata, published_by)
         VALUES ($1, 'left-pad', '1.0.0', $2, 'sha512-of-1.0.0', '{}', $1)",
    )
    .bind(repository_id)
    .bind(artefact_id)
    .execute(pool)
    .await
    .expect("the version is published");
    sqlx::query(
        "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
         VALUES ($1, 'complete', '[]')",
    )
    .bind(&digest)
    .execute(pool)
    .await
    .expect("its composition is recorded");
    (repository, digest)
}

/// The page of a waiver change that starts at `repository`, due before any other test's event;
/// answers the event's id.
async fn waivers_changed_from(pool: &PgPool, repository: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'verdict_inputs.changed',
                 jsonb_build_object('input', 'waiver_set', 'version', 1,
                                    'after', jsonb_build_object('repository', $2, 'digest', '')),
                 '-infinity')",
    )
    .bind(id)
    .bind(repository)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// What the upgrade to findings revisions queues, due before any other test's event: a policy
/// change with no page judged yet.
async fn judged_again_after_upgrade(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'verdict_inputs.changed', jsonb_build_object('input', 'policy', 'version', 1),
                 '-infinity')",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// The page of what this release is asked to judge again after its upgrade that starts at
/// `repository`, due before any other test's event; answers the event's id.
async fn judging_asked_from(pool: &PgPool, topic: &str, repository: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, $3,
                 jsonb_build_object('input', 'policy', 'version', 1,
                                    'after', jsonb_build_object('repository', $2, 'digest', '')),
                 '-infinity')",
    )
    .bind(id)
    .bind(repository)
    .bind(topic)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// That the findings were rebuilt, due before any other test's event; answers its id.
async fn findings_rebuilt(pool: &PgPool) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'findings.rebuilt', '{}', '-infinity')",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// That the findings of `digest` changed, due before any other test's event; answers its id.
async fn findings_changed_of(pool: &PgPool, digest: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'findings.changed', jsonb_build_object('artefacts', jsonb_build_array($2::text)),
                 '-infinity')",
    )
    .bind(id)
    .bind(digest)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// That `digest` was matched, due before any other test's event; answers its id.
async fn findings_matched_of(pool: &PgPool, digest: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'findings.matched', jsonb_build_object('artefacts', jsonb_build_array($2::text)),
                 '-infinity')",
    )
    .bind(id)
    .bind(digest)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// That the composition of `digest` is unknown, due before any other test's event; answers its id.
async fn composition_unknown_of(pool: &PgPool, repository: &str, digest: &str) -> Uuid {
    let id = Uuid::now_v7();
    let undetermined = CompositionUndetermined {
        repository: repository.to_owned(),
        digest: digest.to_owned(),
        facts_version: 1,
        quality: CompositionQuality::Unknown {
            reason: UnknownReason::NoPackageDatabase,
        },
    };
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'composition.undetermined', $2, '-infinity')",
    )
    .bind(id)
    .bind(sqlx::types::Json(undetermined))
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// That `repository` began enforcing policy, due before any other test's event; answers its id.
async fn enforcement_enabled_on(pool: &PgPool, repository: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'repository.enforcement_enabled', jsonb_build_object('repository', $2::text),
                 '-infinity')",
    )
    .bind(id)
    .bind(repository)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

/// A verdict kept: the versions of its key, and its state.
type Kept = (i64, i64, i64, i64, String);

/// The verdicts kept for `digest` in `repository`, once one is, or none in time. Other tests'
/// changes may judge it again under later keys meanwhile.
async fn verdicts_once_judged(pool: &PgPool, repository: &str, digest: &str) -> Vec<Kept> {
    let started = Instant::now();
    loop {
        let verdicts: Vec<Kept> = sqlx::query_as(
            "SELECT artefact_facts_version, policy_version, advisory_set_version,
                    waiver_set_version, state
             FROM verdict WHERE repository = $1 AND artefact_digest = $2
             ORDER BY waiver_set_version, policy_version",
        )
        .bind(repository)
        .bind(digest)
        .fetch_all(pool)
        .await
        .expect("the verdicts are readable");
        if !verdicts.is_empty() || started.elapsed() > JUDGED_WITHIN {
            return verdicts;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The first verdict of `digest` in `repository`, once work judged it.
async fn first_verdict_judged(pool: &PgPool, repository: &str, digest: &str) -> Kept {
    verdicts_once_judged(pool, repository, digest)
        .await
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("work judged {digest} in {repository} within {JUDGED_WITHIN:?}"))
}

/// Whether the event left the outbox, handled by every subscriber, in time.
async fn is_delivered(pool: &PgPool, event: Uuid) -> bool {
    let started = Instant::now();
    while started.elapsed() < JUDGED_WITHIN {
        let waiting: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM outbox WHERE id = $1)")
                .bind(event)
                .fetch_one(pool)
                .await
                .expect("the outbox is readable");
        if !waiting {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

#[tokio::test]
async fn work_judges_again_what_an_enforcing_repository_holds_once_the_waivers_change() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    waivers_changed_from(&pool, &repository).await;
    let _work = start_work(&database);

    let verdicts = verdicts_once_judged(&pool, &repository, &digest).await;

    let mut states: Vec<String> = verdicts.into_iter().map(|kept| kept.4).collect();
    states.dedup();
    assert_eq!(states, ["unevaluable"]);
}

#[tokio::test]
async fn a_page_delivered_twice_leaves_the_verdicts_as_they_were() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    waivers_changed_from(&pool, &repository).await;
    let _work = start_work(&database);
    let first = first_verdict_judged(&pool, &repository, &digest).await;

    let replayed = waivers_changed_from(&pool, &repository).await;

    assert!(
        is_delivered(&pool, replayed).await,
        "work delivered replayed within {JUDGED_WITHIN:?}"
    );
    assert!(
        verdicts_once_judged(&pool, &repository, &digest)
            .await
            .contains(&first)
    );
}

#[tokio::test]
async fn work_judges_an_artefact_where_policy_is_enforced_once_its_findings_change() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let changed = findings_changed_of(&pool, &digest).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, changed).await,
        "work delivered changed within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn a_change_to_findings_delivered_twice_leaves_the_verdicts_as_they_were() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    findings_changed_of(&pool, &digest).await;
    let _work = start_work(&database);
    let first = first_verdict_judged(&pool, &repository, &digest).await;

    let replayed = findings_changed_of(&pool, &digest).await;

    assert!(
        is_delivered(&pool, replayed).await,
        "work delivered replayed within {JUDGED_WITHIN:?}"
    );
    assert!(
        verdicts_once_judged(&pool, &repository, &digest)
            .await
            .contains(&first)
    );
}

#[tokio::test]
async fn work_judges_a_released_artefact_once_its_findings_change_though_no_maintain_judged_it() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = released_where_policy_is_not_enforced(&pool).await;
    let changed = findings_changed_of(&pool, &digest).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, changed).await,
        "work delivered changed within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn a_change_to_a_released_artefacts_findings_delivered_twice_leaves_its_verdicts_as_they_were()
 {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = released_where_policy_is_not_enforced(&pool).await;
    findings_changed_of(&pool, &digest).await;
    let _work = start_work(&database);
    let first = first_verdict_judged(&pool, &repository, &digest).await;

    let replayed = findings_changed_of(&pool, &digest).await;

    assert!(
        is_delivered(&pool, replayed).await,
        "work delivered replayed within {JUDGED_WITHIN:?}"
    );
    assert!(
        verdicts_once_judged(&pool, &repository, &digest)
            .await
            .contains(&first)
    );
}

#[tokio::test]
async fn work_judges_an_artefact_where_policy_is_enforced_once_it_is_matched() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let matched = findings_matched_of(&pool, &digest).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, matched).await,
        "work delivered matched within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_judges_an_artefact_where_policy_is_enforced_once_its_composition_is_unknown() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let unknown = composition_unknown_of(&pool, &repository, &digest).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, unknown).await,
        "work delivered unknown within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_judges_what_a_repository_already_holds_once_it_enforces_policy() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let enabled = enforcement_enabled_on(&pool, &repository).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, enabled).await,
        "work delivered enabled within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn enforcement_enabled_delivered_twice_leaves_the_verdicts_as_they_were() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    enforcement_enabled_on(&pool, &repository).await;
    let _work = start_work(&database);
    let first = first_verdict_judged(&pool, &repository, &digest).await;

    let replayed = enforcement_enabled_on(&pool, &repository).await;

    assert!(
        is_delivered(&pool, replayed).await,
        "work delivered replayed within {JUDGED_WITHIN:?}"
    );
    assert!(
        verdicts_once_judged(&pool, &repository, &digest)
            .await
            .contains(&first)
    );
}

#[tokio::test]
async fn work_judges_what_a_repository_already_enforcing_holds_once_the_upgrade_asks() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_first_where_policy_is_enforced(&pool).await;
    let asked = judged_again_after_upgrade(&pool).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, asked).await,
        "work delivered asked within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_judges_what_an_enforcing_repository_holds_once_its_upgrade_asks_this_release() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let asked = judging_asked_from(&pool, "judging.upgraded", &repository).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, asked).await,
        "work delivered asked within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_judges_what_is_held_once_the_rule_on_unknown_components_arrives() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    judging_asked_from(&pool, "judging.components_known", &repository).await;
    let _work = start_work(&database);

    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_delivers_all_that_installing_asks_for() {
    let database = OwnDatabase::just_installed().await;
    let _work = start_work(&database);

    database.all_delivered().await;
}

#[tokio::test]
async fn the_judging_an_upgrade_asks_for_delivered_twice_leaves_the_verdicts_as_they_were() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    judging_asked_from(&pool, "judging.upgraded", &repository).await;
    let _work = start_work(&database);
    let first = first_verdict_judged(&pool, &repository, &digest).await;

    let replayed = judging_asked_from(&pool, "judging.upgraded", &repository).await;

    assert!(
        is_delivered(&pool, replayed).await,
        "work delivered replayed within {JUDGED_WITHIN:?}"
    );
    assert!(
        verdicts_once_judged(&pool, &repository, &digest)
            .await
            .contains(&first)
    );
}

#[tokio::test]
async fn work_judges_what_an_enforcing_repository_holds_once_the_findings_are_rebuilt() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_first_where_policy_is_enforced(&pool).await;
    let rebuilt = findings_rebuilt(&pool).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, rebuilt).await,
        "work delivered rebuilt within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_judges_a_released_artefact_once_the_findings_are_rebuilt() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = released_first_where_policy_is_not_enforced(&pool).await;
    let rebuilt = findings_rebuilt(&pool).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, rebuilt).await,
        "work delivered rebuilt within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn findings_rebuilt_delivered_twice_leaves_a_released_artefacts_verdicts_as_they_were() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = released_first_where_policy_is_not_enforced(&pool).await;
    findings_rebuilt(&pool).await;
    let _work = start_work(&database);
    let first = first_verdict_judged(&pool, &repository, &digest).await;

    let replayed = findings_rebuilt(&pool).await;

    assert!(
        is_delivered(&pool, replayed).await,
        "work delivered replayed within {JUDGED_WITHIN:?}"
    );
    assert!(
        verdicts_once_judged(&pool, &repository, &digest)
            .await
            .contains(&first)
    );
}

#[tokio::test]
async fn findings_rebuilt_delivered_twice_leaves_the_verdicts_as_they_were() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_first_where_policy_is_enforced(&pool).await;
    findings_rebuilt(&pool).await;
    let _work = start_work(&database);
    let first = first_verdict_judged(&pool, &repository, &digest).await;

    let replayed = findings_rebuilt(&pool).await;

    assert!(
        is_delivered(&pool, replayed).await,
        "work delivered replayed within {JUDGED_WITHIN:?}"
    );
    assert!(
        verdicts_once_judged(&pool, &repository, &digest)
            .await
            .contains(&first)
    );
}

#[tokio::test]
async fn work_judges_the_npm_versions_a_repository_already_holds_once_it_enforces_policy() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) =
        npm_version_held_by_a_repository_of_its_own(&pool, false, true).await;
    let enabled = enforcement_enabled_on(&pool, &repository).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, enabled).await,
        "work delivered enabled within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_judges_an_npm_version_where_policy_is_enforced_once_its_findings_change() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) =
        npm_version_held_by_a_repository_of_its_own(&pool, false, true).await;
    let changed = findings_changed_of(&pool, &digest).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, changed).await,
        "work delivered changed within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_judges_a_released_npm_version_once_its_findings_change() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) =
        npm_version_held_by_a_repository_of_its_own(&pool, true, false).await;
    let changed = findings_changed_of(&pool, &digest).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, changed).await,
        "work delivered changed within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

/// The main jar of `com.acme:app:1.0` deployed into a Maven repository of its own and composed:
/// answers the repository's name and the jar's digest.
async fn maven_release_held_by_a_repository_of_its_own(
    pool: &PgPool,
    is_immutable: bool,
    is_enforcement_enabled: bool,
) -> (String, String) {
    let repository = last_in_every_page_order();
    let digest = format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string());
    let (repository_id, artefact_id) = (Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, is_enforcement_enabled)
         VALUES ($1, $2, 'local', 'maven', $3, $4)",
    )
    .bind(repository_id)
    .bind(&repository)
    .bind(is_immutable)
    .bind(is_enforcement_enabled)
    .execute(pool)
    .await
    .expect("the repository is kept");
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(artefact_id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("the artefact is kept");
    sqlx::query(
        "INSERT INTO maven_file (repository_id, group_id, artifact_id, version, extension,
                                 artefact_id, size, sha1, md5, sha512, deployed_by)
         VALUES ($1, 'com.acme', 'app', '1.0', 'jar', $2, 1, 'sha1', 'md5', 'sha512', $1)",
    )
    .bind(repository_id)
    .bind(artefact_id)
    .execute(pool)
    .await
    .expect("the main jar is deployed");
    sqlx::query(
        "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
         VALUES ($1, 'complete', '[]')",
    )
    .bind(&digest)
    .execute(pool)
    .await
    .expect("its composition is recorded");
    (repository, digest)
}

#[tokio::test]
async fn work_judges_a_maven_release_where_policy_is_enforced_once_its_findings_change() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) =
        maven_release_held_by_a_repository_of_its_own(&pool, false, true).await;
    let changed = findings_changed_of(&pool, &digest).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, changed).await,
        "work delivered changed within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

#[tokio::test]
async fn work_judges_a_released_maven_release_once_its_findings_change() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) =
        maven_release_held_by_a_repository_of_its_own(&pool, true, false).await;
    let changed = findings_changed_of(&pool, &digest).await;
    let _work = start_work(&database);

    assert!(
        is_delivered(&pool, changed).await,
        "work delivered changed within {JUDGED_WITHIN:?}"
    );
    assert!(
        !verdicts_once_judged(&pool, &repository, &digest)
            .await
            .is_empty(),
        "work judged {digest} in {repository} within {JUDGED_WITHIN:?}"
    );
}

/// Keeps a provenance attested for `digest`; answers the revision it moved it to.
async fn provenance_kept_of(pool: &PgPool, digest: &str) -> i64 {
    let provenance = PostgresProvenance::new(pool.clone());
    let digest = digest.parse().expect("a digest");
    let claim = ProvenanceClaim {
        builder: "https://example.org/builder".to_owned(),
        source: "git+https://example.org/app".to_owned(),
    };
    let unchecked = SignatureCheck {
        trusted_root: "sha256:root".to_owned(),
        assurance: Assurance::InclusionProof,
        outcome: Err(SignatureRefusal::NotAnAttestation),
    };
    provenance
        .keep(&digest, &digest, &digest, &claim, &unchecked)
        .await
        .expect("the provenance is kept");
    provenance
        .provenance_revisions(&[HeldUnder {
            artefact: digest.to_string(),
            authority: uuid::Uuid::now_v7(),
        }])
        .await
        .expect("the revision is readable")[0]
}

/// Whether a verdict of `digest` judged at that provenance revision is kept in time.
async fn is_judged_at(pool: &PgPool, repository: &str, digest: &str, revision: i64) -> bool {
    let started = Instant::now();
    while started.elapsed() < JUDGED_WITHIN {
        let is_kept: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM verdict
                             WHERE repository = $1 AND artefact_digest = $2
                               AND provenance_revision = $3)",
        )
        .bind(repository)
        .bind(digest)
        .bind(revision)
        .fetch_one(pool)
        .await
        .expect("the verdicts are readable");
        if is_kept {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

#[tokio::test]
async fn an_artefact_judged_before_its_attestation_arrived_is_judged_again_where_policy_is_enforced()
 {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let _work = start_work(&database);
    findings_matched_of(&pool, &digest).await;
    first_verdict_judged(&pool, &repository, &digest).await;

    let revision = provenance_kept_of(&pool, &digest).await;

    assert!(is_judged_at(&pool, &repository, &digest, revision).await);
}

/// The composition of `digest`, recorded as no release reads it.
async fn composition_unreadable_of(pool: &PgPool, digest: &str) {
    sqlx::query(
        "INSERT INTO artefact_composition (artefact_digest, quality, reasons)
         VALUES ($1, 'partial', '\"not a list\"')",
    )
    .bind(digest)
    .execute(pool)
    .await
    .expect("the composition is kept");
}

async fn composition_readable_again_of(pool: &PgPool, digest: &str) {
    sqlx::query("UPDATE artefact_composition SET reasons = '[]' WHERE artefact_digest = $1")
        .bind(digest)
        .execute(pool)
        .await
        .expect("the composition is kept");
}

/// Why judging `digest` later failed, once it did, or none in time.
async fn failure_to_judge_later(pool: &PgPool, digest: &str) -> Option<String> {
    let started = Instant::now();
    while started.elapsed() < JUDGED_WITHIN {
        let failure: Option<String> = sqlx::query_scalar(
            "SELECT d.failure FROM outbox o JOIN outbox_delivery d ON d.event_id = o.id
             WHERE o.topic = 'artefacts.unjudged' AND o.payload -> 'artefacts' ? $1
               AND d.failure IS NOT NULL",
        )
        .bind(digest)
        .fetch_optional(pool)
        .await
        .expect("the outbox is readable");
        if failure.is_some() {
            return failure;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    None
}

#[tokio::test]
async fn work_judges_later_what_it_could_not_judge_with_no_other_change() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    composition_unreadable_of(&pool, &digest).await;
    let changed = waivers_changed_from(&pool, &repository).await;
    let _work = start_work(&database);
    assert!(
        is_delivered(&pool, changed).await,
        "one artefact that cannot be judged holds up no other's judging"
    );
    let failure = failure_to_judge_later(&pool, &digest).await;
    assert_eq!(
        failure.as_deref(),
        Some("held artefacts that still cannot be judged: 1")
    );

    composition_readable_again_of(&pool, &digest).await;

    first_verdict_judged(&pool, &repository, &digest).await;
}

/// The authority `repository` is declared as.
async fn authority_of(pool: &PgPool, repository: &str) -> Uuid {
    sqlx::query_scalar("SELECT id FROM repository WHERE name = $1")
        .bind(repository)
        .fetch_one(pool)
        .await
        .expect("the repository is declared")
}

/// `repository` declares the next version of whom it trusts to sign, and the revision `digest`
/// is then at there.
async fn trust_declared_by(pool: &PgPool, repository: &str, digest: &str) -> i64 {
    let authority = authority_of(pool, repository).await;
    let policies = PostgresTrustPolicies::new(pool.clone());
    let in_force = policies
        .current(authority)
        .await
        .expect("the trust is readable");
    let next = TrustPolicy {
        version: in_force.version + 1,
        signers: vec![Signer {
            identity: format!("release-{}", in_force.version + 1),
            issuer: "https://token.actions.githubusercontent.com".to_owned(),
        }],
        ..in_force
    };
    policies
        .keep(&next, repository)
        .await
        .expect("the trust is kept");
    PostgresProvenance::new(pool.clone())
        .provenance_revisions(&[HeldUnder {
            artefact: digest.to_owned(),
            authority,
        }])
        .await
        .expect("the revision is readable")[0]
}

/// How many verdicts are kept for `digest` in `repository`.
async fn verdicts_kept(pool: &PgPool, repository: &str, digest: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM verdict WHERE repository = $1 AND artefact_digest = $2",
    )
    .bind(repository)
    .bind(digest)
    .fetch_one(pool)
    .await
    .expect("the verdicts are readable")
}

#[tokio::test]
async fn work_judges_what_an_enforcing_repository_holds_once_it_declares_whom_it_trusts() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let _work = start_work(&database);
    findings_matched_of(&pool, &digest).await;
    first_verdict_judged(&pool, &repository, &digest).await;

    let revision = trust_declared_by(&pool, &repository, &digest).await;

    assert!(is_judged_at(&pool, &repository, &digest, revision).await);
}

#[tokio::test]
async fn a_trust_declared_delivered_twice_keeps_no_verdict_more() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let _work = start_work(&database);
    findings_matched_of(&pool, &digest).await;
    first_verdict_judged(&pool, &repository, &digest).await;
    let revision = trust_declared_by(&pool, &repository, &digest).await;
    assert!(is_judged_at(&pool, &repository, &digest, revision).await);
    let kept = verdicts_kept(&pool, &repository, &digest).await;

    let replayed = trust_changed_of(&pool, &repository).await;

    assert!(
        is_delivered(&pool, replayed).await,
        "work delivered replayed within {JUDGED_WITHIN:?}"
    );
    assert_eq!(verdicts_kept(&pool, &repository, &digest).await, kept);
}

/// `repository.trust_changed` for `repository` again, as a replay delivers it.
async fn trust_changed_of(pool: &PgPool, repository: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO outbox (id, topic, payload, available_at)
         VALUES ($1, 'repository_trust.changed', jsonb_build_object('repository', $2::text),
                 '-infinity')",
    )
    .bind(id)
    .bind(repository)
    .execute(pool)
    .await
    .expect("the event is enqueued");
    id
}

#[tokio::test]
async fn what_a_repository_holds_is_judged_under_the_trust_it_declared_before_enforcing_policy() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    let revision = trust_declared_by(&pool, &repository, &digest).await;

    enforcement_enabled_on(&pool, &repository).await;
    let _work = start_work(&database);

    assert!(is_judged_at(&pool, &repository, &digest, revision).await);
}

#[tokio::test]
async fn work_judges_later_what_it_could_not_judge_under_a_trust_declared() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let (repository, digest) = held_where_policy_is_enforced(&pool).await;
    composition_unreadable_of(&pool, &digest).await;
    let revision = trust_declared_by(&pool, &repository, &digest).await;
    let _work = start_work(&database);
    let failure = failure_to_judge_later(&pool, &digest).await;
    assert_eq!(
        failure.as_deref(),
        Some("held artefacts that still cannot be judged: 1")
    );

    composition_readable_again_of(&pool, &digest).await;

    assert!(is_judged_at(&pool, &repository, &digest, revision).await);
}

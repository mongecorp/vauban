//! Verdicts keyed on their artefact's provenance revision: those kept before the upgrade are still
//! found after it, and the previous release keeps and finds its own all along.

use sqlx::{Connection, PgConnection, PgPool};
use vauban_policy::application::port::{InForce, Policies, VersionsInForce};
use vauban_policy::domain::Policy;
use vauban_policy::infrastructure::postgres::{PostgresPolicies, PostgresVersionsInForce};

use crate::own_database::OwnDatabase;

const KEYED_ON_PROVENANCE: [&str; 3] = [
    include_str!("../../../../migrations/20270121090000_verdict_provenance_revision.sql"),
    include_str!("../../../../migrations/20270121090001_verdict_provenance_filled_in.sql"),
    include_str!("../../../../migrations/20270121090002_verdict_by_provenance_revision.sql"),
];
/// The step that fills in what verdicts kept before are keyed on.
const FILLED_IN: usize = 1;
/// A verdict on an artefact with provenance and one without, as the previous release kept them.
const KEPT_BEFORE: &str = "
    SET search_path TO vauban;
    ALTER TABLE verdict DROP CONSTRAINT verdict_pkey;
    ALTER TABLE verdict DROP COLUMN provenance_revision;
    ALTER TABLE verdict ADD PRIMARY KEY (repository, artefact_digest, artefact_facts_version,
                                         matched_facts_version, policy_version, waiver_set_version);
    INSERT INTO artefact (id, digest)
    VALUES (gen_random_uuid(), 'sha256:attested'), (gen_random_uuid(), 'sha256:unattested');
    INSERT INTO provenance_recorded VALUES ('sha256:attested', 5);
    INSERT INTO verdict (repository, artefact_digest, artefact_facts_version, matched_facts_version,
                         policy_version, advisory_set_version, waiver_set_version, state)
    VALUES ('team/app', 'sha256:attested', 1, 1, 1, 1, 1, 'compliant'),
           ('team/app', 'sha256:unattested', 1, 1, 1, 1, 1, 'compliant');
";

/// A database the previous release kept verdicts in, not upgraded yet.
async fn kept_before() -> OwnDatabase {
    let database = OwnDatabase::migrated().await;
    database.as_superuser(KEPT_BEFORE).await;
    database
}

async fn migrating(database: &OwnDatabase) -> PgConnection {
    PgConnection::connect(&database.migration_url())
        .await
        .expect("the database migrations reach")
}

/// Keeps a verdict under `policy_version` as the previous release does, waiting for no lock.
async fn keep_as_the_previous_release(pool: &PgPool, policy_version: i64) {
    let mut transaction = pool.begin().await.expect("a transaction opens");
    sqlx::raw_sql("SET LOCAL lock_timeout = '1s'")
        .execute(&mut *transaction)
        .await
        .expect("the timeout is set");
    sqlx::query(
        "INSERT INTO verdict (repository, artefact_digest, artefact_facts_version,
                              matched_facts_version, policy_version, advisory_set_version,
                              waiver_set_version, state)
         VALUES ('team/app', 'sha256:attested', 1, 1, $1, 1, 1, 'compliant')
         ON CONFLICT DO NOTHING",
    )
    .bind(policy_version)
    .execute(&mut *transaction)
    .await
    .expect("the previous release keeps a verdict");
    transaction.commit().await.expect("the verdict is kept");
}

/// The policy versions the previous release finds a verdict under.
async fn found_by_the_previous_release(pool: &PgPool) -> Vec<i64> {
    sqlx::query_scalar(
        "SELECT policy_version FROM verdict
          WHERE repository = 'team/app' AND artefact_digest = 'sha256:attested'
            AND artefact_facts_version = 1 AND matched_facts_version = 1
            AND waiver_set_version = 1
          ORDER BY policy_version",
    )
    .fetch_all(pool)
    .await
    .expect("the previous release finds a verdict")
}

async fn apply(session: &mut PgConnection, step: &'static str) {
    sqlx::raw_sql(step)
        .execute(session)
        .await
        .expect("the step applies");
}

#[tokio::test]
async fn a_verdict_kept_before_the_upgrade_is_keyed_on_its_artefact_s_provenance_as_it_stands() {
    let database = kept_before().await;

    for step in KEYED_ON_PROVENANCE {
        apply(&mut migrating(&database).await, step).await;
    }

    let keyed: Vec<(String, i64)> =
        sqlx::query_as("SELECT artefact_digest, provenance_revision FROM verdict ORDER BY 1")
            .fetch_all(&database.pool().await)
            .await
            .expect("the verdicts are readable");
    assert_eq!(
        keyed,
        [
            ("sha256:attested".to_owned(), 5),
            ("sha256:unattested".to_owned(), 0)
        ]
    );
}

#[tokio::test]
async fn the_previous_release_keeps_and_finds_its_verdicts_after_each_step_of_the_upgrade() {
    let database = kept_before().await;
    let pool = database.pool().await;

    for (step, policy_version) in KEYED_ON_PROVENANCE.into_iter().zip(2..) {
        apply(&mut migrating(&database).await, step).await;
        keep_as_the_previous_release(&pool, policy_version).await;
    }

    assert_eq!(found_by_the_previous_release(&pool).await, [1, 2, 3, 4]);
}

#[tokio::test]
async fn a_verdict_is_kept_and_found_while_those_before_it_are_filled_in() {
    let database = kept_before().await;
    let mut migrating = migrating(&database).await;
    for step in &KEYED_ON_PROVENANCE[..FILLED_IN] {
        apply(&mut migrating, step).await;
    }

    let mut filling_in = migrating.begin().await.expect("a transaction opens");
    apply(&mut filling_in, KEYED_ON_PROVENANCE[FILLED_IN]).await;

    let pool = database.pool().await;
    keep_as_the_previous_release(&pool, 2).await;
    assert_eq!(found_by_the_previous_release(&pool).await, [1, 2]);
}

#[tokio::test]
async fn reads_the_policy_s_version_and_the_waiver_set_s_each_as_its_own() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let policies = PostgresPolicies::new(pool.clone());
    let (superseded, _) = policies.current().await.expect("the policy in force");
    let policy_version = policies
        .supersede(superseded, &Policy::default())
        .await
        .expect("the policy is in force");

    let in_force = PostgresVersionsInForce::new(pool).in_force().await;

    assert_eq!(
        in_force.expect("the versions are readable"),
        InForce {
            policy_version,
            waiver_set_version: 0,
        }
    );
}

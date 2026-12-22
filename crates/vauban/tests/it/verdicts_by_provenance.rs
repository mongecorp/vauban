//! Verdicts keyed on their artefact's provenance revision: those kept before the upgrade are still
//! found after it. Each upgrade spec applies the migration to verdicts of its own, in a transaction
//! it never commits.

use sqlx::PgPool;
use vauban_policy::application::port::{InForce, Policies, VersionsInForce};
use vauban_policy::domain::Policy;
use vauban_policy::infrastructure::postgres::{PostgresPolicies, PostgresVersionsInForce};

use crate::own_database::OwnDatabase;

const KEYED_ON_PROVENANCE: &str =
    include_str!("../../../../migrations/20270121090000_verdict_by_provenance_revision.sql");

/// The provenance revision of the verdict each artefact had before the upgrade, once upgraded.
async fn upgraded(pool: &PgPool) -> Vec<(String, i64)> {
    let mut transaction = pool.begin().await.expect("a transaction opens");
    sqlx::raw_sql(
        "CREATE TEMPORARY TABLE verdict (LIKE verdict) ON COMMIT DROP;
         ALTER TABLE verdict DROP COLUMN provenance_revision;
         ALTER TABLE verdict ADD CONSTRAINT verdict_pkey PRIMARY KEY (artefact_digest);
         CREATE TEMPORARY TABLE provenance_recorded (LIKE provenance_recorded) ON COMMIT DROP;
         INSERT INTO provenance_recorded VALUES ('sha256:attested', 5);
         INSERT INTO verdict (repository, artefact_digest, artefact_facts_version,
                              matched_facts_version, policy_version, advisory_set_version,
                              waiver_set_version, state)
         VALUES ('team/app', 'sha256:attested', 1, 1, 1, 1, 1, 'compliant'),
                ('team/app', 'sha256:unattested', 1, 1, 1, 1, 1, 'compliant');",
    )
    .execute(&mut *transaction)
    .await
    .expect("this spec's own verdicts");
    sqlx::raw_sql(KEYED_ON_PROVENANCE)
        .execute(&mut *transaction)
        .await
        .expect("the migration applies");
    sqlx::query_as("SELECT artefact_digest, provenance_revision FROM verdict ORDER BY 1")
        .fetch_all(&mut *transaction)
        .await
        .expect("the verdicts are readable")
}

#[tokio::test]
async fn a_verdict_kept_before_the_upgrade_is_keyed_on_its_artefact_s_provenance_as_it_stands() {
    let database = OwnDatabase::migrated().await;

    assert_eq!(
        upgraded(&database.pool().await).await,
        [
            ("sha256:attested".to_owned(), 5),
            ("sha256:unattested".to_owned(), 0)
        ]
    );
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

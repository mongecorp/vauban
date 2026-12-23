//! An advisory set is matched a page at a time: a verdict judged between two pages is keyed on the
//! findings of the pages matched so far, and is not served once a later page changes them.

use std::sync::Mutex;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::application::port::CompositionRecords;
use vauban_composition::contract::{CompositionQuality, Licence};
use vauban_composition::domain::{
    Component, Composition, IMAGE_MANIFESTS, Occurrence, PackageType,
};
use vauban_composition::infrastructure::PostgresCompositionRecords;
use vauban_intel::application::port::{
    AdvisoryReference, AdvisorySetDeltas, AdvisorySets, ChangedAdvisories, MatchingError,
};
use vauban_intel::application::rematch_advisories;
use vauban_intel::domain::Advisory;
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisorySets, PostgresFindings, PostgresMatchingTurns,
};
use vauban_policy::application::CurrentVerdictKeys;
use vauban_policy::application::port::{VerdictCache, VerdictKeys};
use vauban_policy::domain::{Verdict, VerdictKey};
use vauban_policy::infrastructure::postgres::{PostgresVerdictCache, PostgresVersionsInForce};
use vauban_provenance::infrastructure::PostgresProvenance;
use vauban_storage::contract::Digest;

use crate::own_database::OwnDatabase;
use vauban_registry::infrastructure::postgres::PostgresPlacements;

/// The authority these specs judge under: none of them declares a trust policy.
const NO_TRUST_DECLARED: uuid::Uuid = uuid::Uuid::nil();

const REPOSITORY: &str = "paged/app";

type Keys = CurrentVerdictKeys<
    PostgresCompositionRecords,
    PostgresFindings,
    PostgresProvenance,
    PostgresPlacements,
    PostgresAdvisorySets,
    PostgresVersionsInForce,
>;

fn keys(pool: &PgPool) -> Keys {
    CurrentVerdictKeys::new(
        PostgresCompositionRecords::new(pool.clone()),
        PostgresFindings::new(pool.clone()),
        PostgresProvenance::new(pool.clone()),
        PostgresPlacements::new(pool.clone()),
        PostgresAdvisorySets::new(pool.clone()),
        PostgresVersionsInForce::new(pool.clone()),
    )
}

/// An artefact of its own, known to the verdict store.
async fn an_artefact(pool: &PgPool) -> Digest {
    let id = Uuid::now_v7();
    let digest = format!("sha256:{:0>64}", id.simple().to_string());
    sqlx::query("INSERT INTO artefact (id, digest) VALUES ($1, $2)")
        .bind(id)
        .bind(&digest)
        .execute(pool)
        .await
        .expect("the artefact is kept");
    digest.parse().expect("a digest")
}

/// Records `artefact`'s composition as holding `left-pad` at 1.0.0.
async fn holding_left_pad(pool: &PgPool, artefact: &Digest) {
    let composition = Composition {
        quality: CompositionQuality::Complete,
        occurrences: vec![Occurrence {
            component: Component {
                package_type: PackageType::Npm,
                namespace: None,
                name: "left-pad".to_owned(),
                version: "1.0.0".to_owned(),
                architecture: None,
                distro: None,
                licence: Licence::Undetermined,
                source: None,
            },
            path: "/app/node_modules/left-pad/package.json".to_owned(),
            layer: artefact.clone(),
        }],
    };
    PostgresCompositionRecords::new(pool.clone())
        .record(REPOSITORY, IMAGE_MANIFESTS[0], artefact, &composition, None)
        .await
        .expect("the composition is recorded");
}

/// `id` on `left-pad`, affecting every version before 1.0.1, rated `severity`.
fn advisory(id: &str, severity: &str) -> Advisory {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "2026-12-01T00:00:00Z",
              "database_specific": {{ "severity": "{severity}" }},
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "left-pad" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.1" }}] }}] }}] }}"#
    );
    Advisory::from_osv(json.as_bytes()).expect("an OSV record")
}

/// The set's deltas as Postgres keeps them, keeping a compliant verdict on the artefact as it
/// stands when the second page is about to be read.
struct JudgedBetweenPages {
    sets: PostgresAdvisorySets,
    pool: PgPool,
    artefact: Digest,
    judged_on: Mutex<Option<VerdictKey>>,
    pages: Mutex<usize>,
}

impl JudgedBetweenPages {
    async fn judge_if_between_pages(&self) {
        let pages = *self.pages.lock().expect("unpoisoned");
        if pages != 1 {
            return;
        }
        let key = keys(&self.pool)
            .current(REPOSITORY, NO_TRUST_DECLARED, &self.artefact)
            .await
            .expect("the key is readable");
        PostgresVerdictCache::new(self.pool.clone())
            .keep(&Verdict::Compliant { key: key.clone() }, None)
            .await
            .expect("the verdict is kept");
        *self.judged_on.lock().expect("unpoisoned") = Some(key);
    }
}

impl AdvisorySetDeltas for JudgedBetweenPages {
    async fn unmatched(&self) -> Result<Vec<i64>, MatchingError> {
        self.sets.unmatched().await
    }

    async fn changed_count(&self, set: i64) -> Result<u64, MatchingError> {
        self.sets.changed_count(set).await
    }

    async fn changed_in(
        &self,
        set: i64,
        after: Option<&AdvisoryReference>,
        limit: usize,
    ) -> Result<ChangedAdvisories, MatchingError> {
        self.judge_if_between_pages().await;
        *self.pages.lock().expect("unpoisoned") += 1;
        self.sets.changed_in(set, after, limit).await
    }

    async fn rematched(&self, set: i64, as_of: time::OffsetDateTime) -> Result<(), MatchingError> {
        self.sets.rematched(set, as_of).await
    }
}

#[tokio::test]
async fn a_verdict_judged_between_two_pages_is_not_served_once_the_set_is_matched() {
    let database = OwnDatabase::migrated().await;
    let pool = database.pool().await;
    let artefact = an_artefact(&pool).await;
    holding_left_pad(&pool, &artefact).await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(
        set,
        "npm",
        &[advisory("GHSA-1", "LOW"), advisory("GHSA-2", "CRITICAL")],
    )
    .await
    .expect("the advisories are kept");
    sets.commit(set).await.expect("the set commits");
    let deltas = JudgedBetweenPages {
        sets: PostgresAdvisorySets::new(pool.clone()),
        pool: pool.clone(),
        artefact: artefact.clone(),
        judged_on: Mutex::default(),
        pages: Mutex::default(),
    };

    rematch_advisories(
        &deltas,
        &PostgresCompositionRecords::new(pool.clone()),
        &PostgresFindings::new(pool.clone()),
        &PostgresMatchingTurns::new(pool.clone()),
        1,
    )
    .await
    .expect("every input is readable");

    let judged_on = deltas.judged_on.lock().expect("unpoisoned").clone();
    let now = keys(&pool)
        .current(REPOSITORY, NO_TRUST_DECLARED, &artefact)
        .await
        .expect("the key is readable");
    assert_eq!(
        (
            judged_on.is_some(),
            PostgresVerdictCache::new(pool.clone())
                .find(&now)
                .await
                .expect("the cache answers")
        ),
        (true, None)
    );
}

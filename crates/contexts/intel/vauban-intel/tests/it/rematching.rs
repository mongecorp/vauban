//! On a feed-sync commit, the changed advisories alone are matched again across every recorded
//! artefact, and nothing else is enqueued.

use crate::THE_ADVISORY_SET;
use vauban_intel::contract::Scoring;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactCompositions, ArtefactOccurrence, Component, ComponentsNamed, CompositionQuality,
    Licence, NamedComponent, Occurrence, PackageName, ReadModelError,
};
use vauban_intel::application::port::{
    AdvisoryReference, AdvisorySetDeltas, ChangedAdvisories, MatchingError,
};
use vauban_intel::application::port::{AdvisorySets, FeedListings, Findings, MatchArtefact};
use vauban_intel::application::{ADVISORIES_PER_PAGE, ArtefactMatching, rematch_advisories};
use vauban_intel::contract::{ArtefactFindings, BaseScore};
use vauban_intel::domain::{Advisory, Finding};
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisorySets, PostgresFindings, PostgresMatchingTurns,
};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

async fn pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

fn digest() -> String {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
}

/// Composition's record of the corpus, kept as composition keeps it: matching reads the component
/// versions held of each package named, and the artefacts they occur in are found in the database.
struct Corpus {
    pool: PgPool,
    held: Vec<ArtefactOccurrence>,
}

impl ComponentsNamed for Corpus {
    async fn components_named(
        &self,
        packages: &[PackageName],
    ) -> Result<Vec<NamedComponent>, ReadModelError> {
        let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        let rows: Vec<(i64, String, String, String)> = sqlx::query_as(
            "SELECT DISTINCT c.id, c.purl, c.name, c.version
               FROM component c JOIN artefact_component o ON o.component_id = c.id
              WHERE c.purl_type = 'npm' AND c.name = ANY($1)",
        )
        .bind(&names)
        .fetch_all(&self.pool)
        .await
        .expect("the components are readable");
        Ok(rows
            .into_iter()
            .map(|(handle, purl, name, version)| NamedComponent {
                handle,
                component: Component {
                    purl,
                    purl_type: "npm".to_owned(),
                    namespace: None,
                    name,
                    version,
                    licence: Licence::Undetermined,
                    source: None,
                },
            })
            .collect())
    }
}

/// An artefact of its own, recorded by composition holding the npm package `package` at 1.0.0.
async fn holding(pool: &PgPool, package: &str) -> (String, Corpus) {
    let artefact = digest();
    let occurrence = ArtefactOccurrence {
        artefact_digest: artefact.clone(),
        occurrence: Occurrence {
            component: Component {
                purl: format!("pkg:npm/{package}@1.0.0"),
                purl_type: "npm".to_owned(),
                namespace: None,
                name: package.to_owned(),
                version: "1.0.0".to_owned(),
                licence: Licence::Undetermined,
                source: None,
            },
            path: format!("/app/node_modules/{package}/package.json"),
            layer: digest(),
        },
    };
    let component: i64 = sqlx::query_scalar(
        "INSERT INTO component (purl, purl_type, name, version, licence)
         VALUES ($1, 'npm', $2, '1.0.0', '{\"state\": \"undetermined\"}')
         ON CONFLICT (purl) DO UPDATE SET purl = EXCLUDED.purl
         RETURNING id",
    )
    .bind(&occurrence.occurrence.component.purl)
    .bind(package)
    .fetch_one(pool)
    .await
    .expect("the component is recorded");
    sqlx::query(
        "INSERT INTO artefact_component (artefact_digest, component_id, path, layer_digest)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&artefact)
    .bind(component)
    .bind(&occurrence.occurrence.path)
    .bind(&occurrence.occurrence.layer)
    .execute(pool)
    .await
    .expect("the occurrence is recorded");
    let corpus = Corpus {
        pool: pool.clone(),
        held: vec![occurrence],
    };
    (artefact, corpus)
}

/// `id` on `package`, affecting every version before `fixed`, as modified at `modified`.
fn advisory(id: &str, package: &str, fixed: &str, modified: &str) -> Advisory {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "{modified}",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "{fixed}" }}] }}] }}] }}"#
    );
    Advisory::from_osv(json.as_bytes()).expect("an OSV record")
}

/// Commits `advisories` from `feed` as one advisory set, and answers its version.
async fn committed(pool: &PgPool, feed: &str, advisories: &[Advisory]) -> i64 {
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(set, feed, advisories)
        .await
        .expect("advisories are kept");
    sets.commit(set).await.expect("the set commits")
}

async fn rematched(pool: &PgPool, corpus: &Corpus) -> Vec<(i64, Vec<String>)> {
    rematch_advisories(
        &PostgresAdvisorySets::new(pool.clone()),
        corpus,
        &PostgresFindings::new(pool.clone()),
        &PostgresMatchingTurns::new(pool.clone()),
        ADVISORIES_PER_PAGE,
    )
    .await
    .expect("every input is readable")
    .into_iter()
    .map(|rematched| (rematched.advisory_set, rematched.touched))
    .collect()
}

async fn findings_of(pool: &PgPool, artefact: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT advisory_id FROM finding WHERE artefact_digest = $1 ORDER BY advisory_id",
    )
    .bind(artefact)
    .fetch_all(pool)
    .await
    .expect("findings are readable")
}

#[tokio::test]
async fn a_new_advisory_finds_the_artefacts_already_recorded_with_its_package() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn an_advisory_that_no_longer_affects_the_version_takes_its_finding_away() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "0.9.0",
            "2026-12-02T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert!(findings_of(&pool, &artefact).await.is_empty());
}

/// `advisory`, withdrawn by its feed at `modified`.
fn withdrawn(advisory: &Advisory, modified: &str) -> Advisory {
    let mut record: serde_json::Value =
        serde_json::from_slice(&advisory.document).expect("the record as kept");
    record["modified"] = modified.into();
    record["withdrawn"] = modified.into();
    Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record")
}

/// The findings revision `artefact` is judged on; none before it was ever matched.
async fn revision_of(pool: &PgPool, artefact: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT facts_version FROM findings_matched WHERE artefact_digest = $1")
        .bind(artefact)
        .fetch_optional(pool)
        .await
        .expect("the revisions are readable")
}

#[tokio::test]
async fn a_withdrawn_advisory_takes_its_findings_away() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let affecting = advisory("GHSA-1", &package, "1.0.1", "2026-12-01T00:00:00Z");
    committed(&pool, &feed, std::slice::from_ref(&affecting)).await;
    rematched(&pool, &corpus).await;
    committed(
        &pool,
        &feed,
        &[withdrawn(&affecting, "2026-12-02T00:00:00Z")],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert!(findings_of(&pool, &artefact).await.is_empty());
}

#[tokio::test]
async fn an_artefact_a_withdrawal_takes_a_finding_from_is_judged_on_a_fresh_findings_revision() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let affecting = advisory("GHSA-1", &package, "1.0.1", "2026-12-01T00:00:00Z");
    committed(&pool, &feed, std::slice::from_ref(&affecting)).await;
    rematched(&pool, &corpus).await;
    let judged_on = revision_of(&pool, &artefact).await;
    let set = committed(
        &pool,
        &feed,
        &[withdrawn(&affecting, "2026-12-02T00:00:00Z")],
    )
    .await;

    let answered = rematched(&pool, &corpus).await;

    assert!(answered.contains(&(set, vec![artefact.clone()])));
    assert_ne!(revision_of(&pool, &artefact).await, judged_on);
}

/// `advisory`, modified at `modified` to state `vector` as its CVSS v3 vector.
fn scored(advisory: &Advisory, vector: &str, modified: &str) -> Advisory {
    let mut record: serde_json::Value =
        serde_json::from_slice(&advisory.document).expect("the record as kept");
    record["modified"] = modified.into();
    record["severity"] = serde_json::json!([{ "type": "CVSS_V3", "score": vector }]);
    Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record")
}

const CRITICAL_VECTOR: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

#[tokio::test]
async fn a_finding_carries_the_score_its_advisory_states() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let affecting = advisory("GHSA-1", &package, "1.0.1", "2026-12-01T00:00:00Z");
    let scored = scored(&affecting, CRITICAL_VECTOR, "2026-12-01T00:00:00Z");
    committed(&pool, &feed, &[scored]).await;

    rematched(&pool, &corpus).await;

    let found = ArtefactFindings::of(&PostgresFindings::new(pool), &artefact)
        .await
        .expect("the findings are readable");
    assert_eq!(
        found
            .iter()
            .map(|finding| finding.scoring)
            .collect::<Vec<_>>(),
        vec![Scoring::read(BaseScore::new(9.8))]
    );
}

#[tokio::test]
async fn an_artefact_whose_finding_is_scored_anew_is_judged_on_a_fresh_findings_revision() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let affecting = advisory("GHSA-1", &package, "1.0.1", "2026-12-01T00:00:00Z");
    committed(&pool, &feed, std::slice::from_ref(&affecting)).await;
    rematched(&pool, &corpus).await;
    let judged_on = revision_of(&pool, &artefact).await;
    let set = committed(
        &pool,
        &feed,
        &[scored(&affecting, CRITICAL_VECTOR, "2026-12-02T00:00:00Z")],
    )
    .await;

    let answered = rematched(&pool, &corpus).await;

    assert!(answered.contains(&(set, vec![artefact.clone()])));
    assert_ne!(revision_of(&pool, &artefact).await, judged_on);
}

/// `advisory` modified to report no vulnerability, only that its package is unmaintained.
fn unmaintained(advisory: &Advisory, modified: &str) -> Advisory {
    let mut record: serde_json::Value =
        serde_json::from_slice(&advisory.document).expect("the record as built");
    record["modified"] = modified.into();
    record["affected"][0]["database_specific"] =
        serde_json::json!({ "informational": "unmaintained" });
    Advisory::from_osv(record.to_string().as_bytes()).expect("an OSV record")
}

#[tokio::test]
async fn an_artefact_whose_advisory_turns_informational_is_judged_on_a_fresh_findings_revision() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let affecting = advisory("RUSTSEC-1", &package, "1.0.1", "2026-12-01T00:00:00Z");
    committed(&pool, &feed, std::slice::from_ref(&affecting)).await;
    rematched(&pool, &corpus).await;
    let judged_on = revision_of(&pool, &artefact).await;
    committed(
        &pool,
        &feed,
        &[unmaintained(&affecting, "2026-12-02T00:00:00Z")],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert_ne!(revision_of(&pool, &artefact).await, judged_on);
}

async fn compared(pool: &PgPool, artefact: &str) -> Vec<bool> {
    ArtefactFindings::of(&PostgresFindings::new(pool.clone()), artefact)
        .await
        .expect("the findings are readable")
        .iter()
        .map(|finding| finding.is_version_compared)
        .collect()
}

#[tokio::test]
async fn an_advisory_whose_bound_cannot_be_ordered_finds_the_version_without_comparing_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let unordered = advisory("GHSA-1", &package, "2026.05.1", "2026-12-01T00:00:00Z");
    committed(&pool, &feed, &[unordered]).await;

    rematched(&pool, &corpus).await;

    assert_eq!(compared(&pool, &artefact).await, vec![false]);
}

/// `id` on `package` twice over: before 1.0.5, and before 1.4.0.
fn overlapping(id: &str, package: &str) -> Advisory {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "2026-12-01T00:00:00Z",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.5" }}] }},
                                         {{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "1.4.0" }}] }}] }}] }}"#
    );
    Advisory::from_osv(json.as_bytes()).expect("an OSV record")
}

#[tokio::test]
async fn an_advisory_set_names_the_latest_fix_of_overlapping_ranges_of_one_advisory() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(&pool, &feed, &[overlapping("GHSA-1", &package)]).await;

    rematched(&pool, &corpus).await;

    let fixes: Vec<Option<String>> =
        ArtefactFindings::of(&PostgresFindings::new(pool.clone()), &artefact)
            .await
            .expect("the findings are readable")
            .into_iter()
            .map(|finding| finding.fixed_version)
            .collect();
    assert_eq!(fixes, vec![Some("1.4.0".to_owned())]);
}

#[tokio::test]
async fn matching_the_artefact_finds_what_its_advisory_set_found_without_comparing() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let unordered = advisory("GHSA-1", &package, "2026.05.1", "2026-12-01T00:00:00Z");
    committed(&pool, &feed, &[unordered]).await;
    rematched(&pool, &corpus).await;
    let found_by_the_set = ArtefactFindings::of(&PostgresFindings::new(pool.clone()), &artefact)
        .await
        .expect("the findings are readable");

    ArtefactMatching {
        compositions: Recorded(
            corpus
                .held
                .iter()
                .map(|held| held.occurrence.clone())
                .collect(),
        ),
        ranges: PostgresAdvisoryRanges::new(pool.clone()),
        findings: PostgresFindings::new(pool.clone()),
        turns: PostgresMatchingTurns::new(pool.clone()),
    }
    .match_artefact(&artefact, 1)
    .await
    .expect("matching reads its inputs");

    let found_by_the_artefact = ArtefactFindings::of(&PostgresFindings::new(pool), &artefact)
        .await
        .expect("the findings are readable");
    assert_eq!(found_by_the_artefact, found_by_the_set);
}

const WITHDRAWN_ADVISORIES_LOSE_THEIR_RANGES: &str = include_str!(
    "../../../../../../migrations/20270125110000_withdrawn_advisories_lose_their_ranges.sql"
);
const MIGRATION_DATABASE: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";

/// A connection as the role migrations run as, which alone sees what they wait on.
async fn migration_role() -> PgPool {
    let url = std::env::var("VAUBAN_MIGRATION_DATABASE_URL")
        .unwrap_or_else(|_| MIGRATION_DATABASE.to_owned());
    PgPool::connect(&url).await.expect("the migration role")
}

/// Applies the migration that clears the ranges of advisories withdrawn before they were cleared.
async fn withdrawn_advisories_lose_their_ranges() {
    let migration = migration_role().await;
    sqlx::raw_sql(WITHDRAWN_ADVISORIES_LOSE_THEIR_RANGES)
        .execute(&migration)
        .await
        .expect("the migration applies again");
}

/// Marks `id` of `feed` withdrawn in the record kept, as a sync did before a withdrawal cleared
/// the ranges, leaving its ranges in place.
async fn kept_withdrawn_with_its_ranges(pool: &PgPool, feed: &str, id: &str) {
    sqlx::query(
        "UPDATE advisory SET document = document || '{\"withdrawn\": \"2026-12-02T00:00:00Z\"}'
         WHERE feed = $1 AND id = $2",
    )
    .bind(feed)
    .bind(id)
    .execute(pool)
    .await
    .expect("the record is kept withdrawn");
}

#[tokio::test]
async fn an_advisory_kept_withdrawn_with_its_ranges_loses_its_findings_once_migrated() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    let judged_on = revision_of(&pool, &artefact).await;
    kept_withdrawn_with_its_ranges(&pool, &feed, "GHSA-1").await;

    withdrawn_advisories_lose_their_ranges().await;
    rematched(&pool, &corpus).await;

    assert!(findings_of(&pool, &artefact).await.is_empty());
    assert_ne!(revision_of(&pool, &artefact).await, judged_on);
}

#[tokio::test]
async fn the_migration_leaves_the_findings_of_advisories_still_in_force_alone() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    let judged_on = revision_of(&pool, &artefact).await;

    withdrawn_advisories_lose_their_ranges().await;
    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
    assert_eq!(revision_of(&pool, &artefact).await, judged_on);
}

#[tokio::test]
async fn the_migration_leaves_a_set_a_sync_holds_open_for_the_sync_to_commit() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (_, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    kept_withdrawn_with_its_ranges(&pool, &feed, "GHSA-1").await;
    let syncing = PostgresAdvisorySets::new(pool.clone())
        .open()
        .await
        .expect("a sync opens a set");

    withdrawn_advisories_lose_their_ranges().await;

    let committed_at: Option<time::OffsetDateTime> =
        sqlx::query_scalar("SELECT committed_at FROM advisory_set WHERE version = $1")
            .bind(syncing)
            .fetch_one(&pool)
            .await
            .expect("the set is kept");
    assert_eq!(committed_at, None);
    PostgresAdvisorySets::new(pool.clone())
        .commit(syncing)
        .await
        .expect("the sync commits its set");
}

#[tokio::test]
async fn a_set_whose_sync_died_after_the_migration_is_committed_by_the_next_sync() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    kept_withdrawn_with_its_ranges(&pool, &feed, "GHSA-1").await;
    PostgresAdvisorySets::new(pool.clone())
        .open()
        .await
        .expect("a sync opens a set, then dies");
    withdrawn_advisories_lose_their_ranges().await;

    committed(&pool, &unique("feed"), &[]).await;
    rematched(&pool, &corpus).await;

    assert!(findings_of(&pool, &artefact).await.is_empty());
}

/// Keeps `withdrawal` as an earlier release recorded it: the record replaced, its ranges kept.
async fn kept_by_an_earlier_release(pool: &PgPool, feed: &str, withdrawal: &Advisory) {
    let document: serde_json::Value =
        serde_json::from_slice(&withdrawal.document).expect("the record as published");
    sqlx::query("UPDATE advisory SET document = $3, modified = $4 WHERE feed = $1 AND id = $2")
        .bind(feed)
        .bind(&withdrawal.id)
        .bind(document)
        .bind(withdrawal.modified)
        .execute(pool)
        .await
        .expect("the record is kept");
}

#[tokio::test]
async fn a_sync_clears_a_withdrawal_an_earlier_release_kept_with_its_ranges() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let affecting = advisory("GHSA-1", &package, "1.0.1", "2026-12-01T00:00:00Z");
    committed(&pool, &feed, std::slice::from_ref(&affecting)).await;
    rematched(&pool, &corpus).await;
    let withdrawal = withdrawn(&affecting, "2026-12-02T00:00:00Z");
    kept_by_an_earlier_release(&pool, &feed, &withdrawal).await;

    committed(&pool, &feed, &[withdrawal]).await;
    rematched(&pool, &corpus).await;

    assert!(findings_of(&pool, &artefact).await.is_empty());
}

#[tokio::test]
async fn the_migration_waits_for_a_sync_batch_under_way_rather_than_crossing_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (_, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    kept_withdrawn_with_its_ranges(&pool, &feed, "GHSA-1").await;
    let set = PostgresAdvisorySets::new(pool.clone())
        .open()
        .await
        .expect("a sync opens a set");
    let mut batch = pool.begin().await.expect("a sync batch begins");
    sqlx::query("SELECT version FROM advisory_set WHERE version = $1 FOR SHARE")
        .bind(set)
        .execute(&mut *batch)
        .await
        .expect("the batch holds its set");
    sqlx::query(
        "UPDATE advisory SET changed_in_set = $1, changed_at = clock_timestamp()
         WHERE feed = $2 AND id = 'GHSA-1'",
    )
    .bind(set)
    .bind(&feed)
    .execute(&mut *batch)
    .await
    .expect("the batch rewrites the advisory");

    let watching = migration_role().await;
    let migration = tokio::spawn(withdrawn_advisories_lose_their_ranges());
    until_waiting_on_a_lock(&watching, 1).await;
    assert!(
        waiting_on_a_lock(&watching).await,
        "the migration waits for the batch"
    );
    sqlx::query("DELETE FROM advisory_range WHERE feed = $1 AND advisory_id = 'GHSA-1'")
        .bind(&feed)
        .execute(&mut *batch)
        .await
        .expect("the batch deletes the advisory's ranges");
    batch.commit().await.expect("the batch commits");

    migration.await.expect("the migration ends well");
    PostgresAdvisorySets::new(pool.clone())
        .commit(set)
        .await
        .expect("the sync commits its set");
}

#[tokio::test]
async fn an_advisory_its_feed_no_longer_lists_takes_its_findings_away_on_a_fresh_revision() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    let judged_on = revision_of(&pool, &artefact).await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.no_longer_listed(set, &feed, &["GHSA-1".to_owned()])
        .await
        .expect("the unlisted advisories are recorded");
    sets.commit(set).await.expect("the set commits");

    rematched(&pool, &corpus).await;

    assert!(findings_of(&pool, &artefact).await.is_empty());
    assert_ne!(revision_of(&pool, &artefact).await, judged_on);
}

#[tokio::test]
async fn an_advisory_listed_again_unmodified_gives_its_findings_back() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let listed = advisory("GHSA-1", &package, "1.0.1", "2026-12-01T00:00:00Z");
    committed(&pool, &feed, std::slice::from_ref(&listed)).await;
    rematched(&pool, &corpus).await;
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.no_longer_listed(set, &feed, &["GHSA-1".to_owned()])
        .await
        .expect("the unlisted advisories are recorded");
    sets.commit(set).await.expect("the set commits");
    rematched(&pool, &corpus).await;

    committed(&pool, &feed, &[listed]).await;
    rematched(&pool, &corpus).await;

    assert_eq!(
        findings_of(&pool, &artefact).await,
        vec!["GHSA-1".to_owned()]
    );
}

#[tokio::test]
async fn answers_the_artefacts_whose_findings_changed_under_each_set() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    let answered = rematched(&pool, &corpus).await;

    assert!(answered.contains(&(set, vec![artefact])));
}

#[tokio::test]
async fn leaves_the_findings_of_advisories_the_set_did_not_change_alone() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let kept = Finding {
        artefact_digest: artefact.clone(),
        component_purl: format!("pkg:npm/{package}@1.0.0"),
        path: format!("/app/node_modules/{package}/package.json"),
        feed: unique("other-feed"),
        advisory_id: "GHSA-KEPT".to_owned(),
        severity: None,
        scoring: Scoring::NotScoredYet,
        fixed_version: None,
        is_version_compared: true,
    };
    PostgresFindings::new(pool.clone())
        .replace(&artefact, 1, &[kept])
        .await
        .expect("the finding is kept");
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert_eq!(
        findings_of(&pool, &artefact).await,
        vec!["GHSA-1", "GHSA-KEPT"]
    );
}

#[tokio::test]
async fn a_delta_run_again_after_a_crash_changes_nothing() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    sqlx::query("UPDATE advisory_set SET rematched_at = NULL WHERE version = $1")
        .bind(set)
        .execute(&pool)
        .await
        .expect("the delta is forgotten, as a crash before its mark would leave it");

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn a_delta_already_run_is_not_run_again() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (_, corpus) = holding(&pool, &package).await;
    let set = committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;

    let again = rematched(&pool, &corpus).await;

    assert!(again.iter().all(|(version, _)| *version != set));
}

#[tokio::test]
async fn a_commit_whose_delta_never_ran_is_matched_by_the_next_run() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    committed(
        &pool,
        &unique("feed"),
        &[advisory(
            "GHSA-2",
            &unique("pkg"),
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn an_advisory_recorded_into_a_set_after_its_delta_ran_is_matched_by_the_next_run() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let set = committed(
        &pool,
        &unique("feed"),
        &[advisory(
            "GHSA-0",
            &unique("pkg"),
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    rematched(&pool, &corpus).await;
    PostgresAdvisorySets::new(pool.clone())
        .record(
            set,
            &feed,
            &[advisory(
                "GHSA-LATE",
                &package,
                "1.0.1",
                "2026-12-01T00:00:00Z",
            )],
        )
        .await
        .expect("a sync that opened the set before its commit still writes into it");

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-LATE"]);
}

/// Waits until `waiting` connections of this database wait on a lock.
async fn until_waiting_on_a_lock(pool: &PgPool, waiting: i64) {
    for _ in 0..500 {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .expect("activity is readable");
        if count >= waiting {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// A set committed with GHSA-1 of `feed` on `package`, affecting nothing it holds, whose delta has
/// not run yet.
async fn a_set_holding_ghsa_1(pool: &PgPool, feed: &str, package: &str) -> i64 {
    committed(
        pool,
        feed,
        &[advisory("GHSA-1", package, "0.0.1", "2026-12-01T00:00:00Z")],
    )
    .await
}

/// Records GHSA-1 of `feed` again into `set`, now affecting 1.0.0 of `package`.
fn recording_again(
    pool: &PgPool,
    set: i64,
    feed: &str,
    package: &str,
) -> tokio::task::JoinHandle<()> {
    let (pool, feed) = (pool.clone(), feed.to_owned());
    let modified = advisory("GHSA-1", package, "1.0.1", "2026-12-02T00:00:00Z");
    tokio::spawn(async move {
        PostgresAdvisorySets::new(pool)
            .record(set, &feed, &[modified])
            .await
            .expect("the advisory is kept");
    })
}

fn delta(pool: &PgPool, corpus: &Corpus) -> tokio::task::JoinHandle<()> {
    let (pool, corpus) = (
        pool.clone(),
        Corpus {
            pool: pool.clone(),
            held: corpus.held.clone(),
        },
    );
    tokio::spawn(async move {
        rematched(&pool, &corpus).await;
    })
}

#[tokio::test]
async fn an_advisory_written_but_not_yet_committed_while_a_delta_runs_is_matched() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    let set = a_set_holding_ghsa_1(&pool, &feed, &package).await;
    let mut ranges_held = pool.begin().await.expect("a transaction");
    sqlx::query("DELETE FROM advisory_range WHERE feed = $1 AND advisory_id = 'GHSA-1'")
        .bind(&feed)
        .execute(&mut *ranges_held)
        .await
        .expect("the advisory's ranges are held");
    let recording = recording_again(&pool, set, &feed, &package);
    until_waiting_on_a_lock(&pool, 1).await;
    let delta = delta(&pool, &corpus);
    until_waiting_on_a_lock(&pool, 2).await;
    ranges_held.commit().await.expect("the ranges are released");
    recording.await.expect("the recording runs");
    delta.await.expect("the delta runs");

    rematched(&pool, &corpus).await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

/// Composition's record of one artefact, read by matching at ingest.
struct Recorded(Vec<Occurrence>);

impl ArtefactCompositions for Recorded {
    async fn quality(&self, _: &str) -> Result<Option<CompositionQuality>, ReadModelError> {
        Ok(Some(CompositionQuality::Complete))
    }
    async fn occurrences(&self, _: &str) -> Result<Vec<Occurrence>, ReadModelError> {
        Ok(self.0.clone())
    }
    async fn facts_version(&self, _: &str) -> Result<i64, ReadModelError> {
        Ok(1)
    }
    async fn quality_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, CompositionQuality>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
    async fn occurrences_among(
        &self,
        _: &[String],
    ) -> Result<std::collections::HashMap<String, Vec<Occurrence>>, ReadModelError> {
        unreachable!("a page of artefacts is not composed here")
    }
}

/// The corpus as a delta reads it while the artefact it holds is being recorded: the first read
/// sets matching at ingest going and answers from before the artefact was there; later reads
/// see it.
struct RecordedDuringTheRead {
    pool: PgPool,
    corpus: Corpus,
    holding: ArtefactOccurrence,
    ingest: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl RecordedDuringTheRead {
    fn of(pool: &PgPool, corpus: &Corpus) -> Self {
        Self {
            pool: pool.clone(),
            corpus: Corpus {
                pool: pool.clone(),
                held: corpus.held.clone(),
            },
            holding: corpus.held[0].clone(),
            ingest: std::sync::Mutex::new(None),
        }
    }

    async fn ingested(&self) {
        let ingest = self.ingest.lock().expect("unpoisoned").take();
        ingest
            .expect("the delta read the corpus")
            .await
            .expect("the ingest matches");
    }
}

impl ComponentsNamed for RecordedDuringTheRead {
    async fn components_named(
        &self,
        packages: &[PackageName],
    ) -> Result<Vec<NamedComponent>, ReadModelError> {
        if self.ingest.lock().expect("unpoisoned").is_some() {
            return self.corpus.components_named(packages).await;
        }
        let matching = ArtefactMatching {
            compositions: Recorded(vec![self.holding.occurrence.clone()]),
            ranges: PostgresAdvisoryRanges::new(self.pool.clone()),
            findings: PostgresFindings::new(self.pool.clone()),
            turns: PostgresMatchingTurns::new(self.pool.clone()),
        };
        let digest = self.holding.artefact_digest.clone();
        let ingest = tokio::spawn(async move {
            matching
                .match_artefact(&digest, 1)
                .await
                .expect("matching at ingest reads its inputs");
        });
        for _ in 0..500 {
            if ingest.is_finished() || waiting_on_a_lock(&self.pool).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        *self.ingest.lock().expect("unpoisoned") = Some(ingest);
        Ok(Vec::new())
    }
}

async fn waiting_on_a_lock(pool: &PgPool) -> bool {
    sqlx::query_scalar(
        "SELECT count(*) > 0 FROM pg_stat_activity
         WHERE datname = current_database() AND wait_event_type = 'Lock'",
    )
    .fetch_one(pool)
    .await
    .expect("activity is readable")
}

#[tokio::test]
async fn an_artefact_matched_at_ingest_while_a_delta_reads_the_corpus_keeps_its_finding() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (feed, package) = (unique("feed"), unique("pkg"));
    let (artefact, corpus) = holding(&pool, &package).await;
    committed(
        &pool,
        &feed,
        &[advisory(
            "GHSA-1",
            &package,
            "1.0.1",
            "2026-12-01T00:00:00Z",
        )],
    )
    .await;
    let corpus = RecordedDuringTheRead::of(&pool, &corpus);

    rematch_advisories(
        &PostgresAdvisorySets::new(pool.clone()),
        &corpus,
        &PostgresFindings::new(pool.clone()),
        &PostgresMatchingTurns::new(pool.clone()),
        ADVISORIES_PER_PAGE,
    )
    .await
    .expect("every input is readable");
    corpus.ingested().await;

    assert_eq!(findings_of(&pool, &artefact).await, vec!["GHSA-1"]);
}

/// The advisory set's deltas as Postgres keeps them, keeping the size of each page read, and
/// failing every read after the first `pages`, as a run stopped halfway would.
struct Paged {
    sets: PostgresAdvisorySets,
    read: std::sync::Mutex<Vec<usize>>,
    pages: usize,
}

impl Paged {
    fn reading(pool: &PgPool, pages: usize) -> Self {
        Self {
            sets: PostgresAdvisorySets::new(pool.clone()),
            read: std::sync::Mutex::default(),
            pages,
        }
    }

    fn sizes(&self) -> Vec<usize> {
        self.read.lock().expect("unpoisoned").clone()
    }
}

impl AdvisorySetDeltas for Paged {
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
        if self.sizes().len() == self.pages {
            return Err(MatchingError::Unavailable("the run stops here".into()));
        }
        let changed = self.sets.changed_in(set, after, limit).await?;
        self.read
            .lock()
            .expect("unpoisoned")
            .push(changed.advisories.len());
        Ok(changed)
    }

    async fn rematched(&self, set: i64, as_of: time::OffsetDateTime) -> Result<(), MatchingError> {
        self.sets.rematched(set, as_of).await
    }
}

/// Three advisories on `package`, each affecting 1.0.0, committed as one set from `feed`.
async fn three_advisories_on(pool: &PgPool, feed: &str, package: &str) -> i64 {
    let advisories = ["GHSA-1", "GHSA-2", "GHSA-3"]
        .map(|id| advisory(id, package, "1.0.1", "2026-12-01T00:00:00Z"));
    committed(pool, feed, &advisories).await
}

async fn rematched_in_pages_of(
    pool: &PgPool,
    deltas: &impl AdvisorySetDeltas,
    corpus: &Corpus,
    page: usize,
) -> Result<Vec<vauban_intel::application::Rematched>, MatchingError> {
    rematch_advisories(
        deltas,
        corpus,
        &PostgresFindings::new(pool.clone()),
        &PostgresMatchingTurns::new(pool.clone()),
        page,
    )
    .await
}

#[tokio::test]
async fn a_set_matched_a_page_at_a_time_finds_what_matching_it_whole_finds() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let (paged_package, whole_package) = (unique("pkg"), unique("pkg"));
    let (paged_artefact, paged_corpus) = holding(&pool, &paged_package).await;
    let (whole_artefact, whole_corpus) = holding(&pool, &whole_package).await;
    three_advisories_on(&pool, &unique("feed"), &paged_package).await;
    rematched_in_pages_of(&pool, &Paged::reading(&pool, usize::MAX), &paged_corpus, 1)
        .await
        .expect("every input is readable");
    three_advisories_on(&pool, &unique("feed"), &whole_package).await;

    rematched(&pool, &whole_corpus).await;

    assert_eq!(
        findings_of(&pool, &paged_artefact).await,
        findings_of(&pool, &whole_artefact).await
    );
}

#[tokio::test]
async fn reads_a_set_no_more_than_a_page_at_a_time() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let package = unique("pkg");
    let (_, corpus) = holding(&pool, &package).await;
    three_advisories_on(&pool, &unique("feed"), &package).await;
    let deltas = Paged::reading(&pool, usize::MAX);

    rematched_in_pages_of(&pool, &deltas, &corpus, 2)
        .await
        .expect("every input is readable");

    assert_eq!(deltas.sizes(), vec![2, 1]);
}

#[tokio::test]
async fn a_run_stopped_halfway_leaves_its_set_unmatched_and_the_next_run_completes_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let package = unique("pkg");
    let (artefact, corpus) = holding(&pool, &package).await;
    let set = three_advisories_on(&pool, &unique("feed"), &package).await;
    let stopped = rematched_in_pages_of(&pool, &Paged::reading(&pool, 1), &corpus, 1).await;
    let is_left_unmatched = PostgresAdvisorySets::new(pool.clone())
        .unmatched()
        .await
        .expect("the sets are readable")
        .contains(&set);

    rematched(&pool, &corpus).await;

    assert_eq!(
        (
            stopped.is_err(),
            is_left_unmatched,
            findings_of(&pool, &artefact).await
        ),
        (
            true,
            true,
            ["GHSA-1", "GHSA-2", "GHSA-3"].map(String::from).to_vec()
        )
    );
}

/// The corpus, keeping how many component versions each read answered.
struct Counted {
    corpus: Corpus,
    answered: std::sync::Mutex<Vec<usize>>,
}

impl ComponentsNamed for Counted {
    async fn components_named(
        &self,
        packages: &[PackageName],
    ) -> Result<Vec<NamedComponent>, ReadModelError> {
        let named = self.corpus.components_named(packages).await?;
        self.answered.lock().expect("unpoisoned").push(named.len());
        Ok(named)
    }
}

#[tokio::test]
async fn a_page_decides_a_component_version_once_and_finds_every_artefact_holding_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let pool = pool().await;
    let package = unique("pkg");
    let (first, corpus) = holding(&pool, &package).await;
    let (second, _) = holding(&pool, &package).await;
    let (third, _) = holding(&pool, &package).await;
    three_advisories_on(&pool, &unique("feed"), &package).await;
    let counted = Counted {
        corpus,
        answered: std::sync::Mutex::default(),
    };

    rematch_advisories(
        &PostgresAdvisorySets::new(pool.clone()),
        &counted,
        &PostgresFindings::new(pool.clone()),
        &PostgresMatchingTurns::new(pool.clone()),
        ADVISORIES_PER_PAGE,
    )
    .await
    .expect("every input is readable");

    let found = [
        findings_of(&pool, &first).await,
        findings_of(&pool, &second).await,
        findings_of(&pool, &third).await,
    ];
    assert_eq!(
        (counted.answered.lock().expect("unpoisoned").clone(), found),
        (
            vec![1],
            [(); 3].map(|_| ["GHSA-1", "GHSA-2", "GHSA-3"].map(String::from).to_vec())
        )
    );
}

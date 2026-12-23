//! A requested rebuild matches every advisory kept against the whole corpus, writes the new
//! findings beside those in use and swaps them in.

use crate::THE_ADVISORY_SET;
use vauban_intel::contract::Scoring;

use sqlx::PgPool;
use uuid::Uuid;
use vauban_composition::contract::{
    ArtefactCompositions, ArtefactOccurrence, Component, ComponentsNamed, CompositionQuality,
    Licence, NamedComponent, Occurrence, PackageName, ReadModelError,
};
use vauban_intel::application::port::{
    AdvisorySets, Findings, MatchArtefact, MatchingError, RoomToRebuild,
};
use vauban_intel::application::{
    ArtefactMatching, Rebuilt, rebuild_findings, score_advisories_kept_before,
};
use vauban_intel::domain::{Advisory, Finding};
use vauban_intel::infrastructure::postgres::{
    PostgresAdvisoryRanges, PostgresAdvisoryScoring, PostgresAdvisorySets, PostgresFindings,
    PostgresFindingsRebuilds, PostgresMatchingTurns,
};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";

async fn connect(variable: &str, default: &str) -> PgPool {
    let url = std::env::var(variable).unwrap_or_else(|_| default.to_owned());
    PgPool::connect(&url)
        .await
        .expect("the migrated database `just up` starts")
}

async fn app() -> PgPool {
    connect("DATABASE_URL", APP).await
}

async fn migration() -> PgPool {
    connect("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION).await
}

fn unique(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::now_v7().simple())
}

fn digest() -> String {
    format!("sha256:{:0>64}", Uuid::now_v7().simple().to_string())
}

/// An occurrence of the npm package `package` at 1.0.0 in an artefact of its own, not recorded.
fn occurrence_of(package: &str) -> ArtefactOccurrence {
    ArtefactOccurrence {
        artefact_digest: digest(),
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
    }
}

/// Composition's component versions, as the rows the tests record answer for the packages named,
/// whatever their ecosystem.
struct RecordedComponents(PgPool);

impl ComponentsNamed for RecordedComponents {
    async fn components_named(
        &self,
        packages: &[PackageName],
    ) -> Result<Vec<NamedComponent>, ReadModelError> {
        let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        let rows: Vec<(i64, String, String, Option<String>, String, String)> = sqlx::query_as(
            "SELECT DISTINCT c.id, c.purl, c.purl_type, c.namespace, c.name, c.version
               FROM component c JOIN artefact_component o ON o.component_id = c.id
              WHERE c.name = ANY($1)",
        )
        .bind(&names)
        .fetch_all(&self.0)
        .await
        .expect("the components are readable");
        Ok(rows
            .into_iter()
            .map(
                |(handle, purl, purl_type, namespace, name, version)| NamedComponent {
                    handle,
                    component: Component {
                        purl,
                        purl_type,
                        namespace,
                        name,
                        version,
                        licence: Licence::Undetermined,
                        source: None,
                    },
                },
            )
            .collect())
    }
}

/// An artefact of its own, recorded by composition holding the npm package `package` at 1.0.0
/// at `path`; answers its digest.
async fn recorded_at(pool: &PgPool, package: &str, path: &str) -> String {
    let artefact = digest();
    let component: i64 = sqlx::query_scalar(
        "INSERT INTO component (purl, purl_type, name, version, licence)
         VALUES ($1, 'npm', $2, '1.0.0', '{\"state\": \"undetermined\"}')
         ON CONFLICT (purl) DO UPDATE SET purl = EXCLUDED.purl
         RETURNING id",
    )
    .bind(format!("pkg:npm/{package}@1.0.0"))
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
    .bind(path)
    .bind(digest())
    .execute(pool)
    .await
    .expect("the occurrence is recorded");
    artefact
}

/// An artefact of its own, recorded by composition holding the npm package `package` at 1.0.0.
async fn recorded(pool: &PgPool, package: &str) -> String {
    recorded_at(
        pool,
        package,
        &format!("/app/node_modules/{package}/package.json"),
    )
    .await
}

/// Commits `id` of a feed of its own on `package`, affecting every version before 1.0.1.
async fn kept_affecting(pool: &PgPool, id: &str, package: &str) {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "2026-12-01T00:00:00Z",
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.1" }}] }}] }}] }}"#
    );
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(
        set,
        &unique("feed"),
        &[Advisory::from_osv(json.as_bytes()).expect("an OSV record")],
    )
    .await
    .expect("the advisory is kept");
    sets.commit(set).await.expect("the set commits");
}

/// A finding no advisory kept would give: what a rebuild must not carry over.
async fn stale_finding_of(pool: &PgPool, artefact: &str) {
    PostgresFindings::new(pool.clone())
        .replace(
            artefact,
            1,
            &[Finding {
                artefact_digest: artefact.to_owned(),
                component_purl: "pkg:npm/gone@1.0.0".to_owned(),
                path: "/app/node_modules/gone/package.json".to_owned(),
                feed: unique("feed"),
                advisory_id: "GHSA-GONE".to_owned(),
                severity: None,
                scoring: Scoring::NotScoredYet,
                fixed_version: None,
                is_version_compared: true,
            }],
        )
        .await
        .expect("the finding is kept");
}

async fn requested(migration: &PgPool) {
    sqlx::query("INSERT INTO findings_rebuild DEFAULT VALUES")
        .execute(migration)
        .await
        .expect("a rebuild is requested");
}

struct RoomToSpare;

impl RoomToRebuild for RoomToSpare {
    async fn check(&self) -> Result<(), MatchingError> {
        Ok(())
    }
}

async fn none_requested(migration: &PgPool) {
    sqlx::query("UPDATE findings_rebuild SET rebuilt_at = now() WHERE rebuilt_at IS NULL")
        .execute(migration)
        .await
        .expect("every request is answered");
}

async fn rebuilt(app: &PgPool, migration: &PgPool) -> Option<Rebuilt> {
    rebuild_findings(
        &PostgresFindingsRebuilds::new(migration.clone()),
        &PostgresAdvisoryRanges::new(app.clone()),
        &RecordedComponents(app.clone()),
        &PostgresMatchingTurns::new(app.clone()),
        &RoomToSpare,
    )
    .await
    .expect("every input is readable")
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
async fn a_rebuild_finds_what_every_kept_advisory_finds_and_nothing_else() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    let artefact = recorded(&app, &package).await;
    kept_affecting(&app, "GHSA-1", &package).await;
    stale_finding_of(&app, &artefact).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    assert_eq!(findings_of(&app, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn a_rebuild_leaves_the_summary_as_the_rebuilt_findings_count_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let (package, advisory) = (unique("pkg"), unique("GHSA"));
    let artefact = recorded(&app, &package).await;
    kept_affecting(&app, &advisory, &package).await;
    stale_finding_of(&app, &artefact).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    assert_eq!(
        summarised(&app, &[&advisory, "GHSA-GONE"]).await,
        vec![Some(1), None]
    );
}

/// How many times the outbox asks for what every advisory reaches to be refreshed from the start.
async fn exposure_rebuilds_asked(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox
          WHERE topic = 'exposure.rebuild_requested' AND payload = '{\"after\": null}'",
    )
    .fetch_one(pool)
    .await
    .expect("the outbox is readable")
}

#[tokio::test]
async fn a_rebuild_asks_for_what_every_advisory_reaches_to_be_counted_again() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    let artefact = recorded(&app, &package).await;
    kept_affecting(&app, &unique("GHSA"), &package).await;
    stale_finding_of(&app, &artefact).await;
    requested(&migration).await;
    let before = exposure_rebuilds_asked(&app).await;

    rebuilt(&app, &migration).await;

    assert_eq!(exposure_rebuilds_asked(&app).await, before + 1);
}

/// The artefacts the summary counts for each advisory, whatever its feed; none without a row.
async fn summarised(pool: &PgPool, advisories: &[&str]) -> Vec<Option<i64>> {
    let mut counts = Vec::new();
    for advisory in advisories {
        counts.push(
            sqlx::query_scalar(
                "SELECT sum(affected)::bigint FROM advisory_summary WHERE advisory_id = $1",
            )
            .bind(advisory)
            .fetch_one(pool)
            .await
            .expect("the summary is readable"),
        );
    }
    counts
}

#[tokio::test]
async fn nothing_is_rebuilt_without_a_request() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let artefact = recorded(&app, &unique("pkg")).await;
    none_requested(&migration).await;
    stale_finding_of(&app, &artefact).await;

    let rebuild = rebuilt(&app, &migration).await;

    assert_eq!(
        (rebuild, findings_of(&app, &artefact).await),
        (None, vec!["GHSA-GONE".to_owned()])
    );
}

#[tokio::test]
async fn a_request_is_answered_by_one_rebuild() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    recorded(&app, &unique("pkg")).await;
    requested(&migration).await;
    requested(&migration).await;

    let first = rebuilt(&app, &migration).await;
    let second = rebuilt(&app, &migration).await;

    assert_eq!((first.is_some(), second), (true, None));
}

#[tokio::test]
async fn the_app_still_replaces_and_reads_findings_after_a_rebuild() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let artefact = recorded(&app, &unique("pkg")).await;
    requested(&migration).await;
    rebuilt(&app, &migration).await;

    stale_finding_of(&app, &artefact).await;

    assert_eq!(findings_of(&app, &artefact).await, vec!["GHSA-GONE"]);
}

#[tokio::test]
async fn the_projection_keeps_its_indexes_after_a_rebuild() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    recorded(&app, &unique("pkg")).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT replace(indexdef, schemaname || '.', '') FROM pg_indexes
         WHERE tablename IN ('finding', 'advisory_summary') ORDER BY indexname",
    )
    .fetch_all(&app)
    .await
    .expect("the catalogue is readable");
    assert_eq!(
        indexes,
        [
            "CREATE UNIQUE INDEX advisory_summary_pkey ON advisory_summary USING btree (feed, advisory_id)",
            "CREATE INDEX advisory_summary_widest ON advisory_summary USING btree (affected DESC, feed, advisory_id)",
            "CREATE INDEX finding_advisory ON finding USING btree (feed, advisory_id)",
            "CREATE UNIQUE INDEX finding_pkey ON finding USING btree (artefact_digest, component_purl, path, feed, advisory_id)",
        ]
    );
}

#[tokio::test]
async fn the_projection_keeps_its_keys_after_a_rebuild() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    recorded(&app, &unique("pkg")).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    let keys: Vec<(String, String)> = sqlx::query_as(
        "SELECT conname::text, pg_get_constraintdef(oid) FROM pg_constraint
         WHERE conrelid IN ('finding'::regclass, 'advisory_summary'::regclass) AND contype = 'p'
         ORDER BY conname",
    )
    .fetch_all(&app)
    .await
    .expect("the catalogue is readable");
    let known = keys.iter().map(|(name, key)| (name.as_str(), key.as_str()));
    assert_eq!(
        known.collect::<Vec<_>>(),
        [
            ("advisory_summary_pkey", "PRIMARY KEY (feed, advisory_id)"),
            (
                "finding_pkey",
                "PRIMARY KEY (artefact_digest, component_purl, path, feed, advisory_id)"
            ),
        ]
    );
}

#[tokio::test]
async fn a_rebuild_keeps_an_index_a_later_migration_adds() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    sqlx::raw_sql(
        "DROP INDEX IF EXISTS finding_added_later;
         CREATE INDEX finding_added_later ON finding (component_purl DESC) WHERE path <> '';",
    )
    .execute(&migration)
    .await
    .expect("the index is added");
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    let kept: Option<String> = sqlx::query_scalar(
        "SELECT replace(indexdef, schemaname || '.', '') FROM pg_indexes
         WHERE tablename = 'finding' AND indexname = 'finding_added_later'",
    )
    .fetch_optional(&app)
    .await
    .expect("the catalogue is readable");
    sqlx::raw_sql("DROP INDEX IF EXISTS finding_added_later")
        .execute(&migration)
        .await
        .expect("the index is dropped");
    assert_eq!(
        kept.as_deref(),
        Some(
            "CREATE INDEX finding_added_later ON finding USING btree (component_purl DESC) WHERE (path <> ''::text)"
        )
    );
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

/// The corpus as a rebuild reads it while the artefact it holds is being recorded: the first
/// read sets matching at ingest going, and every read answers from before the artefact was there.
struct RecordedDuringTheRebuild {
    pool: PgPool,
    holding: ArtefactOccurrence,
    ingest: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl RecordedDuringTheRebuild {
    async fn ingested(&self) {
        let ingest = self.ingest.lock().expect("unpoisoned").take();
        ingest
            .expect("the rebuild read the corpus")
            .await
            .expect("the ingest matches");
    }
}

impl ComponentsNamed for RecordedDuringTheRebuild {
    async fn components_named(
        &self,
        _: &[PackageName],
    ) -> Result<Vec<NamedComponent>, ReadModelError> {
        if self.ingest.lock().expect("unpoisoned").is_some() {
            return Ok(Vec::new());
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
async fn an_artefact_matched_at_ingest_during_a_rebuild_keeps_its_finding() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    let holding = occurrence_of(&package);
    let artefact = holding.artefact_digest.clone();
    kept_affecting(&app, "GHSA-1", &package).await;
    requested(&migration).await;
    let corpus = RecordedDuringTheRebuild {
        pool: app.clone(),
        holding,
        ingest: std::sync::Mutex::new(None),
    };

    rebuild_findings(
        &PostgresFindingsRebuilds::new(migration.clone()),
        &PostgresAdvisoryRanges::new(app.clone()),
        &corpus,
        &PostgresMatchingTurns::new(app.clone()),
        &RoomToSpare,
    )
    .await
    .expect("every input is readable");
    corpus.ingested().await;

    assert_eq!(findings_of(&app, &artefact).await, vec!["GHSA-1"]);
}

#[tokio::test]
async fn a_rebuilt_finding_keeps_a_path_holding_a_comma_and_a_quote() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    let artefact = recorded_at(&app, &package, r#"/app/a "quoted", odd/package.json"#).await;
    kept_affecting(&app, "GHSA-1", &package).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    let paths: Vec<String> =
        sqlx::query_scalar("SELECT path FROM finding WHERE artefact_digest = $1")
            .bind(&artefact)
            .fetch_all(&app)
            .await
            .expect("findings are readable");
    assert_eq!(paths, vec![r#"/app/a "quoted", odd/package.json"#]);
}

/// The findings revision `artefact` is judged on; none before it was ever matched.
async fn revision_of(pool: &PgPool, artefact: &str) -> Option<i64> {
    sqlx::query_scalar("SELECT facts_version FROM findings_matched WHERE artefact_digest = $1")
        .bind(artefact)
        .fetch_optional(pool)
        .await
        .expect("the revisions are readable")
}

/// How many times the findings were said to be rebuilt since `since`.
async fn rebuilds_said_since(pool: &PgPool, since: time::OffsetDateTime) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = 'findings.rebuilt' AND enqueued_at >= $1",
    )
    .bind(since)
    .fetch_one(pool)
    .await
    .expect("the outbox is readable")
}

async fn database_now(pool: &PgPool) -> time::OffsetDateTime {
    sqlx::query_scalar("SELECT now()")
        .fetch_one(pool)
        .await
        .expect("the clock is readable")
}

#[tokio::test]
async fn an_artefact_a_rebuild_finds_affected_is_judged_on_a_fresh_findings_revision() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    let artefact = recorded(&app, &package).await;
    kept_affecting(&app, &unique("GHSA"), &package).await;
    stale_finding_of(&app, &artefact).await;
    let judged_on = revision_of(&app, &artefact).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    assert_ne!(revision_of(&app, &artefact).await, judged_on);
}

#[tokio::test]
async fn an_artefact_a_rebuild_finds_no_longer_affected_is_judged_on_a_fresh_findings_revision() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let artefact = recorded(&app, &unique("pkg")).await;
    stale_finding_of(&app, &artefact).await;
    let judged_on = revision_of(&app, &artefact).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    assert_ne!(revision_of(&app, &artefact).await, judged_on);
}

#[tokio::test]
async fn a_rebuild_says_the_findings_were_rebuilt() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    recorded(&app, &package).await;
    kept_affecting(&app, &unique("GHSA"), &package).await;
    requested(&migration).await;
    let before = database_now(&app).await;

    rebuilt(&app, &migration).await;

    assert_eq!(rebuilds_said_since(&app, before).await, 1);
}

#[tokio::test]
async fn a_rebuild_says_how_long_matching_writing_and_swapping_took() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    recorded(&app, &package).await;
    kept_affecting(&app, &unique("GHSA"), &package).await;
    requested(&migration).await;

    let rebuilt = rebuilt(&app, &migration)
        .await
        .expect("the request is answered");

    let phases: Vec<&str> = rebuilt.phases.iter().map(|phase| phase.name).collect();
    assert_eq!(phases, ["matched", "written", "swapped"]);
}

/// A release candidate of `artifact` in group `com.acme`, spelled after a dot as Maven Central
/// often does.
fn release_candidate_of(artifact: &str) -> Component {
    Component {
        purl: format!("pkg:maven/com.acme/{artifact}@2.0.0.RC1"),
        purl_type: "maven".to_owned(),
        namespace: Some("com.acme".to_owned()),
        name: artifact.to_owned(),
        version: "2.0.0.RC1".to_owned(),
        licence: Licence::Undetermined,
        source: None,
    }
}

/// An artefact of its own, recorded by composition holding `component`; answers its digest.
async fn recorded_holding(pool: &PgPool, component: &Component) -> String {
    let artefact = digest();
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO component (purl, purl_type, namespace, name, version, licence)
         VALUES ($1, $2, $3, $4, $5, '{\"state\": \"undetermined\"}')
         RETURNING id",
    )
    .bind(&component.purl)
    .bind(&component.purl_type)
    .bind(&component.namespace)
    .bind(&component.name)
    .bind(&component.version)
    .fetch_one(pool)
    .await
    .expect("the component is recorded");
    sqlx::query(
        "INSERT INTO artefact_component (artefact_digest, component_id, path, layer_digest)
         VALUES ($1, $2, '/app/lib/app.jar', $3)",
    )
    .bind(&artefact)
    .bind(id)
    .bind(digest())
    .execute(pool)
    .await
    .expect("the occurrence is recorded");
    artefact
}

/// Commits `id` of a feed of its own on `com.acme:<artifact>`, fixed in 2.0.0.
async fn kept_affecting_maven(pool: &PgPool, id: &str, artifact: &str) {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "2026-12-01T00:00:00Z",
              "affected": [{{ "package": {{ "ecosystem": "Maven", "name": "com.acme:{artifact}" }},
                              "ranges": [{{ "type": "ECOSYSTEM",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "2.0.0" }}] }}] }}] }}"#
    );
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(
        set,
        &unique("feed"),
        &[Advisory::from_osv(json.as_bytes()).expect("an OSV record")],
    )
    .await
    .expect("the advisory is kept");
    sets.commit(set).await.expect("the set commits");
}

#[tokio::test]
async fn matching_at_ingest_and_a_rebuild_find_a_maven_release_candidate_before_its_fix_alike() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let component = release_candidate_of(&unique("app"));
    let advisory = unique("GHSA");
    kept_affecting_maven(&app, &advisory, &component.name).await;
    let recorded = recorded_holding(&app, &component).await;
    let ingested = digest();
    ArtefactMatching {
        compositions: Recorded(vec![Occurrence {
            component: component.clone(),
            path: "/app/lib/app.jar".to_owned(),
            layer: digest(),
        }]),
        ranges: PostgresAdvisoryRanges::new(app.clone()),
        findings: PostgresFindings::new(app.clone()),
        turns: PostgresMatchingTurns::new(app.clone()),
    }
    .match_artefact(&ingested, 1)
    .await
    .expect("matching at ingest reads its inputs");
    let found_at_ingest = findings_of(&app, &ingested).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    assert_eq!(
        (found_at_ingest, findings_of(&app, &recorded).await),
        (vec![advisory.clone()], vec![advisory])
    );
}

/// A version of `artifact` past what is ordered, ending in `last`.
fn too_long_to_order(artifact: &str, last: char) -> Component {
    let version = format!("{}{last}", "1.".repeat(200));
    Component {
        purl: format!("pkg:maven/com.acme/{artifact}@{version}"),
        version,
        ..release_candidate_of(artifact)
    }
}

async fn found_purls(pool: &PgPool, artefact: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT component_purl FROM finding WHERE artefact_digest = $1")
        .bind(artefact)
        .fetch_all(pool)
        .await
        .expect("findings are readable")
}

#[tokio::test]
async fn two_versions_alike_in_what_is_ordered_are_found_apart_each_under_its_own_purl() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let artifact = unique("app");
    let (first, second) = (
        too_long_to_order(&artifact, '1'),
        too_long_to_order(&artifact, '2'),
    );
    kept_affecting_maven(&app, &unique("GHSA"), &artifact).await;
    let holding_first = recorded_holding(&app, &first).await;
    let holding_second = recorded_holding(&app, &second).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    assert_eq!(
        (
            found_purls(&app, &holding_first).await,
            found_purls(&app, &holding_second).await
        ),
        (vec![first.purl], vec![second.purl])
    );
}

#[tokio::test]
async fn a_rebuild_finds_a_version_that_cannot_be_ordered_without_comparing_it() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let artifact = unique("app");
    kept_affecting_maven(&app, &unique("GHSA"), &artifact).await;
    let holding = recorded_holding(&app, &too_long_to_order(&artifact, '1')).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    let compared: Vec<bool> =
        sqlx::query_scalar("SELECT is_version_compared FROM finding WHERE artefact_digest = $1")
            .bind(&holding)
            .fetch_all(&app)
            .await
            .expect("findings are readable");
    assert_eq!(compared, vec![false]);
}

/// Commits `id` on `artifact` in a feed of its own, affecting two branches: before 2.0.0, and from
/// 3.0.0 before 3.1.0.
async fn kept_affecting_two_maven_branches(pool: &PgPool, id: &str, artifact: &str) {
    let json = format!(
        r#"{{ "id": "{id}", "modified": "2026-12-01T00:00:00Z",
              "affected": [{{ "package": {{ "ecosystem": "Maven", "name": "com.acme:{artifact}" }},
                              "ranges": [{{ "type": "ECOSYSTEM",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "2.0.0" }},
                                                       {{ "introduced": "3.0.0" }}, {{ "fixed": "3.1.0" }}] }}] }}] }}"#
    );
    let sets = PostgresAdvisorySets::new(pool.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(
        set,
        &unique("feed"),
        &[Advisory::from_osv(json.as_bytes()).expect("an OSV record")],
    )
    .await
    .expect("the advisory is kept");
    sets.commit(set).await.expect("the set commits");
}

#[tokio::test]
async fn a_rebuild_finds_a_version_that_cannot_be_ordered_once_under_an_advisory_on_two_branches() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let artifact = unique("app");
    kept_affecting_two_maven_branches(&app, &unique("GHSA"), &artifact).await;
    let holding = recorded_holding(&app, &too_long_to_order(&artifact, '1')).await;
    requested(&migration).await;

    rebuilt(&app, &migration).await;

    assert_eq!(found_purls(&app, &holding).await.len(), 1);
}

const CRITICAL: &str =
    r#"[{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }]"#;
const NO_VECTOR: &str = "[]";

/// Commits `GHSA-1` of a feed of its own on `package`, affecting every version before 1.0.1 and
/// stating `severity`, as a release that did not score it left it; answers its feed.
async fn kept_before_affecting(
    app: &PgPool,
    migration: &PgPool,
    package: &str,
    severity: &str,
) -> String {
    let feed = unique("feed");
    let json = format!(
        r#"{{ "id": "GHSA-1", "modified": "2026-12-01T00:00:00Z", "severity": {severity},
              "affected": [{{ "package": {{ "ecosystem": "npm", "name": "{package}" }},
                              "ranges": [{{ "type": "SEMVER",
                                            "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.1" }}] }}] }}] }}"#
    );
    let sets = PostgresAdvisorySets::new(app.clone());
    let set = sets.open().await.expect("a set opens");
    sets.record(
        set,
        &feed,
        &[Advisory::from_osv(json.as_bytes()).expect("an OSV record")],
    )
    .await
    .expect("the advisory is kept");
    sets.commit(set).await.expect("the set commits");
    sqlx::query("UPDATE advisory SET is_scored = false, score = NULL WHERE feed = $1")
        .bind(&feed)
        .execute(migration)
        .await
        .expect("the scoring is left out");
    feed
}

/// A finding of `GHSA-1` of `feed` in `artefact`, kept before it was scored.
async fn carried_by_a_finding(app: &PgPool, feed: &str, package: &str, artefact: &str) {
    PostgresFindings::new(app.clone())
        .replace(
            artefact,
            1,
            &[Finding {
                artefact_digest: artefact.to_owned(),
                component_purl: format!("pkg:npm/{package}@1.0.0"),
                path: format!("/app/node_modules/{package}/package.json"),
                feed: feed.to_owned(),
                advisory_id: "GHSA-1".to_owned(),
                severity: None,
                scoring: Scoring::NotScoredYet,
                fixed_version: Some("1.0.1".to_owned()),
                is_version_compared: true,
            }],
        )
        .await
        .expect("the finding is kept");
}

/// Whether the advisory of `feed` is scored, and its score.
async fn scoring_of(pool: &PgPool, feed: &str) -> (bool, Option<f64>) {
    sqlx::query_as("SELECT is_scored, score FROM advisory WHERE feed = $1")
        .bind(feed)
        .fetch_one(pool)
        .await
        .expect("the advisory is readable")
}

/// Whether each finding in `artefact` is scored, and its score.
async fn scorings_found(pool: &PgPool, artefact: &str) -> Vec<(bool, Option<f64>)> {
    sqlx::query_as("SELECT is_scored, score FROM finding WHERE artefact_digest = $1")
        .bind(artefact)
        .fetch_all(pool)
        .await
        .expect("findings are readable")
}

/// Asks for the advisories kept before they were scored to be scored, as the migration does.
async fn scoring_requested(migration: &PgPool) {
    sqlx::query("INSERT INTO advisory_scoring DEFAULT VALUES")
        .execute(migration)
        .await
        .expect("a scoring is requested");
}

async fn scored(migration: &PgPool) -> usize {
    score_advisories_kept_before(&PostgresAdvisoryScoring::new(migration.clone()))
        .await
        .expect("the advisories are readable")
}

/// The latest rebuild requested and not answered yet.
async fn latest_request(migration: &PgPool) -> Option<i64> {
    sqlx::query_scalar("SELECT max(id) FROM findings_rebuild WHERE rebuilt_at IS NULL")
        .fetch_one(migration)
        .await
        .expect("the requests are readable")
}

#[tokio::test]
async fn an_advisory_kept_before_it_was_scored_is_scored_from_its_record() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let feed = kept_before_affecting(&app, &migration, &unique("pkg"), CRITICAL).await;
    scoring_requested(&migration).await;

    scored(&migration).await;

    assert_eq!(scoring_of(&app, &feed).await, (true, Some(9.8)));
}

#[tokio::test]
async fn an_advisory_kept_before_stating_no_vector_is_scored_as_stating_none() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let feed = kept_before_affecting(&app, &migration, &unique("pkg"), NO_VECTOR).await;
    scoring_requested(&migration).await;

    scored(&migration).await;

    assert_eq!(scoring_of(&app, &feed).await, (true, None));
}

#[tokio::test]
async fn scoring_an_advisory_a_finding_carries_asks_for_the_findings_to_be_rebuilt() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    let artefact = recorded(&app, &package).await;
    let feed = kept_before_affecting(&app, &migration, &package, NO_VECTOR).await;
    carried_by_a_finding(&app, &feed, &package, &artefact).await;
    none_requested(&migration).await;
    scoring_requested(&migration).await;

    scored(&migration).await;

    assert!(latest_request(&migration).await.is_some());
}

#[tokio::test]
async fn scoring_an_advisory_no_finding_carries_asks_for_no_rebuild() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    scoring_requested(&migration).await;
    scored(&migration).await;
    kept_before_affecting(&app, &migration, &unique("pkg"), CRITICAL).await;
    none_requested(&migration).await;
    scoring_requested(&migration).await;

    scored(&migration).await;

    assert_eq!(latest_request(&migration).await, None);
}

#[tokio::test]
async fn a_scoring_run_again_once_answered_scores_nothing_and_asks_for_no_rebuild() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    kept_before_affecting(&app, &migration, &unique("pkg"), CRITICAL).await;
    scoring_requested(&migration).await;
    scored(&migration).await;
    none_requested(&migration).await;

    let scored_again = scored(&migration).await;

    assert_eq!((scored_again, latest_request(&migration).await), (0, None));
}

#[tokio::test]
async fn the_rebuild_a_scoring_asks_for_carries_the_score_into_the_findings() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    let artefact = recorded(&app, &package).await;
    let feed = kept_before_affecting(&app, &migration, &package, CRITICAL).await;
    carried_by_a_finding(&app, &feed, &package, &artefact).await;
    none_requested(&migration).await;
    scoring_requested(&migration).await;
    scored(&migration).await;

    rebuilt(&app, &migration).await;

    assert_eq!(
        scorings_found(&app, &artefact).await,
        vec![(true, Some(9.8))]
    );
}

#[tokio::test]
async fn the_rebuild_a_scoring_asks_for_carries_no_score_stated_into_the_findings() {
    let _turn = THE_ADVISORY_SET.lock().await;
    let (app, migration) = (app().await, migration().await);
    let package = unique("pkg");
    let artefact = recorded(&app, &package).await;
    let feed = kept_before_affecting(&app, &migration, &package, NO_VECTOR).await;
    carried_by_a_finding(&app, &feed, &package, &artefact).await;
    none_requested(&migration).await;
    scoring_requested(&migration).await;
    scored(&migration).await;

    rebuilt(&app, &migration).await;

    assert_eq!(scorings_found(&app, &artefact).await, vec![(true, None)]);
}

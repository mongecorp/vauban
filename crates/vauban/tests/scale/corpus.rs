//! A synthetic corpus, generated in the database: `artefacts` artefacts of 200 npm components
//! each, drawn from as many packages of four versions; as many advisories, three ranges each,
//! that affect half of a package's versions; the findings they make, kept as matching keeps them;
//! and one artefact in ten released.

use std::time::Instant;

use sqlx::{PgConnection, PgPool};

/// The feed the generated advisories are kept under, and a sync's bundle names.
pub const FEED: &str = "scale";

/// The artefacts generated, `VAUBAN_SCALE_ARTEFACTS` or 500,000.
pub fn artefacts() -> i64 {
    std::env::var("VAUBAN_SCALE_ARTEFACTS")
        .ok()
        .and_then(|artefacts| artefacts.parse().ok())
        .unwrap_or(500_000)
}

/// What is generated, in order, each step reading the scale from the temporary table `scale` the
/// same connection fills first.
const STEPS: [(&str, &str); 14] = [
    (
        "components",
        r#"
INSERT INTO component (id, purl, purl_type, name, version, licence)
OVERRIDING SYSTEM VALUE
SELECT 1000000000 + package * 4 + version,
       format('pkg:npm/scale-p%s@1.0.%s', package, version), 'npm',
       format('scale-p%s', package), format('1.0.%s', version), '{"state":"undetermined"}'
FROM scale, generate_series(0, artefacts - 1) AS package, generate_series(0, 3) AS version"#,
    ),
    (
        "artefacts",
        r#"
INSERT INTO artefact (id, digest, facts_version)
SELECT gen_random_uuid(), format('sha256:%s', lpad(to_hex(artefact), 64, '0')), 1
FROM scale, generate_series(0, artefacts - 1) AS artefact"#,
    ),
    (
        "compositions",
        r#"
INSERT INTO artefact_composition (artefact_digest, quality, reasons)
SELECT digest, 'complete', '[]' FROM artefact WHERE digest LIKE 'sha256:0000%'"#,
    ),
    (
        "facts",
        r#"
INSERT INTO artefact_facts (digest, facts_version)
SELECT digest, 1 FROM artefact WHERE digest LIKE 'sha256:0000%'"#,
    ),
    (
        "artefact components",
        r#"
SET maintenance_work_mem = '1GB';
ALTER TABLE artefact_component DROP CONSTRAINT artefact_component_component_id_fkey;
ALTER TABLE artefact_component DROP CONSTRAINT artefact_component_pkey;
DROP INDEX artefact_component_reverse;
INSERT INTO artefact_component (artefact_digest, component_id, path, layer_digest)
SELECT DISTINCT format('sha256:%s', lpad(to_hex(artefact), 64, '0')),
       1000000000 + ((artefact * 7 + slot * 2503) % artefacts) * 4 + (artefact + slot) % 4,
       format('/app/node_modules/scale-p%s/package.json', (artefact * 7 + slot * 2503) % artefacts),
       format('sha256:%s', repeat('1', 64))
FROM scale, generate_series(0, artefacts - 1) AS artefact, generate_series(0, 199) AS slot;
ALTER TABLE artefact_component ADD CONSTRAINT artefact_component_pkey
    PRIMARY KEY (artefact_digest, component_id, path);
CREATE INDEX artefact_component_reverse ON artefact_component (component_id, artefact_digest, path);
ALTER TABLE artefact_component ADD CONSTRAINT artefact_component_component_id_fkey
    FOREIGN KEY (component_id) REFERENCES component (id)"#,
    ),
    (
        "released repository",
        r#"
INSERT INTO repository (id, name, kind, ecosystem, is_immutable)
VALUES (gen_random_uuid(), 'scale/released', 'local', 'oci', true)"#,
    ),
    (
        "released manifests",
        r#"
INSERT INTO manifest (repository_id, artefact_id, media_type)
SELECT (SELECT id FROM repository WHERE name = 'scale/released'), id,
       'application/vnd.oci.image.manifest.v1+json'
FROM artefact WHERE digest LIKE 'sha256:0000%' AND ('x' || right(digest, 8))::bit(32)::bigint % 10 = 0"#,
    ),
    (
        "advisory set",
        r#"
INSERT INTO advisory_set (version, committed_at, rematched_at)
SELECT coalesce(max(version), 0) + 1, now(), now() FROM advisory_set"#,
    ),
    (
        "advisories",
        r#"
INSERT INTO advisory (feed, id, modified, aliases, document, changed_in_set, changed_at)
SELECT 'scale', format('SCALE-%s', advisory), '2026-01-01T00:00:00Z', '{}', '{}',
       set.version, set.committed_at
FROM scale, generate_series(0, artefacts - 1) AS advisory,
     (SELECT version, committed_at FROM advisory_set ORDER BY version DESC LIMIT 1) AS set"#,
    ),
    (
        "advisory ranges",
        r#"
INSERT INTO advisory_range (feed, advisory_id, ecosystem, package, introduced, fixed)
SELECT 'scale', format('SCALE-%s', advisory), 'npm',
       format('scale-p%s', (advisory * 3 + range) % artefacts), '0', '1.0.2'
FROM scale, generate_series(0, artefacts - 1) AS advisory, generate_series(0, 2) AS range"#,
    ),
    (
        "findings",
        r#"
SET maintenance_work_mem = '1GB';
ALTER TABLE finding DROP CONSTRAINT finding_pkey;
DROP INDEX finding_advisory;
INSERT INTO finding (artefact_digest, component_purl, path, feed, advisory_id, severity,
                     fixed_version)
SELECT ac.artefact_digest, c.purl, ac.path, r.feed, r.advisory_id, a.severity, r.fixed
FROM artefact_component ac
JOIN component c ON c.id = ac.component_id
JOIN advisory_range r ON r.feed = 'scale' AND r.package = c.name AND c.version < r.fixed
JOIN advisory a ON a.feed = r.feed AND a.id = r.advisory_id;
ALTER TABLE finding ADD CONSTRAINT finding_pkey
    PRIMARY KEY (artefact_digest, component_purl, path, feed, advisory_id);
CREATE INDEX finding_advisory ON finding (feed, advisory_id)"#,
    ),
    (
        "advisory summaries",
        r#"
INSERT INTO advisory_summary (feed, advisory_id, affected)
SELECT feed, advisory_id, count(DISTINCT artefact_digest) FROM finding
WHERE feed = 'scale' GROUP BY feed, advisory_id"#,
    ),
    (
        "matched artefacts",
        r#"
INSERT INTO findings_matched (artefact_digest, facts_version)
SELECT artefact_digest, nextval('findings_revision') FROM artefact_composition"#,
    ),
    (
        "statistics",
        r#"
ANALYZE"#,
    ),
];

/// Generates the corpus on an empty database, as the migration role.
pub async fn generated(migration: &PgPool) {
    let already: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM repository WHERE name = 'scale/released')",
    )
    .fetch_one(migration)
    .await
    .expect("the repositories are readable");
    if already {
        eprintln!("corpus: already generated");
        return;
    }
    let mut connection = migration.acquire().await.expect("a connection");
    sqlx::query("CREATE TEMPORARY TABLE scale AS SELECT $1::bigint AS artefacts")
        .bind(artefacts())
        .execute(&mut *connection)
        .await
        .expect("the scale is set");
    let started = Instant::now();
    for (step, statement) in STEPS {
        let step_started = Instant::now();
        eprintln!("corpus: generating the {step}");
        let rows = sqlx::raw_sql(statement)
            .execute(&mut *connection)
            .await
            .expect("the corpus is generated")
            .rows_affected();
        eprintln!(
            "corpus: generated the {step}, {rows} rows, in {:?}",
            step_started.elapsed()
        );
    }
    eprintln!(
        "corpus: generated {} artefacts in {:?}",
        artefacts(),
        started.elapsed()
    );
    affecting(&mut connection).await;
}

/// Prints how many findings the generated advisories make in the generated artefacts: their
/// ranges affect the versions before `1.0.2`.
async fn affecting(connection: &mut PgConnection) {
    let started = Instant::now();
    let findings: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM artefact_component ac
         JOIN component c ON c.id = ac.component_id
         JOIN advisory_range r ON r.feed = 'scale' AND r.package = c.name AND c.version < r.fixed",
    )
    .fetch_one(connection)
    .await
    .expect("the generated findings are counted");
    eprintln!(
        "corpus: the advisories make {findings} findings, counted in {:?}",
        started.elapsed()
    );
}

/// An OSV record changing `SCALE-{advisory}`: its ranges now affect three versions in four.
pub fn changed_record(advisory: i64) -> String {
    let artefacts = artefacts();
    let affected: Vec<String> = (0..3)
        .map(|range| {
            format!(
                r#"{{ "package": {{ "ecosystem": "npm", "name": "scale-p{}" }},
                     "ranges": [{{ "type": "SEMVER",
                                   "events": [{{ "introduced": "0" }}, {{ "fixed": "1.0.3" }}] }}] }}"#,
                (advisory * 3 + range) % artefacts
            )
        })
        .collect();
    format!(
        r#"{{ "id": "SCALE-{advisory}", "modified": "2026-06-01T00:00:00Z",
             "affected": [{}] }}"#,
        affected.join(", ")
    )
}

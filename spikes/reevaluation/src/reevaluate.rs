//! SAD §4.4.2's three steps — candidates in SQL, containment in Rust, fan-out in SQL —
//! then §4.4.4's eager verdict pass over released artefacts whose findings changed.

use std::io::{BufRead, BufReader, Write};
use std::time::{Duration, Instant};

use postgres::{Client, Transaction};
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};

use crate::corpus::{self, Catalogue, Scale};
use crate::version::Ecosystem;

pub struct Phase {
    pub name: &'static str,
    pub took: Duration,
    pub rows: i64,
}

pub struct Report {
    pub phases: Vec<Phase>,
}

impl Report {
    fn record(&mut self, name: &'static str, started: Instant, rows: i64) {
        let phase = Phase {
            name,
            took: started.elapsed(),
            rows,
        };
        println!(
            "  {:<40} {:>10.1?} {:>14} rows",
            phase.name, phase.took, phase.rows
        );
        self.phases.push(phase);
    }

    pub fn total(&self) -> Duration {
        self.phases.iter().map(|phase| phase.took).sum()
    }
}

/// A policy change or a feed reload: every range against every component, no delta filter.
pub fn full(client: &mut Client) -> Result<Report, postgres::Error> {
    let mut report = Report { phases: Vec::new() };
    let mut transaction = client.transaction()?;
    transaction.batch_execute("SET LOCAL work_mem = '1GB'")?;

    let started = Instant::now();
    let (candidates, affected) = select_affected(&mut transaction, "TRUE")?;
    report.record("candidates selected and evaluated", started, candidates);
    let started = Instant::now();
    store_affected(&mut transaction, &affected)?;
    report.record(
        "affected pairs stored",
        started,
        (affected.len() / 2) as i64,
    );

    let started = Instant::now();
    let findings = transaction.execute(
        "CREATE TABLE finding_next AS
           SELECT ac.artefact_id, a.component_id, a.advisory_id
             FROM affected a JOIN artefact_component ac USING (component_id)",
        &[],
    )?;
    report.record("findings fanned out", started, findings as i64);

    let started = Instant::now();
    transaction.batch_execute(
        "CREATE INDEX finding_next_artefact ON finding_next (artefact_id);
         CREATE INDEX finding_next_advisory ON finding_next (advisory_id);
         DROP TABLE finding;
         ALTER TABLE finding_next RENAME TO finding;
         ALTER INDEX finding_next_artefact RENAME TO finding_artefact;
         ALTER INDEX finding_next_advisory RENAME TO finding_advisory;
         ANALYZE finding;",
    )?;
    report.record("findings indexed and swapped in", started, 0);

    let started = Instant::now();
    let version = bump_advisory_set(&mut transaction)?;
    let verdicts = judge_released(
        &mut transaction,
        version,
        "SELECT id FROM artefact WHERE is_released",
    )?;
    report.record("released artefacts judged", started, verdicts);

    let started = Instant::now();
    transaction.commit()?;
    report.record("committed", started, 0);
    Ok(report)
}

/// A feed sync: half the changed advisories are new, half rewrite existing ranges.
pub fn delta(
    client: &mut Client,
    scale: &Scale,
    changed: usize,
) -> Result<Report, postgres::Error> {
    let catalogue = Catalogue::generate(scale);
    let mut report = Report { phases: Vec::new() };
    let mut transaction = client.transaction()?;

    let started = Instant::now();
    let changed_ids = write_feed_sync(&mut transaction, &catalogue, scale, changed)?;
    report.record("feed sync written", started, changed_ids.len() as i64);

    let started = Instant::now();
    let filter = format!(
        "r.advisory_id IN ({})",
        changed_ids
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    let (candidates, affected) = select_affected(&mut transaction, &filter)?;
    report.record("candidates selected and evaluated", started, candidates);
    let started = Instant::now();
    store_affected(&mut transaction, &affected)?;
    report.record(
        "affected pairs stored",
        started,
        (affected.len() / 2) as i64,
    );

    let started = Instant::now();
    let removed = transaction.execute(
        "CREATE TEMP TABLE touched ON COMMIT DROP AS
           WITH removed AS (DELETE FROM finding WHERE advisory_id = ANY($1) RETURNING artefact_id)
           SELECT artefact_id FROM removed",
        &[&changed_ids],
    )?;
    let added = transaction.execute(
        "WITH added AS (
           INSERT INTO finding
             SELECT ac.artefact_id, a.component_id, a.advisory_id
               FROM affected a JOIN artefact_component ac USING (component_id)
           RETURNING artefact_id)
         INSERT INTO touched SELECT artefact_id FROM added",
        &[],
    )?;
    report.record("findings replaced", started, (removed + added) as i64);

    let started = Instant::now();
    let version = bump_advisory_set(&mut transaction)?;
    let verdicts = judge_released(
        &mut transaction,
        version,
        "SELECT DISTINCT t.artefact_id FROM touched t JOIN artefact a ON a.id = t.artefact_id WHERE a.is_released",
    )?;
    report.record(
        "released artefacts with changed findings judged",
        started,
        verdicts,
    );

    let started = Instant::now();
    transaction.commit()?;
    report.record("committed", started, 0);
    Ok(report)
}

/// Joins ranges to components on (ecosystem, name) only; the comparator decides containment.
/// Returns the candidate count and the affected (advisory, component) pairs, flattened.
fn select_affected(
    transaction: &mut Transaction,
    filter: &str,
) -> Result<(i64, Vec<i64>), postgres::Error> {
    let query = format!(
        "COPY (SELECT r.advisory_id, r.ecosystem, r.introduced, r.fixed, c.id, c.version
                 FROM advisory_range r
                 JOIN component c ON c.ecosystem = r.ecosystem AND c.name = r.name
                WHERE {filter}) TO STDOUT"
    );
    let reader = BufReader::with_capacity(1 << 20, transaction.copy_out(&query)?);
    let mut candidates = 0;
    let mut affected = Vec::new();
    for line in reader.lines() {
        let line = line.expect("reading a COPY stream");
        candidates += 1;
        let mut fields = line.split('\t');
        let mut next = || fields.next().expect("COPY rows have six fields");
        let (advisory, ecosystem, introduced, fixed, component, version) =
            (next(), next(), next(), next(), next(), next());
        let ecosystem =
            Ecosystem::from_name(ecosystem).expect("only generated ecosystems are stored");
        let fixed = (fixed != "\\N").then_some(fixed);
        if ecosystem.is_affected(version, introduced, fixed) {
            affected.push(advisory.parse().expect("advisory ids are integers"));
            affected.push(component.parse().expect("component ids are integers"));
        }
    }
    Ok((candidates, affected))
}

fn store_affected(transaction: &mut Transaction, affected: &[i64]) -> Result<(), postgres::Error> {
    transaction.batch_execute(
        "CREATE TEMP TABLE affected (advisory_id bigint NOT NULL, component_id bigint NOT NULL) ON COMMIT DROP",
    )?;
    let mut writer = transaction.copy_in("COPY affected FROM STDIN")?;
    let mut buffer = Vec::with_capacity(affected.len() * 12);
    for [advisory, component] in affected.as_chunks::<2>().0 {
        writeln!(buffer, "{advisory}\t{component}").expect("writing to memory");
    }
    writer.write_all(&buffer).expect("writing to a COPY stream");
    writer.finish()?;
    transaction.batch_execute("ANALYZE affected")?;
    Ok(())
}

fn bump_advisory_set(transaction: &mut Transaction) -> Result<i64, postgres::Error> {
    let row = transaction.query_one(
        "UPDATE advisory_set SET version = version + 1 RETURNING version",
        &[],
    )?;
    Ok(row.get(0))
}

/// The spike's stand-in policy: a critical finding refuses, with a Vauban-minted denial.
fn judge_released(
    transaction: &mut Transaction,
    version: i64,
    artefacts: &str,
) -> Result<i64, postgres::Error> {
    let statement = format!(
        "WITH judged AS (
           SELECT a.id, a.facts_version,
                  EXISTS (SELECT 1 FROM finding f JOIN advisory v ON v.id = f.advisory_id
                           WHERE f.artefact_id = a.id AND v.severity = 4) AS is_refused
             FROM artefact a WHERE a.id IN ({artefacts})),
         denials AS (
           INSERT INTO denial (ref, rule_id, rule_author, rule_modified_at, created_at)
             SELECT 'dn_' || id || '_' || $1::bigint, 'no-critical-finding', 'spike', now(), now()
               FROM judged WHERE is_refused
           RETURNING ref)
         INSERT INTO verdict
           SELECT j.id, j.facts_version, 1, $1::bigint, 1,
                  CASE WHEN j.is_refused THEN 'non_compliant' ELSE 'compliant' END,
                  CASE WHEN j.is_refused THEN 'dn_' || j.id || '_' || $1::bigint END,
                  NULL
             FROM judged j"
    );
    let written = transaction.execute(&statement, &[&version])?;
    Ok(written as i64)
}

fn write_feed_sync(
    transaction: &mut Transaction,
    catalogue: &Catalogue,
    scale: &Scale,
    changed: usize,
) -> Result<Vec<i64>, postgres::Error> {
    let highest: i64 = transaction
        .query_one("SELECT max(id) FROM advisory", &[])?
        .get(0);
    let mut rng = SmallRng::seed_from_u64(scale.seed ^ highest as u64);
    let modified: Vec<i64> = (0..changed / 2)
        .map(|_| rng.random_range(1..=highest))
        .collect();
    let added: Vec<i64> = (1..=(changed - changed / 2) as i64)
        .map(|offset| highest + offset)
        .collect();

    transaction.execute(
        "DELETE FROM advisory_range WHERE advisory_id = ANY($1)",
        &[&modified],
    )?;
    transaction.execute("DELETE FROM advisory WHERE id = ANY($1)", &[&modified])?;
    let mut advisories = Vec::new();
    let mut ranges = Vec::new();
    for &id in modified.iter().chain(&added) {
        let mut resynced = scale.clone();
        resynced.seed = scale.seed.wrapping_add(highest as u64);
        let advisory = corpus::generate_advisory(catalogue, &resynced, id);
        corpus::write_advisory(&advisory, id, &mut advisories, &mut ranges)
            .expect("writing to memory");
    }
    let mut writer = transaction.copy_in("COPY advisory FROM STDIN")?;
    writer
        .write_all(&advisories)
        .expect("writing to a COPY stream");
    writer.finish()?;
    let mut writer = transaction.copy_in("COPY advisory_range FROM STDIN")?;
    writer.write_all(&ranges).expect("writing to a COPY stream");
    writer.finish()?;
    let mut changed_ids = modified;
    changed_ids.extend(added);
    changed_ids.sort_unstable();
    changed_ids.dedup();
    Ok(changed_ids)
}

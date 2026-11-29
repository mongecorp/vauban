//! SAD §10.3 proofs 4 and 5: reverse lookups and verdict lookups, measured as a client sees them.

use std::time::{Duration, Instant};

use postgres::Client;
use postgres::types::ToSql;

pub struct Latencies {
    pub name: &'static str,
    pub samples: Vec<Duration>,
    pub most_rows: usize,
}

impl Latencies {
    pub fn percentile(&self, percentile: f64) -> Duration {
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let index = ((sorted.len() as f64 * percentile).ceil() as usize).clamp(1, sorted.len()) - 1;
        sorted[index]
    }

    pub fn print(&self) {
        println!(
            "  {:<44} p50 {:>9.2?}  p95 {:>9.2?}  max {:>9.2?}  largest result {:>8} rows  (n={})",
            self.name,
            self.percentile(0.50),
            self.percentile(0.95),
            self.percentile(1.0),
            self.most_rows,
            self.samples.len()
        );
    }
}

fn measure<T: ToSql + Sync>(
    client: &mut Client,
    name: &'static str,
    statement: &str,
    keys: &[T],
) -> Result<Latencies, postgres::Error> {
    let prepared = client.prepare(statement)?;
    let mut samples = Vec::with_capacity(keys.len());
    let mut most_rows = 0;
    for key in keys {
        let started = Instant::now();
        let rows = client.query(&prepared, &[key])?;
        samples.push(started.elapsed());
        most_rows = most_rows.max(rows.len());
    }
    Ok(Latencies {
        name,
        samples,
        most_rows,
    })
}

/// Half the keys uniformly at random, half weighted by how often they occur — the popular tail.
fn sample_keys(
    client: &mut Client,
    uniform: &str,
    weighted: &str,
) -> Result<Vec<i64>, postgres::Error> {
    let mut keys: Vec<i64> = client
        .query(uniform, &[])?
        .iter()
        .map(|row| row.get(0))
        .collect();
    keys.extend(
        client
            .query(weighted, &[])?
            .iter()
            .map(|row| row.get::<_, i64>(0)),
    );
    Ok(keys)
}

pub fn run(client: &mut Client) -> Result<Vec<Latencies>, postgres::Error> {
    let components = sample_keys(
        client,
        "SELECT id FROM component ORDER BY random() LIMIT 100",
        "SELECT component_id FROM artefact_component TABLESAMPLE SYSTEM (0.01) ORDER BY random() LIMIT 100",
    )?;
    let packages = components.clone();
    let advisories = sample_keys(
        client,
        "SELECT id FROM advisory ORDER BY random() LIMIT 100",
        "SELECT advisory_id FROM finding TABLESAMPLE SYSTEM (0.01) ORDER BY random() LIMIT 100",
    )?;
    let verdict_keys: Vec<String> = client
        .query(
            "SELECT artefact_id::text || '/' || advisory_set_version
               FROM verdict TABLESAMPLE SYSTEM (0.1) ORDER BY random() LIMIT 10000",
            &[],
        )?
        .iter()
        .map(|row| row.get(0))
        .collect();

    Ok(vec![
        measure(
            client,
            "reverse lookup by component (exact version)",
            "SELECT artefact_id, path FROM artefact_component WHERE component_id = $1",
            &components,
        )?,
        measure(
            client,
            "reverse lookup by package (every version)",
            "SELECT ac.artefact_id, c.version, ac.path
               FROM component p
               JOIN component c ON c.ecosystem = p.ecosystem AND c.name = p.name
               JOIN artefact_component ac ON ac.component_id = c.id
              WHERE p.id = $1",
            &packages,
        )?,
        measure(
            client,
            "reverse lookup by CVE",
            "SELECT artefact_id, component_id FROM finding WHERE advisory_id = $1",
            &advisories,
        )?,
        measure(
            client,
            "verdict lookup under the full key",
            "SELECT state, denial_ref FROM verdict
              WHERE artefact_id = split_part($1, '/', 1)::uuid
                AND artefact_facts_version = 0 AND policy_version = 1
                AND advisory_set_version = split_part($1, '/', 2)::bigint
                AND waiver_set_version = 1",
            &verdict_keys,
        )?,
    ])
}

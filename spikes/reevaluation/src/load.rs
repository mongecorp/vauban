//! Builds the fixture: schema, bulk COPY in parallel, indexes, then a verdict history at depth.

use std::io::Write;
use std::time::Instant;

use postgres::{Client, NoTls};

use crate::corpus::{self, Catalogue, Scale};

const SCHEMA: &str = include_str!("../schema.sql");
const INDEXES: &str = include_str!("../index.sql");
const WRITERS: usize = 12;

pub fn run(url: &str, scale: &Scale) -> Result<(), postgres::Error> {
    let mut client = Client::connect(url, NoTls)?;
    client.batch_execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public;")?;
    client.batch_execute(SCHEMA)?;

    let catalogue = Catalogue::generate(scale);
    println!(
        "catalogue: {} packages, {} components",
        catalogue.packages.len(),
        catalogue.component_count()
    );

    let started = Instant::now();
    let mut writer = client.copy_in("COPY component FROM STDIN")?;
    corpus::write_components(&catalogue, &mut writer).expect("writing to a COPY stream");
    writer.finish()?;
    println!("components loaded in {:.0?}", started.elapsed());

    let started = Instant::now();
    parallel(url, scale.artefacts, |client, range| {
        let mut artefacts = Vec::new();
        let mut composition = Vec::new();
        for index in range {
            corpus::write_artefact(&catalogue, scale, index, &mut artefacts, &mut composition)
                .expect("writing to memory");
        }
        copy(client, "COPY artefact FROM STDIN", &artefacts)?;
        copy(client, "COPY artefact_component FROM STDIN", &composition)
    })?;
    println!(
        "artefacts and composition loaded in {:.0?}",
        started.elapsed()
    );

    let started = Instant::now();
    parallel(url, scale.advisories, |client, range| {
        let mut advisories = Vec::new();
        let mut ranges = Vec::new();
        for index in range {
            let id = index as i64 + 1;
            let advisory = corpus::generate_advisory(&catalogue, scale, id);
            corpus::write_advisory(&advisory, id, &mut advisories, &mut ranges)
                .expect("writing to memory");
        }
        copy(client, "COPY advisory FROM STDIN", &advisories)?;
        copy(client, "COPY advisory_range FROM STDIN", &ranges)
    })?;
    println!("advisories loaded in {:.0?}", started.elapsed());

    let started = Instant::now();
    client.batch_execute(&format!(
        "INSERT INTO verdict
           SELECT id, 0, 1, depth, 1, 'compliant', NULL, NULL
             FROM artefact, generate_series(1, {depth}) AS depth;
         UPDATE advisory_set SET version = {depth};",
        depth = scale.verdict_depth
    ))?;
    println!(
        "verdict history at depth {} written in {:.0?}",
        scale.verdict_depth,
        started.elapsed()
    );

    let started = Instant::now();
    client.batch_execute(INDEXES)?;
    client.execute("VACUUM ANALYZE", &[])?;
    println!("indexes built in {:.0?}", started.elapsed());
    Ok(())
}

fn copy(client: &mut Client, statement: &str, rows: &[u8]) -> Result<(), postgres::Error> {
    let mut writer = client.copy_in(statement)?;
    writer.write_all(rows).expect("writing to a COPY stream");
    writer.finish()?;
    Ok(())
}

/// Splits `0..total` into chunks written concurrently, each over its own connection.
fn parallel<F>(url: &str, total: usize, work: F) -> Result<(), postgres::Error>
where
    F: Fn(&mut Client, std::ops::Range<usize>) -> Result<(), postgres::Error> + Sync,
{
    const CHUNK: usize = 5_000;
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..WRITERS)
            .map(|_| {
                scope.spawn(|| -> Result<(), postgres::Error> {
                    let mut client = Client::connect(url, NoTls)?;
                    loop {
                        let start = next.fetch_add(CHUNK, std::sync::atomic::Ordering::Relaxed);
                        if start >= total {
                            return Ok(());
                        }
                        work(&mut client, start..(start + CHUNK).min(total))?;
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .try_for_each(|handle| handle.join().expect("a writer thread panicked"))
    })
}

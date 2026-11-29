use clap::{Parser, Subcommand};
use postgres::{Client, NoTls};

use reevaluation_spike::corpus::Scale;
use reevaluation_spike::{load, lookup, reevaluate};

#[derive(Parser)]
struct Cli {
    #[arg(
        long,
        env = "SPIKE_DATABASE_URL",
        default_value = "postgres://postgres:postgres@localhost:5432/spike"
    )]
    database_url: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate and load the synthetic corpus.
    Load(Scale),
    /// Rebuild every finding, as a policy change or feed reload would.
    Full,
    /// Apply a feed sync of N changed advisories.
    Delta {
        #[command(flatten)]
        scale: Scale,
        #[arg(long, default_value_t = 200)]
        changed: usize,
    },
    /// Measure reverse lookups and verdict lookups.
    Lookups,
    /// Count what the corpus holds.
    Census,
}

fn main() -> Result<(), postgres::Error> {
    let cli = Cli::parse();
    match cli.command {
        Command::Load(scale) => load::run(&cli.database_url, &scale),
        Command::Full => {
            let mut client = Client::connect(&cli.database_url, NoTls)?;
            println!("full re-evaluation");
            let report = reevaluate::full(&mut client)?;
            println!("  total {:.1?}", report.total());
            Ok(())
        }
        Command::Delta { scale, changed } => {
            let mut client = Client::connect(&cli.database_url, NoTls)?;
            println!("delta re-evaluation, {changed} changed advisories");
            let report = reevaluate::delta(&mut client, &scale, changed)?;
            println!("  total {:.1?}", report.total());
            Ok(())
        }
        Command::Lookups => {
            let mut client = Client::connect(&cli.database_url, NoTls)?;
            println!("lookups");
            lookup::run(&mut client)?
                .iter()
                .for_each(lookup::Latencies::print);
            Ok(())
        }
        Command::Census => {
            let mut client = Client::connect(&cli.database_url, NoTls)?;
            for table in [
                "artefact",
                "component",
                "artefact_component",
                "advisory",
                "advisory_range",
                "finding",
                "verdict",
            ] {
                let row = client.query_one(
                    &format!("SELECT count(*), pg_size_pretty(pg_total_relation_size('{table}')) FROM {table}"),
                    &[],
                )?;
                println!(
                    "  {table:<20} {:>12} rows  {:>10}",
                    row.get::<_, i64>(0),
                    row.get::<_, String>(1)
                );
            }
            Ok(())
        }
    }
}

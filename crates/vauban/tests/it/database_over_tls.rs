//! The database is reached over TLS alone, and only where its certificate is the one expected.

use std::path::PathBuf;
use std::process::{Command, Output};

const TRUSTED: &str = "SSL_CERT_FILE";

/// What signed the certificate of the PostgreSQL `just up` and CI start.
fn its_authority() -> PathBuf {
    std::env::var_os("PGSSLROOTCERT").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/local/postgres/tls/ca.crt"),
        PathBuf::from,
    )
}

/// `vauban migrate`, given its database by the URL alone, as an install gives it.
fn migrating(host: &str, sslmode: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_vauban"));
    command
        .arg("migrate")
        .env(
            "VAUBAN_MIGRATION_DATABASE_URL",
            format!(
                "postgres://vauban_migration:migration_pw@{host}:5432/vauban?sslmode={sslmode}"
            ),
        )
        .env_remove("PGSSLMODE")
        .env_remove("PGSSLROOTCERT");
    command
}

fn ended(command: &mut Command) -> Output {
    command.output().expect("vauban migrate runs")
}

fn is_refused_for(run: &Output, reason: &str) -> bool {
    !run.status.success() && String::from_utf8_lossy(&run.stderr).contains(reason)
}

#[test]
fn reaches_a_database_whose_certificate_it_trusts() {
    let run = ended(migrating("localhost", "verify-full").env(TRUSTED, its_authority()));

    assert!(run.status.success(), "{run:?}");
}

#[test]
fn refuses_a_database_whose_certificate_nothing_it_trusts_signed() {
    let run = ended(&mut migrating("localhost", "verify-full"));

    assert!(is_refused_for(&run, "UnknownIssuer"), "{run:?}");
}

#[test]
fn refuses_a_database_whose_certificate_names_another_host() {
    let run = ended(migrating("127.0.0.1", "verify-full").env(TRUSTED, its_authority()));

    assert!(is_refused_for(&run, "not valid for name"), "{run:?}");
}

#[test]
fn the_database_takes_no_connection_in_the_clear() {
    let run = ended(&mut migrating("localhost", "disable"));

    assert!(is_refused_for(&run, "no encryption"), "{run:?}");
}

//! `vauban migrate` says what it applied and how long it took, so the timings outlive its pod.

use std::process::Command;

const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const STORE: [&str; 5] = [
    "VAUBAN_S3_ENDPOINT",
    "VAUBAN_S3_REGION",
    "VAUBAN_S3_BUCKET",
    "VAUBAN_S3_ACCESS_KEY_ID",
    "VAUBAN_S3_SECRET_ACCESS_KEY",
];

#[test]
fn says_how_long_the_run_took_when_nothing_was_left_to_apply() {
    let mut migrate = Command::new(env!("CARGO_BIN_EXE_vauban"));
    migrate
        .arg("migrate")
        .env("VAUBAN_MIGRATION_DATABASE_URL", MIGRATION);
    for name in STORE {
        migrate.env_remove(name);
    }
    let migrated = migrate
        .output()
        .expect("the vauban binary cargo built for this test runs");

    let said = String::from_utf8_lossy(&migrated.stdout);
    assert!(migrated.status.success(), "{migrated:?}");
    assert!(
        said.contains("vauban migrate: applied 0 migrations in "),
        "{said}"
    );
}

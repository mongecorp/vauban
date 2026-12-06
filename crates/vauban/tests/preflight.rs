//! `vauban migrate` fails rather than degrades, naming every unmet prerequisite (SAD §7.4).

use std::process::{Command, Output};

const MIGRATION: &str = "postgres://vauban_migration:migration_pw@localhost:5432/vauban";
const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const GARAGE: [(&str, &str); 5] = [
    ("VAUBAN_S3_ENDPOINT", "http://localhost:9000"),
    ("VAUBAN_S3_REGION", "garage"),
    ("VAUBAN_S3_BUCKET", "vauban"),
    ("VAUBAN_S3_ACCESS_KEY_ID", "GK00000000000000000000000a"),
    (
        "VAUBAN_S3_SECRET_ACCESS_KEY",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ),
];

fn migrate(database_url: &str, store: &[(&str, &str)]) -> Output {
    let mut migrate = Command::new(env!("CARGO_BIN_EXE_vauban"));
    migrate
        .arg("migrate")
        .env("VAUBAN_MIGRATION_DATABASE_URL", database_url);
    for (name, _) in GARAGE {
        migrate.env_remove(name);
    }
    migrate
        .envs(store.iter().copied())
        .output()
        .expect("the vauban binary cargo built for this test runs")
}

fn with_bucket(bucket: &'static str) -> Vec<(&'static str, &'static str)> {
    GARAGE
        .iter()
        .map(|&(name, value)| {
            (
                name,
                if name == "VAUBAN_S3_BUCKET" {
                    bucket
                } else {
                    value
                },
            )
        })
        .collect()
}

#[test]
fn migrates_when_every_prerequisite_is_met() {
    let migrated = migrate(MIGRATION, &GARAGE);

    assert!(migrated.status.success(), "{migrated:?}");
}

#[test]
fn migrates_without_a_store_when_none_is_configured() {
    let migrated = migrate(MIGRATION, &[]);

    assert!(migrated.status.success(), "{migrated:?}");
}

#[test]
fn refuses_and_names_every_gap_in_one_run() {
    let refused = migrate(APP, &with_bucket("vauban-missing"));

    let report = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(
        report.contains("the right to create in the schema"),
        "{report}"
    );
    assert!(
        report.contains("the durable store's bucket vauban-missing"),
        "{report}"
    );
    assert!(!report.contains("schema up to date"), "{report}");
}

#[test]
fn names_a_store_setting_left_unset() {
    let refused = migrate(MIGRATION, &GARAGE[..2]);

    let report = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(report.contains("VAUBAN_S3_BUCKET"), "{report}");
}

#[test]
fn refuses_a_declared_storage_that_is_not_a_number() {
    let refused = migrate(MIGRATION, &[("VAUBAN_DATABASE_STORAGE_BYTES", "lots")]);

    let report = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(report.contains("VAUBAN_DATABASE_STORAGE_BYTES"), "{report}");
}

#[test]
fn refuses_a_declared_storage_of_zero() {
    let refused = migrate(MIGRATION, &[("VAUBAN_DATABASE_STORAGE_BYTES", "0")]);

    let report = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(report.contains("VAUBAN_DATABASE_STORAGE_BYTES"), "{report}");
}

#[test]
fn names_declared_storage_too_small_for_a_rebuild() {
    let refused = migrate(MIGRATION, &[("VAUBAN_DATABASE_STORAGE_BYTES", "1")]);

    let report = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(
        report.contains("room for a second finding table"),
        "{report}"
    );
}

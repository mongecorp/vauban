//! Every setting says whether it names a destination Vauban connects to (#109).

use std::collections::BTreeSet;

use clap::CommandFactory;

use crate::Cmd;

/// Settings naming a destination Vauban connects to.
const OUTBOUND: &[&str] = &[
    "DATABASE_URL",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "VAUBAN_ADVISORY_SOURCE",
    "VAUBAN_AUDIT_DATABASE_URL",
    "VAUBAN_BREACHED_PASSWORDS_URL",
    "VAUBAN_MIGRATION_DATABASE_URL",
    "VAUBAN_OIDC_ISSUER",
    "VAUBAN_REPOSITORIES",
    "VAUBAN_S3_ENDPOINT",
];

/// Settings naming no destination.
const LOCAL: &[&str] = &[
    "VAUBAN_ADVISORY_FEEDS",
    "VAUBAN_ADVISORY_MIRROR",
    "VAUBAN_AUDIT_RETENTION_MONTHS",
    "VAUBAN_BOOTSTRAP_PASSWORD",
    "VAUBAN_BOOTSTRAP_PRINCIPAL",
    "VAUBAN_CACHE_DIRECTORY",
    "VAUBAN_CACHE_DISK_SIZE",
    "VAUBAN_CACHE_MEMORY_SIZE",
    "VAUBAN_DATABASE_STORAGE_BYTES",
    "VAUBAN_EXTRACTION_DURATION_SECONDS",
    "VAUBAN_EXTRACTION_ENTRIES",
    "VAUBAN_EXTRACTION_INFLATED_BYTES_PER_LAYER",
    "VAUBAN_EXTRACTION_PACKAGE_DATABASE_BYTES",
    "VAUBAN_EXTRACTION_PATH_DEPTH",
    "VAUBAN_GC_GRACE_SECONDS",
    "VAUBAN_LISTEN",
    "VAUBAN_OCI_ENABLED",
    "VAUBAN_OIDC_CLIENT_ID",
    "VAUBAN_OIDC_CLIENT_SECRET",
    "VAUBAN_OIDC_NAME_CLAIM",
    "VAUBAN_OIDC_REQUIRED_ACR",
    "VAUBAN_PUBLIC_URL",
    "VAUBAN_S3_ACCESS_KEY_ID",
    "VAUBAN_S3_BUCKET",
    "VAUBAN_S3_REGION",
    "VAUBAN_S3_SECRET_ACCESS_KEY",
    "VAUBAN_SECOND_FACTORS_REQUIRED",
    "VAUBAN_SESSION_ABSOLUTE_SECONDS",
    "VAUBAN_SESSION_IDLE_SECONDS",
    "VAUBAN_TOKEN_SIGNING_KEYS",
    "VAUBAN_TOTP_KEYS",
    "VAUBAN_TRUSTED_PROXIES",
    "VAUBAN_UPSTREAM_CREDENTIALS",
];

/// Every setting a process reads: its command line's, and the collector `vauban-telemetry` reads.
fn read_settings() -> BTreeSet<String> {
    let mut read = settings(&Cmd::command());
    read.insert(vauban_telemetry::OTLP_ENDPOINT.to_owned());
    read
}

fn settings(command: &clap::Command) -> BTreeSet<String> {
    command
        .get_arguments()
        .filter_map(clap::Arg::get_env)
        .map(|name| name.to_string_lossy().into_owned())
        .chain(command.get_subcommands().flat_map(settings))
        .collect()
}

#[test]
fn every_setting_says_whether_it_names_an_outbound_destination() {
    let classified: BTreeSet<String> = OUTBOUND
        .iter()
        .chain(LOCAL)
        .map(|name| name.to_string())
        .collect();

    assert_eq!(read_settings(), classified);
}

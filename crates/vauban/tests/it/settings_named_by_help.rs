//! `--help` names each setting that holds a secret, or a URL that may, not its value.

use std::process::Command;

const SECRETS: [&str; 10] = [
    "DATABASE_URL",
    "VAUBAN_MIGRATION_DATABASE_URL",
    "VAUBAN_AUDIT_DATABASE_URL",
    "VAUBAN_S3_SECRET_ACCESS_KEY",
    "VAUBAN_BOOTSTRAP_PASSWORD",
    "VAUBAN_OIDC_CLIENT_SECRET",
    "VAUBAN_TOTP_KEYS",
    "VAUBAN_TOKEN_SIGNING_KEYS",
    "VAUBAN_ADVISORY_SOURCE",
    "VAUBAN_BREACHED_PASSWORDS_URL",
];

fn value_of(setting: &str) -> String {
    format!("the-value-of-{setting}")
}

fn help_of(command: &str) -> String {
    let help = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args([command, "--help"])
        .envs(SECRETS.map(|setting| (setting, value_of(setting))))
        .output()
        .expect("vauban runs");
    String::from_utf8(help.stdout).expect("the help is text")
}

fn names_its_settings_without_their_values(command: &str) {
    let help = help_of(command);

    let shown = SECRETS.map(value_of).map(|value| help.contains(&value));
    assert!(help.contains("VAUBAN_S3_SECRET_ACCESS_KEY"), "{help}");
    assert_eq!(shown, [false; SECRETS.len()], "{help}");
}

#[test]
fn the_help_of_serve_names_its_settings_without_their_values() {
    names_its_settings_without_their_values("serve");
}

#[test]
fn the_help_of_work_names_its_settings_without_their_values() {
    names_its_settings_without_their_values("work");
}

#[test]
fn the_help_of_maintain_names_its_settings_without_their_values() {
    names_its_settings_without_their_values("maintain");
}

#[test]
fn the_help_of_migrate_names_its_settings_without_their_values() {
    names_its_settings_without_their_values("migrate");
}

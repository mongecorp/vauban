//! A key that can't be read is named by its setting and its place in the list.

use std::process::{Command, Output};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const DATABASE_URL: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

/// 32 bytes in base64, as a key is listed after its `id=`.
fn listed(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn served_with(setting: &str, keys: &str) -> Output {
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| DATABASE_URL.to_owned());
    Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database_url)
        .env(setting, keys)
        .output()
        .expect("vauban serve runs")
}

fn names_the_second_key_of(setting: &str) {
    let without_its_id = listed(1);
    let refused = served_with(setting, &format!("new={},{without_its_id}", listed(2)));

    let said = [refused.stdout, refused.stderr].concat();
    let said = String::from_utf8_lossy(&said);
    assert!(!refused.status.success());
    assert!(said.contains(&format!("{setting}: key 2 ")), "{said}");
    assert!(!said.contains(without_its_id.trim_end_matches('=')));
}

#[test]
fn serve_names_a_totp_key_it_cannot_read_by_its_place() {
    names_the_second_key_of("VAUBAN_TOTP_KEYS");
}

#[test]
fn serve_names_a_token_signing_key_it_cannot_read_by_its_place() {
    names_the_second_key_of("VAUBAN_TOKEN_SIGNING_KEYS");
}

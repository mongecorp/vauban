//! A process is waited for until it announces where it listens, whatever it prints before.

use std::process::{Command, Stdio};

use crate::announced::listening;

fn printing(script: &str) -> std::process::Child {
    Command::new("sh")
        .args(["-c", script])
        .stdout(Stdio::piped())
        .spawn()
        .expect("sh runs")
}

#[test]
fn answers_the_address_a_process_announces_after_logging_a_line() {
    let mut process = printing(
        "echo 'WARN sqlx::query: slow statement'; echo 'vauban work listening on 127.0.0.1:4242'",
    );

    assert_eq!(listening(&mut process), "127.0.0.1:4242");
}

#[test]
#[should_panic(expected = "WARN sqlx::query: slow statement")]
fn says_what_a_process_printed_when_it_ends_without_announcing() {
    let mut process = printing("echo 'WARN sqlx::query: slow statement'");

    listening(&mut process);
}

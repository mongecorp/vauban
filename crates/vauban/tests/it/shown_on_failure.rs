//! Has the test runner show what a process says only when the test that ran it fails.

use std::io::{BufRead, BufReader};
use std::process::Stdio;

/// Where a process writes for its lines to be printed by the test itself, which the runner captures.
pub fn shown_on_failure() -> Stdio {
    let (heard, said) = std::io::pipe().expect("a pipe opens");
    std::thread::spawn(move || {
        for line in BufReader::new(heard).lines().map_while(Result::ok) {
            println!("{line}");
        }
    });
    said.into()
}

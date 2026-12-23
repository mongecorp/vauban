//! Waits for a process to announce where it listens, past anything it logs before.

use std::io::{BufRead, BufReader};
use std::process::{Child, ChildStdout};

/// The address `process` announces it listens on, and its output from there on.
pub fn announced(process: &mut Child) -> (String, BufReader<ChildStdout>) {
    let mut stdout = BufReader::new(process.stdout.take().expect("stdout is piped"));
    let mut printed = Vec::new();
    loop {
        let mut line = String::new();
        let read = stdout.read_line(&mut line).expect("stdout reads");
        assert!(
            read > 0,
            "the process ended without announcing where it listens, having printed:\n{}",
            printed.join("")
        );
        if line.contains("listening on") {
            let address = line
                .trim()
                .rsplit(' ')
                .next()
                .expect("an address")
                .to_owned();
            return (address, stdout);
        }
        printed.push(line);
    }
}

/// The address `process` announces it listens on; the rest of what it prints is read and dropped.
pub fn listening(process: &mut Child) -> String {
    let (address, mut stdout) = announced(process);
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    address
}

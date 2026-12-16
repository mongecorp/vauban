//! `/api`: the entry to Vauban's own APIs, naming what this install serves to whoever asks, so a
//! client never builds a URL. Each request here is a signed-out visitor's.

mod identity;
mod install;
mod intel;
mod policy;
mod registry;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

use serde_json::Value;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
pub(super) const AUDIT: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";

pub(super) struct Serving {
    process: Child,
    address: String,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.process.id().to_string()])
            .status();
        let _ = self.process.wait();
    }
}

/// `vauban serve` on a free port, with the audit database only when `audit` names one.
pub(super) fn serving(audit: Option<&str>) -> Serving {
    let database = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    let mut command = Command::new(env!("CARGO_BIN_EXE_vauban"));
    command
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database)
        .env_remove("VAUBAN_AUDIT_DATABASE_URL")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdout(Stdio::piped());
    if let Some(audit) = audit {
        command.env("VAUBAN_AUDIT_DATABASE_URL", audit);
    }
    let mut process = command
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let mut stdout = BufReader::new(process.stdout.take().expect("stdout is piped"));
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        assert!(
            stdout.read_line(&mut line).expect("stdout reads") > 0,
            "serve exited"
        );
    }
    let address = line
        .trim()
        .rsplit(' ')
        .next()
        .expect("an address")
        .to_owned();
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    Serving { process, address }
}

/// The JSON body `GET path` answers.
pub(super) fn json_at(serving: &Serving, path: &str) -> Value {
    let mut stream = TcpStream::connect(&serving.address).expect("serve accepts");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        serving.address
    )
    .expect("the request is sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("serve answers");
    let (_, body) = answer.split_once("\r\n\r\n").expect("a head and a body");
    serde_json::from_str(body).expect("a JSON body")
}

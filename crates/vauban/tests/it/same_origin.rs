//! Every unsafe route of Vauban's own API refuses a browser's request from another origin
//! (VADR-024, VADR-026).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";
const UNSAFE_METHODS: [&str; 4] = ["post", "put", "patch", "delete"];

struct Serving {
    process: Child,
    address: String,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn serving() -> Serving {
    let database = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    let mut process = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database)
        .env("VAUBAN_AUDIT_DATABASE_URL", AUDIT)
        .env("VAUBAN_PUBLIC_URL", "http://localhost:8080")
        .env("VAUBAN_OIDC_ISSUER", "http://127.0.0.1:1")
        .env("VAUBAN_OIDC_CLIENT_ID", "same-origin")
        .env("VAUBAN_OIDC_CLIENT_SECRET", "same-origin")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .stdout(Stdio::piped())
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
    Serving { process, address }
}

fn exchange(address: &str, method: &str, path: &str, fetch_site: Option<&str>) -> String {
    let mut stream = TcpStream::connect(address).expect("serve accepts");
    let fetch_site = fetch_site.map_or(String::new(), |site| format!("Sec-Fetch-Site: {site}\r\n"));
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{fetch_site}Content-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .expect("the request is sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("serve answers");
    answer
}

fn unsafe_operations(address: &str) -> Vec<(String, String)> {
    let answer = exchange(address, "GET", "/api/openapi.json", None);
    let (_, body) = answer.split_once("\r\n\r\n").expect("a body");
    let document: serde_json::Value = serde_json::from_str(body).expect("the API document");
    let paths = document["paths"].as_object().expect("paths");
    paths
        .iter()
        .flat_map(|(path, operations)| {
            UNSAFE_METHODS
                .iter()
                .filter(|method| operations.get(**method).is_some())
                .map(|method| (method.to_uppercase(), with_parameters_filled(path)))
        })
        .collect()
}

fn with_parameters_filled(path: &str) -> String {
    path.split('/')
        .map(|segment| {
            if segment.starts_with('{') {
                "same-origin"
            } else {
                segment
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn is_refused_as_another_origin(answer: &str) -> bool {
    answer.starts_with("HTTP/1.1 403") && answer.contains("urn:vauban:problem:another-origin")
}

#[test]
fn every_unsafe_api_operation_refuses_a_cross_site_request_without_a_credential() {
    let serving = serving();
    let operations = unsafe_operations(&serving.address);
    assert!(
        !operations.is_empty(),
        "the API document lists unsafe operations"
    );

    let accepted: Vec<_> = operations
        .iter()
        .filter(|(method, path)| {
            !is_refused_as_another_origin(&exchange(
                &serving.address,
                method,
                path,
                Some("cross-site"),
            ))
        })
        .collect();

    assert!(
        accepted.is_empty(),
        "accepted from another origin: {accepted:?}"
    );
}

#[test]
fn no_unsafe_api_operation_refuses_a_same_origin_request_as_another_origin() {
    let serving = serving();
    let operations = unsafe_operations(&serving.address);

    let refused: Vec<_> = operations
        .iter()
        .filter(|(method, path)| {
            is_refused_as_another_origin(&exchange(
                &serving.address,
                method,
                path,
                Some("same-origin"),
            ))
        })
        .collect();

    assert!(
        refused.is_empty(),
        "refused from the same origin: {refused:?}"
    );
}

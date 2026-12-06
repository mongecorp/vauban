//! What a process tells its operator: its events on stdout, its spans to a collector only when
//! one is named (#112).

use std::io::Write;
use std::io::{BufRead, BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const AUDIT: &str = "postgres://vauban_audit_writer:audit_pw@localhost:5432/vauban";

struct Serving {
    process: Child,
    address: String,
    stdout: BufReader<std::process::ChildStdout>,
}

fn serving() -> Serving {
    serving_with(&[])
}

fn serving_with(settings: &[(&str, &str)]) -> Serving {
    let database = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    let mut process = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database)
        .env("VAUBAN_AUDIT_DATABASE_URL", AUDIT)
        .env("VAUBAN_PUBLIC_URL", "http://localhost:8080")
        .env("VAUBAN_OIDC_ISSUER", "http://127.0.0.1:1")
        .env("VAUBAN_OIDC_CLIENT_ID", "telemetry")
        .env("VAUBAN_OIDC_CLIENT_SECRET", "telemetry")
        .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
        .env_remove("RUST_LOG")
        .envs(settings.iter().copied())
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
    Serving {
        process,
        address,
        stdout,
    }
}

fn get(address: &str, path: &str) {
    let mut stream = TcpStream::connect(address).expect("serve accepts");
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    )
    .expect("the request is sent");
    let mut answer = String::new();
    stream.read_to_string(&mut answer).expect("serve answers");
}

fn stopped(mut serving: Serving) -> String {
    let status = Command::new("kill")
        .args(["-TERM", &serving.process.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(status.success());
    serving.process.wait().expect("serve exits");
    let mut rest = String::new();
    serving
        .stdout
        .read_to_string(&mut rest)
        .expect("stdout reads");
    rest
}

#[test]
fn serve_tells_its_events_on_stdout() {
    let serving = serving();

    get(
        &serving.address,
        "/api/session/provider/callback?code=x&state=unknown",
    );

    let told = stopped(serving);
    assert!(
        told.contains("a sign-in through the identity provider was refused"),
        "{told}"
    );
}

/// A collector that answers every request 200 and hands over each request line it receives.
fn collector() -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port for the collector");
    let address = listener.local_addr().expect("its address").to_string();
    let (received, requests) = mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            let _ = received.send(request_line.trim().to_owned());
            let mut stream = reader.into_inner();
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        }
    });
    (address, requests)
}

#[test]
fn serve_sends_its_spans_to_the_collector_it_is_given() {
    let (collector, requests) = collector();
    let endpoint = format!("http://{collector}");
    let serving = serving_with(&[("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str())]);

    get(&serving.address, "/health");
    stopped(serving);

    let request = requests
        .recv_timeout(Duration::from_secs(10))
        .expect("serve exports its spans before it stops");
    assert_eq!(request, "POST /v1/traces HTTP/1.1");
}

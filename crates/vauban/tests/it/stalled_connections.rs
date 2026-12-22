//! `serve` closes a connection that makes no progress, and keeps one that keeps moving.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const STALL_LIMIT: &str = "1";
const WELL_PAST_THE_LIMIT: Duration = Duration::from_secs(5);
const TRICKLE: Duration = Duration::from_millis(400);
const HALF_A_REQUEST: &[u8] = b"GET /health HTTP/1.1\r\nHost: vauban\r\n";

/// `serve`, without a database, holding connections to the stall limit; and where it listens.
fn started_serve() -> (Child, String) {
    let mut process = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env_remove("DATABASE_URL")
        .env("VAUBAN_STALLED_CONNECTION_SECONDS", STALL_LIMIT)
        .stdout(Stdio::piped())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let stdout = process.stdout.take().expect("stdout is piped");
    let mut announcement = String::new();
    BufReader::new(stdout)
        .read_line(&mut announcement)
        .expect("serve announces where it listens");
    let address = announcement
        .trim()
        .rsplit(' ')
        .next()
        .expect("the announcement ends with the address")
        .to_owned();
    (process, address)
}

fn connected(address: &str) -> TcpStream {
    let stream = TcpStream::connect(address).expect("serve accepts the connection");
    stream
        .set_read_timeout(Some(WELL_PAST_THE_LIMIT))
        .expect("a read timeout can be set");
    stream
}

/// Whether `serve` closes the connection while a header line keeps arriving every [`TRICKLE`],
/// well past the limit.
fn is_closed_while_trickling(mut stream: TcpStream, head: &[u8]) -> bool {
    if stream.write_all(head).is_err() {
        return true;
    }
    let started = Instant::now();
    while started.elapsed() < WELL_PAST_THE_LIMIT {
        if stream.write_all(b"X-Trickle: 1\r\n").is_err() {
            return true;
        }
        match stream.read(&mut [0; 64]) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => return true,
        }
    }
    false
}

/// Whether `serve` closed the connection, rather than leaving the read to time out.
fn is_closed_by_serve(mut stream: TcpStream) -> bool {
    let mut answer = Vec::new();
    match stream.read_to_end(&mut answer) {
        Ok(_) => true,
        Err(error) => !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

/// Whether `process` exits within `limit`; killed otherwise, so no test outlives it.
fn has_exited_within(process: &mut Child, limit: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < limit {
        if process
            .try_wait()
            .expect("the process can be waited on")
            .is_some()
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    process.kill().expect("the process can be killed");
    process.wait().expect("the killed process exits");
    false
}

fn terminate(process: &Child) {
    let status = Command::new("kill")
        .args(["-TERM", &process.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(status.success());
}

#[test]
fn serve_closes_a_connection_that_stops_sending_its_request() {
    let (mut serve, address) = started_serve();
    let mut stream = connected(&address);
    stream
        .write_all(HALF_A_REQUEST)
        .expect("serve reads the request");

    let is_closed = is_closed_by_serve(stream);

    terminate(&serve);
    serve.wait().expect("serve exits");
    assert!(is_closed);
}

#[test]
fn serve_closes_a_connection_whose_request_keeps_trickling_in_past_the_limit() {
    let (mut serve, address) = started_serve();
    let stream = TcpStream::connect(&address).expect("serve accepts the connection");
    stream
        .set_read_timeout(Some(TRICKLE))
        .expect("a read timeout can be set");

    let is_closed = is_closed_while_trickling(stream, b"GET /health HTTP/1.1\r\nHost: vauban\r\n");

    terminate(&serve);
    serve.wait().expect("serve exits");
    assert!(is_closed);
}

#[test]
fn serve_stops_without_waiting_on_a_connection_that_no_longer_moves() {
    let (mut serve, address) = started_serve();
    let mut stream = connected(&address);
    stream
        .write_all(HALF_A_REQUEST)
        .expect("serve reads the request");

    terminate(&serve);

    assert!(has_exited_within(&mut serve, WELL_PAST_THE_LIMIT));
}

#[test]
fn serve_refuses_a_stalled_connection_limit_of_zero() {
    let started = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env_remove("DATABASE_URL")
        .env("VAUBAN_STALLED_CONNECTION_SECONDS", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("the vauban binary cargo built for this test runs");

    assert!(
        !started.status.success()
            && String::from_utf8_lossy(&started.stderr).contains("--stalled-connection-seconds"),
        "{started:?}"
    );
}

//! How the processes Kubernetes runs stop when the kubelet asks them to (SAD §7.6).

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

const APP: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

fn started(mut command: Command) -> Child {
    let mut process = command
        .stdout(Stdio::piped())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let stdout = process.stdout.take().expect("stdout is piped");
    let mut announcement = String::new();
    BufReader::new(stdout)
        .read_line(&mut announcement)
        .expect("the process announces where it listens");
    assert!(announcement.contains("listening"), "{announcement}");
    process
}

fn started_serve() -> Child {
    let mut serve = Command::new(env!("CARGO_BIN_EXE_vauban"));
    serve
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env_remove("DATABASE_URL");
    started(serve)
}

fn started_work() -> Child {
    let mut work = Command::new(env!("CARGO_BIN_EXE_vauban"));
    let database = std::env::var("DATABASE_URL").unwrap_or_else(|_| APP.to_owned());
    work.args(["work", "--listen", "127.0.0.1:0"])
        .env("DATABASE_URL", database);
    started(work)
}

fn terminate(process: &Child) {
    let status = Command::new("kill")
        .args(["-TERM", &process.id().to_string()])
        .status()
        .expect("kill runs");
    assert!(status.success());
}

#[test]
fn serve_stops_cleanly_when_the_kubelet_sends_sigterm() {
    let mut serve = started_serve();

    terminate(&serve);

    let status = serve.wait().expect("serve exits");
    assert!(status.success(), "serve ended with {status}");
}

#[test]
fn work_stops_cleanly_when_the_kubelet_sends_sigterm() {
    let mut work = started_work();

    terminate(&work);

    let status = work.wait().expect("work exits");
    assert!(status.success(), "work ended with {status}");
}

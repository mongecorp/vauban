//! How the processes Kubernetes runs stop when the kubelet asks them to (SAD §7.6).

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

fn started_serve() -> Child {
    let mut serve = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .args(["serve", "--listen", "127.0.0.1:0"])
        .env_remove("DATABASE_URL")
        .stdout(Stdio::piped())
        .spawn()
        .expect("the vauban binary cargo built for this test runs");
    let stdout = serve.stdout.take().expect("stdout is piped");
    let mut announcement = String::new();
    BufReader::new(stdout)
        .read_line(&mut announcement)
        .expect("serve announces where it listens");
    assert!(announcement.contains("listening"), "{announcement}");
    serve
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

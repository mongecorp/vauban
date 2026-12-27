//! `serve` says each time it listens to announcements, so an operator can tell it does.

use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use crate::own_database::OwnDatabase;
use crate::shown_on_failure::shown_on_failure;

const SIGNING_KEYS: &str = "heard=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// `serve`, stopped with the spec, and what it says.
struct Serving {
    process: Child,
    said: Receiver<String>,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Serving {
    fn on(database: &OwnDatabase) -> Self {
        let mut process = database
            .vauban("serve")
            .args(["--listen", "127.0.0.1:0"])
            .env("VAUBAN_OCI_ENABLED", "true")
            .env("VAUBAN_TOKEN_SIGNING_KEYS", SIGNING_KEYS)
            .env_remove("VAUBAN_REPOSITORIES")
            .env_remove("OTEL_EXPORTER_OTLP_ENDPOINT")
            .env_remove("RUST_LOG")
            .stdout(Stdio::piped())
            .stderr(shown_on_failure())
            .spawn()
            .expect("the vauban binary cargo built for this test runs");
        let stdout = BufReader::new(process.stdout.take().expect("stdout is piped"));
        let (says, said) = channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                let _ = says.send(line);
            }
        });
        Self { process, said }
    }

    fn says_it_listens_to_announcements(&self) {
        loop {
            let line = self
                .said
                .recv_timeout(Duration::from_secs(10))
                .expect("serve says it listens to announcements");
            if line.contains("listening to announcements") {
                return;
            }
        }
    }
}

#[tokio::test]
async fn serve_says_it_listens_to_announcements_at_first_and_once_its_connection_is_back() {
    let database = OwnDatabase::migrated().await;
    let serve = Serving::on(&database);
    serve.says_it_listens_to_announcements();

    let cut: i64 = sqlx::query_scalar(
        "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
         WHERE datname = current_database() AND query LIKE 'LISTEN%'",
    )
    .fetch_one(&database.pool().await)
    .await
    .expect("a role may cut its own connections");

    assert_eq!(cut, 1);
    serve.says_it_listens_to_announcements();
}

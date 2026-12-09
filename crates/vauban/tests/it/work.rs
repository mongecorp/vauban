use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const STARTUP: Duration = Duration::from_secs(30);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

/// Garage from `just up`, as the justfile configures it.
const LOCAL_STORE: [(&str, &str); 5] = [
    ("VAUBAN_S3_ENDPOINT", "http://localhost:9000"),
    ("VAUBAN_S3_REGION", "garage"),
    ("VAUBAN_S3_BUCKET", "vauban"),
    ("VAUBAN_S3_ACCESS_KEY_ID", "GK00000000000000000000000a"),
    (
        "VAUBAN_S3_SECRET_ACCESS_KEY",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ),
];

fn work_command(listen: &str) -> Command {
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let mut command = Command::new(env!("CARGO_BIN_EXE_vauban"));
    command
        .arg("work")
        .env("VAUBAN_LISTEN", listen)
        .env("DATABASE_URL", database_url);
    command
}

/// Starts `work` on a port the system picks, and answers the address `work` reports listening on.
fn start_work() -> (Running, String) {
    let store = LOCAL_STORE.map(|(name, local)| {
        (
            name,
            std::env::var(name).unwrap_or_else(|_| local.to_owned()),
        )
    });
    let mut work = work_command("127.0.0.1:0")
        .envs(store)
        .stdout(Stdio::piped())
        .spawn()
        .expect("the vauban binary starts");
    let mut stdout = BufReader::new(work.stdout.take().expect("stdout is piped"));
    let mut line = String::new();
    while !line.contains("listening on") {
        line.clear();
        assert!(
            stdout.read_line(&mut line).expect("stdout reads") > 0,
            "work exited before listening"
        );
    }
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    let address = line
        .trim()
        .rsplit(' ')
        .next()
        .expect("an address")
        .to_owned();
    (Running(work), address)
}

fn scrape(address: &str) -> Option<String> {
    let mut stream = TcpStream::connect(address).ok()?;
    write!(
        stream,
        "GET /metrics HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

fn scrape_once_listening(address: &str) -> String {
    let started = Instant::now();
    loop {
        match scrape(address) {
            Some(response) => return response,
            None if started.elapsed() < STARTUP => std::thread::sleep(Duration::from_millis(100)),
            None => panic!("vauban work did not listen on {address} within {STARTUP:?}"),
        }
    }
}

#[test]
fn work_exports_the_outbox_depth_and_oldest_age_to_prometheus() {
    let (_work, address) = start_work();

    let metrics = scrape_once_listening(&address);

    assert!(
        metrics.contains("\n# TYPE vauban_outbox_depth gauge\n"),
        "{metrics}"
    );
    assert!(
        metrics.contains("\n# TYPE vauban_outbox_oldest_age_seconds gauge\n"),
        "{metrics}"
    );
}

#[tokio::test]
async fn work_exports_how_stale_the_stalest_advisory_feed_is() {
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    let pool = sqlx::PgPool::connect(&database_url)
        .await
        .expect("the migrated database");
    sqlx::query("INSERT INTO feed (name, last_refreshed_at) VALUES ($1, now())")
        .bind(format!("test-{}", uuid::Uuid::now_v7().simple()))
        .execute(&pool)
        .await
        .expect("a feed refreshed once");
    let (_work, address) = start_work();

    let metrics = scrape_once_listening(&address);

    assert!(
        metrics.contains("\n# TYPE vauban_feed_age_seconds gauge\n"),
        "{metrics}"
    );
}

#[test]
fn work_refuses_to_start_without_a_durable_store_and_names_what_is_missing() {
    let mut command = work_command("127.0.0.1:0");
    for (name, _) in LOCAL_STORE {
        command.env_remove(name);
    }

    let mut work = command
        .stderr(Stdio::piped())
        .spawn()
        .expect("the vauban binary starts");
    let started = Instant::now();
    let status = loop {
        if let Some(status) = work.try_wait().expect("the process can be waited on") {
            break status;
        }
        if started.elapsed() > STARTUP {
            let _ = work.kill();
            panic!("vauban work kept running without a durable store");
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let mut stderr = String::new();
    work.stderr
        .take()
        .expect("stderr is piped")
        .read_to_string(&mut stderr)
        .expect("stderr is readable");

    assert!(!status.success());
    assert!(stderr.contains("VAUBAN_S3_ENDPOINT"), "{stderr}");
}

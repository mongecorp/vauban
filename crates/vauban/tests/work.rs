use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const STARTUP: Duration = Duration::from_secs(30);

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn free_address() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port is free");
    listener
        .local_addr()
        .expect("a bound listener has an address")
        .to_string()
}

fn start_work(listen: &str) -> Running {
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    Running(
        Command::new(env!("CARGO_BIN_EXE_vauban"))
            .arg("work")
            .env("VAUBAN_LISTEN", listen)
            .env("DATABASE_URL", database_url)
            .spawn()
            .expect("the vauban binary starts"),
    )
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
    let address = free_address();
    let _work = start_work(&address);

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
    let address = free_address();
    let _work = start_work(&address);

    let metrics = scrape_once_listening(&address);

    assert!(
        metrics.contains("\n# TYPE vauban_feed_age_seconds gauge\n"),
        "{metrics}"
    );
}

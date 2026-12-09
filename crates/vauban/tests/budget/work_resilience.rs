//! `work` outlives a database fault: it backs off, counts it, and delivers once the database is
//! back, rather than exiting and losing its pod to a crash loop.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";
const DATABASE: &str = "localhost:5432";
const PATIENCE: Duration = Duration::from_secs(60);
/// Longer than `work`'s backlog reading period, so the backlog is read during the outage too.
const OUTAGE: Duration = Duration::from_secs(12);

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

/// A relay between `work` and PostgreSQL that the test can cut and restore, as a failover would.
#[derive(Clone)]
struct Relay {
    address: String,
    is_cut: Arc<AtomicBool>,
    open: Arc<Mutex<Vec<TcpStream>>>,
}

impl Relay {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port is free");
        let relay = Self {
            address: listener.local_addr().expect("its address").to_string(),
            is_cut: Arc::default(),
            open: Arc::default(),
        };
        let accepting = relay.clone();
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                accepting.carry(client);
            }
        });
        relay
    }

    fn carry(&self, client: TcpStream) {
        if self.is_cut.load(Ordering::SeqCst) {
            return;
        }
        let Ok(database) = TcpStream::connect(DATABASE) else {
            return;
        };
        let streams = [&client, &database].map(|stream| stream.try_clone().expect("a clone"));
        self.open
            .lock()
            .expect("no relay thread panics holding the streams")
            .extend(streams);
        let (mut client_reader, mut database_writer) = (
            client.try_clone().expect("a clone"),
            database.try_clone().expect("a clone"),
        );
        std::thread::spawn(move || std::io::copy(&mut client_reader, &mut database_writer));
        let (mut database_reader, mut client_writer) = (database, client);
        std::thread::spawn(move || std::io::copy(&mut database_reader, &mut client_writer));
    }

    fn cut(&self) {
        self.is_cut.store(true, Ordering::SeqCst);
        for stream in self
            .open
            .lock()
            .expect("no relay thread panics holding the streams")
            .drain(..)
        {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn restore(&self) {
        self.is_cut.store(false, Ordering::SeqCst);
    }

    fn database_url(&self) -> String {
        LOCAL_DATABASE.replace(DATABASE, &self.address)
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let _ = self.0.wait();
    }
}

impl Running {
    fn has_exited(&mut self) -> bool {
        self.0
            .try_wait()
            .expect("the process is observable")
            .is_some()
    }
}

/// Starts `work` on a port the system picks, and answers the address `work` reports listening on.
fn start_work(database_url: &str) -> (Running, String) {
    let store = LOCAL_STORE.map(|(name, local)| {
        (
            name,
            std::env::var(name).unwrap_or_else(|_| local.to_owned()),
        )
    });
    let mut work = Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("work")
        .env("VAUBAN_LISTEN", "127.0.0.1:0")
        .env("DATABASE_URL", database_url)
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

fn eventually<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(found) = check() {
            return found;
        }
        assert!(started.elapsed() < PATIENCE, "{what} within {PATIENCE:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn unreachable_count(metrics: &str) -> Option<f64> {
    metrics
        .lines()
        .find_map(|line| line.strip_prefix("vauban_outbox_unreachable_total "))
        .and_then(|value| value.trim().parse().ok())
}

async fn pool() -> sqlx::PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned());
    sqlx::PgPool::connect(&url)
        .await
        .expect("the migrated database")
}

async fn attempts_once_delivered(pool: &sqlx::PgPool, event: uuid::Uuid) -> i32 {
    let started = Instant::now();
    loop {
        let attempts = sqlx::query_scalar::<_, i32>(
            "SELECT attempts FROM outbox_delivery WHERE event_id = $1 AND attempts > 0",
        )
        .bind(event)
        .fetch_optional(pool)
        .await
        .expect("the outbox is readable");
        if let Some(attempts) = attempts {
            return attempts;
        }
        assert!(
            started.elapsed() < PATIENCE,
            "work delivers once the database is back, within {PATIENCE:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn work_keeps_delivering_after_the_database_comes_back() {
    let relay = Relay::start();
    let (mut work, listen) = start_work(&relay.database_url());
    eventually("work listens", || scrape(&listen));

    relay.cut();
    std::thread::sleep(OUTAGE);
    let counted = eventually("work counts the outbox it cannot reach", || {
        scrape(&listen).and_then(|metrics| unreachable_count(&metrics).filter(|count| *count > 0.0))
    });
    assert!(!work.has_exited(), "work exited on a database fault");
    relay.restore();

    let pool = pool().await;
    let event = uuid::Uuid::now_v7();
    sqlx::query("INSERT INTO outbox (id, topic, payload) VALUES ($1, 'artefact.ingested', '{}')")
        .bind(event)
        .execute(&pool)
        .await
        .expect("an event work cannot compose");
    let attempted = attempts_once_delivered(&pool, event).await;
    sqlx::query("DELETE FROM outbox WHERE id = $1")
        .bind(event)
        .execute(&pool)
        .await
        .expect("the event is removed");

    assert!(counted > 0.0);
    assert_eq!(attempted, 1);
    assert!(!work.has_exited());
}

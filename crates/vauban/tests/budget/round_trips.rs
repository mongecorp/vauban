//! A relay to PostgreSQL that counts how often its client waits for an answer.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

const DATABASE: &str = "localhost:5432";
const QUIET: Duration = Duration::from_millis(200);

pub struct CountingRelay {
    address: String,
    round_trips: Arc<AtomicUsize>,
}

impl CountingRelay {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port is free");
        let port = listener.local_addr().expect("its address").port();
        let round_trips = Arc::<AtomicUsize>::default();
        let counted = round_trips.clone();
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                carry(client, counted.clone());
            }
        });
        Self {
            address: format!("localhost:{port}"),
            round_trips,
        }
    }

    /// `url` through the relay.
    pub fn through(&self, url: &str) -> String {
        url.replace(DATABASE, &self.address)
    }

    /// The round trips so far, once none has followed for a while: a pool checks the connection
    /// it is given back after its caller has moved on.
    pub async fn round_trips(&self) -> usize {
        let mut counted = self.round_trips.load(Ordering::SeqCst);
        loop {
            tokio::time::sleep(QUIET).await;
            let now = self.round_trips.load(Ordering::SeqCst);
            if now == counted {
                return now;
            }
            counted = now;
        }
    }
}

fn carry(client: TcpStream, round_trips: Arc<AtomicUsize>) {
    let database = TcpStream::connect(DATABASE).expect("the database `just up` starts");
    for side in [&client, &database] {
        side.set_nodelay(true).expect("a socket takes the option");
    }
    let (mut answers, mut answered) = (
        database.try_clone().expect("a socket is shared"),
        client.try_clone().expect("a socket is shared"),
    );
    let is_answered = Arc::<AtomicBool>::default();
    let answering = is_answered.clone();
    std::thread::spawn(move || {
        let _ = carried(&mut answers, &mut answered, || {
            answering.store(true, Ordering::SeqCst);
        });
        let _ = answered.shutdown(Shutdown::Both);
    });
    std::thread::spawn(move || {
        let _ = carried(&mut &client, &mut &database, || {
            if is_answered.swap(false, Ordering::SeqCst) {
                round_trips.fetch_add(1, Ordering::SeqCst);
            }
        });
        let _ = database.shutdown(Shutdown::Both);
    });
}

/// Carries what `from` says to `to`, encrypted or not, telling `heard` before each part goes on:
/// a client that speaks again once it was answered had waited for that answer.
fn carried(from: &mut impl Read, to: &mut impl Write, heard: impl Fn()) -> io::Result<()> {
    let mut part = [0; 16 * 1024];
    loop {
        let length = from.read(&mut part)?;
        if length == 0 {
            return Ok(());
        }
        heard();
        to.write_all(&part[..length])?;
    }
}

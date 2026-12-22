//! A relay to PostgreSQL that counts how often its client waits for an answer.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
        let address = listener.local_addr().expect("its address").to_string();
        let round_trips = Arc::<AtomicUsize>::default();
        let counted = round_trips.clone();
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                carry(client, counted.clone());
            }
        });
        Self {
            address,
            round_trips,
        }
    }

    /// `url` through the relay, unencrypted so that its messages can be told apart.
    pub fn through(&self, url: &str) -> String {
        format!("{}?sslmode=disable", url.replace(DATABASE, &self.address))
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
    std::thread::spawn(move || {
        let _ = io::copy(&mut answers, &mut answered);
        let _ = answered.shutdown(Shutdown::Both);
    });
    std::thread::spawn(move || {
        let _ = carry_requests(client, &database, &round_trips);
        let _ = database.shutdown(Shutdown::Both);
    });
}

/// Every message is a kind and a length but the first, which opens the session and has no kind.
/// The client waits for an answer after a `Sync` or a simple `Query`.
fn carry_requests(
    mut client: TcpStream,
    mut database: &TcpStream,
    round_trips: &AtomicUsize,
) -> io::Result<()> {
    let mut kind = Vec::new();
    loop {
        let mut length = [0; 4];
        client.read_exact(&mut length)?;
        let mut rest = vec![0; u32::from_be_bytes(length) as usize - length.len()];
        client.read_exact(&mut rest)?;
        if matches!(kind.first(), Some(b'S' | b'Q')) {
            round_trips.fetch_add(1, Ordering::SeqCst);
        }
        database.write_all(&[&kind[..], &length, &rest].concat())?;
        kind = vec![0; 1];
        client.read_exact(&mut kind)?;
    }
}

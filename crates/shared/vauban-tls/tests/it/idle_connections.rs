//! A client that asked for much at once closes the connections it no longer uses.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio::task::JoinSet;

/// Answers `at_once` requests only once all are asked, and counts the connections left open.
async fn answering_together(at_once: usize) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await;
    let listener = listener.expect("a local port is free");
    let address = listener.local_addr().expect("the port is bound");
    let (open, asked) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(Barrier::new(at_once)),
    );
    let counted = Arc::clone(&open);
    tokio::spawn(async move {
        while let Ok((mut connection, _)) = listener.accept().await {
            let (open, asked) = (Arc::clone(&counted), Arc::clone(&asked));
            tokio::spawn(async move {
                open.fetch_add(1, Ordering::Relaxed);
                let mut request = [0; 4096];
                while connection
                    .read(&mut request)
                    .await
                    .is_ok_and(|read| read > 0)
                {
                    asked.wait().await;
                    let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                    connection.write_all(answer).await.expect("it is sent");
                }
                open.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    (format!("http://{address}"), open)
}

async fn settles_at(open: &AtomicUsize, expected: usize) -> bool {
    for _ in 0..100 {
        if open.load(Ordering::Relaxed) == expected {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
async fn a_client_keeps_few_of_the_connections_it_opened_at_once() {
    let (address, open) = answering_together(40).await;
    let client = vauban_tls::http_client().build().expect("a client");
    let mut asking = JoinSet::new();
    for _ in 0..40 {
        let request = client.get(&address);
        asking.spawn(async move { request.send().await?.bytes().await });
    }

    let answers = asking.join_all().await;

    assert!(answers.iter().all(Result::is_ok));
    assert!(settles_at(&open, 16).await, "{open:?} are still open");
}

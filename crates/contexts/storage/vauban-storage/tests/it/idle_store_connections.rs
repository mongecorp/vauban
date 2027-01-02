//! A store asked for many blobs at once closes the connections it no longer uses.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio::task::JoinSet;
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings};

use crate::support;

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
async fn a_store_keeps_few_of_the_connections_it_opened_at_once() {
    let (endpoint, open) = answering_together(100).await;
    let store = Arc::new(S3BlobStore::connect(S3Settings {
        endpoint,
        region: "garage".to_owned(),
        bucket: "vauban".to_owned(),
        access_key_id: "key".to_owned(),
        secret_access_key: "secret".to_owned(),
    }));
    let mut asking = JoinSet::new();
    for _ in 0..100 {
        let store = Arc::clone(&store);
        asking.spawn(async move { support::read_back(&*store, &support::blob(2).0).await });
    }

    let read = asking.join_all().await;

    assert!(read.iter().all(|blob| blob.as_deref() == Some(b"ok")));
    assert!(settles_at(&open, 64).await, "{open:?} are still open");
}

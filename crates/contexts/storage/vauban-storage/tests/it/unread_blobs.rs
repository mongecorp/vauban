//! What its reader leaves unread of a blob stays in the store, not in the memory of this process.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use vauban_storage::contract::BlobStore;
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings};

use crate::support;

const MIB: usize = 1024 * 1024;
/// What the store's side of the connection keeps of what it sent; Linux doubles what it is asked.
const KEPT_BY_THE_STORE: u32 = 256 * 1024;

/// Answers one request with a blob of 64 MiB, and says how many bytes it sent before its client
/// stopped taking any.
async fn sending_a_large_blob() -> (String, JoinHandle<usize>) {
    let socket = TcpSocket::new_v4().expect("a socket");
    socket
        .set_send_buffer_size(KEPT_BY_THE_STORE / 2)
        .expect("it is set");
    let local = "127.0.0.1:0".parse().expect("an address");
    socket.bind(local).expect("a local port is free");
    let listener = socket.listen(1).expect("it listens");
    let address = listener.local_addr().expect("the port is bound");
    let sent = tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.expect("a client connects");
        let asked = connection.read(&mut [0; 4096]).await;
        asked.expect("it asks for the blob");
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", 64 * MIB);
        let head = connection.write_all(head.as_bytes()).await;
        head.expect("the answer starts");
        let mut sent = 0;
        while let Ok(Ok(taken)) = timeout(
            Duration::from_millis(500),
            connection.write(&[0; 256 * 1024]),
        )
        .await
        {
            sent += taken;
        }
        sent
    });
    (format!("http://{address}"), sent)
}

#[tokio::test]
async fn holds_at_most_a_mebibyte_of_a_blob_its_reader_stopped_reading() {
    let (endpoint, sent) = sending_a_large_blob().await;
    let store = S3BlobStore::connect(S3Settings {
        endpoint,
        region: "garage".to_owned(),
        bucket: "vauban".to_owned(),
        access_key_id: "key".to_owned(),
        secret_access_key: "secret".to_owned(),
    });

    let blob = store.get(&support::blob(2).0).await;
    let mut blob = blob.expect("the store answers").expect("it has the blob");
    let mut read = vec![0; 32 * MIB];
    let reading = blob.content.read_exact(&mut read).await;
    reading.expect("half of it is read");

    let unread = sent.await.expect("the store sent what it could") - read.len();
    let unread = unread.saturating_sub(KEPT_BY_THE_STORE as usize);
    assert!(unread <= MIB, "{unread} bytes are held unread");
}

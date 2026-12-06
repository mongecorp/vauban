use std::path::PathBuf;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;
use vauban_intel::infrastructure::osv_download::OsvDownload;

const PUBLISHED: &[u8] = b"PK\x03\x04 the archive as the feed publishes it";

/// Answers `GET /<ecosystem>/all.zip` with `PUBLISHED` for `ecosystem`, 404 for anything else.
async fn feed_publishing(ecosystem: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let address = listener.local_addr().expect("a bound address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut request = vec![0; 4096];
            let read = stream.read(&mut request).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]);
            let response = if request.starts_with(&format!("GET /{ecosystem}/all.zip ")) {
                let mut response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
                    PUBLISHED.len()
                )
                .into_bytes();
                response.extend_from_slice(PUBLISHED);
                response
            } else {
                b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec()
            };
            let _ = stream.write_all(&response).await;
        }
    });
    format!("http://{address}")
}

fn empty_bundle() -> PathBuf {
    let root = std::env::temp_dir().join(format!("bundle-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&root).expect("a writable temporary directory");
    root
}

#[tokio::test]
async fn lays_each_feed_out_as_a_mirror_bundle_holds_it() {
    let base = feed_publishing("Red%20Hat").await;
    let bundle = empty_bundle();
    OsvDownload::new(base)
        .into_bundle(&["Red Hat".to_owned()], &bundle)
        .await
        .unwrap();
    let downloaded = std::fs::read(bundle.join("Red Hat").join("all.zip")).unwrap();
    assert_eq!(downloaded, PUBLISHED);
}

#[tokio::test]
async fn a_feed_the_source_does_not_publish_fails_the_download() {
    let base = feed_publishing("npm").await;
    let downloaded = OsvDownload::new(base)
        .into_bundle(&["Maven".to_owned()], &empty_bundle())
        .await;
    assert!(downloaded.is_err());
}

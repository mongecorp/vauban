use std::io::Write;
use std::process::Command;

use sqlx::PgPool;
use uuid::Uuid;

const LOCAL_DATABASE: &str = "postgres://vauban_app:app_pw@localhost:5432/vauban";

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| LOCAL_DATABASE.to_owned())
}

/// A bundle laid out as OSV publishes it, holding one record for `feed`.
fn bundle_for(feed: &str, advisory: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(root.path().join(feed)).expect("a feed directory");
    let file = std::fs::File::create(root.path().join(feed).join("all.zip")).expect("an archive");
    let mut archive = zip::ZipWriter::new(file);
    archive
        .start_file("record.json", zip::write::SimpleFileOptions::default())
        .expect("an entry");
    write!(
        archive,
        r#"{{ "id": "{advisory}", "modified": "2026-11-30T10:00:00Z", "affected": [] }}"#
    )
    .expect("a record");
    archive.finish().expect("a finished archive");
    root
}

/// Serves the files of `bundle` over HTTP, as OSV serves its data.
async fn serving(bundle: std::path::PathBuf) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let address = listener.local_addr().expect("a bound address");
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut request = vec![0; 4096];
            let read = stream.read(&mut request).await.unwrap_or(0);
            let request = String::from_utf8_lossy(&request[..read]).to_string();
            let path = request
                .split(' ')
                .nth(1)
                .unwrap_or("/")
                .trim_start_matches('/')
                .to_owned();
            let response = match std::fs::read(bundle.join(path)) {
                Ok(body) => [
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len())
                        .into_bytes(),
                    body,
                ]
                .concat(),
                Err(_) => b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec(),
            };
            let _ = stream.write_all(&response).await;
        }
    });
    format!("http://{address}")
}

async fn advisory_kept_for(feed: &str) -> Option<String> {
    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    sqlx::query_scalar("SELECT id FROM advisory WHERE feed = $1")
        .bind(feed)
        .fetch_optional(&pool)
        .await
        .expect("advisories are readable")
}

#[tokio::test]
async fn maintain_downloads_the_configured_feeds_before_importing_them() {
    let feed = format!("test-{}", Uuid::now_v7().simple());
    let advisory = format!("OSV-{}", Uuid::now_v7().simple());
    let published = bundle_for(&feed, &advisory);
    let source = serving(published.path().to_path_buf()).await;
    let downloaded = tempfile::tempdir().expect("a temporary directory");

    tokio::process::Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_ADVISORY_FEEDS", &feed)
        .env("VAUBAN_ADVISORY_SOURCE", source)
        .env("VAUBAN_ADVISORY_MIRROR", downloaded.path())
        .status()
        .await
        .expect("vauban maintain runs");

    assert_eq!(advisory_kept_for(&feed).await, Some(advisory));
}

#[tokio::test]
async fn maintain_imports_the_configured_feeds_from_the_mirror_bundle() {
    let feed = format!("test-{}", Uuid::now_v7().simple());
    let advisory = format!("OSV-{}", Uuid::now_v7().simple());
    let bundle = bundle_for(&feed, &advisory);

    Command::new(env!("CARGO_BIN_EXE_vauban"))
        .arg("maintain")
        .env("DATABASE_URL", database_url())
        .env("VAUBAN_ADVISORY_FEEDS", &feed)
        .env("VAUBAN_ADVISORY_MIRROR", bundle.path())
        .status()
        .expect("vauban maintain runs");

    let pool = PgPool::connect(&database_url())
        .await
        .expect("the migrated database");
    let kept: Option<String> = sqlx::query_scalar("SELECT id FROM advisory WHERE feed = $1")
        .bind(&feed)
        .fetch_optional(&pool)
        .await
        .expect("advisories are readable");
    assert_eq!(kept, Some(advisory));
}

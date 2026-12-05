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

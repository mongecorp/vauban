//! `rpmdb.sqlite` is read from a private copy, with its write-ahead log folded in, and no query on
//! it outlives its bound.

use std::time::{Duration, Instant};

use rusqlite::Connection;
use vauban_composition::application::port::RpmSqlite;
use vauban_composition::infrastructure::TemporaryRpmSqlite;

/// A database built by `statements`, and the write-ahead log it left uncheckpointed.
fn database(statements: &str) -> (Vec<u8>, Vec<u8>) {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let path = directory.path().join("rpmdb.sqlite");
    let connection = Connection::open(&path).expect("a database");
    connection
        .execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
        .expect("write-ahead logging");
    connection
        .execute_batch(statements)
        .expect("the statements");
    let database = std::fs::read(&path).expect("the database file");
    let log = std::fs::read(directory.path().join("rpmdb.sqlite-wal")).unwrap_or_default();
    std::mem::forget(connection);
    (database, log)
}

#[test]
fn a_package_only_in_the_write_ahead_log_is_read() {
    let (database, log) = database(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL);
         INSERT INTO Packages VALUES (1, x'0102');",
    );

    let blobs = TemporaryRpmSqlite::default()
        .header_blobs(&database, Some(&log))
        .expect("a readable database");

    assert_eq!(blobs, [vec![1u8, 2]]);
}

#[test]
fn a_packages_query_that_never_ends_is_stopped_at_its_bound() {
    let (database, log) = database(
        "CREATE VIEW Packages AS
           WITH RECURSIVE endless(hnum, blob) AS
             (SELECT 1, x'00' UNION ALL SELECT hnum + 1, x'00' FROM endless)
           SELECT hnum, blob FROM endless;",
    );
    let started = Instant::now();

    let refused = TemporaryRpmSqlite::bounded(Duration::from_millis(200))
        .header_blobs(&database, Some(&log))
        .expect_err("an endless query is stopped");

    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(refused, "the query ran past its 200ms bound");
}

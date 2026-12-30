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
fn packages_are_read_in_the_order_they_were_installed() {
    let (database, log) = database(
        "CREATE TABLE Packages (hnum INTEGER, blob BLOB NOT NULL);
         INSERT INTO Packages VALUES (2, x'02'), (1, x'01');",
    );

    let blobs = TemporaryRpmSqlite::default()
        .header_blobs(&database, Some(&log))
        .expect("a readable database");

    assert_eq!(blobs, [vec![1u8], vec![2]]);
}

#[test]
fn a_packages_query_that_outlasts_its_bound_is_stopped() {
    let (database, log) = database(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL);
         WITH RECURSIVE many(hnum) AS (SELECT 1 UNION ALL SELECT hnum + 1 FROM many LIMIT 20000)
         INSERT INTO Packages SELECT hnum, x'00' FROM many;",
    );

    let refused = TemporaryRpmSqlite::bounded(Duration::ZERO)
        .header_blobs(&database, Some(&log))
        .expect_err("a query past its bound is stopped");

    assert_eq!(refused, "the query ran past its 0ns bound");
}

#[test]
fn packages_computed_by_a_query_are_not_read() {
    let (database, log) = database(
        "CREATE VIEW Packages AS
           WITH RECURSIVE endless(hnum, blob) AS
             (SELECT 1, x'00' UNION ALL SELECT hnum + 1, x'00' FROM endless)
           SELECT hnum, blob FROM endless;",
    );
    let started = Instant::now();

    let refused = TemporaryRpmSqlite::default()
        .header_blobs(&database, Some(&log))
        .expect_err("a view is no table of packages");

    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(refused, "its Packages is not a table");
}

#[test]
fn packages_that_hold_more_than_their_database_are_not_read() {
    let (database, log) = database(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB AS (zeroblob(1000)));
         WITH RECURSIVE many(hnum) AS (SELECT 1 UNION ALL SELECT hnum + 1 FROM many LIMIT 1000)
         INSERT INTO Packages (hnum) SELECT hnum FROM many;",
    );

    let refused = TemporaryRpmSqlite::default()
        .header_blobs(&database, Some(&log))
        .expect_err("a database holds no more than its size");

    assert_eq!(refused, "its Packages holds more than the database does");
}

#[test]
fn a_package_larger_than_its_database_is_not_read() {
    let (database, log) = database(
        "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB AS (zeroblob(50000000)));
         INSERT INTO Packages (hnum) VALUES (1);",
    );

    let refused = TemporaryRpmSqlite::default()
        .header_blobs(&database, Some(&log))
        .expect_err("SQLite computes nothing larger than the database");

    assert_eq!(refused, "string or blob too big");
}

//! `rpmdb.sqlite`: one header blob per row of `Packages`. SQLite needs a file, so the database
//! is copied to a private temporary directory — data only, nothing executable.

use rusqlite::{Connection, OpenFlags};

use crate::composition::Reading;

pub fn read(database: &[u8], write_ahead_log: Option<&[u8]>) -> Reading {
    match blobs(database, write_ahead_log) {
        Ok(blobs) => super::read_blobs(blobs.into_iter().map(Ok)),
        Err(reason) => Reading {
            components: Vec::new(),
            unreadable: vec![reason],
        },
    }
}

fn blobs(database: &[u8], write_ahead_log: Option<&[u8]>) -> Result<Vec<Vec<u8>>, String> {
    let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
    let path = directory.path().join("rpmdb.sqlite");
    std::fs::write(&path, database).map_err(|error| error.to_string())?;
    if let Some(log) = write_ahead_log.filter(|log| !log.is_empty()) {
        std::fs::write(directory.path().join("rpmdb.sqlite-wal"), log)
            .map_err(|error| error.to_string())?;
    }
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|error| format!("not an SQLite database: {error}"))?;
    let mut statement = connection
        .prepare("SELECT blob FROM Packages ORDER BY hnum")
        .map_err(|error| format!("no readable Packages table: {error}"))?;
    let rows = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .map_err(|error| error.to_string())?;
    rows.collect::<Result<_, _>>()
        .map_err(|error| error.to_string())
}

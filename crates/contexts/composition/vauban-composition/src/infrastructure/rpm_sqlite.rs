//! `rpmdb.sqlite`, copied to a private temporary directory to be opened: data only, never run.

use std::path::Path;
use std::time::{Duration, Instant};

use rusqlite::limits::Limit;
use rusqlite::{Connection, ErrorCode, OpenFlags};

use crate::application::port::RpmSqlite;

/// How long one query on an image's RPM database may run.
const QUERY_BOUND: Duration = Duration::from_secs(30);

/// How many SQLite steps run between two looks at the clock.
const STEPS_BETWEEN_CHECKS: i32 = 10_000;

pub struct TemporaryRpmSqlite {
    query_bound: Duration,
}

impl TemporaryRpmSqlite {
    pub fn bounded(query_bound: Duration) -> Self {
        Self { query_bound }
    }
}

impl Default for TemporaryRpmSqlite {
    fn default() -> Self {
        Self::bounded(QUERY_BOUND)
    }
}

impl RpmSqlite for TemporaryRpmSqlite {
    fn header_blobs(
        &self,
        database: &[u8],
        write_ahead_log: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, String> {
        let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
        let path = directory.path().join("rpmdb.sqlite");
        std::fs::write(&path, database).map_err(|error| error.to_string())?;
        if let Some(log) = write_ahead_log.filter(|log| !log.is_empty()) {
            std::fs::write(directory.path().join("rpmdb.sqlite-wal"), log)
                .map_err(|error| error.to_string())?;
        }
        self.fold_write_ahead_log(&path)?;
        let connection = self.open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let held = database.len() + write_ahead_log.map_or(0, <[u8]>::len);
        self.packages(&connection, held)
    }
}

impl TemporaryRpmSqlite {
    /// The header blobs of a database of `held` bytes, in the order of their numbers: only what
    /// it stores, never what it has SQLite compute.
    fn packages(&self, connection: &Connection, held: usize) -> Result<Vec<Vec<u8>>, String> {
        connection
            .set_limit(
                Limit::SQLITE_LIMIT_LENGTH,
                held.try_into().unwrap_or(i32::MAX),
            )
            .map_err(|error| error.to_string())?;
        if !self.is_table(connection)? {
            return Err("its Packages is not a table".to_owned());
        }
        let mut statement = connection
            .prepare("SELECT hnum, blob FROM Packages")
            .map_err(|error| self.reason(&error, format!("no readable Packages table: {error}")))?;
        let mut rows = statement
            .query([])
            .map_err(|error| self.reason(&error, error.to_string()))?;
        let mut packages: Vec<(i64, Vec<u8>)> = Vec::new();
        let mut read = 0;
        while let Some(row) = rows
            .next()
            .map_err(|error| self.reason(&error, error.to_string()))?
        {
            let package: (i64, Vec<u8>) = row
                .try_into()
                .map_err(|error: rusqlite::Error| error.to_string())?;
            read += package.1.len();
            if read > held {
                return Err("its Packages holds more than the database does".to_owned());
            }
            packages.push(package);
        }
        packages.sort_by_key(|(number, _)| *number);
        Ok(packages.into_iter().map(|(_, blob)| blob).collect())
    }

    /// Whether `Packages` is a table, or missing: a view, or a virtual table, is computed.
    fn is_table(&self, connection: &Connection) -> Result<bool, String> {
        connection
            .query_row(
                "SELECT count(*) = 0 FROM pragma_table_list('Packages') WHERE type <> 'table'",
                [],
                |row| row.get(0),
            )
            .map_err(|error| self.reason(&error, format!("no readable Packages table: {error}")))
    }

    /// Moves the private copy's write-ahead log into it and back to a rollback journal, so it
    /// opens read-only.
    fn fold_write_ahead_log(&self, path: &Path) -> Result<(), String> {
        let connection = self.open(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection
            .execute_batch("PRAGMA journal_mode = DELETE;")
            .map_err(|error| {
                self.reason(
                    &error,
                    format!("its write-ahead log could not be read: {error}"),
                )
            })
    }

    fn open(&self, path: &Path, flags: OpenFlags) -> Result<Connection, String> {
        let mut connection = Connection::open_with_flags(path, flags)
            .map_err(|error| format!("not an SQLite database: {error}"))?;
        let deadline = Instant::now() + self.query_bound;
        connection
            .progress_handler(
                STEPS_BETWEEN_CHECKS,
                Some(move || Instant::now() > deadline),
            )
            .map_err(|error| error.to_string())?;
        Ok(connection)
    }

    /// Why a query failed: its bound when it was stopped there, `otherwise` when it was not.
    fn reason(&self, error: &rusqlite::Error, otherwise: String) -> String {
        if error.sqlite_error_code() == Some(ErrorCode::OperationInterrupted) {
            return format!("the query ran past its {:?} bound", self.query_bound);
        }
        otherwise
    }
}

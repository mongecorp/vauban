//! `rpmdb.sqlite`, copied to a private temporary directory to be opened: data only, never run.

use std::path::Path;
use std::time::{Duration, Instant};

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
        let mut statement = connection
            .prepare("SELECT blob FROM Packages ORDER BY hnum")
            .map_err(|error| self.reason(&error, format!("no readable Packages table: {error}")))?;
        let rows = statement
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|error| self.reason(&error, error.to_string()))?;
        rows.collect::<Result<_, _>>()
            .map_err(|error| self.reason(&error, error.to_string()))
    }
}

impl TemporaryRpmSqlite {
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

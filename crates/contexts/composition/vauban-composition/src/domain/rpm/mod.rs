//! The RPM database in its two tractable forms, `rpmdb.sqlite` and `ndb`. Both store the same
//! header blobs; BerkeleyDB `Packages` is declared debt (SAD §11.2) and reads as `unknown`.

mod header;
mod ndb;

use super::{PackageDatabases, Reading};
use crate::application::port::RpmSqlite;

const DIRECTORIES: [&str; 2] = ["usr/lib/sysimage/rpm", "var/lib/rpm"];

fn database<'d>(databases: &'d PackageDatabases, file: &str) -> Option<(String, &'d [u8])> {
    DIRECTORIES.iter().find_map(|directory| {
        let path = format!("{directory}/{file}");
        databases.get(&path).map(|contents| (path, contents))
    })
}

pub fn read(databases: &PackageDatabases, sqlite: &impl RpmSqlite) -> Option<Reading> {
    if let Some((path, contents)) = database(databases, "rpmdb.sqlite") {
        let write_ahead_log = databases.get(&format!("{path}-wal"));
        let blobs = sqlite
            .header_blobs(contents, write_ahead_log)
            .map(|blobs| blobs.into_iter().map(Ok).collect());
        return Some(read_blobs(&path, blobs));
    }
    database(databases, "Packages.db").map(|(path, contents)| {
        let blobs = ndb::header_blobs(contents);
        read_blobs(&path, blobs)
    })
}

pub fn unsupported(databases: &PackageDatabases) -> Option<String> {
    let has_tractable_form = database(databases, "rpmdb.sqlite").is_some()
        || database(databases, "Packages.db").is_some();
    (!has_tractable_form && database(databases, "Packages").is_some())
        .then(|| "BerkeleyDB rpmdb is not read: declared debt, SAD §11.2".to_owned())
}

fn read_blobs(path: &str, blobs: Result<Vec<Result<Vec<u8>, String>>, String>) -> Reading {
    let blobs = match blobs {
        Ok(blobs) => blobs,
        Err(reason) => return Reading::unreadable(format!("{path}: {reason}")),
    };
    let mut reading = Reading::default();
    for (index, blob) in blobs.into_iter().enumerate() {
        match blob.and_then(|blob| header::package(&blob)) {
            Ok(package) => reading.packages.push((path.to_owned(), package)),
            Err(reason) => reading
                .unreadable
                .push(format!("{path}: header {index}: {reason}")),
        }
    }
    reading
}

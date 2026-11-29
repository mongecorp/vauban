//! The RPM database in its two tractable forms, `rpmdb.sqlite` and `ndb`. Both store the same
//! header blobs; BerkeleyDB `Packages` is declared debt (SAD §11.2) and reads as `unknown`.

mod header;
mod ndb;
mod sqlite;

use crate::composition::Reading;
use crate::layers::Filesystem;

const DIRECTORIES: [&str; 2] = ["usr/lib/sysimage/rpm", "var/lib/rpm"];

fn database<'f>(filesystem: &'f Filesystem, file: &str) -> Option<(&'static str, &'f [u8])> {
    DIRECTORIES.iter().find_map(|directory| {
        filesystem
            .get(&format!("{directory}/{file}"))
            .map(|contents| (*directory, contents))
    })
}

pub fn read(filesystem: &Filesystem) -> Option<Reading> {
    if let Some((directory, contents)) = database(filesystem, "rpmdb.sqlite") {
        let write_ahead_log = filesystem.get(&format!("{directory}/rpmdb.sqlite-wal"));
        return Some(sqlite::read(contents, write_ahead_log));
    }
    database(filesystem, "Packages.db").map(|(_, contents)| ndb::read(contents))
}

pub fn unsupported(filesystem: &Filesystem) -> Option<String> {
    let has_tractable_form = database(filesystem, "rpmdb.sqlite").is_some()
        || database(filesystem, "Packages.db").is_some();
    (!has_tractable_form && database(filesystem, "Packages").is_some())
        .then(|| "BerkeleyDB rpmdb is not read: declared debt, SAD §11.2".to_owned())
}

fn read_blobs(blobs: impl IntoIterator<Item = Result<Vec<u8>, String>>) -> Reading {
    let mut reading = Reading::default();
    for (index, blob) in blobs.into_iter().enumerate() {
        match blob.and_then(|blob| header::component(&blob)) {
            Ok(component) => reading.components.push(component),
            Err(reason) => reading.unreadable.push(format!("header {index}: {reason}")),
        }
    }
    reading
}

use std::collections::BTreeMap;

use super::{LayerEntry, Reading};

const DATABASE_FILES: [&str; 3] = [
    "var/lib/dpkg/status",
    "lib/apk/db/installed",
    "usr/lib/apk/db/installed",
];
const OS_RELEASE: [&str; 2] = ["etc/os-release", "usr/lib/os-release"];
const DATABASE_DIRECTORIES: [&str; 3] = [
    "var/lib/dpkg/status.d/",
    "var/lib/rpm/",
    "usr/lib/sysimage/rpm/",
];

/// The package database files an image's layers leave, and the `os-release` naming their
/// distribution, by path, with the layer that wrote each.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PackageDatabases {
    files: BTreeMap<String, Written>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Written {
    layer: usize,
    kept: Kept,
}

/// A package database is kept whole; an executable or a language manifest, as its reading.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kept {
    Database(Vec<u8>),
    Read(Reading),
}

impl PackageDatabases {
    pub fn is_package_database(path: &str) -> bool {
        DATABASE_FILES.contains(&path)
            || DATABASE_DIRECTORIES
                .iter()
                .any(|directory| path.starts_with(directory))
    }

    /// Whether traversal keeps the file at `path`.
    pub fn is_kept(path: &str) -> bool {
        Self::is_package_database(path) || OS_RELEASE.contains(&path) || is_debian_copyright(path)
    }

    pub fn os_release(&self) -> Option<&[u8]> {
        OS_RELEASE.iter().find_map(|path| self.get(path))
    }

    pub fn layer_of(&self, path: &str) -> Option<usize> {
        self.files.get(path).map(|written| written.layer)
    }

    pub fn under<'a>(&'a self, directory: &'a str) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.files
            .range(directory.to_owned()..)
            .take_while(move |(path, _)| path.starts_with(directory))
            .filter_map(|(path, written)| match &written.kept {
                Kept::Database(contents) => Some((path.as_str(), contents.as_slice())),
                Kept::Read(_) => None,
            })
    }

    pub fn get(&self, path: &str) -> Option<&[u8]> {
        match &self.files.get(path)?.kept {
            Kept::Database(contents) => Some(contents.as_slice()),
            Kept::Read(_) => None,
        }
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// What the package databases kept weigh, their paths included.
    pub fn database_bytes(&self) -> u64 {
        let bytes = |(path, written): (&String, &Written)| match &written.kept {
            Kept::Database(contents) => (path.len() + contents.len()) as u64,
            Kept::Read(_) => 0,
        };
        self.files.iter().map(bytes).sum()
    }

    pub fn reading_bytes(&self) -> usize {
        self.readings().map(|(_, reading)| reading.bytes()).sum()
    }

    /// Applies an entry of `layer` to what the layers beneath it left.
    pub fn apply(&mut self, layer: usize, entry: &LayerEntry) {
        match entry {
            LayerEntry::Hides(path) => self.remove_from_lower(layer, path, true),
            LayerEntry::Empties(directory) => self.remove_from_lower(layer, directory, false),
            LayerEntry::Writes(path) => self.remove_from_lower(layer, path, true),
            LayerEntry::Keeps => {}
        }
    }

    /// Keeps a package database file `layer` wrote; the entry was applied first.
    pub fn record(&mut self, layer: usize, path: String, contents: Vec<u8>) {
        let kept = Kept::Database(contents);
        self.files.insert(path, Written { layer, kept });
    }

    /// Keeps the reading of a file read for the components it names; the entry was applied first.
    pub fn record_reading(&mut self, layer: usize, path: String, reading: Reading) {
        let kept = Kept::Read(reading);
        self.files.insert(path, Written { layer, kept });
    }

    /// The readings of the executables and language manifests the layers leave, each with the
    /// layer that wrote its file.
    pub fn readings(&self) -> impl Iterator<Item = (usize, &Reading)> {
        self.files
            .values()
            .filter_map(|written| match &written.kept {
                Kept::Read(reading) => Some((written.layer, reading)),
                Kept::Database(_) => None,
            })
    }

    fn remove_from_lower(&mut self, layer: usize, path: &str, is_path_itself_removed: bool) {
        let beneath = format!("{path}/");
        self.files.retain(|candidate, written| {
            let is_hidden =
                candidate.starts_with(&beneath) || (is_path_itself_removed && candidate == path);
            written.layer == layer || !is_hidden
        });
    }
}

/// `usr/share/doc/<package>/copyright`, where a Debian package states its licence.
fn is_debian_copyright(path: &str) -> bool {
    path.strip_prefix("usr/share/doc/")
        .and_then(|rest| rest.strip_suffix("/copyright"))
        .is_some_and(|package| !package.is_empty() && !package.contains('/'))
}

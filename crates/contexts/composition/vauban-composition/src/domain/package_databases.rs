use std::collections::BTreeMap;

use super::LayerEntry;

const DATABASE_FILES: [&str; 3] = [
    "var/lib/dpkg/status",
    "lib/apk/db/installed",
    "usr/lib/apk/db/installed",
];
const DATABASE_DIRECTORIES: [&str; 3] = [
    "var/lib/dpkg/status.d/",
    "var/lib/rpm/",
    "usr/lib/sysimage/rpm/",
];

/// The package database files an image's layers leave, by path, with the layer that wrote each.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PackageDatabases {
    files: BTreeMap<String, Written>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Written {
    layer: usize,
    contents: Vec<u8>,
}

impl PackageDatabases {
    pub fn is_package_database(path: &str) -> bool {
        DATABASE_FILES.contains(&path)
            || DATABASE_DIRECTORIES
                .iter()
                .any(|directory| path.starts_with(directory))
    }

    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files
            .get(path)
            .map(|written| written.contents.as_slice())
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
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
        self.files.insert(path, Written { layer, contents });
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

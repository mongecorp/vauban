use super::Package;

/// One package database's reading: each package with the file it came from, and each record
/// that did not parse.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reading {
    pub packages: Vec<(String, Package)>,
    pub unreadable: Vec<String>,
}

impl Reading {
    pub fn unreadable(reason: impl Into<String>) -> Self {
        Self {
            packages: Vec::new(),
            unreadable: vec![reason.into()],
        }
    }

    pub fn append(&mut self, mut other: Reading) {
        self.packages.append(&mut other.packages);
        self.unreadable.append(&mut other.unreadable);
    }
}

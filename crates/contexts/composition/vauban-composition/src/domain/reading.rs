use super::Package;
use crate::contract::PartialReason;

/// One package database's reading: each package with the file it came from, and each record
/// that did not parse.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reading {
    pub packages: Vec<(String, Package)>,
    pub unreadable: Vec<PartialReason>,
}

impl Reading {
    pub fn unreadable(path: &str, detail: impl Into<String>) -> Self {
        Self {
            packages: Vec::new(),
            unreadable: vec![PartialReason {
                path: path.to_owned(),
                detail: detail.into(),
            }],
        }
    }

    pub fn push_unreadable(&mut self, path: &str, detail: String) {
        self.unreadable.push(PartialReason {
            path: path.to_owned(),
            detail,
        });
    }

    pub fn append(&mut self, mut other: Reading) {
        self.packages.append(&mut other.packages);
        self.unreadable.append(&mut other.unreadable);
    }
}

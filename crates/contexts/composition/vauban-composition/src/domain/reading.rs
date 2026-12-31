use super::Package;
use crate::contract::{Licence, PartialReason};

/// The most a composition's readings weigh, as `Reading::bytes` counts them.
pub const LARGEST_COMPOSITION: usize = 128 << 20;

/// What a package or a reason weighs besides its text.
const RECORD_BYTES: usize = 512;

/// One package database's reading: each package with the file it came from, and each record
/// that did not parse. It takes nothing more once it is larger than a composition.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reading {
    pub packages: Vec<(String, Package)>,
    pub unreadable: Vec<PartialReason>,
    bytes: usize,
}

impl Reading {
    pub fn of(path: &str, package: Package) -> Self {
        let mut reading = Self::default();
        reading.push(path, package);
        reading
    }

    pub fn unreadable(path: &str, detail: impl Into<String>) -> Self {
        let mut reading = Self::default();
        reading.push_unreadable(path, detail.into());
        reading
    }

    pub fn push(&mut self, path: &str, package: Package) {
        if self.is_larger_than_a_composition() {
            return;
        }
        self.bytes += RECORD_BYTES + path.len() + text_bytes(&package);
        self.packages.push((path.to_owned(), package));
    }

    pub fn push_unreadable(&mut self, path: &str, detail: String) {
        if self.is_larger_than_a_composition() {
            return;
        }
        self.bytes += RECORD_BYTES + path.len() + detail.len();
        self.unreadable.push(PartialReason {
            path: path.to_owned(),
            detail,
        });
    }

    pub fn append(&mut self, mut other: Reading) {
        if self.is_larger_than_a_composition() {
            return;
        }
        self.bytes += other.bytes;
        self.packages.append(&mut other.packages);
        self.unreadable.append(&mut other.unreadable);
    }

    /// The file each package and each reason came from.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        let packages = self.packages.iter().map(|(path, _)| path.as_str());
        packages.chain(self.unreadable.iter().map(|reason| reason.path.as_str()))
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn is_larger_than_a_composition(&self) -> bool {
        self.bytes > LARGEST_COMPOSITION
    }
}

fn text_bytes(package: &Package) -> usize {
    let licence = match &package.licence {
        Licence::Expression(expression) => expression.len(),
        Licence::Undetermined => 0,
    };
    let optional = [&package.namespace, &package.architecture, &package.source];
    let optional: usize = optional.into_iter().flatten().map(String::len).sum();
    package.name.len() + package.version.len() + licence + optional
}

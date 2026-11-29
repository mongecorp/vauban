//! Per-ecosystem version ordering — SAD §4.4.2: never lexicographic, never in SQL.

use std::cmp::Ordering;

mod apk;
mod dpkg;
mod maven;
mod rpm;
mod semver;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    Alpine,
    Debian,
    Maven,
    Npm,
    RedHat,
}

impl Ecosystem {
    pub const ALL: [Ecosystem; 5] = [
        Ecosystem::Alpine,
        Ecosystem::Debian,
        Ecosystem::Maven,
        Ecosystem::Npm,
        Ecosystem::RedHat,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Ecosystem::Alpine => "Alpine",
            Ecosystem::Debian => "Debian",
            Ecosystem::Maven => "Maven",
            Ecosystem::Npm => "npm",
            Ecosystem::RedHat => "Red Hat",
        }
    }

    pub fn from_name(name: &str) -> Option<Ecosystem> {
        Ecosystem::ALL
            .into_iter()
            .find(|ecosystem| ecosystem.name() == name)
    }

    pub fn compare(self, left: &str, right: &str) -> Ordering {
        match self {
            Ecosystem::Alpine => apk::compare(left, right),
            Ecosystem::Debian => dpkg::compare(left, right),
            Ecosystem::Maven => maven::compare(left, right),
            Ecosystem::Npm => semver::compare(left, right),
            Ecosystem::RedHat => rpm::compare(left, right),
        }
    }

    /// OSV range semantics: `introduced <= version < fixed`; an absent `fixed` is unbounded.
    pub fn is_affected(self, version: &str, introduced: &str, fixed: Option<&str>) -> bool {
        let is_introduced = introduced == "0" || self.compare(version, introduced).is_ge();
        let is_unfixed = fixed.is_none_or(|fixed| self.compare(version, fixed).is_lt());
        is_introduced && is_unfixed
    }
}

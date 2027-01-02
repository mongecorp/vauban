use std::cmp::Ordering;

mod apk;
mod dpkg;
mod maven;
mod rpm;
mod semver;

use apk::Apk;
use dpkg::Dpkg;
use maven::Maven;
use rpm::Rpm;
use semver::SemVer;

/// The characters of the longest version an ecosystem's rules are trusted to order.
pub const MAX_ORDERED_VERSION_LENGTH: usize = 256;

/// How one ecosystem orders its versions: never lexicographically.
pub trait VersionOrdering {
    fn compare(&self, left: &str, right: &str) -> Ordering;

    /// Whether `version` follows the ecosystem's rules, so that `compare` orders it as the
    /// ecosystem would.
    fn follows_the_rules(&self, version: &str) -> bool;
}

/// The ecosystem an advisory range names, as OSV spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackageEcosystem {
    Alpine,
    Cargo,
    Debian,
    Maven,
    Npm,
    RedHat,
}

impl PackageEcosystem {
    pub fn version_ordering(self) -> &'static dyn VersionOrdering {
        match self {
            PackageEcosystem::Alpine => &Apk,
            PackageEcosystem::Cargo | PackageEcosystem::Npm => &SemVer,
            PackageEcosystem::Debian => &Dpkg,
            PackageEcosystem::Maven => &Maven,
            PackageEcosystem::RedHat => &Rpm,
        }
    }

    pub fn compare_versions(self, left: &str, right: &str) -> Ordering {
        self.version_ordering().compare(left, right)
    }

    /// Whether `compare_versions` can order `version`: one the ecosystem's rules allow, and no
    /// longer than [`MAX_ORDERED_VERSION_LENGTH`].
    pub fn is_orderable(self, version: &str) -> bool {
        !version.is_empty()
            && version.chars().count() <= MAX_ORDERED_VERSION_LENGTH
            && self.version_ordering().follows_the_rules(version)
    }
}

fn compare_digits(left: &[u8], right: &[u8]) -> Ordering {
    let left = trim_leading_zeros(left);
    let right = trim_leading_zeros(right);
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn trim_leading_zeros(digits: &[u8]) -> &[u8] {
    let start = digits
        .iter()
        .position(|&c| c != b'0')
        .unwrap_or(digits.len());
    &digits[start..]
}

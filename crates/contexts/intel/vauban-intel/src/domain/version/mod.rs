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

/// How one ecosystem orders its versions: never lexicographically.
pub trait VersionOrdering {
    fn compare(&self, left: &str, right: &str) -> Ordering;
}

/// The ecosystem an advisory range names, as OSV spells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackageEcosystem {
    Alpine,
    Debian,
    Maven,
    Npm,
    RedHat,
}

impl PackageEcosystem {
    pub fn version_ordering(self) -> &'static dyn VersionOrdering {
        match self {
            PackageEcosystem::Alpine => &Apk,
            PackageEcosystem::Debian => &Dpkg,
            PackageEcosystem::Maven => &Maven,
            PackageEcosystem::Npm => &SemVer,
            PackageEcosystem::RedHat => &Rpm,
        }
    }

    pub fn compare_versions(self, left: &str, right: &str) -> Ordering {
        self.version_ordering().compare(left, right)
    }

    /// OSV range semantics: `introduced <= version < fixed`, where `0` precedes every version
    /// and an absent fix leaves the range open.
    pub fn is_affected(self, version: &str, introduced: &str, fixed: Option<&str>) -> bool {
        let is_introduced = introduced == "0" || self.compare_versions(version, introduced).is_ge();
        let is_unfixed = fixed.is_none_or(|fixed| self.compare_versions(version, fixed).is_lt());
        is_introduced && is_unfixed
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

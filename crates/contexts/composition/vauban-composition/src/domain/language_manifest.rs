//! The files that say which application packages an artefact holds: npm's `package.json` under
//! `node_modules`, the one an npm tarball packs, and Java archives: jars, wars, ears and Android
//! archives.

use super::java_archive::{self, ArchiveLimits};
use super::{Reading, crate_manifest, npm_package};

const NODE_MODULES: &str = "node_modules";
/// Where npm packs a package's own manifest in its tarball.
const PACKED_PACKAGE_JSON: &str = "package/package.json";
const JAVA_ARCHIVES: [&str; 4] = [".jar", ".war", ".ear", ".aar"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanguageManifest {
    NpmPackage,
    JavaArchive,
    /// The manifest a `.crate` packs for itself, never looked for in an image.
    Crate,
}

impl LanguageManifest {
    /// What the file at `path` is, if it names application packages.
    pub fn at(path: &str) -> Option<Self> {
        if JAVA_ARCHIVES
            .iter()
            .any(|extension| path.ends_with(extension))
        {
            return Some(Self::JavaArchive);
        }
        (path == PACKED_PACKAGE_JSON || is_installed_package_json(path)).then_some(Self::NpmPackage)
    }

    /// Why a manifest of this kind larger than its limit is not read.
    pub fn too_large(self) -> &'static str {
        match self {
            Self::NpmPackage => "a package.json larger than is read",
            Self::Crate => "a Cargo.toml larger than is read",
            Self::JavaArchive => "a jar larger than the Java archive size limit is not read",
        }
    }

    /// Whether `contents` open as this kind of manifest at all.
    pub fn opens(self, contents: &[u8]) -> bool {
        match self {
            Self::NpmPackage | Self::Crate => true,
            Self::JavaArchive => java_archive::opens(contents),
        }
    }

    pub fn read(self, path: &str, contents: &[u8], inflated_limit: u64) -> Reading {
        match self {
            Self::NpmPackage => npm_package::read(path, contents),
            Self::Crate => crate_manifest::read(path, contents),
            Self::JavaArchive => {
                java_archive::read(path, contents, ArchiveLimits::within(inflated_limit))
            }
        }
    }
}

/// `node_modules/<name>/package.json` or `node_modules/@<scope>/<name>/package.json`.
fn is_installed_package_json(path: &str) -> bool {
    let mut segments = path.rsplit('/');
    if segments.next() != Some("package.json") {
        return false;
    }
    let (Some(_name), Some(parent)) = (segments.next(), segments.next()) else {
        return false;
    };
    if parent == NODE_MODULES {
        return true;
    }
    parent.starts_with('@') && segments.next() == Some(NODE_MODULES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_package_an_npm_tarball_packs() {
        assert_eq!(
            LanguageManifest::at("package/package.json"),
            Some(LanguageManifest::NpmPackage)
        );
    }

    #[test]
    fn takes_a_dependency_an_npm_tarball_bundles() {
        assert_eq!(
            LanguageManifest::at("package/node_modules/@acme/pad-core/package.json"),
            Some(LanguageManifest::NpmPackage)
        );
    }

    #[test]
    fn takes_no_other_package_json_a_tarball_carries() {
        assert_eq!(
            LanguageManifest::at("package/test/fixtures/package.json"),
            None
        );
    }
}

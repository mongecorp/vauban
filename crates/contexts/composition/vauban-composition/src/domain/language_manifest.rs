//! The files that say which application packages an image installed: npm's `package.json` under
//! `node_modules`, and Java archives.

use super::{Reading, jar, npm_package};

const NODE_MODULES: &str = "node_modules";
const JAVA_ARCHIVES: [&str; 3] = [".jar", ".war", ".ear"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanguageManifest {
    NpmPackage,
    JavaArchive,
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
        is_installed_package_json(path).then_some(Self::NpmPackage)
    }

    pub fn read(self, path: &str, contents: &[u8], inflated_limit: u64) -> Reading {
        match self {
            Self::NpmPackage => npm_package::read(path, contents),
            Self::JavaArchive => jar::read(path, contents, inflated_limit),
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

//! An installed npm package's `package.json`: its name, scoped or not, and its version.

use serde::Deserialize;

use super::{Package, PackageType, Reading};

#[derive(Deserialize)]
struct Manifest {
    name: Option<String>,
    version: Option<String>,
}

pub fn read(path: &str, contents: &[u8]) -> Reading {
    let Ok(manifest) = serde_json::from_slice::<Manifest>(contents) else {
        return Reading::unreadable(path, "not a package.json");
    };
    let (Some(name), Some(version)) = (manifest.name, manifest.version) else {
        return Reading::unreadable(
            path,
            "a package.json without a name and version is not identified",
        );
    };
    let (namespace, name) = match name.split_once('/') {
        Some((scope, name)) => (Some(scope.to_owned()), name.to_owned()),
        None => (None, name),
    };
    let package = Package {
        package_type: PackageType::Npm,
        namespace,
        name,
        version,
        architecture: None,
    };
    Reading {
        packages: vec![(path.to_owned(), package)],
        unreadable: Vec::new(),
    }
}

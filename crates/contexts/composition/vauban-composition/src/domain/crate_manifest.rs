//! The `Cargo.toml` a `.crate` packs for itself: its name, its version and its licence.

use serde::Deserialize;

use super::licence;
use super::{Package, PackageType, Reading};

#[derive(Deserialize)]
struct Manifest {
    package: Packed,
}

#[derive(Deserialize)]
struct Packed {
    name: String,
    version: String,
    license: Option<String>,
}

/// Whether the file packed at `path` is the crate's own manifest: in its one folder, no deeper.
pub fn is_its_own(path: &str) -> bool {
    path.split_once('/')
        .is_some_and(|(_, file)| file == "Cargo.toml")
}

pub fn read(path: &str, contents: &[u8]) -> Reading {
    let Ok(Manifest { package }) = toml::from_slice(contents) else {
        return Reading::unreadable(path, "not a Cargo.toml naming a package and its version");
    };
    let package = Package {
        package_type: PackageType::Cargo,
        namespace: None,
        name: package.name,
        version: package.version,
        architecture: None,
        licence: licence::declared(package.license.map(either).as_deref()),
        source: None,
    };
    Reading::of(path, package)
}

/// `license` with the `/` Cargo once separated licences by, which it defines as `OR`.
fn either(license: String) -> String {
    let licences: Vec<&str> = license.split('/').map(str::trim).collect();
    licences.join(" OR ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::Licence;

    fn licence_of(license: &str) -> Licence {
        let manifest =
            format!("[package]\nname = \"pad\"\nversion = \"1.0.0\"\nlicense = \"{license}\"\n");
        let mut read = read("pad-1.0.0/Cargo.toml", manifest.as_bytes());
        read.packages.remove(0).1.licence
    }

    #[test]
    fn licences_separated_by_a_slash_are_a_choice_as_cargo_defines_it() {
        let choice = Licence::Expression("MIT OR Apache-2.0".to_owned());

        assert_eq!(
            ["MIT/Apache-2.0", "MIT / Apache-2.0"].map(licence_of),
            [choice.clone(), choice]
        );
    }

    #[test]
    fn a_licence_that_is_no_spdx_expression_is_undetermined() {
        assert_eq!(licence_of("Public domain"), Licence::Undetermined);
    }

    #[test]
    fn a_crate_s_own_manifest_is_the_one_in_its_folder() {
        assert_eq!(
            [
                "pad-1.0.0/Cargo.toml",
                "pad-1.0.0/fixtures/Cargo.toml",
                "Cargo.toml"
            ]
            .map(is_its_own),
            [true, false, false]
        );
    }
}

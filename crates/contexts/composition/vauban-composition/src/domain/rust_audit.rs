//! `cargo auditable`'s `.dep-v0`: the crates a binary was built from, as zlib-compressed JSON.

use std::io::Read;

use serde::Deserialize;

use super::embedded_list::{LARGEST_LIST, TOO_LARGE};
use super::{Package, PackageType, Reading};
use crate::contract::Licence;

pub const SECTION: &str = ".dep-v0";

#[derive(Deserialize)]
struct AuditData {
    packages: Vec<Crate>,
}

#[derive(Deserialize)]
struct Crate {
    name: String,
    version: String,
    #[serde(default)]
    kind: Option<String>,
}

/// Crates linked into the binary; build dependencies ran at compile time and are not in it.
pub fn read(path: &str, section: &[u8]) -> Reading {
    let mut json = Vec::new();
    let inflated = flate2::read::ZlibDecoder::new(section)
        .take(LARGEST_LIST as u64 + 1)
        .read_to_end(&mut json);
    if inflated.is_err() {
        return Reading::unreadable(path, "the dependency list is not zlib data");
    }
    if json.len() > LARGEST_LIST {
        return Reading::unreadable(path, TOO_LARGE);
    }
    let Ok(audit) = serde_json::from_slice::<AuditData>(&json) else {
        return Reading::unreadable(path, "the dependency list is not cargo auditable JSON");
    };
    let mut reading = Reading::default();
    let linked = audit
        .packages
        .into_iter()
        .filter(|krate| krate.kind.as_deref() != Some("build"));
    for krate in linked {
        reading.push(
            path,
            Package {
                package_type: PackageType::Cargo,
                namespace: None,
                name: krate.name,
                version: krate.version,
                architecture: None,
                licence: Licence::Undetermined,
                source: None,
            },
        );
    }
    reading
}

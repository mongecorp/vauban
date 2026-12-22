//! A Java archive's Maven coordinates, from each `pom.properties` it carries, and those of the
//! jars nested inside it, one level down as Spring Boot packs them. Entries inflate within the
//! size limit: the archive comes from a pushed layer or a deployed file.

use std::io::{Cursor, Read};

use super::{Package, PackageType, Reading};
use crate::contract::Licence;

const NESTED_DEPTH: usize = 1;
const NESTED_SEPARATOR: &str = "!/";

/// Whether `contents` open as a Java archive at all.
pub fn opens(contents: &[u8]) -> bool {
    zip::ZipArchive::new(Cursor::new(contents)).is_ok()
}

pub fn read(path: &str, contents: &[u8], inflated_limit: u64) -> Reading {
    let mut reading = Reading::default();
    read_archive(path, contents, inflated_limit, 0, &mut reading);
    reading
}

fn read_archive(
    path: &str,
    contents: &[u8],
    inflated_limit: u64,
    depth: usize,
    reading: &mut Reading,
) {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(contents)) else {
        reading.push_unreadable(path, "not a readable jar".to_owned());
        return;
    };
    let mut is_identified = false;
    let mut is_unreadable = false;
    for index in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(index) else {
            reading.push_unreadable(path, "not a readable jar".to_owned());
            return;
        };
        let Ok(name) = entry.name().map(|name| name.into_owned()) else {
            reading.push_unreadable(path, "not a readable jar".to_owned());
            return;
        };
        let is_pom_properties =
            name.starts_with("META-INF/maven/") && name.ends_with("/pom.properties");
        let is_nested_jar = depth < NESTED_DEPTH && name.ends_with(".jar");
        if !is_pom_properties && !is_nested_jar {
            continue;
        }
        let Some(inflated) = inflate(&mut entry, inflated_limit) else {
            reading.push_unreadable(
                path,
                "an entry inflates past the package database size limit".to_owned(),
            );
            is_unreadable = true;
            continue;
        };
        if is_nested_jar {
            let nested = format!("{path}{NESTED_SEPARATOR}{name}");
            read_archive(&nested, &inflated, inflated_limit, depth + 1, reading);
            continue;
        }
        if let Some(package) = coordinates(&inflated) {
            reading.packages.push((path.to_owned(), package));
            is_identified = true;
        }
    }
    if !is_identified && !is_unreadable {
        reading.push_unreadable(
            path,
            "a jar without Maven coordinates is not identified".to_owned(),
        );
    }
}

/// The entry's bytes, or `None` once it would inflate past the limit.
fn inflate(entry: &mut impl Read, inflated_limit: u64) -> Option<Vec<u8>> {
    let mut inflated = Vec::new();
    entry
        .take(inflated_limit.saturating_add(1))
        .read_to_end(&mut inflated)
        .ok()?;
    (inflated.len() as u64 <= inflated_limit).then_some(inflated)
}

fn coordinates(properties: &[u8]) -> Option<Package> {
    let text = std::str::from_utf8(properties).ok()?;
    let property = |key: &str| {
        text.lines().find_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name.trim() == key).then(|| value.trim().to_owned())
        })
    };
    Some(Package {
        package_type: PackageType::Maven,
        namespace: Some(property("groupId")?),
        name: property("artifactId")?,
        version: property("version")?,
        architecture: None,
        licence: Licence::Undetermined,
        source: None,
    })
}

//! A Java archive's Maven coordinates, from each `pom.properties` it carries or else from its
//! manifest, and those of the jars nested inside it, one level down as Spring Boot packs them.
//! Entries inflate within the size limit, and the archive within its entry count and inflated
//! budget: it comes from a pushed layer or a deployed file.

use std::io::{Cursor, Read};

use super::jar_manifest::{self, LARGEST_MANIFEST};
use super::{Package, PackageType, Reading};
use crate::contract::Licence;

const NESTED_DEPTH: usize = 1;
const NESTED_SEPARATOR: &str = "!/";
/// The most entries an archive is read with: fat jars reach tens of thousands.
const MOST_ENTRIES: usize = 100_000;
/// How many times an entry's limit an archive's reading inflates in all, nested archives included.
const INFLATED_BUDGET_FACTOR: u64 = 4;

/// How far an archive is read: what one entry, and all of them together, may inflate to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchiveLimits {
    pub entry_bytes: u64,
    pub entries: usize,
    pub inflated_bytes: u64,
}

impl ArchiveLimits {
    /// The limits of an archive whose entries each inflate to at most `entry_bytes`.
    pub fn within(entry_bytes: u64) -> Self {
        Self {
            entry_bytes,
            entries: MOST_ENTRIES,
            inflated_bytes: entry_bytes.saturating_mul(INFLATED_BUDGET_FACTOR),
        }
    }
}

/// Whether `contents` open as a Java archive at all.
pub fn opens(contents: &[u8]) -> bool {
    zip::ZipArchive::new(Cursor::new(contents)).is_ok()
}

pub fn read(path: &str, contents: &[u8], limits: ArchiveLimits) -> Reading {
    let mut reading = Reading::default();
    let mut budget = limits.inflated_bytes;
    match read_archive(path, contents, &limits, 0, &mut budget, &mut reading) {
        Ok(()) => reading,
        Err(crossed) => Reading::unreadable(path, crossed.reason()),
    }
}

/// A bound that leaves the whole archive unread.
enum Crossed {
    Entries,
    InflatedBytes,
    ManifestBytes,
    ManifestLine,
}

impl Crossed {
    fn reason(&self) -> &'static str {
        match self {
            Self::Entries => "an archive holds more entries than are read",
            Self::InflatedBytes => "an archive inflates past what its reading may inflate",
            Self::ManifestBytes => "a manifest is larger than is read",
            Self::ManifestLine => "a manifest line is longer than is read",
        }
    }
}

/// An entry as inflated within the limits.
enum Inflated {
    Read(Vec<u8>),
    PastTheEntryLimit,
    Unreadable,
}

impl Inflated {
    fn reason(&self) -> &'static str {
        match self {
            Self::Unreadable => "an entry is not readable",
            Self::PastTheEntryLimit | Self::Read(_) => {
                "an entry inflates past the package database size limit"
            }
        }
    }
}

fn read_archive(
    path: &str,
    contents: &[u8],
    limits: &ArchiveLimits,
    depth: usize,
    budget: &mut u64,
    reading: &mut Reading,
) -> Result<(), Crossed> {
    let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(contents)) else {
        reading.push_unreadable(path, "not a readable jar".to_owned());
        return Ok(());
    };
    if archive.len() > limits.entries {
        return Err(Crossed::Entries);
    }
    let mut is_identified = false;
    let mut is_unreadable = false;
    let mut manifest = None;
    for index in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(index) else {
            reading.push_unreadable(path, "not a readable jar".to_owned());
            return Ok(());
        };
        let Ok(name) = entry.name().map(|name| name.into_owned()) else {
            reading.push_unreadable(path, "not a readable jar".to_owned());
            return Ok(());
        };
        if name == jar_manifest::PATH {
            let limit = limits.entry_bytes.min(LARGEST_MANIFEST);
            manifest = Some(inflate(&mut entry, limit, budget)?);
            continue;
        }
        let is_pom_properties =
            name.starts_with("META-INF/maven/") && name.ends_with("/pom.properties");
        let is_nested_jar = depth < NESTED_DEPTH && name.ends_with(".jar");
        if !is_pom_properties && !is_nested_jar {
            continue;
        }
        let inflated = match inflate(&mut entry, limits.entry_bytes, budget)? {
            Inflated::Read(inflated) => inflated,
            unread => {
                reading.push_unreadable(path, unread.reason().to_owned());
                is_unreadable = true;
                continue;
            }
        };
        if is_nested_jar {
            let nested = format!("{path}{NESTED_SEPARATOR}{name}");
            read_archive(&nested, &inflated, limits, depth + 1, budget, reading)?;
            continue;
        }
        if let Some(package) = coordinates(&inflated) {
            reading.packages.push((path.to_owned(), package));
            is_identified = true;
        }
    }
    if is_identified || is_unreadable {
        return Ok(());
    }
    match manifest {
        Some(Inflated::Read(manifest)) => {
            if let Some(package) =
                jar_manifest::coordinates(&manifest).map_err(|_| Crossed::ManifestLine)?
            {
                reading.packages.push((path.to_owned(), package));
                return Ok(());
            }
        }
        Some(Inflated::PastTheEntryLimit) => return Err(Crossed::ManifestBytes),
        Some(Inflated::Unreadable) => {
            reading.push_unreadable(path, Inflated::Unreadable.reason().to_owned());
            return Ok(());
        }
        None => {}
    }
    reading.push_unreadable(
        path,
        "a jar without Maven coordinates is not identified".to_owned(),
    );
    Ok(())
}

/// The entry's bytes, spent from `budget`; past the entry's limit or unreadable, none; past the
/// budget, the whole archive is left unread.
fn inflate(entry: &mut impl Read, entry_bytes: u64, budget: &mut u64) -> Result<Inflated, Crossed> {
    let limit = entry_bytes.min(*budget);
    let mut inflated = Vec::new();
    if entry
        .take(limit.saturating_add(1))
        .read_to_end(&mut inflated)
        .is_err()
    {
        return Ok(Inflated::Unreadable);
    }
    let size = inflated.len() as u64;
    if size > limit {
        return match limit < entry_bytes {
            true => Err(Crossed::InflatedBytes),
            false => Ok(Inflated::PastTheEntryLimit),
        };
    }
    *budget -= size;
    Ok(Inflated::Read(inflated))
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

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, contents) in entries {
            writer
                .start_file(*name, options)
                .expect("starting a zip entry");
            writer.write_all(contents).expect("writing to memory");
        }
        writer.finish().expect("finishing the archive").into_inner()
    }

    fn archive_storing(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, contents) in entries {
            writer
                .start_file(*name, options)
                .expect("starting a zip entry");
            writer.write_all(contents).expect("writing to memory");
        }
        writer.finish().expect("finishing the archive").into_inner()
    }

    /// The archive with the first byte of `contents`, stored as they are, changed.
    fn corrupted(archive: &[u8], contents: &[u8]) -> Vec<u8> {
        let at = archive
            .windows(contents.len())
            .position(|window| window == contents)
            .expect("the contents stored as they are");
        let mut corrupt = archive.to_vec();
        corrupt[at] ^= 0x01;
        corrupt
    }

    fn pom_properties(artifact: &str) -> Vec<u8> {
        format!("groupId=com.acme\nartifactId={artifact}\nversion=1.0\n").into_bytes()
    }

    fn library(artifact: &str) -> Vec<u8> {
        let path = format!("META-INF/maven/com.acme/{artifact}/pom.properties");
        archive(&[(&path, &pom_properties(artifact))])
    }

    fn reasons(reading: &Reading) -> Vec<(&str, &str)> {
        reading
            .unreadable
            .iter()
            .map(|reason| (reason.path.as_str(), reason.detail.as_str()))
            .collect()
    }

    #[test]
    fn reads_an_archive_of_as_many_entries_as_are_read() {
        let shop = pom_properties("shop");
        let jar = archive(&[
            ("META-INF/maven/com.acme/shop/pom.properties", &shop),
            ("com/acme/Shop.class", b"class"),
        ]);
        let limits = ArchiveLimits {
            entries: 2,
            ..ArchiveLimits::within(1 << 20)
        };

        let reading = read("app.jar", &jar, limits);

        assert_eq!(reading.packages.len(), 1);
    }

    #[test]
    fn reads_nothing_of_an_archive_of_more_entries_than_are_read() {
        let shop = pom_properties("shop");
        let jar = archive(&[
            ("META-INF/maven/com.acme/shop/pom.properties", &shop),
            ("com/acme/Shop.class", b"class"),
            ("com/acme/Cart.class", b"class"),
        ]);
        let limits = ArchiveLimits {
            entries: 2,
            ..ArchiveLimits::within(1 << 20)
        };

        let reading = read("app.jar", &jar, limits);

        assert_eq!(
            (reading.packages.len(), reasons(&reading)),
            (
                0,
                vec![("app.jar", "an archive holds more entries than are read")]
            )
        );
    }

    #[test]
    fn reads_nothing_of_an_archive_whose_manifest_is_larger_than_is_read() {
        let manifest = vec![b'a'; jar_manifest::LARGEST_MANIFEST as usize + 1];
        let jar = archive(&[(jar_manifest::PATH, &manifest)]);

        let reading = read("app.jar", &jar, ArchiveLimits::within(8 << 20));

        assert_eq!(
            reasons(&reading),
            vec![("app.jar", "a manifest is larger than is read")]
        );
    }

    #[test]
    fn identifies_a_jar_by_its_pom_properties_whatever_the_size_of_its_manifest() {
        let manifest = vec![b'a'; jar_manifest::LARGEST_MANIFEST as usize + 1];
        let shop = pom_properties("shop");
        let jar = archive(&[
            (jar_manifest::PATH, &manifest),
            ("META-INF/maven/com.acme/shop/pom.properties", &shop),
        ]);

        let reading = read("app.jar", &jar, ArchiveLimits::within(8 << 20));

        assert_eq!((reading.packages.len(), reasons(&reading)), (1, Vec::new()));
    }

    #[test]
    fn names_an_entry_whose_bytes_do_not_match_its_checksum_unreadable() {
        let shop = pom_properties("shop");
        let jar = archive_storing(&[("META-INF/maven/com.acme/shop/pom.properties", &shop)]);
        let corrupt = corrupted(&jar, &shop);

        let reading = read("app.jar", &corrupt, ArchiveLimits::within(1 << 20));

        assert_eq!(
            reasons(&reading),
            vec![("app.jar", "an entry is not readable")]
        );
    }

    #[test]
    fn reads_nothing_of_an_archive_whose_manifest_line_is_longer_than_is_read() {
        let manifest = format!("Export-Package: a\n{}", " a\n".repeat(300 << 10));
        let jar = archive(&[(jar_manifest::PATH, manifest.as_bytes())]);

        let reading = read("app.jar", &jar, ArchiveLimits::within(8 << 20));

        assert_eq!(
            reasons(&reading),
            vec![("app.jar", "a manifest line is longer than is read")]
        );
    }

    #[test]
    fn reads_nothing_of_an_archive_whose_nested_archives_inflate_past_its_budget() {
        let (cart, shop) = (library("cart"), library("shop"));
        let fat = archive(&[
            ("BOOT-INF/lib/cart.jar", &cart),
            ("BOOT-INF/lib/shop.jar", &shop),
        ]);
        let limits = ArchiveLimits {
            inflated_bytes: (cart.len() + shop.len() - 1) as u64,
            ..ArchiveLimits::within(1 << 20)
        };

        let reading = read("app.jar", &fat, limits);

        assert_eq!(
            (reading.packages.len(), reasons(&reading)),
            (
                0,
                vec![(
                    "app.jar",
                    "an archive inflates past what its reading may inflate"
                )]
            )
        );
    }

    #[test]
    fn reads_an_archive_whose_nested_archives_inflate_within_its_budget() {
        let (cart, shop) = (library("cart"), library("shop"));
        let fat = archive(&[
            ("BOOT-INF/lib/cart.jar", &cart),
            ("BOOT-INF/lib/shop.jar", &shop),
        ]);
        let limits = ArchiveLimits {
            inflated_bytes: 2 * (cart.len() + shop.len()) as u64,
            ..ArchiveLimits::within(1 << 20)
        };

        let reading = read("app.jar", &fat, limits);

        assert_eq!(reading.packages.len(), 2);
    }
}

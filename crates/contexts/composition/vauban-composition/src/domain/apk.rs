//! `/lib/apk/db/installed`, or `/usr/lib/apk/db/installed` on a usr-merged image such as Wolfi:
//! blank-line-separated records of one-letter keys.

use super::licence;
use super::{Package, PackageDatabases, PackageType, Reading};

const INSTALLED: [&str; 2] = ["lib/apk/db/installed", "usr/lib/apk/db/installed"];

pub fn read(databases: &PackageDatabases) -> Option<Reading> {
    let (path, contents) = INSTALLED
        .iter()
        .find_map(|path| databases.get(path).map(|contents| (*path, contents)))?;
    let Ok(text) = std::str::from_utf8(contents) else {
        return Some(Reading::unreadable(path, "not UTF-8 text"));
    };
    let mut reading = Reading::default();
    let records = text
        .split("\n\n")
        .map(str::trim)
        .filter(|record| !record.is_empty());
    for (index, record) in records.enumerate() {
        match read_record(record) {
            Ok(package) => reading.packages.push((path.to_owned(), package)),
            Err(reason) => reading.push_unreadable(path, format!("record {index}: {reason}")),
        }
    }
    Some(reading)
}

fn read_record(record: &str) -> Result<Package, &'static str> {
    let field = |key: &str| {
        record.lines().find_map(|line| {
            line.strip_prefix(key)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
    };
    let name = field("P:").ok_or("no P: line")?;
    Ok(Package {
        package_type: PackageType::Apk,
        namespace: None,
        source: Package::source_named(field("o:").as_deref(), &name),
        name,
        version: field("V:").ok_or("no V: line")?,
        architecture: field("A:"),
        licence: licence::declared(field("L:").as_deref()),
    })
}

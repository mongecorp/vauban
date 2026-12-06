//! `/var/lib/dpkg/status`, and distroless's `status.d/`: one control stanza per package.

use super::debian_copyright;
use super::{Package, PackageDatabases, PackageType, Reading};
use crate::contract::Licence;

const STATUS: &str = "var/lib/dpkg/status";
const STATUS_DIRECTORY: &str = "var/lib/dpkg/status.d/";

pub fn read(databases: &PackageDatabases) -> Option<Reading> {
    let mut reading = read_installed(databases)?;
    for (_, package) in &mut reading.packages {
        let copyright = databases.get(&debian_copyright::path_of(&package.name));
        package.licence = debian_copyright::licence(copyright);
    }
    Some(reading)
}

fn read_installed(databases: &PackageDatabases) -> Option<Reading> {
    if let Some(status) = databases.get(STATUS) {
        return Some(read_stanzas(STATUS, status, true));
    }
    let mut files = databases
        .under(STATUS_DIRECTORY)
        .filter(|(path, _)| !path.ends_with(".md5sums"))
        .peekable();
    files.peek()?;
    let mut reading = Reading::default();
    for (path, contents) in files {
        reading.append(read_stanzas(path, contents, false));
    }
    Some(reading)
}

/// In `status` only installed stanzas count; `status.d/` lists installed packages only.
fn read_stanzas(path: &str, contents: &[u8], is_status_required: bool) -> Reading {
    let Ok(text) = std::str::from_utf8(contents) else {
        return Reading::unreadable(path, "not UTF-8 text");
    };
    let mut reading = Reading::default();
    let stanzas = text
        .split("\n\n")
        .map(str::trim)
        .filter(|stanza| !stanza.is_empty());
    for (index, stanza) in stanzas.enumerate() {
        match read_stanza(stanza, is_status_required) {
            Ok(Some(package)) => reading.packages.push((path.to_owned(), package)),
            Ok(None) => {}
            Err(reason) => reading.push_unreadable(path, format!("stanza {index}: {reason}")),
        }
    }
    reading
}

fn read_stanza(stanza: &str, is_status_required: bool) -> Result<Option<Package>, &'static str> {
    let field = |name: &str| {
        stanza.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            (key == name).then(|| value.trim().to_owned())
        })
    };
    let name = field("Package").ok_or("no Package field")?;
    if name.is_empty() || name.contains(char::is_whitespace) || name.chars().any(char::is_control) {
        return Err("not a package name");
    }
    let is_installed = match (field("Status"), is_status_required) {
        (Some(status), _) => status.split_whitespace().nth(2) == Some("installed"),
        (None, true) => return Err("no Status field"),
        (None, false) => true,
    };
    if !is_installed {
        return Ok(None);
    }
    let source = Package::source_named(field("Source").as_deref(), &name);
    Ok(Some(Package {
        package_type: PackageType::Deb,
        namespace: None,
        name,
        version: field("Version").ok_or("no Version field")?,
        architecture: field("Architecture"),
        licence: Licence::Undetermined,
        source,
    }))
}

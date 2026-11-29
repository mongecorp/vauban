//! `/var/lib/dpkg/status`, and distroless's `status.d/` — one control stanza per file.

use crate::composition::{Component, Reading};
use crate::layers::Filesystem;

const STATUS: &str = "var/lib/dpkg/status";
const STATUS_DIRECTORY: &str = "var/lib/dpkg/status.d/";

pub fn read(filesystem: &Filesystem) -> Option<Reading> {
    if let Some(status) = filesystem.get(STATUS) {
        return Some(read_stanzas(status, true));
    }
    let mut files = filesystem
        .under(STATUS_DIRECTORY)
        .filter(|(path, _)| !path.ends_with(".md5sums"))
        .peekable();
    files.peek()?;
    let mut reading = Reading::default();
    for (path, contents) in files {
        let mut stanza = read_stanzas(contents, false);
        stanza
            .unreadable
            .iter_mut()
            .for_each(|reason| *reason = format!("{path}: {reason}"));
        reading.components.append(&mut stanza.components);
        reading.unreadable.append(&mut stanza.unreadable);
    }
    Some(reading)
}

/// In `status` only stanzas whose state is `installed` count; `status.d/` lists installed packages only.
fn read_stanzas(contents: &[u8], is_status_required: bool) -> Reading {
    let mut reading = Reading::default();
    let Ok(text) = std::str::from_utf8(contents) else {
        reading.unreadable.push("not UTF-8 text".to_owned());
        return reading;
    };
    for (index, stanza) in text
        .split("\n\n")
        .map(str::trim)
        .filter(|stanza| !stanza.is_empty())
        .enumerate()
    {
        match read_stanza(stanza, is_status_required) {
            Ok(Some(component)) => reading.components.push(component),
            Ok(None) => {}
            Err(reason) => reading.unreadable.push(format!("stanza {index}: {reason}")),
        }
    }
    reading
}

fn read_stanza(stanza: &str, is_status_required: bool) -> Result<Option<Component>, &'static str> {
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
    let state = field("Status");
    let is_installed = match (&state, is_status_required) {
        (Some(status), _) => status.split_whitespace().nth(2) == Some("installed"),
        (None, true) => return Err("no Status field"),
        (None, false) => true,
    };
    if !is_installed {
        return Ok(None);
    }
    let version = field("Version").ok_or("no Version field")?;
    Ok(Some(Component {
        ecosystem: "deb",
        name,
        version,
        architecture: field("Architecture"),
    }))
}

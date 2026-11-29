//! `/lib/apk/db/installed`, or `/usr/lib/apk/db/installed` on a usr-merged image such as Wolfi:
//! blank-line-separated records of one-letter keys.

use crate::composition::{Component, Reading};
use crate::layers::Filesystem;

const INSTALLED: [&str; 2] = ["lib/apk/db/installed", "usr/lib/apk/db/installed"];

pub fn read(filesystem: &Filesystem) -> Option<Reading> {
    let contents = INSTALLED.iter().find_map(|path| filesystem.get(path))?;
    let mut reading = Reading::default();
    let Ok(text) = std::str::from_utf8(contents) else {
        reading.unreadable.push("not UTF-8 text".to_owned());
        return Some(reading);
    };
    for (index, record) in text
        .split("\n\n")
        .map(str::trim)
        .filter(|record| !record.is_empty())
        .enumerate()
    {
        match read_record(record) {
            Ok(component) => reading.components.push(component),
            Err(reason) => reading.unreadable.push(format!("record {index}: {reason}")),
        }
    }
    Some(reading)
}

fn read_record(record: &str) -> Result<Component, &'static str> {
    let field = |key: &str| {
        record.lines().find_map(|line| {
            line.strip_prefix(key)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        })
    };
    let name = field("P:").ok_or("no P: line")?;
    let version = field("V:").ok_or("no V: line")?;
    Ok(Component {
        ecosystem: "apk",
        name,
        version,
        architecture: field("A:"),
    })
}

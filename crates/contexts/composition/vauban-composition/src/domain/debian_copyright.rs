//! A Debian package's `copyright`, when it follows the machine-readable format (DEP-5): the
//! licence of its `Files: *` paragraph.

use super::licence;
use crate::contract::Licence;

const FORMAT: &str = "copyright-format/1.0";

pub fn path_of(package: &str) -> String {
    format!("usr/share/doc/{package}/copyright")
}

pub fn licence(contents: Option<&[u8]>) -> Licence {
    let Some(text) = contents.and_then(|bytes| std::str::from_utf8(bytes).ok()) else {
        return Licence::Undetermined;
    };
    let mut paragraphs = text.split("\n\n");
    let is_machine_readable = paragraphs
        .next()
        .and_then(|header| field(header, "Format"))
        .is_some_and(|format| format.contains(FORMAT));
    if !is_machine_readable {
        return Licence::Undetermined;
    }
    let every_file = paragraphs.find(|paragraph| field(paragraph, "Files").as_deref() == Some("*"));
    licence::declared(
        every_file
            .and_then(|paragraph| field(paragraph, "License"))
            .as_deref(),
    )
}

/// The first line of a field's value; continuation lines hold the licence text itself.
fn field(paragraph: &str, name: &str) -> Option<String> {
    paragraph.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        (key == name).then(|| value.trim().to_owned())
    })
}

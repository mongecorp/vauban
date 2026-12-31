//! Go 1.18+'s `.go.buildinfo`: the toolchain and the modules a binary was built from.

use super::embedded_list::{LARGEST_LIST, TOO_LARGE};
use super::{Package, PackageType, Reading};
use crate::contract::Licence;

pub const SECTION: &str = ".go.buildinfo";

const MAGIC: &[u8] = b"\xff Go buildinf:";
const HEADER_SIZE: usize = 32;
const INLINE_STRINGS: u8 = 0x2;
const MODULE_INFO_FRAME: usize = 16;

pub fn read(path: &str, section: &[u8]) -> Reading {
    match strings(section) {
        Ok((go_version, module_info)) => modules(path, &go_version, &module_info),
        Err(reason) => Reading::unreadable(path, reason),
    }
}

fn strings(section: &[u8]) -> Result<(String, String), &'static str> {
    if !section.starts_with(MAGIC) || section.len() < HEADER_SIZE {
        return Err("not Go build info");
    }
    if section[MAGIC.len() + 1] & INLINE_STRINGS == 0 {
        return Err("Go build info before Go 1.18 is not read");
    }
    let mut rest = &section[HEADER_SIZE..];
    let go_version = length_prefixed(&mut rest)?;
    let module_info = length_prefixed(&mut rest)?;
    let module_info = module_info
        .get(MODULE_INFO_FRAME..module_info.len().saturating_sub(MODULE_INFO_FRAME))
        .unwrap_or_default();
    if go_version.len() + module_info.len() > LARGEST_LIST {
        return Err(TOO_LARGE);
    }
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).map_err(|_| "not UTF-8 text");
    Ok((text(go_version)?, text(module_info)?))
}

/// A string preceded by its length as an unsigned LEB128 varint.
fn length_prefixed<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], &'static str> {
    let mut length = 0usize;
    for shift in (0..64).step_by(7) {
        let (&byte, tail) = rest.split_first().ok_or("truncated build info")?;
        *rest = tail;
        length |= usize::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or("length out of range")?;
        if byte & 0x80 == 0 {
            let (text, tail) = rest
                .split_at_checked(length)
                .ok_or("a string runs past the build info")?;
            *rest = tail;
            return Ok(text);
        }
    }
    Err("length out of range")
}

fn modules(path: &str, go_version: &str, module_info: &str) -> Reading {
    let mut reading = Reading::default();
    if let Some(version) = go_version
        .split_whitespace()
        .next()
        .and_then(|toolchain| toolchain.strip_prefix("go"))
    {
        reading.push(path, module("stdlib", version));
    }
    for line in module_info.lines() {
        let fields: Vec<&str> = line.splitn(4, '\t').collect();
        match fields.as_slice() {
            ["mod", _, "(devel)", ..] => {}
            ["mod" | "dep", module_path, version, ..] => {
                reading.push(path, module(module_path, version));
            }
            ["=>", module_path, version, ..] if !version.is_empty() => {
                if let Some((_, replaced)) = reading.packages.last_mut() {
                    *replaced = module(module_path, version);
                }
            }
            ["=>", module_path, ..] => {
                reading.packages.pop();
                reading.push_unreadable(
                    path,
                    format!("replaced by the local directory {module_path}"),
                );
            }
            _ => {}
        }
    }
    reading
}

fn module(module_path: &str, version: &str) -> Package {
    let (namespace, name) = match module_path.rsplit_once('/') {
        Some((namespace, name)) => (Some(namespace.to_owned()), name),
        None => (None, module_path),
    };
    Package {
        package_type: PackageType::Golang,
        namespace,
        name: name.to_owned(),
        version: version.to_owned(),
        architecture: None,
        licence: Licence::Undetermined,
        source: None,
    }
}

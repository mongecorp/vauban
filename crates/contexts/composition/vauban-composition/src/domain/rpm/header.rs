//! An RPM header blob: index count, data length, 16-byte index entries, then the data store.
//! Every offset is bounds-checked — the blob comes from an attacker-controlled layer.

use super::super::{Package, PackageType, licence};

const NAME: u32 = 1000;
const VERSION: u32 = 1001;
const RELEASE: u32 = 1002;
const EPOCH: u32 = 1003;
const LICENSE: u32 = 1014;
const ARCH: u32 = 1022;
const SOURCERPM: u32 = 1044;

const INT32: u32 = 4;
const STRING: u32 = 6;

const MAXIMUM_ENTRIES: u32 = 0x0000_ffff;
const MAXIMUM_DATA: u32 = 0x0fff_ffff;

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, String> {
    bytes
        .get(offset..offset + 4)
        .map(|word| u32::from_be_bytes(word.try_into().expect("the slice is four bytes")))
        .ok_or_else(|| format!("truncated at byte {offset}"))
}

struct Entry {
    tag: u32,
    kind: u32,
    offset: u32,
}

pub fn package(blob: &[u8]) -> Result<Package, String> {
    let index_count = u32_at(blob, 0)?;
    let data_length = u32_at(blob, 4)?;
    if index_count > MAXIMUM_ENTRIES || data_length > MAXIMUM_DATA {
        return Err("header sizes out of range".to_owned());
    }
    let data_start = 8 + index_count as usize * 16;
    let data = blob
        .get(data_start..data_start + data_length as usize)
        .ok_or("data store runs past the blob")?;
    let entries: Vec<Entry> = (0..index_count as usize)
        .map(|index| {
            let at = 8 + index * 16;
            Ok(Entry {
                tag: u32_at(blob, at)?,
                kind: u32_at(blob, at + 4)?,
                offset: u32_at(blob, at + 8)?,
            })
        })
        .collect::<Result<_, String>>()?;

    let string = |tag: u32| -> Result<Option<String>, String> {
        let Some(entry) = entries.iter().find(|entry| entry.tag == tag) else {
            return Ok(None);
        };
        if entry.kind != STRING {
            return Err(format!("tag {tag} is not a string"));
        }
        let rest = data
            .get(entry.offset as usize..)
            .ok_or(format!("tag {tag} points past the data"))?;
        let end = rest
            .iter()
            .position(|&byte| byte == 0)
            .ok_or(format!("tag {tag} is unterminated"))?;
        String::from_utf8(rest[..end].to_vec())
            .map(Some)
            .map_err(|_| format!("tag {tag} is not UTF-8"))
    };
    let epoch = match entries.iter().find(|entry| entry.tag == EPOCH) {
        None => 0,
        Some(entry) if entry.kind == INT32 => u32_at(data, entry.offset as usize)?,
        Some(_) => return Err("epoch is not an integer".to_owned()),
    };
    let name = string(NAME)?.ok_or("no name")?;
    let version = string(VERSION)?.ok_or("no version")?;
    let release = string(RELEASE)?.ok_or("no release")?;
    let source_rpm = string(SOURCERPM)?;
    let source = Package::source_named(source_rpm.as_deref().and_then(source_rpm_name), &name);
    Ok(Package {
        package_type: PackageType::Rpm,
        namespace: None,
        name,
        version: format!("{epoch}:{version}-{release}"),
        architecture: string(ARCH)?,
        licence: licence::declared(string(LICENSE)?.as_deref()),
        source,
    })
}

/// `openssl-3.2.2-9.el10.src.rpm` names `openssl`: its version and release are the last two parts.
fn source_rpm_name(source_rpm: &str) -> Option<&str> {
    let package = source_rpm
        .strip_suffix(".src.rpm")
        .or_else(|| source_rpm.strip_suffix(".nosrc.rpm"))?;
    let (rest, _release) = package.rsplit_once('-')?;
    let (name, _version) = rest.rsplit_once('-')?;
    Some(name)
}

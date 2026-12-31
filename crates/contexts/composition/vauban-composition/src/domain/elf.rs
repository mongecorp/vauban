//! Just enough ELF to find a named section's bytes, every offset bounds-checked: the binary
//! comes from an attacker-controlled layer and is read as data, never run.

const MAGIC: &[u8; 4] = b"\x7fELF";

pub fn is_elf(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

struct Layout {
    is_64_bit: bool,
    is_big_endian: bool,
}

impl Layout {
    fn word(&self, bytes: &[u8], at: usize, width: usize) -> Option<u64> {
        let field = bytes.get(at..at.checked_add(width)?)?;
        let mut value = 0u64;
        for index in 0..width {
            let byte = if self.is_big_endian {
                field[index]
            } else {
                field[width - 1 - index]
            };
            value = (value << 8) | u64::from(byte);
        }
        Some(value)
    }

    fn address(&self, bytes: &[u8], at_32: usize, at_64: usize) -> Option<u64> {
        match self.is_64_bit {
            true => self.word(bytes, at_64, 8),
            false => self.word(bytes, at_32, 4),
        }
    }

    fn half(&self, bytes: &[u8], at_32: usize, at_64: usize) -> Option<usize> {
        let at = if self.is_64_bit { at_64 } else { at_32 };
        self.word(bytes, at, 2).map(|value| value as usize)
    }
}

/// The contents of the section called `name`; `None` when it is absent or the ELF is malformed.
pub fn section<'a>(binary: &'a [u8], name: &str) -> Option<&'a [u8]> {
    if !is_elf(binary) {
        return None;
    }
    let layout = Layout {
        is_64_bit: *binary.get(4)? == 2,
        is_big_endian: *binary.get(5)? == 2,
    };
    let headers_at = usize::try_from(layout.address(binary, 0x20, 0x28)?).ok()?;
    let header_size = layout.half(binary, 0x2e, 0x3a)?;
    let count = layout.half(binary, 0x30, 0x3c)?;
    let names_index = layout.half(binary, 0x32, 0x3e)?;
    let header = |index: usize| -> Option<(u64, &'a [u8])> {
        let at = headers_at.checked_add(index.checked_mul(header_size)?)?;
        let name = layout.word(binary, at, 4)?;
        let offset = usize::try_from(layout.address(binary, at + 0x10, at + 0x18)?).ok()?;
        let size = usize::try_from(layout.address(binary, at + 0x14, at + 0x20)?).ok()?;
        Some((name, binary.get(offset..offset.checked_add(size)?)?))
    };
    let (_, names) = header(names_index)?;
    (0..count).find_map(|index| {
        let (name_at, contents) = header(index)?;
        let rest = names.get(usize::try_from(name_at).ok()?..)?;
        let is_named = rest.starts_with(name.as_bytes()) && rest.get(name.len()) == Some(&0);
        is_named.then_some(contents)
    })
}

//! The lists of what they were built from that Go and Rust executables embed.
#![no_main]

use std::io::Write;

use flate2::{Compression, write::ZlibEncoder};
use libfuzzer_sys::fuzz_target;
use vauban_composition::domain::read_embedded_list;

const MOST_INFLATED: u64 = 1 << 20;
const GO_BUILD_INFO: &[u8; 32] = b"\xff Go buildinf:\x08\x02\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";
const ELF_HEADER_SIZE: usize = 64;
const SECTION_HEADER_SIZE: usize = 64;

fuzz_target!(|contents: &[u8]| {
    let _ = read_embedded_list("usr/bin/program", contents, MOST_INFLATED);
    let go = [GO_BUILD_INFO, contents].concat();
    read_embedded_list(
        "usr/bin/go",
        &elf_holding(".go.buildinfo", &go),
        MOST_INFLATED,
    )
    .expect("a section that is found");
    let rust = deflated(contents);
    read_embedded_list(
        "usr/bin/rust",
        &elf_holding(".dep-v0", &rust),
        MOST_INFLATED,
    )
    .expect("a section that is found");
});

fn deflated(contents: &[u8]) -> Vec<u8> {
    let mut deflating = ZlibEncoder::new(Vec::new(), Compression::fast());
    deflating.write_all(contents).expect("memory is written to");
    deflating.finish().expect("memory is written to")
}

/// A 64-bit little-endian ELF of two sections: the sections' names, and `section`.
fn elf_holding(section: &str, contents: &[u8]) -> Vec<u8> {
    let names = format!("\0{section}\0");
    let names_at = ELF_HEADER_SIZE + 2 * SECTION_HEADER_SIZE;
    let mut elf = vec![0; names_at];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[0x28..0x30].copy_from_slice(&(ELF_HEADER_SIZE as u64).to_le_bytes());
    elf[0x3a..0x3c].copy_from_slice(&(SECTION_HEADER_SIZE as u16).to_le_bytes());
    elf[0x3c..0x3e].copy_from_slice(&2u16.to_le_bytes());
    let sections = [
        (0u32, names_at, names.len()),
        (1, names_at + names.len(), contents.len()),
    ];
    for (index, (name, offset, size)) in sections.into_iter().enumerate() {
        let header = &mut elf[ELF_HEADER_SIZE + index * SECTION_HEADER_SIZE..];
        header[..4].copy_from_slice(&name.to_le_bytes());
        header[0x18..0x20].copy_from_slice(&(offset as u64).to_le_bytes());
        header[0x20..0x28].copy_from_slice(&(size as u64).to_le_bytes());
    }
    elf.extend_from_slice(names.as_bytes());
    elf.extend_from_slice(contents);
    elf
}

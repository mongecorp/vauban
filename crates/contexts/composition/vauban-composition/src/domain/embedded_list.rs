//! The dependency list a Go or Rust executable embeds, when it embeds one.

use super::{Reading, elf, go_build_info, rust_audit};

pub use elf::is_elf;

/// `None` when the executable carries no list of either kind.
pub fn read(path: &str, executable: &[u8], inflated_limit: u64) -> Option<Reading> {
    if let Some(section) = elf::section(executable, go_build_info::SECTION) {
        return Some(go_build_info::read(path, section));
    }
    elf::section(executable, rust_audit::SECTION)
        .map(|section| rust_audit::read(path, section, inflated_limit))
}

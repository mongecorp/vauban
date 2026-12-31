//! The dependency list a Go or Rust executable embeds, when it embeds one.

use super::{Reading, elf, go_build_info, rust_audit};

pub use elf::is_elf;

/// The largest list read, inflated.
pub const LARGEST_LIST: usize = 16 << 20;
pub const TOO_LARGE: &str = "the dependency list is larger than is read";

/// `None` when the executable carries no list of either kind.
pub fn read(path: &str, executable: &[u8]) -> Option<Reading> {
    if let Some(section) = elf::section(executable, go_build_info::SECTION) {
        return Some(go_build_info::read(path, section));
    }
    elf::section(executable, rust_audit::SECTION).map(|section| rust_audit::read(path, section))
}

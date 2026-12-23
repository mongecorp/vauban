//! An npm tarball, read as npm installs it: one leading folder stripped from every entry, whatever
//! its name, the rest put under `package/`.

/// Why a file an npm tarball packs twice is not read.
pub const SAME_FILE_TWICE: &str = "the tarball holds the same file twice";

/// Where npm installs the file the tarball packs at `packed`; none for a file at its top.
pub fn installed_path(packed: &str) -> Option<String> {
    let (_, rest) = packed.split_once('/')?;
    (!rest.is_empty()).then(|| format!("package/{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_a_file_packed_under_package_where_it_was() {
        assert_eq!(
            installed_path("package/package.json").as_deref(),
            Some("package/package.json")
        );
    }

    #[test]
    fn installs_a_file_packed_under_another_root_folder_under_package() {
        assert_eq!(
            installed_path("node/lib/index.js").as_deref(),
            Some("package/lib/index.js")
        );
    }

    #[test]
    fn installs_no_file_packed_at_the_tarball_s_top() {
        assert_eq!(installed_path("package.json"), None);
    }
}

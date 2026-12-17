/// The version a tarball's file name carries, as npm names it: `<package>-<version>.tgz`.
pub fn tarball_version<'f>(package: &str, file: &'f str) -> Option<&'f str> {
    file.strip_prefix(package)?
        .strip_prefix('-')?
        .strip_suffix(".tgz")
        .filter(|version| !version.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_version_from_the_name_npm_gives_a_tarball() {
        assert_eq!(
            tarball_version("left-pad", "left-pad-1.0.0.tgz"),
            Some("1.0.0")
        );
    }

    #[test]
    fn reads_a_prerelease_version_whole() {
        assert_eq!(
            tarball_version("left-pad", "left-pad-2.0.0-beta.1.tgz"),
            Some("2.0.0-beta.1")
        );
    }

    #[test]
    fn reads_no_version_from_another_package_s_tarball() {
        assert_eq!(tarball_version("left-pad", "right-pad-1.0.0.tgz"), None);
    }

    #[test]
    fn reads_no_version_from_a_file_that_is_no_tarball() {
        assert_eq!(tarball_version("left-pad", "left-pad-1.0.0.zip"), None);
    }

    #[test]
    fn reads_no_version_from_a_tarball_without_one() {
        assert_eq!(tarball_version("left-pad", "left-pad-.tgz"), None);
    }
}

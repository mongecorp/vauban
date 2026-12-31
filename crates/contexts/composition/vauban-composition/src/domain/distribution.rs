/// The largest `os-release` read.
const LARGEST_OS_RELEASE: usize = 64 << 10;

/// The distribution an image says it is, from its `os-release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Distribution {
    pub id: String,
    pub version_id: Option<String>,
}

impl Distribution {
    pub fn from_os_release(contents: &[u8]) -> Option<Self> {
        if contents.len() > LARGEST_OS_RELEASE {
            return None;
        }
        let text = std::str::from_utf8(contents).ok()?;
        let field = |key: &str| {
            text.lines().find_map(|line| {
                let value = line.strip_prefix(key)?.strip_prefix('=')?;
                let value = value.trim().trim_matches('"').trim_matches('\'');
                (!value.is_empty()).then(|| value.to_owned())
            })
        };
        Some(Self {
            id: field("ID")?,
            version_id: field("VERSION_ID"),
        })
    }

    /// The `distro` qualifier: the identifier and, when stated, the release.
    pub fn release(&self) -> Option<String> {
        self.version_id
            .as_ref()
            .map(|version| format!("{}-{version}", self.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_no_distribution_from_an_os_release_larger_than_is_read() {
        let os_release = format!("ID={}\n", "a".repeat(LARGEST_OS_RELEASE));

        assert_eq!(Distribution::from_os_release(os_release.as_bytes()), None);
    }
}

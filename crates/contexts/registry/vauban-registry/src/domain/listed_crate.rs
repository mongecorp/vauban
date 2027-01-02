use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// A version of a crate, as a line of its index file lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedCrate {
    /// As published, its case kept.
    pub name: String,
    pub version: String,
    /// The SHA-256 of its `.crate`, in hex.
    pub checksum: String,
    /// When the index says it was published.
    pub published_at: Option<OffsetDateTime>,
    /// The line, as the index wrote it.
    pub line: Value,
}

impl ListedCrate {
    /// `version` of the crate published as `name`, where `index_file` lists it.
    pub fn listed_in(index_file: &[u8], name: &str, version: &str) -> Option<Self> {
        index_file
            .split(|byte| *byte == b'\n')
            .filter_map(|line| serde_json::from_slice(line).ok())
            .filter_map(Self::read)
            .find(|listed| listed.name == name && listed.version == version)
    }

    fn read(line: Value) -> Option<Self> {
        let written = |field: &str| line[field].as_str().map(str::to_owned);
        Some(Self {
            name: written("name")?,
            version: written("vers")?,
            checksum: written("cksum")?,
            published_at: line["pubtime"]
                .as_str()
                .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok()),
            line,
        })
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    const INDEX_FILE: &[u8] = br#"{"name":"Inflector","vers":"0.11.3","cksum":"aa"}
not a line this version reads
{"name":"Inflector","vers":"0.11.4","cksum":"bb","pubtime":"2026-01-02T03:04:05Z"}
"#;

    fn checksum(name: &str, version: &str) -> Option<String> {
        ListedCrate::listed_in(INDEX_FILE, name, version).map(|listed| listed.checksum)
    }

    #[test]
    fn a_version_is_read_from_its_own_line_past_one_that_cannot_be_read() {
        let listed = ListedCrate::listed_in(INDEX_FILE, "Inflector", "0.11.4").unwrap();

        assert_eq!(
            (listed.checksum.as_str(), listed.published_at),
            ("bb", Some(datetime!(2026-01-02 03:04:05 UTC)))
        );
    }

    #[test]
    fn a_version_whose_publication_is_not_dated_is_listed() {
        assert_eq!(checksum("Inflector", "0.11.3"), Some("aa".to_owned()));
    }

    #[test]
    fn no_version_is_listed_under_another_name_or_number() {
        assert_eq!(
            [
                checksum("inflector", "0.11.4"),
                checksum("Inflector", "0.11")
            ],
            [None, None]
        );
    }
}

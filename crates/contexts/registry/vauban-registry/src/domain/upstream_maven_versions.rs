//! The versions an upstream's artifact metadata lists, as a remote keeps them: input from outside,
//! of which only what can name a version is kept.

use time::{Date, Month, OffsetDateTime, Time};
use xmlparser::{ElementEnd, Token, Tokenizer};

/// The most versions kept of one artifact's upstream metadata.
pub const MOST_KEPT_VERSIONS: usize = 10_000;

/// Where artifact metadata lists each version.
const VERSION: [&str; 4] = ["metadata", "versioning", "versions", "version"];

/// The versions an upstream lists for an artifact, those it may name, and how many were dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedVersions {
    pub versions: Vec<String>,
    pub last_updated: Option<OffsetDateTime>,
    /// Listed, yet unable to name a version, or past the most kept.
    pub dropped: usize,
}

/// The versions `document`'s `metadata/versioning/versions` lists, and its `lastUpdated`; none
/// where the bytes are no metadata.
pub fn versions_listed_in(document: &[u8]) -> Option<ListedVersions> {
    let text = std::str::from_utf8(document).ok()?;
    let mut path: Vec<&str> = Vec::new();
    let mut is_metadata = false;
    let mut has_text = false;
    let mut listed = ListedVersions {
        versions: Vec::new(),
        last_updated: None,
        dropped: 0,
    };
    for token in Tokenizer::from(text) {
        match token.ok()? {
            Token::ElementStart { local, .. } => {
                path.push(local.as_str());
                is_metadata |= path == ["metadata"];
                has_text = false;
            }
            Token::ElementEnd { end, .. } => match end {
                ElementEnd::Open => {}
                ElementEnd::Close(..) | ElementEnd::Empty => {
                    if path == VERSION && !has_text {
                        listed.dropped += 1;
                    }
                    path.pop();
                }
            },
            Token::Text { text } => match path.as_slice() {
                path if path == VERSION => {
                    has_text = true;
                    keep(&mut listed, text.as_str().trim());
                }
                ["metadata", "versioning", "lastUpdated"] => {
                    listed.last_updated = moment_of(text.as_str().trim());
                }
                _ => {}
            },
            _ => {}
        }
    }
    is_metadata.then_some(listed)
}

/// Keeps `version` unless it can name no version, or the most are kept already.
fn keep(listed: &mut ListedVersions, version: &str) {
    if is_a_version(version) && listed.versions.len() < MOST_KEPT_VERSIONS {
        listed.versions.push(version.to_owned());
    } else {
        listed.dropped += 1;
    }
}

/// Whether `text` can name a version: one path segment, spelled in plain characters.
fn is_a_version(text: &str) -> bool {
    !text.is_empty()
        && text != "."
        && text != ".."
        && !text.contains("..")
        && text
            .chars()
            .all(|letter| letter.is_ascii_graphic() && !"/\\<>&\"'".contains(letter))
}

/// The UTC moment a `yyyyMMddHHmmss` stamp names.
fn moment_of(stamp: &str) -> Option<OffsetDateTime> {
    if stamp.len() != 14 || !stamp.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let number = |range: std::ops::Range<usize>| stamp[range].parse::<u32>().ok();
    let month = Month::try_from(u8::try_from(number(4..6)?).ok()?).ok()?;
    let date = Date::from_calendar_date(
        i32::try_from(number(0..4)?).ok()?,
        month,
        u8::try_from(number(6..8)?).ok()?,
    )
    .ok()?;
    let time = Time::from_hms(
        u8::try_from(number(8..10)?).ok()?,
        u8::try_from(number(10..12)?).ok()?,
        u8::try_from(number(12..14)?).ok()?,
    )
    .ok()?;
    Some(date.with_time(time).assume_utc())
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn metadata(versions: &[&str]) -> Vec<u8> {
        let listed: String = versions
            .iter()
            .map(|version| format!("<version>{version}</version>"))
            .collect();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata><groupId>com.acme</groupId><artifactId>app</artifactId>
  <versioning><latest>2.0</latest><release>2.0</release>
    <versions>{listed}</versions>
    <lastUpdated>20261223021500</lastUpdated>
  </versioning>
</metadata>"#
        )
        .into_bytes()
    }

    #[test]
    fn reads_the_versions_an_upstream_lists_and_when_it_last_changed() {
        assert_eq!(
            versions_listed_in(&metadata(&["1.0", "2.0"])),
            Some(ListedVersions {
                versions: vec!["1.0".to_owned(), "2.0".to_owned()],
                last_updated: Some(datetime!(2026-12-23 02:15:00 UTC)),
                dropped: 0,
            })
        );
    }

    #[test]
    fn drops_a_listed_version_that_cannot_name_one() {
        let listed =
            versions_listed_in(&metadata(&["1.0", "../2.0", "3.0&lt;x", ""])).expect("metadata");
        assert_eq!(
            (listed.versions, listed.dropped),
            (vec!["1.0".to_owned()], 3)
        );
    }

    #[test]
    fn keeps_no_more_versions_than_the_most_kept() {
        let many: Vec<String> = (0..=MOST_KEPT_VERSIONS).map(|n| format!("1.{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let listed = versions_listed_in(&metadata(&many)).expect("metadata");
        assert_eq!(
            (listed.versions.len(), listed.dropped),
            (MOST_KEPT_VERSIONS, 1)
        );
    }

    #[test]
    fn reads_no_versions_from_bytes_that_are_no_metadata() {
        assert_eq!(versions_listed_in(b"<project/>"), None);
    }
}

//! The versions an upstream's artifact metadata lists, as a remote keeps them: input from outside,
//! of which only what can name a version is kept.

use time::{Date, Month, OffsetDateTime, Time};
use xmlparser::{ElementEnd, Token, Tokenizer};

/// The most versions and plugins kept, together, of one upstream metadata document.
pub const MOST_KEPT_VERSIONS: usize = 10_000;
/// The most characters of a plugin's name kept.
pub const LONGEST_PLUGIN_NAME: usize = 200;

/// Where artifact metadata lists each version.
const VERSION: [&str; 4] = ["metadata", "versioning", "versions", "version"];

/// A plugin a group's metadata maps a prefix to: what `mvn <prefix>:<goal>` resolves.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MavenPlugin {
    pub prefix: String,
    pub artifact_id: String,
    /// Display text, kept without control or bidi characters.
    pub name: String,
}

/// The versions an upstream lists for an artifact, the plugins it lists for a group, those it may
/// name, and how many were dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedVersions {
    pub versions: Vec<String>,
    pub plugins: Vec<MavenPlugin>,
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
    let mut plugin = PluginRead::default();
    let mut listed = ListedVersions {
        versions: Vec::new(),
        plugins: Vec::new(),
        last_updated: None,
        dropped: 0,
    };
    for token in Tokenizer::from(text) {
        match token.ok()? {
            Token::ElementStart { local, .. } => {
                path.push(local.as_str());
                is_metadata |= path == ["metadata"];
                has_text = false;
                if path == PLUGIN {
                    plugin = PluginRead::default();
                }
            }
            Token::ElementEnd { end, .. } => match end {
                ElementEnd::Open => {}
                ElementEnd::Close(..) | ElementEnd::Empty => {
                    if path == VERSION && !has_text {
                        listed.dropped += 1;
                    }
                    if path == PLUGIN {
                        keep_plugin(&mut listed, std::mem::take(&mut plugin));
                    }
                    path.pop();
                }
            },
            Token::Text { text } => match path.as_slice() {
                path if path == VERSION => {
                    has_text = true;
                    keep(&mut listed, text.as_str().trim());
                }
                ["metadata", "plugins", "plugin", field] => {
                    let text = text.as_str().trim().to_owned();
                    match *field {
                        "name" => plugin.name = Some(text),
                        "prefix" => plugin.prefix = Some(text),
                        "artifactId" => plugin.artifact_id = Some(text),
                        _ => {}
                    }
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

/// Where a group's metadata lists each plugin.
const PLUGIN: [&str; 3] = ["metadata", "plugins", "plugin"];

/// A plugin's fields as read so far.
#[derive(Default)]
struct PluginRead {
    name: Option<String>,
    prefix: Option<String>,
    artifact_id: Option<String>,
}

/// Keeps `plugin` unless its prefix or artifact can name none, or the most are kept already.
fn keep_plugin(listed: &mut ListedVersions, plugin: PluginRead) {
    let (Some(prefix), Some(artifact_id)) = (plugin.prefix, plugin.artifact_id) else {
        listed.dropped += 1;
        return;
    };
    if !is_a_version(&prefix) || !is_a_version(&artifact_id) || is_full(listed) {
        listed.dropped += 1;
        return;
    }
    if listed.plugins.iter().any(|kept| kept.prefix == prefix) {
        return;
    }
    let name = shown(&plugin.name.unwrap_or_default());
    listed.plugins.push(MavenPlugin {
        prefix,
        artifact_id,
        name,
    });
}

/// `text` as display text: its entities read, without control or bidi characters, at most the
/// longest name kept.
fn shown(text: &str) -> String {
    let read = text
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&");
    read.chars()
        .filter(|letter| !letter.is_control() && !is_bidi_control(*letter))
        .take(LONGEST_PLUGIN_NAME)
        .collect()
}

fn is_bidi_control(letter: char) -> bool {
    matches!(
        letter,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_full(listed: &ListedVersions) -> bool {
    listed.versions.len() + listed.plugins.len() >= MOST_KEPT_VERSIONS
}

/// Keeps `version` unless it can name no version, or the most are kept already.
fn keep(listed: &mut ListedVersions, version: &str) {
    if is_a_version(version) && !is_full(listed) {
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
                plugins: Vec::new(),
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

    fn group_metadata(plugins: &[(&str, &str, &str)]) -> Vec<u8> {
        let listed: String = plugins
            .iter()
            .map(|(name, prefix, artifact)| {
                format!("<plugin><name>{name}</name><prefix>{prefix}</prefix><artifactId>{artifact}</artifactId></plugin>")
            })
            .collect();
        format!("<?xml version=\"1.0\"?><metadata><plugins>{listed}</plugins></metadata>")
            .into_bytes()
    }

    fn plugin(name: &str, prefix: &str, artifact: &str) -> MavenPlugin {
        MavenPlugin {
            prefix: prefix.to_owned(),
            artifact_id: artifact.to_owned(),
            name: name.to_owned(),
        }
    }

    #[test]
    fn reads_the_plugins_a_group_s_metadata_maps_prefixes_to() {
        let listed = versions_listed_in(&group_metadata(&[(
            "Apache Maven Dependency Plugin",
            "dependency",
            "maven-dependency-plugin",
        )]))
        .expect("metadata");
        assert_eq!(
            listed.plugins,
            [plugin(
                "Apache Maven Dependency Plugin",
                "dependency",
                "maven-dependency-plugin"
            )]
        );
    }

    #[test]
    fn keeps_a_prefix_listed_twice_as_first_listed() {
        let listed = versions_listed_in(&group_metadata(&[
            ("A", "a", "a-plugin"),
            ("B", "a", "other-plugin"),
        ]))
        .expect("metadata");
        assert_eq!(listed.plugins, [plugin("A", "a", "a-plugin")]);
    }

    #[test]
    fn drops_a_plugin_whose_prefix_or_artifact_cannot_name_one() {
        let listed = versions_listed_in(&group_metadata(&[
            ("A", "../a", "a-plugin"),
            ("B", "b", "b/../plugin"),
            ("C", "c", "c-plugin"),
        ]))
        .expect("metadata");
        assert_eq!(
            (listed.plugins, listed.dropped),
            (vec![plugin("C", "c", "c-plugin")], 2)
        );
    }

    #[test]
    fn keeps_a_plugin_s_name_without_its_control_or_bidi_characters() {
        let listed = versions_listed_in(&group_metadata(&[(
            "Ev\u{202E}il\t&amp;Co",
            "c",
            "c-plugin",
        )]))
        .expect("metadata");
        assert_eq!(listed.plugins[0].name, "Evil&Co");
    }

    #[test]
    fn keeps_no_more_of_a_plugin_s_name_than_the_longest_kept() {
        let long = "n".repeat(LONGEST_PLUGIN_NAME + 1);
        let listed =
            versions_listed_in(&group_metadata(&[(&long, "c", "c-plugin")])).expect("metadata");
        assert_eq!(listed.plugins[0].name.chars().count(), LONGEST_PLUGIN_NAME);
    }

    #[test]
    fn counts_plugins_and_versions_against_one_most_kept() {
        let many: String = (0..MOST_KEPT_VERSIONS)
            .map(|n| format!("<version>1.{n}</version>"))
            .collect();
        let document = format!(
            "<metadata><versioning><versions>{many}</versions></versioning><plugins>\
             <plugin><name>C</name><prefix>c</prefix><artifactId>c-plugin</artifactId></plugin>\
             </plugins></metadata>"
        );
        let listed = versions_listed_in(document.as_bytes()).expect("metadata");
        assert_eq!((listed.plugins.len(), listed.dropped), (0, 1));
    }

    #[test]
    fn reads_no_versions_from_bytes_that_are_no_metadata() {
        assert_eq!(versions_listed_in(b"<project/>"), None);
    }
}

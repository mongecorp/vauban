//! The Maven coordinates a jar's `META-INF/MANIFEST.MF` states in its main section, as
//! maven-archiver writes them: `Implementation-Vendor-Id`, `Implementation-Title` and
//! `Implementation-Version`, read as the JAR specification lays a manifest out.

use super::{Package, PackageType};
use crate::contract::Licence;

pub const PATH: &str = "META-INF/MANIFEST.MF";
/// The largest manifest read: OSGi bundles list every package they import and export in it.
pub const LARGEST_MANIFEST: u64 = 1 << 20;
/// The longest line read once its continuations are joined.
const LARGEST_LINE: usize = 256 << 10;

/// A manifest past what is read: the jar is left unread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineTooLong;

/// The coordinates the main section states; none unless it states all three, the title reading
/// as an artifactId.
pub fn coordinates(manifest: &[u8]) -> Result<Option<Package>, LineTooLong> {
    let Ok(text) = std::str::from_utf8(manifest) else {
        return Ok(None);
    };
    let attributes = main_section(text)?;
    let attribute = |name: &str| {
        attributes
            .iter()
            .find(|(attribute, _)| attribute.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    };
    let (Some(group), Some(artifact), Some(version)) = (
        attribute("Implementation-Vendor-Id"),
        attribute("Implementation-Title"),
        attribute("Implementation-Version"),
    ) else {
        return Ok(None);
    };
    if !is_coordinate(group) || !is_coordinate(artifact) || version.is_empty() {
        return Ok(None);
    }
    Ok(Some(Package {
        package_type: PackageType::Maven,
        namespace: Some(group.to_owned()),
        name: artifact.to_owned(),
        version: version.to_owned(),
        architecture: None,
        licence: Licence::Undetermined,
        source: None,
    }))
}

/// The main section's attributes, by name: every line up to the first empty one, each joined
/// with the lines continuing it.
fn main_section(text: &str) -> Result<Vec<(String, String)>, LineTooLong> {
    let text = text.replace("\r\n", "\n");
    let mut lines: Vec<String> = Vec::new();
    for line in text.split(['\r', '\n']) {
        if line.is_empty() {
            break;
        }
        match (line.strip_prefix(' '), lines.last_mut()) {
            (Some(continued), Some(joined)) => joined.push_str(continued),
            _ => lines.push(line.to_owned()),
        }
        if lines
            .last()
            .is_some_and(|joined| joined.len() > LARGEST_LINE)
        {
            return Err(LineTooLong);
        }
    }
    Ok(lines
        .iter()
        .filter_map(|line| line.split_once(": "))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect())
}

/// Whether `text` reads as a groupId or an artifactId: no space, nothing a path would split.
fn is_coordinate(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-".contains(character))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stated(manifest: &str) -> Option<(String, String, String)> {
        coordinates(manifest.as_bytes())
            .expect("a manifest within the limits")
            .map(|package| {
                (
                    package.namespace.unwrap_or_default(),
                    package.name,
                    package.version,
                )
            })
    }

    fn shop() -> Option<(String, String, String)> {
        Some(("com.acme".to_owned(), "shop".to_owned(), "2.0.0".to_owned()))
    }

    #[test]
    fn reads_the_coordinates_its_main_section_states() {
        let manifest = "Manifest-Version: 1.0\nImplementation-Vendor-Id: com.acme\n\
                        Implementation-Title: shop\nImplementation-Version: 2.0.0\n";
        assert_eq!(stated(manifest), shop());
    }

    #[test]
    fn reads_attribute_names_whatever_their_case() {
        let manifest = "implementation-vendor-id: com.acme\nIMPLEMENTATION-TITLE: shop\n\
                        Implementation-version: 2.0.0\n";
        assert_eq!(stated(manifest), shop());
    }

    #[test]
    fn joins_a_line_starting_with_a_space_to_the_line_before() {
        let manifest = "Implementation-Vendor-Id: com.ac\n me\nImplementation-Title: sh\n op\n\
                        Implementation-Version: 2.0.0\n";
        assert_eq!(stated(manifest), shop());
    }

    #[test]
    fn reads_lines_ended_by_crlf_lf_or_cr_alike() {
        let manifest = "Implementation-Vendor-Id: com.acme\r\nImplementation-Title: shop\r\
                        Implementation-Version: 2.0.0\n";
        assert_eq!(stated(manifest), shop());
    }

    #[test]
    fn reads_the_main_section_alone() {
        let manifest = "Implementation-Vendor-Id: com.acme\nImplementation-Title: shop\n\n\
                        Name: com/acme/\nImplementation-Version: 2.0.0\n";
        assert_eq!(stated(manifest), None);
    }

    #[test]
    fn states_no_coordinates_when_the_title_is_not_an_artifact_id() {
        let manifest = "Implementation-Vendor-Id: com.acme\nImplementation-Title: Acme Shop\n\
                        Implementation-Version: 2.0.0\n";
        assert_eq!(stated(manifest), None);
    }

    #[test]
    fn states_no_coordinates_without_a_vendor_id() {
        let manifest = "Implementation-Title: shop\nImplementation-Version: 2.0.0\n";
        assert_eq!(stated(manifest), None);
    }

    #[test]
    fn leaves_unread_a_manifest_whose_line_joins_past_the_largest_line_read() {
        let continued = " a\n".repeat(LARGEST_LINE);
        let manifest = format!("Export-Package: a\n{continued}Implementation-Title: shop\n");
        assert_eq!(coordinates(manifest.as_bytes()), Err(LineTooLong));
    }
}

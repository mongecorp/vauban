//! An artifact's `maven-metadata.xml`, as Maven's resolver writes it on deploy: the versions in
//! the order they were first deployed, the last one as `latest` and `release`.

use time::OffsetDateTime;
use time::macros::format_description;

/// The document for `group`'s `artifact`, holding `versions` and last updated at `last_updated`.
pub fn artifact_metadata(
    group: &str,
    artifact: &str,
    versions: &[String],
    last_updated: OffsetDateTime,
) -> String {
    let mut document = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\n");
    element(&mut document, 1, "groupId", group);
    element(&mut document, 1, "artifactId", artifact);
    document.push_str("  <versioning>\n");
    if let Some(last) = versions.last() {
        element(&mut document, 2, "latest", last);
        element(&mut document, 2, "release", last);
    }
    document.push_str("    <versions>\n");
    for version in versions {
        element(&mut document, 3, "version", version);
    }
    document.push_str("    </versions>\n");
    element(&mut document, 2, "lastUpdated", &timestamp(last_updated));
    document.push_str("  </versioning>\n</metadata>\n");
    document
}

fn element(document: &mut String, depth: usize, name: &str, text: &str) {
    let indent = "  ".repeat(depth);
    document.push_str(&format!("{indent}<{name}>{}</{name}>\n", escaped(text)));
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn timestamp(instant: OffsetDateTime) -> String {
    instant
        .to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year][month][day][hour][minute][second]"
        ))
        .expect("a UTC instant formats as digits")
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn lists_the_versions_with_the_last_one_as_latest_and_release() {
        let versions = ["1.0".to_owned(), "1.1".to_owned()];

        let document = artifact_metadata(
            "com.acme",
            "app",
            &versions,
            datetime!(2026-12-22 09:05:07 UTC),
        );

        assert_eq!(
            document,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <metadata>\n\
             \x20 <groupId>com.acme</groupId>\n\
             \x20 <artifactId>app</artifactId>\n\
             \x20 <versioning>\n\
             \x20   <latest>1.1</latest>\n\
             \x20   <release>1.1</release>\n\
             \x20   <versions>\n\
             \x20     <version>1.0</version>\n\
             \x20     <version>1.1</version>\n\
             \x20   </versions>\n\
             \x20   <lastUpdated>20261222090507</lastUpdated>\n\
             \x20 </versioning>\n\
             </metadata>\n"
        );
    }

    #[test]
    fn escapes_what_xml_would_read_as_markup() {
        let document = artifact_metadata(
            "com.acme",
            "app",
            &["1.0&<2>".to_owned()],
            datetime!(2026-12-22 09:05:07 UTC),
        );

        assert!(document.contains("<version>1.0&amp;&lt;2&gt;</version>"));
    }
}

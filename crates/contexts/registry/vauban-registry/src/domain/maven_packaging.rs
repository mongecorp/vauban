//! A pom's packaging, read for the main archive it makes a release's.

use xmlparser::{ElementEnd, Token, Tokenizer};

/// The packaging Maven takes for a project whose pom declares none.
const DEFAULT_PACKAGING: &str = "jar";
/// How deep `<packaging>` sits in a pom: in `<project>`, at the top.
const PACKAGING_DEPTH: usize = 2;

/// The packaging `pom` declares for its project, `jar` where it declares none; none where the
/// bytes are no pom.
pub fn packaging_of(pom: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(pom).ok()?;
    let mut depth = 0;
    let mut has_project = false;
    let mut in_packaging = false;
    for token in Tokenizer::from(text) {
        match token.ok()? {
            Token::ElementStart { local, .. } => {
                depth += 1;
                has_project |= depth == 1 && local.as_str() == "project";
                in_packaging = depth == PACKAGING_DEPTH && local.as_str() == "packaging";
            }
            Token::ElementEnd { end, .. } => match end {
                ElementEnd::Open => {}
                ElementEnd::Close(..) | ElementEnd::Empty => {
                    depth -= 1;
                    in_packaging = false;
                }
            },
            Token::Text { text } if in_packaging => return Some(text.as_str().trim().to_owned()),
            _ => {}
        }
    }
    has_project.then(|| DEFAULT_PACKAGING.to_owned())
}

/// The extension of the main archive `packaging` makes; none for a packaging that makes none.
pub fn archive_extension(packaging: &str) -> Option<&'static str> {
    match packaging {
        "jar" | "bundle" | "maven-plugin" | "ejb" => Some("jar"),
        "war" => Some("war"),
        "ear" => Some("ear"),
        "aar" => Some("aar"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pom(inside: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId><artifactId>app</artifactId><version>1.0</version>
  {inside}
</project>"#
        )
        .into_bytes()
    }

    #[test]
    fn reads_the_packaging_a_pom_declares() {
        assert_eq!(
            packaging_of(&pom("<packaging>war</packaging>")).as_deref(),
            Some("war")
        );
    }

    #[test]
    fn takes_jar_for_a_pom_that_declares_no_packaging() {
        assert_eq!(packaging_of(&pom("")).as_deref(), Some("jar"));
    }

    #[test]
    fn reads_no_packaging_a_plugin_s_configuration_names() {
        let configured = pom(
            "<build><plugins><plugin><configuration><packaging>war</packaging>\
             </configuration></plugin></plugins></build>",
        );

        assert_eq!(packaging_of(&configured).as_deref(), Some("jar"));
    }

    #[test]
    fn reads_no_packaging_from_bytes_that_are_no_pom() {
        assert_eq!(packaging_of(b"not a pom"), None);
    }

    #[test]
    fn makes_a_jar_of_every_packaging_maven_builds_into_one() {
        assert_eq!(
            ["jar", "bundle", "maven-plugin", "ejb"].map(archive_extension),
            [Some("jar"); 4]
        );
    }

    #[test]
    fn makes_a_war_an_ear_and_an_aar_of_their_packagings() {
        assert_eq!(
            ["war", "ear", "aar"].map(archive_extension),
            [Some("war"), Some("ear"), Some("aar")]
        );
    }

    #[test]
    fn makes_no_archive_of_a_pom_packaging() {
        assert_eq!(archive_extension("pom"), None);
    }
}

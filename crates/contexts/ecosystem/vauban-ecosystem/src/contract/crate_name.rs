/// The longest name crates.io gives a crate.
const LONGEST: usize = 64;

/// A crate's name as an index files it, in lowercase.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CrateName(String);

impl CrateName {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The crate whose index file is at `path`; none for a path no crate is filed at.
    pub fn filed_at(path: &str) -> Option<Self> {
        let name = Self::filed_as(path.rsplit('/').next()?)?;
        (name.index_path() == path).then_some(name)
    }

    /// The crate published as `name`; none for what names no crate.
    pub fn published_as(name: &str) -> Option<Self> {
        Self::filed_as(&name.to_ascii_lowercase())
    }

    fn filed_as(name: &str) -> Option<Self> {
        let starts_with_a_letter = name.starts_with(|first: char| first.is_ascii_lowercase());
        let is_filed = starts_with_a_letter
            && name.len() <= LONGEST
            && name
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'));
        is_filed.then(|| Self(name.to_owned()))
    }

    /// Where an index files it, below the index's root.
    pub fn index_path(&self) -> String {
        let name = &self.0;
        match name.len() {
            length @ (1 | 2) => format!("{length}/{name}"),
            3 => format!("3/{}/{name}", &name[..1]),
            _ => format!("{}/{}/{name}", &name[..2], &name[2..4]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filed_at(path: &str) -> Option<String> {
        CrateName::filed_at(path).map(|name| name.as_str().to_owned())
    }

    #[test]
    fn a_crate_is_filed_by_the_length_and_the_first_letters_of_its_name() {
        assert_eq!(
            [
                "1/a",
                "2/cc",
                "3/s/syn",
                "se/rd/serde",
                "to/ki/tokio_util-2"
            ]
            .map(filed_at),
            ["a", "cc", "syn", "serde", "tokio_util-2"].map(|name| Some(name.to_owned()))
        );
    }

    #[test]
    fn no_crate_is_filed_elsewhere_than_its_name_says() {
        assert_eq!(
            ["serde", "2/syn", "se/rd/tokio", "Se/rd/Serde", "se/rd/", ""].map(filed_at),
            [const { None }; 6]
        );
    }

    #[test]
    fn no_crate_has_a_name_that_starts_with_no_letter_or_holds_another_sign() {
        assert_eq!(
            ["1/9", "3/-/-ab", "se/r./ser..", "se/ré/seré"].map(filed_at),
            [const { None }; 4]
        );
    }
}

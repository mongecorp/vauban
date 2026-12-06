/// What a lineage lookup matches a recorded purl on, qualifiers and subpath left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineageKey {
    /// One version of a package: the purl up to its qualifiers.
    Component(String),
    /// Every version of a package: the purl up to its version.
    Package(String),
}

#[derive(Debug, thiserror::Error)]
#[error("not a package url: {0}")]
pub struct NotAPurl(pub String);

impl LineageKey {
    pub fn of(purl: &str) -> Result<Self, NotAPurl> {
        let identity = purl.split(['?', '#']).next().unwrap_or(purl);
        let is_purl = identity
            .strip_prefix("pkg:")
            .and_then(|path| path.split_once('/'))
            .is_some_and(|(purl_type, name)| !purl_type.is_empty() && !name.is_empty());
        if !is_purl {
            return Err(NotAPurl(purl.to_owned()));
        }
        Ok(match identity.split_once('@') {
            Some(_) => Self::Component(identity.to_owned()),
            None => Self::Package(identity.to_owned()),
        })
    }
}

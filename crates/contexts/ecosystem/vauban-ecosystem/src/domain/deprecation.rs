use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value};

/// The longest message a version can be deprecated with, in characters.
const MAX_MESSAGE_CHARS: usize = 1024;

/// What `npm deprecate` asks of a package: the message each version it sends is deprecated with,
/// none to deprecate it no more. A version it does not send is left as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deprecation {
    pub package: String,
    pub versions: BTreeMap<String, Option<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidDeprecation {
    #[error("the deprecation is not a package document")]
    NotADocument,
    #[error("the deprecation names `{0}`, not the package it was sent to")]
    AnotherPackage(String),
    #[error("the message deprecating {0} is longer than 1024 characters")]
    MessageTooLong(String),
}

#[derive(Deserialize)]
struct Document {
    name: String,
    versions: Map<String, Value>,
}

impl Deprecation {
    /// The deprecation `document` asks of `package`; only each version's `deprecated` is read.
    pub fn read(package: &str, document: &[u8]) -> Result<Self, InvalidDeprecation> {
        let document: Document =
            serde_json::from_slice(document).map_err(|_| InvalidDeprecation::NotADocument)?;
        if document.name != package {
            return Err(InvalidDeprecation::AnotherPackage(document.name));
        }
        let versions = document
            .versions
            .into_iter()
            .map(|(version, metadata)| {
                let message = message(&version, &metadata["deprecated"])?;
                Ok((version, message))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            package: document.name,
            versions,
        })
    }
}

/// The message `deprecated` holds; none when it is absent or empty.
fn message(version: &str, deprecated: &Value) -> Result<Option<String>, InvalidDeprecation> {
    match deprecated {
        Value::Null => Ok(None),
        Value::String(message) if message.is_empty() => Ok(None),
        Value::String(message) if message.chars().count() > MAX_MESSAGE_CHARS => {
            Err(InvalidDeprecation::MessageTooLong(version.to_owned()))
        }
        Value::String(message) => Ok(Some(message.clone())),
        _ => Err(InvalidDeprecation::NotADocument),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// What `npm deprecate` sends for `left-pad`: the packument it read, each version as `versions`
    /// gives it, and no tarball.
    fn deprecating(versions: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "_id": "left-pad",
            "name": "left-pad",
            "dist-tags": { "latest": "1.0.0" },
            "versions": versions,
        }))
        .unwrap()
    }

    #[test]
    fn reads_each_version_s_message() {
        let document = deprecating(json!({
            "1.0.0": { "version": "1.0.0", "deprecated": "use right-pad" },
            "1.1.0": { "version": "1.1.0" },
        }));

        assert_eq!(
            Deprecation::read("left-pad", &document),
            Ok(Deprecation {
                package: "left-pad".to_owned(),
                versions: BTreeMap::from([
                    ("1.0.0".to_owned(), Some("use right-pad".to_owned())),
                    ("1.1.0".to_owned(), None),
                ]),
            })
        );
    }

    #[test]
    fn reads_an_empty_message_as_none() {
        let document = deprecating(json!({ "1.0.0": { "deprecated": "" } }));

        assert_eq!(
            Deprecation::read("left-pad", &document).map(|read| read.versions),
            Ok(BTreeMap::from([("1.0.0".to_owned(), None)]))
        );
    }

    #[test]
    fn refuses_a_message_longer_than_npm_allows() {
        let document = deprecating(json!({ "1.0.0": { "deprecated": "x".repeat(1025) } }));

        assert_eq!(
            Deprecation::read("left-pad", &document),
            Err(InvalidDeprecation::MessageTooLong("1.0.0".to_owned()))
        );
    }

    #[test]
    fn refuses_a_deprecation_of_another_package() {
        let document = deprecating(json!({}));

        assert_eq!(
            Deprecation::read("right-pad", &document),
            Err(InvalidDeprecation::AnotherPackage("left-pad".to_owned()))
        );
    }

    #[test]
    fn refuses_a_message_that_is_not_text() {
        let document = deprecating(json!({ "1.0.0": { "deprecated": true } }));

        assert_eq!(
            Deprecation::read("left-pad", &document),
            Err(InvalidDeprecation::NotADocument)
        );
    }
}

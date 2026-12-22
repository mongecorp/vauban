//! JSON read strictly: no object names a field twice, in either of the spellings protobuf's JSON
//! mapping reads it by, so every reader of the document reads the same values.

use std::collections::HashSet;
use std::fmt;

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

/// Whether `json` is a document in which no object names one field twice.
pub fn names_each_field_once(json: &[u8]) -> Result<(), serde_json::Error> {
    serde_json::from_slice::<FieldsNamedOnce>(json).map(|_| ())
}

/// A JSON document in which no object names a field twice, in either of the spellings
/// protobuf's JSON mapping reads it by.
struct FieldsNamedOnce;

impl<'de> Deserialize<'de> for FieldsNamedOnce {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(FieldsNamedOnce)
    }
}

impl<'de> Visitor<'de> for FieldsNamedOnce {
    type Value = Self;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON document")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<Self, A::Error> {
        let mut named = HashSet::new();
        while let Some(name) = fields.next_key::<String>()? {
            if !named.insert(name.replace('_', "").to_ascii_lowercase()) {
                return Err(A::Error::custom(format!("the field {name} is named twice")));
            }
            fields.next_value::<Self>()?;
        }
        Ok(self)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut elements: A) -> Result<Self, A::Error> {
        while elements.next_element::<Self>()?.is_some() {}
        Ok(self)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_str<E>(self, _: &str) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E>(self) -> Result<Self, E> {
        Ok(self)
    }
}

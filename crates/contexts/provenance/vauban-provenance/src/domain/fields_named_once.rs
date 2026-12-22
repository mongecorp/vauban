//! JSON read strictly: no object names a field twice, so every reader of the document reads the
//! same values.

use std::collections::HashSet;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

/// Whether `json` is a document in which no object names one field twice by the same name.
pub fn names_each_field_once(json: &[u8]) -> Result<(), serde_json::Error> {
    named_once(json, str::to_owned)
}

/// Whether `json` is a document in which no object names one field twice, in either of the
/// spellings protobuf's JSON mapping reads it by.
pub fn names_each_field_once_in_either_spelling(json: &[u8]) -> Result<(), serde_json::Error> {
    named_once(json, |name| name.replace('_', "").to_ascii_lowercase())
}

fn named_once(json: &[u8], field: fn(&str) -> String) -> Result<(), serde_json::Error> {
    let mut document = serde_json::Deserializer::from_slice(json);
    FieldsNamedOnce { field }.deserialize(&mut document)?;
    document.end()
}

/// A JSON document in which no object names a field twice, fields being told apart by `field`.
#[derive(Clone, Copy)]
struct FieldsNamedOnce {
    field: fn(&str) -> String,
}

impl<'de> DeserializeSeed<'de> for FieldsNamedOnce {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for FieldsNamedOnce {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a JSON document")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<(), A::Error> {
        let mut named = HashSet::new();
        while let Some(name) = fields.next_key::<String>()? {
            if !named.insert((self.field)(&name)) {
                return Err(A::Error::custom(format!("the field {name} is named twice")));
            }
            fields.next_value_seed(self)?;
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut elements: A) -> Result<(), A::Error> {
        while elements.next_element_seed(self)?.is_some() {}
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}

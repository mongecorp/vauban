//! Reads what a JSON document says it is, holding none of it but its longest string.

use std::fmt;
use std::io::{self, BufReader, ErrorKind, Read};

use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Visitor};

use crate::application::port::DeclaredType;

/// A parser keeps the string it reads and a mark for each level it is in: both are capped.
const LONGEST_STRING: usize = 16 * 1024 * 1024;
const DEEPEST_VALUE: usize = 1_000;

/// The type declared by the document `content` holds, unless reading it fails.
pub(super) fn declared_type(content: impl Read, at_most: u64) -> io::Result<DeclaredType> {
    let mut bounded = Bounded {
        content: BufReader::with_capacity(64 * 1024, content),
        left: at_most,
        nesting: Nesting::default(),
        is_past_a_bound: false,
    };
    let parsed = serde_json::from_reader::<_, OneObject>(BufReader::new(&mut bounded));
    match parsed {
        Ok(OneObject(declared)) => Ok(declared.map_or(DeclaredType::None, DeclaredType::Of)),
        Err(_) if bounded.is_past_a_bound => Ok(DeclaredType::TooLarge),
        Err(error) if error.is_io() => Err(error.into()),
        Err(_) => Ok(DeclaredType::None),
    }
}

/// Content that ends in an error past any of its bounds.
struct Bounded<R> {
    content: R,
    left: u64,
    nesting: Nesting,
    is_past_a_bound: bool,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let read = self.content.read(into)?;
        let is_within = into[..read].iter().all(|byte| self.nesting.takes(*byte));
        match self.left.checked_sub(read as u64) {
            Some(left) if is_within => self.left = left,
            _ => {
                self.is_past_a_bound = true;
                return Err(ErrorKind::FileTooLarge.into());
            }
        }
        Ok(read)
    }
}

/// Where in a document its reader is: how deep, and how far into a string.
#[derive(Default)]
struct Nesting {
    depth: usize,
    string: Option<usize>,
    is_escaped: bool,
}

impl Nesting {
    /// Goes past `byte`, and answers whether the document is still within its bounds.
    fn takes(&mut self, byte: u8) -> bool {
        match (self.string, byte) {
            (Some(_), _) if self.is_escaped => self.is_escaped = false,
            (Some(_), b'\\') => self.is_escaped = true,
            (Some(_), b'"') => self.string = None,
            (Some(length), _) => self.string = Some(length + 1),
            (None, b'"') => self.string = Some(0),
            (None, b'{' | b'[') => self.depth += 1,
            (None, b'}' | b']') => self.depth = self.depth.saturating_sub(1),
            (None, _) => {}
        }
        self.depth <= DEEPEST_VALUE && self.string.is_none_or(|length| length <= LONGEST_STRING)
    }
}

/// The `_type` of a document that is one object, if it declares one.
struct OneObject(Option<String>);

impl<'de> Deserialize<'de> for OneObject {
    fn deserialize<D: Deserializer<'de>>(document: D) -> Result<Self, D::Error> {
        document.deserialize_map(Declaring)
    }
}

struct Declaring;

impl<'de> Visitor<'de> for Declaring {
    type Value = OneObject;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("one object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut object: M) -> Result<OneObject, M::Error> {
        let mut declared = None;
        while let Some(key) = object.next_key::<String>()? {
            if key != "_type" {
                object.next_value::<IgnoredAny>()?;
            } else if declared.replace(object.next_value()?).is_some() {
                return Err(M::Error::duplicate_field("_type"));
            }
        }
        Ok(OneObject(declared))
    }
}

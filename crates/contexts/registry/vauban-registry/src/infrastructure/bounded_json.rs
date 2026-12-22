//! Reads what a JSON document says it is, holding next to nothing of it.

use std::fmt;
use std::io::{self, BufReader, ErrorKind, Read};

use serde::de::{Deserialize, Deserializer, Error, IgnoredAny, MapAccess, Visitor};

use crate::application::port::{DeclaredType, ReadThrough};

/// What a parser holds of a document it reads through: a string of the outermost object, and a mark
/// for each level it is in. Neither is this long in a document that declares a type.
const LONGEST_OUTER_STRING: usize = 64 * 1024;
const DEEPEST_VALUE: usize = 1_000;

/// The type declared by the document `content` holds, unless reading it fails.
pub(super) fn declared_type(content: impl Read, at_most: u64) -> io::Result<ReadThrough> {
    let mut bounded = Bounded {
        content: BufReader::with_capacity(64 * 1024, content),
        left: at_most,
        nesting: Nesting::default(),
        is_too_large: false,
    };
    let parsed = serde_json::from_reader::<_, OneObject>(BufReader::new(&mut bounded));
    let declared = match parsed {
        Ok(OneObject(declared)) => declared.map_or(DeclaredType::None, DeclaredType::Of),
        Err(_) if bounded.is_too_large => DeclaredType::TooLarge,
        Err(_) if bounded.nesting.is_past_a_bound() => DeclaredType::None,
        Err(error) if error.is_io() => return Err(error.into()),
        Err(_) => DeclaredType::None,
    };
    Ok(ReadThrough {
        declared,
        length: at_most - bounded.left,
    })
}

/// Content that ends in an error past any of its bounds.
struct Bounded<R> {
    content: R,
    left: u64,
    nesting: Nesting,
    is_too_large: bool,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let read = self.content.read(into)?;
        let Some(left) = self.left.checked_sub(read as u64) else {
            self.is_too_large = true;
            return Err(ErrorKind::FileTooLarge.into());
        };
        self.left = left;
        if into[..read].iter().all(|byte| self.nesting.takes(*byte)) {
            Ok(read)
        } else {
            Err(ErrorKind::InvalidData.into())
        }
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
        match self.string {
            Some(_) if byte == b'"' && !self.is_escaped => self.string = None,
            Some(length) => {
                self.string = Some(length + 1);
                self.is_escaped = byte == b'\\' && !self.is_escaped;
            }
            None => match byte {
                b'"' => self.string = Some(0),
                b'{' | b'[' => self.depth += 1,
                b'}' | b']' => self.depth = self.depth.saturating_sub(1),
                _ => {}
            },
        }
        !self.is_past_a_bound()
    }

    fn is_past_a_bound(&self) -> bool {
        let is_outer = self.depth <= 1;
        self.depth > DEEPEST_VALUE
            || is_outer
                && self
                    .string
                    .is_some_and(|length| length > LONGEST_OUTER_STRING)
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

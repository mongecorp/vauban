//! Versions in the order Maven's `ComparableVersion` puts them: items split on `.`, `-` and
//! digit/letter transitions, each hyphen and transition opening a sub-list, null items trimmed
//! from the end of every list, known qualifiers ranked.

use std::cmp::Ordering;

use super::{MAX_ORDERED_VERSION_LENGTH, VersionOrdering, compare_digits};

const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const RELEASE: usize = 5;

#[derive(Debug)]
enum Item {
    Number(String),
    Qualifier(String),
    List(Vec<Item>),
}

pub struct Maven;

/// The characters Maven's model validator refuses in a version.
const BANNED_CHARACTERS: [char; 9] = ['\\', '/', ':', '"', '<', '>', '|', '?', '*'];

impl VersionOrdering for Maven {
    fn compare(&self, left: &str, right: &str) -> Ordering {
        compare_lists(&parse(ordered_part(left)), &parse(ordered_part(right)))
    }

    /// A constant, without the characters the model validator refuses.
    fn follows_the_rules(&self, version: &str) -> bool {
        !version.contains("${") && !version.contains(BANNED_CHARACTERS)
    }
}

/// The part of `version` that is ordered, cut on a character, never inside one.
fn ordered_part(version: &str) -> &str {
    version
        .char_indices()
        .nth(MAX_ORDERED_VERSION_LENGTH)
        .map_or(version, |(end, _)| &version[..end])
}

/// An item while parsing: a list is named by its place among the lists opened so far.
enum Parsed {
    Number(String),
    Qualifier(String),
    List(usize),
}

/// The lists a version opens as it is read, the first one the version itself.
struct Lists {
    lists: Vec<Vec<Parsed>>,
    current: usize,
}

impl Lists {
    fn push(&mut self, item: Parsed) {
        self.lists[self.current].push(item);
    }

    fn open(&mut self) {
        self.lists.push(Vec::new());
        let opened = self.lists.len() - 1;
        self.push(Parsed::List(opened));
        self.current = opened;
    }

    fn is_current_empty(&self) -> bool {
        self.lists[self.current].is_empty()
    }
}

fn parse(version: &str) -> Vec<Item> {
    let characters: Vec<char> = version.to_lowercase().chars().collect();
    let text = |start: usize, end: usize| characters[start..end].iter().collect::<String>();
    let mut lists = Lists {
        lists: vec![Vec::new()],
        current: 0,
    };
    let mut is_digit = false;
    let mut start = 0;
    for (index, &character) in characters.iter().enumerate() {
        match character {
            '.' | '-' => {
                lists.push(match index == start {
                    true => Parsed::Number("0".to_owned()),
                    false => item(is_digit, &text(start, index)),
                });
                start = index + 1;
                if character == '-' {
                    lists.open();
                }
            }
            _ if character.is_ascii_digit() => {
                if !is_digit && index > start {
                    if !lists.is_current_empty() {
                        lists.open();
                    }
                    lists.push(Parsed::Qualifier(qualifier(&text(start, index), true)));
                    start = index;
                    lists.open();
                }
                is_digit = true;
            }
            _ => {
                if is_digit && index > start {
                    lists.push(item(true, &text(start, index)));
                    start = index;
                    lists.open();
                }
                is_digit = false;
            }
        }
    }
    if characters.len() > start {
        if !is_digit && !lists.is_current_empty() {
            lists.open();
        }
        lists.push(item(is_digit, &text(start, characters.len())));
    }
    let mut lists = lists.lists;
    for list in (0..lists.len()).rev() {
        trim_nulls(&mut lists, list);
    }
    built(&mut lists, 0)
}

fn item(is_digit: bool, text: &str) -> Parsed {
    match is_digit {
        true => Parsed::Number(text.to_owned()),
        false => Parsed::Qualifier(qualifier(text, false)),
    }
}

fn qualifier(text: &str, is_followed_by_digit: bool) -> String {
    let canonical = match (text, is_followed_by_digit) {
        ("a", true) => "alpha",
        ("b", true) => "beta",
        ("m", true) => "milestone",
        ("cr", _) => "rc",
        ("final" | "ga" | "release", _) => "",
        (other, _) => other,
    };
    canonical.to_owned()
}

/// Removes the null items of `list` from its end, passing over the sub-lists that are not null;
/// every list opened after it is trimmed already.
fn trim_nulls(lists: &mut [Vec<Parsed>], list: usize) {
    for index in (0..lists[list].len()).rev() {
        let is_null = match &lists[list][index] {
            Parsed::Number(digits) => digits.bytes().all(|digit| digit == b'0'),
            Parsed::Qualifier(text) => text.is_empty(),
            Parsed::List(sub_list) => lists[*sub_list].is_empty(),
        };
        if is_null {
            lists[list].remove(index);
        } else if !matches!(lists[list][index], Parsed::List(_)) {
            break;
        }
    }
}

fn built(lists: &mut [Vec<Parsed>], list: usize) -> Vec<Item> {
    std::mem::take(&mut lists[list])
        .into_iter()
        .map(|parsed| match parsed {
            Parsed::Number(digits) => Item::Number(digits),
            Parsed::Qualifier(text) => Item::Qualifier(text),
            Parsed::List(sub_list) => Item::List(built(lists, sub_list)),
        })
        .collect()
}

fn compare_lists(left: &[Item], right: &[Item]) -> Ordering {
    let length = left.len().max(right.len());
    (0..length)
        .map(|index| match (left.get(index), right.get(index)) {
            (Some(left), right) => compare(left, right),
            (None, Some(right)) => compare(right, None).reverse(),
            (None, None) => Ordering::Equal,
        })
        .find(|ordering| ordering.is_ne())
        .unwrap_or(Ordering::Equal)
}

/// `left` against `right`, or against the padding a shorter list reads as where it is none.
fn compare(left: &Item, right: Option<&Item>) -> Ordering {
    match (left, right) {
        (Item::Number(digits), None) => compare_digits(digits.as_bytes(), b"0"),
        (Item::Number(left), Some(Item::Number(right))) => {
            compare_digits(left.as_bytes(), right.as_bytes())
        }
        (Item::Number(_), Some(_)) => Ordering::Greater,
        (Item::Qualifier(text), None) => qualifier_rank(text).cmp(&(RELEASE, "")),
        (Item::Qualifier(left), Some(Item::Qualifier(right))) => {
            qualifier_rank(left).cmp(&qualifier_rank(right))
        }
        (Item::Qualifier(_), Some(_)) => Ordering::Less,
        (Item::List(items), None) => items
            .iter()
            .map(|item| compare(item, None))
            .find(|ordering| ordering.is_ne())
            .unwrap_or(Ordering::Equal),
        (Item::List(_), Some(Item::Number(_))) => Ordering::Less,
        (Item::List(_), Some(Item::Qualifier(_))) => Ordering::Greater,
        (Item::List(left), Some(Item::List(right))) => compare_lists(left, right),
    }
}

/// A known qualifier by its place among them, then any other after them, alphabetically.
fn qualifier_rank(text: &str) -> (usize, &str) {
    match QUALIFIERS.iter().position(|known| *known == text) {
        Some(index) => (index, ""),
        None => (QUALIFIERS.len(), text),
    }
}

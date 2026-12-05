//! The POM reference's version order specification: tokens split on `.`, `-` and
//! digit/letter transitions, trailing nulls trimmed at each hyphen, known qualifiers ranked.

use std::cmp::Ordering;

use super::VersionOrdering;

const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const RELEASE: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Separator {
    Dot,
    Hyphen,
}

#[derive(Debug, Clone)]
enum Value {
    Number(String),
    Qualifier(String),
}

#[derive(Debug, Clone)]
struct Token {
    separator: Separator,
    value: Value,
}

pub struct Maven;

impl VersionOrdering for Maven {
    fn compare(&self, left: &str, right: &str) -> Ordering {
        let left = tokenize(left);
        let right = tokenize(right);
        let length = left.len().max(right.len());
        (0..length)
            .map(|index| rank(left.get(index)).cmp(&rank(right.get(index))))
            .find(|ordering| ordering.is_ne())
            .unwrap_or(Ordering::Equal)
    }
}

fn tokenize(version: &str) -> Vec<Token> {
    let version = version.to_lowercase();
    let mut tokens = Vec::new();
    let mut separator = Separator::Dot;
    let mut current = String::new();
    for character in version.chars() {
        match character {
            '.' | '-' => {
                tokens.push(token(separator, &current, false));
                current.clear();
                separator = if character == '.' {
                    Separator::Dot
                } else {
                    Separator::Hyphen
                };
            }
            _ => {
                let is_transition = current
                    .chars()
                    .last()
                    .is_some_and(|last| last.is_ascii_digit() != character.is_ascii_digit());
                if is_transition {
                    tokens.push(token(separator, &current, character.is_ascii_digit()));
                    current.clear();
                    separator = Separator::Hyphen;
                }
                current.push(character);
            }
        }
    }
    tokens.push(token(separator, &current, false));
    trim_nulls(tokens)
}

fn token(separator: Separator, text: &str, is_followed_by_digit: bool) -> Token {
    let value = if text.is_empty() {
        Value::Number("0".to_owned())
    } else if text.bytes().all(|c| c.is_ascii_digit()) {
        Value::Number(text.to_owned())
    } else {
        Value::Qualifier(canonical_qualifier(text, is_followed_by_digit).to_owned())
    };
    Token { separator, value }
}

fn canonical_qualifier(text: &str, is_followed_by_digit: bool) -> &str {
    match (text, is_followed_by_digit) {
        ("a", true) => "alpha",
        ("b", true) => "beta",
        ("m", true) => "milestone",
        ("cr", _) => "rc",
        ("final" | "ga" | "release", _) => "",
        (other, _) => other,
    }
}

/// Trailing nulls go first, then the nulls before each remaining hyphen, from end to start.
fn trim_nulls(mut tokens: Vec<Token>) -> Vec<Token> {
    let mut end = tokens.len();
    loop {
        while end > 0 && is_null(&tokens[end - 1]) {
            tokens.remove(end - 1);
            end -= 1;
        }
        match tokens[..end]
            .iter()
            .rposition(|token| token.separator == Separator::Hyphen)
        {
            Some(hyphen) => end = hyphen,
            None => return tokens,
        }
    }
}

fn is_null(token: &Token) -> bool {
    match &token.value {
        Value::Number(digits) => digits.bytes().all(|c| c == b'0'),
        Value::Qualifier(text) => text.is_empty(),
    }
}

/// Every token on one scale, padding included, so that the order is total.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Rank<'a> {
    PreRelease(usize),
    Release,
    PostRelease(usize, &'a str),
    HyphenNumber(usize, &'a [u8]),
    DotNumber(usize, &'a [u8]),
}

/// `.qualifier = -qualifier < -number < .number`; padding and `""` are the release.
fn rank(token: Option<&Token>) -> Rank<'_> {
    let Some(token) = token else {
        return Rank::Release;
    };
    match (&token.value, token.separator) {
        (Value::Qualifier(text), _) => match qualifier_rank(text) {
            (index, _) if index < RELEASE => Rank::PreRelease(index),
            (RELEASE, _) => Rank::Release,
            (index, text) => Rank::PostRelease(index, text),
        },
        (Value::Number(digits), Separator::Hyphen) => {
            let digits = significant_digits(digits);
            Rank::HyphenNumber(digits.len(), digits)
        }
        (Value::Number(digits), Separator::Dot) => {
            let digits = significant_digits(digits);
            Rank::DotNumber(digits.len(), digits)
        }
    }
}

fn significant_digits(digits: &str) -> &[u8] {
    digits.trim_start_matches('0').as_bytes()
}

fn qualifier_rank(text: &str) -> (usize, &str) {
    match QUALIFIERS.iter().position(|known| *known == text) {
        Some(index) => (index, ""),
        None => (QUALIFIERS.len(), text),
    }
}

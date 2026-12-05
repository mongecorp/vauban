//! The POM reference's version order specification: tokens split on `.`, `-` and
//! digit/letter transitions, trailing nulls trimmed at each hyphen, known qualifiers ranked.

use std::cmp::Ordering;

use super::{VersionOrdering, compare_digits};

const QUALIFIERS: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];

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
            .map(|index| match (left.get(index), right.get(index)) {
                (Some(left), Some(right)) => compare_tokens(left, right),
                (Some(left), None) => compare_tokens(left, &null_like(left)),
                (None, Some(right)) => compare_tokens(&null_like(right), right),
                (None, None) => Ordering::Equal,
            })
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

fn null_like(token: &Token) -> Token {
    let value = match token.value {
        Value::Number(_) => Value::Number("0".to_owned()),
        Value::Qualifier(_) => Value::Qualifier(String::new()),
    };
    Token {
        separator: token.separator,
        value,
    }
}

/// `.qualifier = -qualifier < -number < .number` when kinds or separators differ.
fn compare_tokens(left: &Token, right: &Token) -> Ordering {
    match (&left.value, &right.value) {
        (Value::Number(left_digits), Value::Number(right_digits))
            if left.separator == right.separator =>
        {
            compare_digits(left_digits.as_bytes(), right_digits.as_bytes())
        }
        (Value::Qualifier(left_text), Value::Qualifier(right_text)) => {
            qualifier_rank(left_text).cmp(&qualifier_rank(right_text))
        }
        _ => kind_rank(left).cmp(&kind_rank(right)),
    }
}

fn kind_rank(token: &Token) -> u8 {
    match (&token.value, token.separator) {
        (Value::Qualifier(_), _) => 0,
        (Value::Number(_), Separator::Hyphen) => 1,
        (Value::Number(_), Separator::Dot) => 2,
    }
}

fn qualifier_rank(text: &str) -> (usize, &str) {
    match QUALIFIERS.iter().position(|known| *known == text) {
        Some(index) => (index, ""),
        None => (QUALIFIERS.len(), text),
    }
}

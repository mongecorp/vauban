//! apk-tools' token comparison: `digits{.digits}[letter]{_suffix[n]}[-rN]`.

use std::cmp::Ordering;

use super::VersionOrdering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
/// Declaration order is precedence: where two versions part, the later token sorts first.
enum Token {
    DigitOrZero,
    Digit,
    Letter,
    Suffix,
    SuffixNumber,
    RevisionNumber,
    End,
    Invalid,
}

const PRE_SUFFIXES: [&str; 4] = ["alpha", "beta", "pre", "rc"];
const POST_SUFFIXES: [&str; 5] = ["cvs", "svn", "git", "hg", "p"];

struct Cursor<'a> {
    rest: &'a [u8],
    token: Token,
}

impl<'a> Cursor<'a> {
    fn new(version: &'a str) -> Self {
        Cursor {
            rest: version.as_bytes(),
            token: Token::Digit,
        }
    }

    fn advance_token(&mut self) {
        let previous = self.token;
        let mut next = Token::Invalid;
        match self.rest.first() {
            None | Some(0) => next = Token::End,
            Some(c)
                if matches!(previous, Token::Digit | Token::DigitOrZero)
                    && c.is_ascii_lowercase() =>
            {
                next = Token::Letter
            }
            Some(c) if previous == Token::Letter && c.is_ascii_digit() => next = Token::Digit,
            Some(c) if previous == Token::Suffix && c.is_ascii_digit() => {
                next = Token::SuffixNumber
            }
            Some(&c) => {
                match c {
                    b'.' => next = Token::DigitOrZero,
                    b'_' => next = Token::Suffix,
                    b'-' if self.rest.get(1) == Some(&b'r')
                        && !self.rest.get(2).is_some_and(u8::is_ascii_lowercase) =>
                    {
                        next = Token::RevisionNumber;
                        self.rest = &self.rest[1..];
                    }
                    _ => {}
                }
                self.rest = &self.rest[1..];
            }
        }
        let is_allowed_regression = matches!(
            (next, previous),
            (Token::DigitOrZero, Token::Digit)
                | (Token::Suffix, Token::SuffixNumber)
                | (Token::Digit, Token::Letter)
        );
        if next < previous && !is_allowed_regression {
            next = Token::Invalid;
        }
        self.token = next;
    }

    /// Whether what is left begins the value its token reads: a part after `.` and a revision
    /// have a digit, a suffix has a name.
    fn starts_its_value(&self) -> bool {
        match self.token {
            Token::DigitOrZero | Token::RevisionNumber => {
                self.rest.first().is_some_and(u8::is_ascii_digit)
            }
            Token::Suffix => !self.rest.is_empty(),
            _ => true,
        }
    }

    fn take_value(&mut self) -> i64 {
        if self.rest.is_empty() {
            self.token = Token::End;
            return 0;
        }
        let consumed;
        let mut forced_next = None;
        let value: i64 = match self.token {
            Token::DigitOrZero if self.rest[0] == b'0' => {
                consumed = self.rest.iter().take_while(|&&c| c == b'0').count();
                forced_next = Some(Token::Digit);
                -(consumed as i64)
            }
            Token::DigitOrZero | Token::Digit | Token::SuffixNumber | Token::RevisionNumber => {
                let digits = self.rest.iter().take_while(|c| c.is_ascii_digit()).count();
                consumed = digits;
                self.rest[..digits].iter().fold(0i64, |value, c| {
                    value.saturating_mul(10).saturating_add(i64::from(c - b'0'))
                })
            }
            Token::Letter => {
                consumed = 1;
                i64::from(self.rest[0])
            }
            Token::Suffix => match suffix_value(self.rest) {
                Some((value, length)) => {
                    consumed = length;
                    value
                }
                None => {
                    self.token = Token::Invalid;
                    return -1;
                }
            },
            _ => {
                self.token = Token::Invalid;
                return -1;
            }
        };
        self.rest = &self.rest[consumed..];
        if self.rest.is_empty() {
            self.token = Token::End;
        } else if let Some(token) = forced_next {
            self.token = token;
        } else {
            self.advance_token();
        }
        value
    }
}

/// Pre-release suffixes are negative so they sort before the bare version; post-release positive.
fn suffix_value(rest: &[u8]) -> Option<(i64, usize)> {
    if let Some(index) = PRE_SUFFIXES
        .iter()
        .position(|s| rest.starts_with(s.as_bytes()))
    {
        return Some((
            index as i64 - PRE_SUFFIXES.len() as i64,
            PRE_SUFFIXES[index].len(),
        ));
    }
    POST_SUFFIXES
        .iter()
        .position(|s| rest.starts_with(s.as_bytes()))
        .map(|index| (index as i64, POST_SUFFIXES[index].len()))
}

pub struct Apk;

impl VersionOrdering for Apk {
    fn compare(&self, left: &str, right: &str) -> Ordering {
        let mut left = Cursor::new(left);
        let mut right = Cursor::new(right);
        let (mut left_value, mut right_value) = (0, 0);
        while left.token == right.token
            && left.token != Token::End
            && left.token != Token::Invalid
            && left_value == right_value
        {
            left_value = left.take_value();
            right_value = right.take_value();
        }
        if left_value != right_value {
            return left_value.cmp(&right_value);
        }
        let (left_token, right_token) = (left.token, right.token);
        if left_token == right_token {
            return Ordering::Equal;
        }
        if left_token == Token::Suffix && left.take_value() < 0 {
            return Ordering::Less;
        }
        if right_token == Token::Suffix && right.take_value() < 0 {
            return Ordering::Greater;
        }
        right_token.cmp(&left_token)
    }

    /// As apk's grammar: a digit first, its tokens read to the end, none out of order, each
    /// starting with what it reads, and one revision at most.
    fn follows_the_rules(&self, version: &str) -> bool {
        if !version.starts_with(|c: char| c.is_ascii_digit()) {
            return false;
        }
        let mut cursor = Cursor::new(version);
        let mut previous = None;
        while !matches!(cursor.token, Token::End | Token::Invalid) {
            let is_second_revision =
                cursor.token == Token::RevisionNumber && previous == Some(Token::RevisionNumber);
            if is_second_revision || !cursor.starts_its_value() {
                return false;
            }
            previous = Some(cursor.token);
            cursor.take_value();
        }
        cursor.token == Token::End
    }
}

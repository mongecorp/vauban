use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::alphabet;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use serde::Deserialize;

use super::{PrincipalName, TokenSecret};

/// The name of a Kubernetes Secret: a DNS subdomain, so that it names one folder and no path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SecretName(String);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "a Secret's name holds lowercase letters, digits, `-` and `.`, starts and ends with a letter or a \
     digit, and is 253 characters long at most"
)]
pub struct InvalidSecretName;

/// How `auth` is encoded, whether its padding was kept or not.
const AUTH: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

const LONGEST_SECRET_NAME: usize = 253;

impl FromStr for SecretName {
    type Err = InvalidSecretName;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let is_plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
        let is_a_label = |label: &str| {
            let bytes = label.as_bytes();
            bytes.iter().all(|byte| is_plain(*byte) || *byte == b'-')
                && bytes.first().is_some_and(|byte| is_plain(*byte))
                && bytes.last().is_some_and(|byte| is_plain(*byte))
        };
        if text.len() > LONGEST_SECRET_NAME || !text.split('.').all(is_a_label) {
            return Err(InvalidSecretName);
        }
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Why a pull Secret gives an account no token, never repeating what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NoTokenInSecret {
    #[error("is not a `kubernetes.io/dockerconfigjson` one that can be read")]
    Unreadable,
    #[error("holds no entry whose user name is the account's")]
    NoEntry,
    #[error("holds different passwords for the account")]
    SeveralPasswords,
    #[error(
        "holds a password that is no token Vauban accepts: a token is 32 random bytes in URL-safe \
         base64, which another password of 43 characters usually is not; make one with \
         `openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`"
    )]
    Weak,
}

#[derive(Deserialize)]
struct PullSecret {
    auths: BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(default)]
    auth: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

impl Entry {
    /// Its user name and password, from `auth` where it is given, as a cluster reads it; none where
    /// that cannot be read.
    fn credentials(self) -> Option<(String, String)> {
        if self.auth.is_empty() {
            return Some((self.username, self.password));
        }
        let decoded = String::from_utf8(AUTH.decode(self.auth).ok()?).ok()?;
        let (username, password) = decoded.split_once(':')?;
        Some((username.to_owned(), password.to_owned()))
    }
}

/// The token `text`, what a pull Secret holds, gives `account`, whichever registry it is given for.
pub fn token_in_pull_secret(
    text: &str,
    account: &PrincipalName,
) -> Result<TokenSecret, NoTokenInSecret> {
    let secret: PullSecret = serde_json::from_str(text).map_err(|_| NoTokenInSecret::Unreadable)?;
    let account = account.to_string();
    let mut passwords = Vec::new();
    for (username, password) in secret.auths.into_values().filter_map(Entry::credentials) {
        if username == account && !passwords.contains(&password) {
            passwords.push(password);
        }
    }
    match passwords.as_slice() {
        [] => Err(NoTokenInSecret::NoEntry),
        [password] => strong(password, &account).ok_or(NoTokenInSecret::Weak),
        _ => Err(NoTokenInSecret::SeveralPasswords),
    }
}

/// The token `password` is, unless anybody could guess it: one character repeated, or the
/// account's own name.
fn strong(password: &str, account: &str) -> Option<TokenSecret> {
    let mut characters = password.chars();
    let first = characters.next()?;
    let is_one_repeated = characters.all(|character| character == first);
    if is_one_repeated || password == account {
        return None;
    }
    TokenSecret::from_text(password)
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    use super::*;

    fn account() -> PrincipalName {
        "cluster".parse().unwrap()
    }

    fn encoded(username: &str, password: &str) -> serde_json::Value {
        json!({ "auth": STANDARD.encode(format!("{username}:{password}")) })
    }

    fn read(auths: serde_json::Value) -> Result<TokenSecret, NoTokenInSecret> {
        token_in_pull_secret(&json!({ "auths": auths }).to_string(), &account())
    }

    #[test]
    fn reads_the_password_of_the_entry_named_as_the_account() {
        let token = TokenSecret::generate();

        let read = read(json!({
            "ghcr.io": encoded("somebody", "else"),
            "vauban.example": encoded("cluster", &token.to_text()),
        }));

        assert_eq!(read, Ok(token));
    }

    #[test]
    fn reads_a_user_name_and_a_password_written_apart() {
        let token = TokenSecret::generate();

        let read = read(json!({
            "vauban.example": { "username": "cluster", "password": token.to_text() },
        }));

        assert_eq!(read, Ok(token));
    }

    #[test]
    fn reads_one_token_given_for_two_registries() {
        let token = TokenSecret::generate();

        let read = read(json!({
            "vauban.example": encoded("cluster", &token.to_text()),
            "vauban.internal": encoded("cluster", &token.to_text()),
        }));

        assert_eq!(read, Ok(token));
    }

    #[test]
    fn refuses_two_passwords_for_the_account() {
        let two = json!({
            "vauban.example": encoded("cluster", &TokenSecret::generate().to_text()),
            "vauban.internal": encoded("cluster", &TokenSecret::generate().to_text()),
        });

        assert_eq!(read(two), Err(NoTokenInSecret::SeveralPasswords));
    }

    #[test]
    fn refuses_a_secret_with_no_entry_for_the_account() {
        let another = json!({ "vauban.example": encoded("ci", "a-password") });

        assert_eq!(
            [read(another), read(json!({}))],
            [Err(NoTokenInSecret::NoEntry), Err(NoTokenInSecret::NoEntry)]
        );
    }

    #[test]
    fn refuses_a_password_somebody_could_guess() {
        let guessed = ["", "hunter2", &"A".repeat(43)];

        let read = guessed.map(|password| read(json!({ "v": encoded("cluster", password) })));

        assert_eq!(read, [const { Err(NoTokenInSecret::Weak) }; 3]);
    }

    #[test]
    fn says_what_makes_a_token_of_a_password_as_long_as_one() {
        let generated = "Z".to_owned() + &"a7".repeat(21);

        let refused = read(json!({ "v": encoded("cluster", &generated) })).unwrap_err();

        let said = refused.to_string();
        assert_eq!(generated.len(), 43);
        assert!(
            said.contains("32 random bytes") && said.contains("openssl"),
            "{said}"
        );
    }

    #[test]
    fn passes_over_the_entries_it_cannot_read() {
        let token = TokenSecret::generate();

        let read = read(json!({
            "ghcr.io": { "auth": "%%%" },
            "quay.io": { "identitytoken": "theirs" },
            "vauban.example": encoded("cluster", &token.to_text()),
        }));

        assert_eq!(read, Ok(token));
    }

    #[test]
    fn reads_an_entry_encoded_without_its_padding() {
        let token = TokenSecret::generate();
        let padded = STANDARD.encode(format!("ci:{}", token.to_text()));
        let auth = padded.trim_end_matches('=');
        let text = json!({ "auths": { "v": { "auth": auth } } }).to_string();

        assert_ne!(auth, padded);
        assert_eq!(
            token_in_pull_secret(&text, &"ci".parse().unwrap()),
            Ok(token)
        );
    }

    #[test]
    fn refuses_the_account_s_own_name() {
        let named = "cluster-of-the-platform-team-in-europe-west".to_owned();
        let account: PrincipalName = named.parse().unwrap();
        let text = json!({ "auths": { "v": encoded(&named, &named) } }).to_string();

        assert_eq!(named.len(), 43);
        assert_eq!(
            token_in_pull_secret(&text, &account),
            Err(NoTokenInSecret::Weak)
        );
    }

    #[test]
    fn repeats_nothing_of_a_secret_it_cannot_read() {
        let password = TokenSecret::generate().to_text();
        let unreadable = [
            password.clone(),
            json!({ "auths": password }).to_string(),
            json!({ "auths": { "v": { "auth": password } } }).to_string(),
        ];

        let said = unreadable.map(|text| {
            let refused = token_in_pull_secret(&text, &account()).unwrap_err();
            format!("{refused} {refused:?}").contains(&password)
        });

        assert_eq!(said, [false; 3]);
    }

    #[test]
    fn a_secret_s_name_is_one_kubernetes_accepts_and_never_a_path() {
        let accepted =
            ["vauban-pull", "team.pull-1"].map(|name| name.parse::<SecretName>().is_ok());
        let refused = [
            "",
            "..",
            "../etc",
            "a/b",
            "Vauban",
            "-pull",
            "pull.",
            &"a".repeat(254),
        ]
        .map(|name| name.parse::<SecretName>().is_err());

        assert_eq!((accepted, refused), ([true; 2], [true; 8]));
    }
}

//! The Pwned Passwords range API: only the first five hex characters of the password's SHA-1 are
//! sent, the answer is padded, and the match is made here (VADR-030).

use std::time::Duration;

use sha1::{Digest, Sha1};

use crate::application::BreachedPasswords;
use crate::domain::Password;

/// How long the corpus is waited for before the estimator alone decides.
const LONGEST_WAIT: Duration = Duration::from_secs(2);

pub struct PwnedPasswordsRange {
    client: reqwest::Client,
    base: String,
}

impl PwnedPasswordsRange {
    /// Over the range endpoint at `base`, such as `https://api.pwnedpasswords.com`.
    pub fn new(base: &str) -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(LONGEST_WAIT)
                .build()
                .expect("a client with a timeout builds"),
            base: base.trim_end_matches('/').to_owned(),
        }
    }

    async fn suffixes(&self, prefix: &str) -> Option<String> {
        let response = self
            .client
            .get(format!("{}/range/{prefix}", self.base))
            .header("Add-Padding", "true")
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?;
        response.text().await.ok()
    }
}

impl BreachedPasswords for PwnedPasswordsRange {
    async fn is_breached(&self, password: &Password) -> Option<bool> {
        let hex: String = Sha1::digest(password.expose().as_bytes())
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect();
        let (prefix, suffix) = hex.split_at(5);
        let answer = self.suffixes(prefix).await?;
        Some(answer.lines().any(|line| is_breach_of(line, suffix)))
    }
}

/// Whether a `SUFFIX:COUNT` line names `suffix` as seen in a breach; padding lines count zero.
fn is_breach_of(line: &str, suffix: &str) -> bool {
    line.trim().split_once(':').is_some_and(|(listed, count)| {
        listed.eq_ignore_ascii_case(suffix) && count.trim().parse::<u64>().is_ok_and(|n| n > 0)
    })
}

/// An install that asks no corpus: the estimator alone decides.
pub struct NoBreachCheck;

impl BreachedPasswords for NoBreachCheck {
    async fn is_breached(&self, _: &Password) -> Option<bool> {
        None
    }
}

/// A corpus the operator may or may not have named.
impl<C: BreachedPasswords> BreachedPasswords for Option<C> {
    async fn is_breached(&self, password: &Password) -> Option<bool> {
        match self {
            Some(corpus) => corpus.is_breached(password).await,
            None => None,
        }
    }
}

use super::Password;

/// Characters a chosen password has at least, counted as code points (VADR-030).
pub const SHORTEST_CHOSEN_PASSWORD: usize = 15;

/// Bytes of password checked at most, chosen or signed in with; a longer one is refused unhashed.
pub const LONGEST_PASSWORD: usize = 1024;

/// A password a person chose and the policy accepted.
#[derive(Debug, Clone)]
pub struct ChosenPassword(Password);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WeakPassword {
    #[error("a password has at least {SHORTEST_CHOSEN_PASSWORD} characters")]
    TooShort,
    #[error("a password has at most {LONGEST_PASSWORD} bytes")]
    TooLong,
    #[error("this password would be among the first an attacker tries")]
    Guessable { suggestions: Vec<String> },
    #[error("this password is known from a breach")]
    Breached,
}

impl ChosenPassword {
    /// Accepts `password` if it is long enough and not guessable, penalising `own_words` — the
    /// person's name, the install's host — as an attacker who knows them would.
    pub fn new(password: Password, own_words: &[&str]) -> Result<Self, WeakPassword> {
        let text = password.expose();
        if text.len() > LONGEST_PASSWORD {
            return Err(WeakPassword::TooLong);
        }
        if text.chars().count() < SHORTEST_CHOSEN_PASSWORD {
            return Err(WeakPassword::TooShort);
        }
        let estimate = zxcvbn::zxcvbn(text, own_words);
        if estimate.score() < zxcvbn::Score::Four {
            return Err(WeakPassword::Guessable {
                suggestions: suggestions(&estimate),
            });
        }
        Ok(Self(password))
    }

    /// Refuses the password after all, once a breach corpus says it holds it.
    pub fn unless_breached(self, is_breached: Option<bool>) -> Result<Self, WeakPassword> {
        match is_breached {
            Some(true) => Err(WeakPassword::Breached),
            Some(false) | None => Ok(self),
        }
    }

    pub fn password(&self) -> &Password {
        &self.0
    }

    pub fn into_password(self) -> Password {
        self.0
    }
}

fn suggestions(estimate: &zxcvbn::Entropy) -> Vec<String> {
    estimate
        .feedback()
        .map(|feedback| {
            feedback
                .suggestions()
                .iter()
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choose(text: &str, own_words: &[&str]) -> Result<ChosenPassword, WeakPassword> {
        ChosenPassword::new(Password::new(text.to_owned()), own_words)
    }

    #[test]
    fn accepts_a_long_passphrase_of_unrelated_words() {
        assert!(choose("violet tractor mumbles quietly", &[]).is_ok());
    }

    #[test]
    fn refuses_a_password_shorter_than_fifteen_characters() {
        assert_eq!(
            choose("qX7#pL9!vR2@kM", &[]).unwrap_err(),
            WeakPassword::TooShort
        );
    }

    #[test]
    fn counts_characters_not_bytes() {
        assert_eq!(
            choose("ŝĉĵĝĥŭéèàçœæøå", &[]).unwrap_err(),
            WeakPassword::TooShort
        );
    }

    #[test]
    fn refuses_a_password_longer_than_sign_in_accepts() {
        let long = "violet tractor ".repeat(80);
        assert_eq!(choose(&long, &[]).unwrap_err(), WeakPassword::TooLong);
    }

    #[test]
    fn refuses_a_common_word_dressed_with_a_capital_digits_and_a_symbol() {
        assert!(matches!(
            choose("Password12345678!", &[]),
            Err(WeakPassword::Guessable { .. })
        ));
    }

    #[test]
    fn refuses_a_password_a_breach_corpus_holds() {
        let chosen = choose("violet tractor mumbles quietly", &[]).unwrap();
        assert_eq!(
            chosen.unless_breached(Some(true)).unwrap_err(),
            WeakPassword::Breached
        );
    }

    #[test]
    fn a_corpus_that_could_not_be_asked_decides_nothing() {
        let chosen = choose("violet tractor mumbles quietly", &[]).unwrap();
        assert!(chosen.unless_breached(None).is_ok());
    }

    #[test]
    fn refuses_a_keyboard_walk() {
        assert!(matches!(
            choose("qwertyuiopasdfgh", &[]),
            Err(WeakPassword::Guessable { .. })
        ));
    }

    #[test]
    fn refuses_a_password_made_of_the_person_s_own_name() {
        assert!(matches!(
            choose("jordanlee-jordanlee", &["jordanlee"]),
            Err(WeakPassword::Guessable { .. })
        ));
    }
}

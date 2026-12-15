use std::str::FromStr;

/// What configuration asks of a repository beyond its kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepositoryRules {
    /// A tag, once set, never points at another manifest: a released repository.
    pub is_immutable: bool,
    /// Manifests pushed within this many days are kept.
    pub keep_days: Option<u32>,
    /// The most recently pushed manifests, this many of them, are kept.
    pub keep_last: Option<u32>,
    /// Bytes the repository may hold; a write past it is refused.
    pub quota: Option<u64>,
    /// Whether it enforces policy, as declared; none leaves it to the screen.
    pub enforcement: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a repository rule")]
pub struct UnknownRule(pub String);

const BINARY_UNITS: [(&str, u64); 4] = [
    ("KiB", 1 << 10),
    ("MiB", 1 << 20),
    ("GiB", 1 << 30),
    ("TiB", 1 << 40),
];

/// Bytes, written plainly or in a binary unit: `512`, `2KiB`, `50GiB`.
fn bytes(text: &str) -> Option<u64> {
    let (number, unit) = BINARY_UNITS
        .iter()
        .find_map(|(suffix, unit)| Some((text.strip_suffix(suffix)?, *unit)))
        .unwrap_or((text, 1));
    number.parse::<u64>().ok()?.checked_mul(unit)
}

impl RepositoryRules {
    /// Applies one `;`-separated rule from a declaration.
    fn with(mut self, rule: &str) -> Result<Self, UnknownRule> {
        let unknown = || UnknownRule(rule.to_owned());
        match rule.split_once('=') {
            None if rule == "immutable" => self.is_immutable = true,
            None if rule == "enforce" => self.enforcement = Some(true),
            Some(("enforce", "off")) => self.enforcement = Some(false),
            Some(("keep-days", days)) => {
                self.keep_days = Some(days.parse().map_err(|_| unknown())?)
            }
            Some(("keep-last", count)) => {
                self.keep_last = Some(count.parse().map_err(|_| unknown())?);
            }
            Some(("quota", size)) => self.quota = Some(bytes(size).ok_or_else(unknown)?),
            _ => return Err(unknown()),
        }
        Ok(self)
    }
}

impl FromStr for RepositoryRules {
    type Err = UnknownRule;

    /// The rules a declaration lists after its first `;`, separated by `;`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.split(';')
            .filter(|rule| !rule.is_empty())
            .try_fold(Self::default(), Self::with)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repository_without_rules_lets_its_tags_move() {
        assert!(!"".parse::<RepositoryRules>().unwrap().is_immutable);
    }

    #[test]
    fn the_immutable_rule_pins_every_tag() {
        assert!("immutable".parse::<RepositoryRules>().unwrap().is_immutable);
    }

    #[test]
    fn retention_keeps_artefacts_by_age_and_by_count() {
        let rules: RepositoryRules = "keep-days=30;keep-last=10".parse().unwrap();
        assert_eq!(rules.keep_days, Some(30));
        assert_eq!(rules.keep_last, Some(10));
    }

    #[test]
    fn a_quota_is_written_in_bytes_or_binary_units() {
        let quota = |text: &str| text.parse::<RepositoryRules>().unwrap().quota;
        assert_eq!(quota("quota=512"), Some(512));
        assert_eq!(quota("quota=2KiB"), Some(2 * 1024));
        assert_eq!(quota("quota=50GiB"), Some(50 * 1024 * 1024 * 1024));
        assert_eq!(quota("quota=1TiB"), Some(1024 * 1024 * 1024 * 1024));
    }

    #[test]
    fn refuses_a_rule_whose_value_is_not_a_number() {
        assert!("keep-days=a-month".parse::<RepositoryRules>().is_err());
        assert!("quota=50GB".parse::<RepositoryRules>().is_err());
        assert!("keep-last".parse::<RepositoryRules>().is_err());
    }

    #[test]
    fn refuses_a_rule_it_does_not_know() {
        assert_eq!(
            "frozen".parse::<RepositoryRules>(),
            Err(UnknownRule("frozen".to_owned()))
        );
    }

    #[test]
    fn a_repository_declaring_nothing_of_enforcement_leaves_it_to_the_screen() {
        assert_eq!(
            "immutable".parse::<RepositoryRules>().unwrap().enforcement,
            None
        );
    }

    #[test]
    fn the_enforce_rule_declares_that_the_repository_enforces_policy() {
        assert_eq!(
            "enforce".parse::<RepositoryRules>().unwrap().enforcement,
            Some(true)
        );
    }

    #[test]
    fn the_enforce_off_rule_declares_that_it_does_not() {
        assert_eq!(
            "enforce=off"
                .parse::<RepositoryRules>()
                .unwrap()
                .enforcement,
            Some(false)
        );
    }

    #[test]
    fn refuses_an_enforce_rule_that_is_neither_on_nor_off() {
        assert_eq!(
            "enforce=maybe".parse::<RepositoryRules>(),
            Err(UnknownRule("enforce=maybe".to_owned()))
        );
    }
}

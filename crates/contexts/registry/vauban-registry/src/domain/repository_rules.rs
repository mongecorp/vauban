use std::str::FromStr;

/// What configuration asks of a repository beyond its kind (VFR-6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepositoryRules {
    /// A tag, once set, never points at another manifest: a released repository.
    pub is_immutable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{0}` is not a repository rule")]
pub struct UnknownRule(pub String);

impl RepositoryRules {
    /// Applies one `;`-separated rule from a declaration.
    fn with(mut self, rule: &str) -> Result<Self, UnknownRule> {
        match rule {
            "immutable" => {
                self.is_immutable = true;
                Ok(self)
            }
            unknown => Err(UnknownRule(unknown.to_owned())),
        }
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
    fn refuses_a_rule_it_does_not_know() {
        assert_eq!(
            "frozen".parse::<RepositoryRules>(),
            Err(UnknownRule("frozen".to_owned()))
        );
    }
}

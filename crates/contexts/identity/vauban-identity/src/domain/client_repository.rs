//! A declared repository as a registry client meets it: by its ecosystem and its kind.

/// The ecosystem whose clients a repository serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientEcosystem {
    Oci,
    Npm,
    Maven,
    Cargo,
}

/// What a repository holds: what is pushed to it, what it pulls through, or its members' content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepositoryShape {
    Local,
    Remote,
    Virtual,
}

impl ClientEcosystem {
    /// The address a client of this ecosystem is pointed at for `repository`, under `origin`;
    /// none for OCI, whose clients log in to the registry's host.
    pub fn client_url(self, origin: &str, repository: &str) -> Option<String> {
        match self {
            Self::Oci => None,
            Self::Npm => Some(format!("{origin}/npm/{repository}/")),
            Self::Maven => Some(format!("{origin}/maven/{repository}")),
            Self::Cargo => Some(format!("sparse+{origin}/cargo/{repository}/")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_is_pointed_at_the_sparse_index_of_its_repository() {
        assert_eq!(
            ClientEcosystem::Cargo.client_url("https://vauban.example", "team/crates"),
            Some("sparse+https://vauban.example/cargo/team/crates/".to_owned())
        );
    }
}

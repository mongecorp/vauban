//! How an artefact's signatures stand where it is held, naming the repository whose trust judged
//! them.

use uuid::Uuid;
use vauban_provenance::application::StandingsUnderTrust;
use vauban_provenance::application::port::{
    KeptSignatureStandings, RepositoriesUnavailable, RepositoryNames,
};
use vauban_provenance::contract::{
    HeldUnder, ReadModelError, SignatureShortfall, SignatureStanding, SignatureStandings,
    StandingUnderTrust,
};

const RELEASED: Uuid = Uuid::from_u128(7);

struct Unsigned;

impl KeptSignatureStandings for Unsigned {
    async fn kept_standing(&self, _: &HeldUnder) -> Result<SignatureStanding, ReadModelError> {
        Ok(SignatureStanding::Untrusted(SignatureShortfall::Unsigned))
    }
}

/// Names `released/app` alone.
struct Declared;

impl RepositoryNames for Declared {
    async fn name_of(&self, authority: Uuid) -> Result<Option<String>, RepositoriesUnavailable> {
        Ok((authority == RELEASED).then(|| "released/app".to_owned()))
    }
}

/// Can name no repository.
struct Unreadable;

impl RepositoryNames for Unreadable {
    async fn name_of(&self, _: Uuid) -> Result<Option<String>, RepositoriesUnavailable> {
        Err(RepositoriesUnavailable("the registry is down".into()))
    }
}

fn held_under(authority: Uuid) -> HeldUnder {
    HeldUnder {
        artefact: format!("sha256:{}", "ab".repeat(32)),
        authority,
    }
}

#[tokio::test]
async fn names_the_declared_repository_whose_trust_judged_the_signatures() {
    let standings = StandingsUnderTrust {
        kept: Unsigned,
        names: Declared,
    };

    let standing = standings
        .standing(&held_under(RELEASED))
        .await
        .expect("the signatures are readable");

    assert_eq!(
        standing,
        StandingUnderTrust {
            standing: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            trusted_by: Some("released/app".to_owned()),
        }
    );
}

#[tokio::test]
async fn still_stands_the_signatures_when_the_repository_cannot_be_named() {
    let standings = StandingsUnderTrust {
        kept: Unsigned,
        names: Unreadable,
    };

    let standing = standings
        .standing(&held_under(RELEASED))
        .await
        .expect("the signatures are readable");

    assert_eq!(
        standing,
        StandingUnderTrust {
            standing: SignatureStanding::Untrusted(SignatureShortfall::Unsigned),
            trusted_by: None,
        }
    );
}

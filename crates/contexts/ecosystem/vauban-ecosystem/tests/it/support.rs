//! The fakes and the client the npm protocol's specifications run against.

use std::sync::{Arc, Mutex};

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;
use vauban_ecosystem::application::port::{
    NpmPackages, NpmRepositories, NpmRepositoriesUnavailable, NpmRepository, PublishRefused,
};
use vauban_ecosystem::domain::Publication;
use vauban_ecosystem::infrastructure::http::npm::{Npm, router};
use vauban_identity_contract::{Caller, Identity, IdentityError, PrincipalId};

/// A reader's token: it may write `writable` too, and nothing else.
pub const TOKEN: &str = "a-reader-s-token";

/// One token, naming a reader.
pub struct Tokens;

impl Identity for Tokens {
    async fn resolve(&self, bearer: &str) -> Result<Option<Caller>, IdentityError> {
        Ok((bearer == TOKEN).then(reader))
    }
}

pub fn reader() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(uuid::Uuid::from_u128(1)))
}

/// The npm repositories each caller may read: `anonymous` by anyone, `readers` by a token only.
pub struct Declared {
    pub anonymous: &'static [&'static str],
    pub readers: &'static [&'static str],
}

impl NpmRepositories for Declared {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<NpmRepository>, NpmRepositoriesUnavailable> {
        let is_readable = self.anonymous.contains(&name)
            || (caller.principal() != PrincipalId::ANONYMOUS && self.readers.contains(&name));
        Ok(is_readable.then(|| NpmRepository {
            name: name.to_owned(),
        }))
    }
}

/// Repositories that cannot be read.
pub struct Unreachable;

impl NpmRepositories for Unreachable {
    async fn find(
        &self,
        _: &Caller,
        _: &str,
    ) -> Result<Option<NpmRepository>, NpmRepositoriesUnavailable> {
        Err(NpmRepositoriesUnavailable("the database is down".into()))
    }
}

/// How the packages answer a publication.
#[derive(Clone, Copy)]
pub enum Answering {
    /// Kept, unless the caller is anonymous.
    Kept,
    NotPermitted,
    Retired,
    VersionTaken,
    QuotaExceeded,
    Unavailable,
}

/// The publications kept, by repository.
#[derive(Clone)]
pub struct Packages {
    answering: Answering,
    pub kept: Arc<Mutex<Vec<(String, Publication)>>>,
}

impl Packages {
    pub fn answering(answering: Answering) -> Self {
        Self {
            answering,
            kept: Arc::default(),
        }
    }

    pub fn kept(&self) -> Vec<(String, Publication)> {
        self.kept.lock().expect("the kept publications").clone()
    }
}

impl NpmPackages for Packages {
    async fn publish(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        publication: Publication,
    ) -> Result<(), PublishRefused> {
        let refusal = match self.answering {
            Answering::Kept if caller.principal() == PrincipalId::ANONYMOUS => {
                PublishRefused::NotPermitted
            }
            Answering::Kept => {
                self.kept
                    .lock()
                    .expect("the kept publications")
                    .push((repository.name.clone(), publication));
                return Ok(());
            }
            Answering::NotPermitted => PublishRefused::NotPermitted,
            Answering::Retired => PublishRefused::Retired,
            Answering::VersionTaken => PublishRefused::VersionTaken,
            Answering::QuotaExceeded => PublishRefused::QuotaExceeded,
            Answering::Unavailable => PublishRefused::Unavailable("the store is down".into()),
        };
        Err(refusal)
    }
}

pub fn declared() -> Declared {
    Declared {
        anonymous: &["open/js"],
        readers: &["team/js"],
    }
}

pub struct Answer {
    pub status: StatusCode,
    pub authenticate: Option<String>,
    pub body: Value,
}

/// The protocol over `repositories` and `packages`, answering `request`.
pub async fn send(
    repositories: impl NpmRepositories + 'static,
    packages: Packages,
    request: Request<Body>,
) -> Answer {
    let response = router(Npm::new(Tokens, repositories, packages))
        .oneshot(request)
        .await
        .expect("the router answers");
    let status = response.status();
    let authenticate = response
        .headers()
        .get("www-authenticate")
        .map(|value| value.to_str().expect("a header").to_owned());
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    Answer {
        status,
        authenticate,
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    }
}

//! The fakes and the client the npm protocol's specifications run against.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;
use time::macros::datetime;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;
use vauban_ecosystem::application::port::{
    ArtifactVersions, DeprecateRefused, FoundRepository, MavenDeployRefused, MavenDeployed,
    MavenDeployments, MavenDownloads, MavenDownloadsUnavailable, MavenFileDownload,
    MavenRepository, NpmAdvisories, NpmPackages, NpmPackagesUnavailable, NpmRepositories,
    NpmRepositoriesUnavailable, NpmRepository, NpmTarball, PublishRefused, TagRefused,
};
use vauban_ecosystem::domain::{
    ChecksumAlgorithm, Deprecation, MavenPath, NpmVersion, Publication, SnapshotFile,
    SnapshotVersions, TagName,
};
use vauban_ecosystem::infrastructure::http::npm::{Npm, router};
use vauban_identity_contract::{
    BasicCredentials, BasicSignIn, Caller, Identity, IdentityError, PrincipalId, PrincipalNames,
};
use vauban_intel_contract::{AskedPackage, PackageAdvisoriesUnavailable, PackageAdvisory};
use vauban_memory_budget::MemoryBudget;

/// A reader's token: it may write `writable` too, and nothing else.
pub const TOKEN: &str = "a-reader-s-token";

/// A token whose owner nobody is named after any more.
pub const FORGOTTEN_TOKEN: &str = "a-forgotten-reader-s-token";

/// Two tokens, each naming a reader; only the first reader is still named, `sam`.
pub struct Tokens;

impl Identity for Tokens {
    async fn resolve(&self, bearer: &str) -> Result<Option<Caller>, IdentityError> {
        Ok(match bearer {
            TOKEN => Some(reader()),
            FORGOTTEN_TOKEN => Some(Caller::unscoped(PrincipalId::from_uuid(
                uuid::Uuid::from_u128(2),
            ))),
            _ => None,
        })
    }
}

/// Basic credentials: `sam` with the reader's token signs the reader in, `throttled` waits seven
/// seconds, and anything else is refused.
impl BasicCredentials for Tokens {
    async fn sign_in(
        &self,
        name: &str,
        token: &str,
        _: std::net::IpAddr,
    ) -> Result<BasicSignIn, IdentityError> {
        Ok(match (name, token) {
            ("sam", TOKEN) => BasicSignIn::Caller(reader()),
            ("throttled", _) => BasicSignIn::Throttled(Duration::from_secs(7)),
            _ => BasicSignIn::Refused,
        })
    }
}

impl PrincipalNames for Tokens {
    async fn names(
        &self,
        principals: &[PrincipalId],
    ) -> Result<HashMap<PrincipalId, String>, IdentityError> {
        Ok(principals
            .iter()
            .filter(|principal| **principal == reader().principal())
            .map(|principal| (*principal, "sam".to_owned()))
            .collect())
    }
}

pub fn reader() -> Caller {
    Caller::unscoped(PrincipalId::from_uuid(uuid::Uuid::from_u128(1)))
}

/// The npm repositories each caller may read: `anonymous` by anyone, `readers` by a token only.
pub struct Declared {
    pub anonymous: &'static [&'static str],
    pub readers: &'static [&'static str],
    pub writers: &'static [&'static str],
}

impl NpmRepositories for Declared {
    async fn find(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<Option<FoundRepository>, NpmRepositoriesUnavailable> {
        if !self.anonymous.contains(&name) && !self.readers.contains(&name) {
            return Ok(None);
        }
        let is_readable = self.anonymous.contains(&name)
            || (caller.principal() != PrincipalId::ANONYMOUS && self.readers.contains(&name));
        Ok(Some(match is_readable {
            true => FoundRepository::Readable(NpmRepository {
                name: name.to_owned(),
            }),
            false => FoundRepository::Unreadable,
        }))
    }

    async fn writable(
        &self,
        caller: &Caller,
        name: &str,
    ) -> Result<bool, NpmRepositoriesUnavailable> {
        Ok(caller.principal() != PrincipalId::ANONYMOUS && self.writers.contains(&name))
    }
}

/// Repositories that cannot be read.
pub struct Unreachable;

impl NpmRepositories for Unreachable {
    async fn find(
        &self,
        _: &Caller,
        _: &str,
    ) -> Result<Option<FoundRepository>, NpmRepositoriesUnavailable> {
        Err(NpmRepositoriesUnavailable("the database is down".into()))
    }

    async fn writable(&self, _: &Caller, _: &str) -> Result<bool, NpmRepositoriesUnavailable> {
        Err(NpmRepositoriesUnavailable("the database is down".into()))
    }
}

/// What a refusal for its signature tells the client, as policy words it.
pub const SIGNATURE_EXPLANATION: &str = "It is unsigned. That is not a known vulnerability.";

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
    /// Kept, and every tarball refused by policy.
    RefusedByPolicy,
    /// Kept, and every tarball refused by policy for its signature, with what clears it.
    RefusedForItsSignature,
    /// Kept, and every tarball still being evaluated by policy, to be asked again in 7 seconds.
    BeingEvaluated,
    /// Kept, and every tarball's composition or matching given up on.
    CompositionGivenUp,
    MatchingGivenUp,
    /// Kept, and policy unable to be asked about any tarball, to be asked again in 31 seconds.
    PolicyUnavailable,
    /// The upstream limits requests, asking for a wait of so many seconds where it gave one.
    UpstreamLimiting(Option<u64>),
}

/// The publications kept, by repository, and the dist-tags set by hand.
#[derive(Clone)]
pub struct Packages {
    answering: Answering,
    pub kept: Arc<Mutex<Vec<(String, Publication)>>>,
    pub tags: Arc<Mutex<BTreeMap<String, String>>>,
    pub deprecations: Arc<Mutex<Vec<(String, Deprecation)>>>,
    /// How many reads of a package's versions are under way, and the most there were.
    reading: Arc<AtomicUsize>,
    pub most_reading: Arc<AtomicUsize>,
    /// How many reads of a package's versions there were.
    pub reads: Arc<AtomicUsize>,
}

/// A package whose upstream never answers.
pub const UNANSWERED: &str = "unanswered";

impl Packages {
    pub fn answering(answering: Answering) -> Self {
        Self {
            answering,
            kept: Arc::default(),
            tags: Arc::default(),
            deprecations: Arc::default(),
            reading: Arc::default(),
            most_reading: Arc::default(),
            reads: Arc::default(),
        }
    }

    pub fn kept(&self) -> Vec<(String, Publication)> {
        self.kept.lock().expect("the kept publications").clone()
    }

    pub fn deprecations(&self) -> Vec<(String, Deprecation)> {
        self.deprecations.lock().expect("the deprecations").clone()
    }

    /// The tarball of a kept version, served.
    fn served(&self, package: &str, version: &str) -> NpmTarball {
        let tarball = self
            .kept()
            .into_iter()
            .find(|(_, publication)| {
                publication.package == package && publication.version == version
            })
            .map(|(_, publication)| publication.tarball)
            .expect("a kept version has its tarball");
        NpmTarball::Served {
            size: tarball.len() as u64,
            content: Box::pin(std::io::Cursor::new(tarball)),
        }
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
            Answering::RefusedByPolicy
            | Answering::RefusedForItsSignature
            | Answering::BeingEvaluated
            | Answering::CompositionGivenUp
            | Answering::MatchingGivenUp
            | Answering::PolicyUnavailable
            | Answering::UpstreamLimiting(_) => PublishRefused::NotPermitted,
        };
        Err(refusal)
    }

    async fn deprecate(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        deprecation: &Deprecation,
    ) -> Result<(), DeprecateRefused> {
        match self.answering {
            Answering::Kept if caller.principal() == PrincipalId::ANONYMOUS => {
                Err(DeprecateRefused::NotPermitted)
            }
            Answering::NotPermitted => Err(DeprecateRefused::NotPermitted),
            Answering::Retired => Err(DeprecateRefused::Retired),
            Answering::Unavailable => {
                Err(DeprecateRefused::Unavailable("the store is down".into()))
            }
            _ => {
                self.deprecations
                    .lock()
                    .expect("the deprecations")
                    .push((repository.name.clone(), deprecation.clone()));
                Ok(())
            }
        }
    }

    async fn versions(
        &self,
        _: &Caller,
        repository: &NpmRepository,
        package: &str,
    ) -> Result<Vec<NpmVersion>, NpmPackagesUnavailable> {
        if let Answering::Unavailable = self.answering {
            return Err(NpmPackagesUnavailable::Unavailable(
                "the database is down".into(),
            ));
        }
        if let Answering::UpstreamLimiting(seconds) = self.answering {
            return Err(NpmPackagesUnavailable::UpstreamLimited {
                retry_after: seconds.map(Duration::from_secs),
            });
        }
        let reading = self.reading.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_reading.fetch_max(reading, Ordering::SeqCst);
        self.reads.fetch_add(1, Ordering::SeqCst);
        tokio::task::yield_now().await;
        self.reading.fetch_sub(1, Ordering::SeqCst);
        Ok(self
            .kept()
            .into_iter()
            .filter(|(kept_in, publication)| {
                *kept_in == repository.name && publication.package == package
            })
            .enumerate()
            .map(|(order, (_, publication))| NpmVersion {
                version: publication.version,
                metadata: publication.metadata.to_string().into(),
                integrity: publication.integrity.as_str().to_owned(),
                published_at: time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(order as i64),
                deprecated: None,
            })
            .collect())
    }

    async fn tarball(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        version: &str,
    ) -> Result<NpmTarball, NpmPackagesUnavailable> {
        if let Answering::QuotaExceeded = self.answering {
            return Err(NpmPackagesUnavailable::PastQuota);
        }
        let kept = self.versions(caller, repository, package).await?;
        if !kept.iter().any(|kept| kept.version == version) {
            return Ok(NpmTarball::NotKept);
        }
        match self.answering {
            Answering::RefusedByPolicy => {
                return Ok(NpmTarball::Refused {
                    rule: "no-critical".to_owned(),
                    denial: "dn_0000".to_owned(),
                    explanation: None,
                });
            }
            Answering::RefusedForItsSignature => {
                return Ok(NpmTarball::Refused {
                    rule: "signed".to_owned(),
                    denial: "dn_0000".to_owned(),
                    explanation: Some(SIGNATURE_EXPLANATION.to_owned()),
                });
            }
            Answering::BeingEvaluated => {
                return Ok(NpmTarball::BeingEvaluated {
                    retry_after: Some(Duration::from_secs(7)),
                });
            }
            Answering::CompositionGivenUp => return Ok(NpmTarball::CompositionGivenUp),
            Answering::MatchingGivenUp => return Ok(NpmTarball::MatchingGivenUp),
            Answering::PolicyUnavailable => {
                return Ok(NpmTarball::PolicyUnavailable {
                    retry_after: Some(Duration::from_secs(31)),
                });
            }
            _ => {}
        }
        Ok(self.served(package, version))
    }

    async fn tarball_head(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        version: &str,
    ) -> Result<NpmTarball, NpmPackagesUnavailable> {
        let kept = self.versions(caller, repository, package).await?;
        if !kept.iter().any(|kept| kept.version == version) {
            return Ok(NpmTarball::NotKept);
        }
        Ok(self.served(package, version))
    }

    async fn tags(
        &self,
        _: &Caller,
        _: &NpmRepository,
        package: &str,
    ) -> Result<BTreeMap<String, String>, NpmPackagesUnavailable> {
        if package == UNANSWERED {
            std::future::pending::<()>().await;
        }
        if let Answering::Unavailable = self.answering {
            return Err(NpmPackagesUnavailable::Unavailable(
                "the database is down".into(),
            ));
        }
        if let Answering::UpstreamLimiting(seconds) = self.answering {
            return Err(NpmPackagesUnavailable::UpstreamLimited {
                retry_after: seconds.map(Duration::from_secs),
            });
        }
        Ok(self.tags.lock().expect("the tags").clone())
    }

    async fn set_tag(
        &self,
        caller: &Caller,
        repository: &NpmRepository,
        package: &str,
        tag: &TagName,
        version: &str,
    ) -> Result<(), TagRefused> {
        if caller.principal() == PrincipalId::ANONYMOUS {
            return Err(TagRefused::NotPermitted);
        }
        let kept = self
            .versions(caller, repository, package)
            .await
            .map_err(|error| TagRefused::Unavailable(Box::new(error)))?;
        if !kept.iter().any(|kept| kept.version == version) {
            return Err(TagRefused::VersionNotKept);
        }
        self.tags
            .lock()
            .expect("the tags")
            .insert(tag.to_string(), version.to_owned());
        Ok(())
    }

    async fn remove_tag(
        &self,
        caller: &Caller,
        _: &NpmRepository,
        _: &str,
        tag: &TagName,
    ) -> Result<(), TagRefused> {
        if caller.principal() == PrincipalId::ANONYMOUS {
            return Err(TagRefused::NotPermitted);
        }
        match self.tags.lock().expect("the tags").remove(tag.as_str()) {
            Some(_) => Ok(()),
            None => Err(TagRefused::TagNotKept),
        }
    }
}

/// The advisories filed against each package, whatever its versions; or none answering at all.
#[derive(Clone, Default)]
pub struct Advisories {
    pub filed: HashMap<String, Vec<PackageAdvisory>>,
    pub is_unavailable: bool,
    /// What each audit asked, in order.
    pub asked: Arc<Mutex<Vec<Vec<AskedPackage>>>>,
}

impl NpmAdvisories for Advisories {
    async fn affecting(
        &self,
        asked: &[AskedPackage],
    ) -> Result<HashMap<String, Vec<PackageAdvisory>>, PackageAdvisoriesUnavailable> {
        self.asked.lock().expect("the asked").push(asked.to_vec());
        if self.is_unavailable {
            return Err(PackageAdvisoriesUnavailable(
                "the advisories are down".into(),
            ));
        }
        Ok(asked
            .iter()
            .filter_map(|package| {
                let filed = self.filed.get(&package.name)?;
                Some((package.name.clone(), filed.clone()))
            })
            .collect())
    }
}

/// What was sent, in order.
pub type Sent<T> = Arc<Mutex<Vec<T>>>;

/// Maven deployments that keep what they are sent, refusing everything with `refusal` once set.
#[derive(Clone, Default)]
pub struct Deployments {
    pub refusal: Option<fn() -> MavenDeployRefused>,
    /// Each file deployed, by its path's coordinates, with its bytes.
    pub deployed: Sent<(MavenPath, Vec<u8>)>,
    /// Each checksum checked, with what its body stated.
    pub verified: Sent<(MavenPath, ChecksumAlgorithm, Option<String>)>,
}

impl Deployments {
    pub fn refusing(refusal: fn() -> MavenDeployRefused) -> Self {
        Self {
            refusal: Some(refusal),
            ..Self::default()
        }
    }

    fn answer(&self) -> Result<(), MavenDeployRefused> {
        self.refusal.map_or(Ok(()), |refusal| Err(refusal()))
    }
}

impl MavenDeployments for Deployments {
    async fn deploy(
        &self,
        _: &Caller,
        _: &MavenRepository,
        file: &MavenPath,
        mut body: impl tokio::io::AsyncRead + Unpin + Send,
    ) -> Result<MavenDeployed, MavenDeployRefused> {
        let mut bytes = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut body, &mut bytes)
            .await
            .expect("the body reads");
        self.answer()?;
        let mut deployed = self.deployed.lock().expect("the deployed");
        let file = (file.clone(), bytes);
        if deployed.contains(&file) {
            return Ok(MavenDeployed::AlreadyHeld);
        }
        deployed.push(file);
        Ok(MavenDeployed::Created)
    }

    async fn verify(
        &self,
        _: &Caller,
        _: &MavenRepository,
        file: &MavenPath,
        algorithm: ChecksumAlgorithm,
        stated: Option<String>,
    ) -> Result<(), MavenDeployRefused> {
        self.verified
            .lock()
            .expect("the verified")
            .push((file.clone(), algorithm, stated));
        self.answer()
    }

    async fn may_deploy(&self, _: &Caller, _: &MavenRepository) -> Result<(), MavenDeployRefused> {
        self.answer()
    }
}

/// The bytes of the one file [`Downloads`] holds.
pub const FILE_BYTES: &[u8] = b"a jar's bytes";

/// The SHA-1 [`Downloads`] states for the one file it holds.
pub const FILE_SHA1: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";

/// The versions [`Downloads`] holds of any artifact it holds the file of, in deploy order.
pub const HELD_VERSIONS: [&str; 2] = ["1.0", "1.1"];

/// When [`Downloads`] last had a file of any artifact deployed.
pub const LAST_UPDATED: OffsetDateTime = datetime!(2026-12-22 09:05:07 UTC);

/// What [`Downloads`] states of any snapshot it holds the file of.
pub fn held_snapshot() -> SnapshotVersions {
    SnapshotVersions {
        timestamp: "20261222.090507".to_owned(),
        build_number: 3,
        files: vec![SnapshotFile {
            classifier: None,
            extension: "jar".to_owned(),
            version: "1.0-20261222.090507-3".to_owned(),
            updated: LAST_UPDATED,
        }],
        last_updated: LAST_UPDATED,
    }
}

/// What [`Downloads`] answers for the one file it holds, whatever its path.
#[derive(Clone, Copy, Default)]
pub enum Holding {
    #[default]
    Nothing,
    Served,
    Refused,
    RefusedForItsSignature,
    WithoutMainArchive,
    WithSeveralMainArchives,
    BeingEvaluated,
    CompositionGivenUp,
    PolicyUnavailable,
    Unavailable,
    UpstreamFailing,
    PastQuota,
    /// The upstream limits requests, asking for a wait of so many seconds where it gave one.
    UpstreamLimiting(Option<u64>),
}

/// Maven downloads holding one file, [`FILE_BYTES`], decided as `holding` says.
#[derive(Clone, Copy, Default)]
pub struct Downloads {
    pub holding: Holding,
}

impl Downloads {
    pub fn holding(holding: Holding) -> Self {
        Self { holding }
    }

    fn is_kept(self) -> Result<bool, MavenDownloadsUnavailable> {
        match self.holding {
            Holding::Unavailable => Err(MavenDownloadsUnavailable::Unavailable(
                "the database is down".into(),
            )),
            Holding::UpstreamFailing => Err(MavenDownloadsUnavailable::UpstreamFailed(
                "the upstream is unreachable".into(),
            )),
            Holding::UpstreamLimiting(seconds) => Err(MavenDownloadsUnavailable::UpstreamLimited {
                retry_after: seconds.map(Duration::from_secs),
            }),
            Holding::PastQuota => Err(MavenDownloadsUnavailable::PastQuota),
            Holding::Nothing => Ok(false),
            _ => Ok(true),
        }
    }
}

impl MavenDownloads for Downloads {
    async fn file(
        &self,
        _: &Caller,
        _: &MavenRepository,
        _: &MavenPath,
    ) -> Result<MavenFileDownload, MavenDownloadsUnavailable> {
        self.is_kept()?;
        Ok(match self.holding {
            Holding::Served => MavenFileDownload::Served {
                size: FILE_BYTES.len() as u64,
                content: Box::pin(FILE_BYTES),
            },
            Holding::Refused => MavenFileDownload::Refused {
                rule: "no-critical".to_owned(),
                denial: "dn_0000".to_owned(),
                explanation: None,
            },
            Holding::RefusedForItsSignature => MavenFileDownload::Refused {
                rule: "signed".to_owned(),
                denial: "dn_0000".to_owned(),
                explanation: Some(SIGNATURE_EXPLANATION.to_owned()),
            },
            Holding::WithoutMainArchive => MavenFileDownload::WithoutMainArchive,
            Holding::WithSeveralMainArchives => MavenFileDownload::WithSeveralMainArchives,
            Holding::BeingEvaluated => MavenFileDownload::BeingEvaluated {
                retry_after: Some(Duration::from_secs(5)),
            },
            Holding::CompositionGivenUp => MavenFileDownload::CompositionGivenUp,
            Holding::PolicyUnavailable => MavenFileDownload::PolicyUnavailable {
                retry_after: Some(Duration::from_secs(30)),
            },
            Holding::Nothing
            | Holding::Unavailable
            | Holding::UpstreamFailing
            | Holding::PastQuota
            | Holding::UpstreamLimiting(_) => MavenFileDownload::NotKept,
        })
    }

    async fn size(
        &self,
        _: &Caller,
        _: &MavenRepository,
        _: &MavenPath,
    ) -> Result<Option<u64>, MavenDownloadsUnavailable> {
        Ok(self.is_kept()?.then_some(FILE_BYTES.len() as u64))
    }

    async fn checksum(
        &self,
        _: &Caller,
        _: &MavenRepository,
        _: &MavenPath,
        algorithm: ChecksumAlgorithm,
    ) -> Result<Option<String>, MavenDownloadsUnavailable> {
        let is_sha1 = algorithm == ChecksumAlgorithm::Sha1;
        Ok((self.is_kept()? && is_sha1).then(|| FILE_SHA1.to_owned()))
    }

    async fn artifact_versions(
        &self,
        _: &Caller,
        _: &MavenRepository,
        _: &str,
        _: &str,
    ) -> Result<Option<ArtifactVersions>, MavenDownloadsUnavailable> {
        Ok(self.is_kept()?.then(|| ArtifactVersions {
            versions: HELD_VERSIONS.map(str::to_owned).to_vec(),
            plugins: Vec::new(),
            last_updated: LAST_UPDATED,
        }))
    }

    async fn snapshot_versions(
        &self,
        _: &Caller,
        _: &MavenRepository,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Option<SnapshotVersions>, MavenDownloadsUnavailable> {
        Ok(self.is_kept()?.then(held_snapshot))
    }
}

pub fn declared() -> Declared {
    Declared {
        anonymous: &["open/js"],
        readers: &["team/js", "read/js"],
        writers: &["team/js"],
    }
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: axum::http::HeaderMap,
    pub authenticate: Option<String>,
    pub body: Value,
    /// The body as text, for an answer in plain words.
    pub text: String,
}

/// The protocol over `repositories` and `packages`, answering `request`.
pub async fn send(
    repositories: impl NpmRepositories + 'static,
    packages: Packages,
    request: Request<Body>,
) -> Answer {
    audited(repositories, packages, Advisories::default(), request).await
}

/// The protocol over `repositories`, `packages` and `advisories`, answering `request`.
pub async fn audited(
    repositories: impl NpmRepositories + 'static,
    packages: Packages,
    advisories: Advisories,
    request: Request<Body>,
) -> Answer {
    answered(
        router(Npm::new(Tokens, Tokens, repositories, packages, advisories)),
        request,
    )
    .await
}

/// The protocol over `packages`, holding what it is sent within `memory`, answering `request`.
pub async fn answered_within(
    memory: MemoryBudget,
    packages: Packages,
    request: Request<Body>,
) -> Answer {
    let npm = Npm::new(Tokens, Tokens, declared(), packages, Advisories::default());
    answered(router(npm.within(memory)), request).await
}

/// `router` answering `request`.
pub async fn answered(router: axum::Router, request: Request<Body>) -> Answer {
    let response = router.oneshot(request).await.expect("the router answers");
    let status = response.status();
    let headers = response.headers().clone();
    let authenticate = response
        .headers()
        .get("www-authenticate")
        .map(|value| value.to_str().expect("a header").to_owned());
    let body = to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("a body");
    Answer {
        status,
        headers,
        authenticate,
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        text: String::from_utf8_lossy(&body).into_owned(),
    }
}

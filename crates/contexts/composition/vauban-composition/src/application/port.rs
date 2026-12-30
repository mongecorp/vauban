use std::future::Future;
use std::io;

use vauban_identity_contract::Caller;
use vauban_registry::contract::PlacementsError;
use vauban_registry::contract::{ArtefactHeldAs, ArtefactIngested, AttachError, MavenSbomSupplied};
use vauban_storage::contract::{Digest, DigestError};

use crate::contract::{CompositionRecorded, Limit, ReadModelError};
use crate::domain::{Composition, Occurrence, PackageDatabases, SuppliedClaims};

/// Composes an ingested artefact and records the outcome, once however often it is delivered.
pub trait ComposeArtefact: Send + Sync {
    fn compose(
        &self,
        ingested: &ArtefactIngested,
    ) -> impl Future<Output = Result<(), CompositionFailure>> + Send;

    /// Adds the package bytes already composed are held as; refused until they are composed.
    fn hold_as(
        &self,
        held: &ArtefactHeldAs,
    ) -> impl Future<Output = Result<(), CompositionFailure>> + Send;

    /// Records what an SBOM deployed beside a release's main archive claims of it.
    fn supply(
        &self,
        supplied: &MavenSbomSupplied,
    ) -> impl Future<Output = Result<(), CompositionFailure>> + Send;
}

/// The artefact could not be composed: retried, unless no attempt ever could.
#[derive(Debug, thiserror::Error)]
pub enum CompositionFailure {
    #[error("the ingested digest is not one: {0}")]
    NotADigest(#[from] DigestError),
    #[error(transparent)]
    Manifest(#[from] ManifestError),
    #[error(transparent)]
    Extraction(#[from] ExtractionError),
    #[error(transparent)]
    Records(#[from] RecordsError),
    #[error("the bytes held as a package are not composed yet")]
    NotComposedYet,
    #[error("which repositories hold the artefact cannot be read: {0}")]
    Placements(#[from] PlacementsError),
}

impl CompositionFailure {
    /// Whether no later attempt could compose the artefact: a document it names is gone from the
    /// store.
    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            Self::Manifest(ManifestError::Missing(_))
                | Self::Extraction(ExtractionError(TraversalError::MissingLayer { .. }))
        )
    }
}

/// Attaches an artefact's canonical SBOM to it as a referrer in `repository`.
pub trait AttachSbom: Send + Sync {
    fn attach(
        &self,
        recorded: &CompositionRecorded,
    ) -> impl Future<Output = Result<(), SbomFailure>> + Send;
}

/// The SBOM could not be attached: retried.
#[derive(Debug, thiserror::Error)]
pub enum SbomFailure {
    #[error("the recorded digest is not one: {0}")]
    NotADigest(#[from] DigestError),
    #[error("{0} has no recorded composition")]
    NotRecorded(String),
    #[error(transparent)]
    ReadModel(#[from] ReadModelError),
    #[error(transparent)]
    Attach(#[from] AttachError),
}

/// A supplied SBOM's document, and the artefact it was pushed as a referrer of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuppliedDocument {
    pub subject: Digest,
    pub content: Vec<u8>,
}

/// Reads a pushed manifest for the layers of the image it describes.
pub trait ImageManifests: Send + Sync {
    /// The layers in order, or `None` when the manifest describes no image.
    fn layers(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> impl Future<Output = Result<Option<Vec<Digest>>, ManifestError>> + Send;

    /// The document and subject of a referrer carrying a CycloneDX or SPDX JSON SBOM, or `None`
    /// when the manifest is anything else.
    fn supplied_sbom(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> impl Future<Output = Result<Option<SuppliedDocument>, ManifestError>> + Send;

    /// Whether the manifest is an SBOM pushed as a referrer, recognised by what it holds.
    fn is_supplied_sbom(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> impl Future<Output = Result<bool, ManifestError>> + Send;

    /// The bytes of an SBOM deployed on its own; none past the largest one read.
    fn supplied_document(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<u8>, ManifestError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("the manifest {0} is not in the durable store")]
    Missing(Digest),
    #[error("the manifest {digest} is unreadable: {detail}")]
    Unreadable { digest: Digest, detail: String },
    #[error("the durable store is unavailable: {0}")]
    StoreUnavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Where compositions are recorded, with the facts version they bump and the event they raise.
pub trait CompositionRecords: Send + Sync {
    fn is_recorded(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<bool, RecordsError>> + Send;

    /// All of it in one transaction; recording a digest already recorded only adds `held_as` to
    /// it, as [`CompositionRecords::add_held_as`] does.
    fn record(
        &self,
        repository: &str,
        media_type: &str,
        digest: &Digest,
        composition: &Composition,
        held_as: Option<&Occurrence>,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;

    /// Adds `held_as` to the composition recorded for `digest` unless it holds that package, and
    /// asks for it to be matched; false when nothing is recorded for `digest` yet.
    fn add_held_as(
        &self,
        repository: &str,
        media_type: &str,
        digest: &Digest,
        held_as: &Occurrence,
    ) -> impl Future<Output = Result<bool, RecordsError>> + Send;

    /// Keeps that nothing composes `digest`, pushed to `repository`, and announces it undetermined,
    /// once, where an SBOM was supplied for it before it arrived.
    fn record_never_composed(
        &self,
        repository: &str,
        media_type: &str,
        digest: &Digest,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;

    /// Records what `sbom`, pushed to `repository`, claims of `subject`, once, reconciled with the
    /// subject's composition if it is already recorded; a subject recorded unknown is announced
    /// undetermined again, as an SBOM may now stand in for it.
    fn record_supplied(
        &self,
        repository: &str,
        subject: &Digest,
        sbom: &Digest,
        supplier: &str,
        claims: &SuppliedClaims,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;

    /// The subjects `sbom` is supplied for and not yet found deleted.
    fn supplied_by(
        &self,
        sbom: &Digest,
    ) -> impl Future<Output = Result<Vec<Digest>, RecordsError>> + Send;

    /// Notes `sbom`'s provenance moved to `revision`, once for each revision, 0 always. Each subject
    /// it is supplied for that is recorded unknown has its facts moved, and is announced undetermined
    /// again in the repository `held` names for it.
    fn announce_signed(
        &self,
        sbom: &Digest,
        revision: i64,
        held: &[(Digest, String)],
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;

    type Settling: SupplySettling;

    /// Holds what is recorded of `sbom` as supplied until it is settled, so the holdings asked
    /// meanwhile are the ones it is settled from.
    fn settling(
        &self,
        sbom: &Digest,
    ) -> impl Future<Output = Result<Self::Settling, RecordsError>> + Send;
}

/// What is recorded of one SBOM as supplied, held until settled.
pub trait SupplySettling: Send {
    /// Every subject it was supplied for, found deleted or not.
    fn subjects(&self) -> &[Digest];

    /// Marks it deleted if `is_held` is false, supplied again if true. Each subject recorded unknown
    /// whose mark changed has its facts moved, and is announced undetermined again in the
    /// repository `held` names for it.
    fn settle(
        self,
        is_held: bool,
        held: &[(Digest, String)],
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the composition records are unavailable: {0}")]
pub struct RecordsError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Reads an image's composition from its layers, in order.
pub trait ExtractComposition: Send + Sync {
    fn extract(
        &self,
        layers: &[Digest],
    ) -> impl Future<Output = Result<Composition, ExtractionError>> + Send;

    /// The composition of a jar deployed on its own.
    fn extract_java_archive(
        &self,
        archive: &Digest,
    ) -> impl Future<Output = Result<Composition, ExtractionError>> + Send;

    /// The composition of an npm tarball, read as npm installs it.
    fn extract_npm_tarball(
        &self,
        tarball: &Digest,
    ) -> impl Future<Output = Result<Composition, ExtractionError>> + Send;

    /// The composition of a `.crate`: the crate its own manifest names, and unknown when that
    /// manifest cannot be read.
    fn extract_crate(
        &self,
        packed: &Digest,
    ) -> impl Future<Output = Result<Composition, ExtractionError>> + Send;
}

/// The layers could not be read at all: the extraction is retried, never recorded.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct ExtractionError(pub TraversalError);

/// Reads `rpmdb.sqlite`'s header blobs, in package order; SQLite needs a file to open.
pub trait RpmSqlite: Send + Sync {
    fn header_blobs(
        &self,
        database: &[u8],
        write_ahead_log: Option<&[u8]>,
    ) -> Result<Vec<Vec<u8>>, String>;
}

/// Reads an image's layers, in order, down to the package databases they leave.
pub trait LayerTraversal: Send + Sync {
    fn traverse(
        &self,
        layers: &[Digest],
    ) -> impl Future<Output = Result<PackageDatabases, TraversalError>> + Send;

    /// Reads a jar deployed on its own, as the one layer `archive`, for what it names.
    fn read_java_archive(
        &self,
        archive: &Digest,
    ) -> impl Future<Output = Result<PackageDatabases, TraversalError>> + Send;

    /// Reads an npm tarball, as the one layer `tarball`, each file where npm installs it.
    fn read_npm_tarball(
        &self,
        tarball: &Digest,
    ) -> impl Future<Output = Result<PackageDatabases, TraversalError>> + Send;

    /// Reads a `.crate`, as the one layer `packed`, for its own manifest alone.
    fn read_crate(
        &self,
        packed: &Digest,
    ) -> impl Future<Output = Result<PackageDatabases, TraversalError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum TraversalError {
    #[error("layer {layer}: the {limit} limit was crossed")]
    LimitCrossed { layer: usize, limit: Limit },
    #[error("layer {layer}: the entry {path} escapes the root")]
    EscapesRoot { layer: usize, path: String },
    #[error("layer {layer} is unreadable: {source}")]
    UnreadableLayer {
        layer: usize,
        #[source]
        source: io::Error,
    },
    #[error("the layer {digest} is not in the durable store")]
    MissingLayer { digest: Digest },
    #[error("the durable store is unavailable: {0}")]
    StoreUnavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("the traversal was interrupted")]
    Interrupted,
}

/// Whether a caller may read what a repository holds, decided on the repository's authority.
pub trait RepositoryReading: Send + Sync {
    fn may_read(
        &self,
        caller: &Caller,
        authority: uuid::Uuid,
    ) -> impl Future<Output = Result<bool, ReadingError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("whether the caller may read could not be decided: {0}")]
pub struct ReadingError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// The image a manifest is an SBOM pushed as a referrer of, recognised by what it holds.
pub trait SbomReferrers: Send + Sync {
    fn sbom_subject(
        &self,
        manifest: &Digest,
    ) -> impl Future<Output = Result<Option<Digest>, ManifestError>> + Send;
}

/// What a manifest was first recognised as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recognised {
    SbomOf(Digest),
    NotAnSbom,
}

/// What each manifest was first recognised as, kept since: its content never changes.
pub trait RecognisedSboms: Send + Sync {
    fn recognised(
        &self,
        manifest: &Digest,
    ) -> impl Future<Output = Result<Option<Recognised>, ReadModelError>> + Send;

    fn recognise(
        &self,
        manifest: &Digest,
        recognised: &Recognised,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

/// Whether anything composes an artefact held as a media type, as first learnt; `None` until then.
pub trait LearntComposability: Send + Sync {
    fn is_composable(
        &self,
        digest: &Digest,
        media_type: &str,
    ) -> impl Future<Output = Result<Option<bool>, ReadModelError>> + Send;

    fn learn(
        &self,
        digest: &Digest,
        media_type: &str,
        is_composable: bool,
    ) -> impl Future<Output = Result<(), RecordsError>> + Send;
}

/// Whether nothing will compose an artefact not composed yet, until an operator acts.
pub trait GivenUpCompositions: Send + Sync {
    fn is_given_up(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<bool, ReadModelError>> + Send;
}

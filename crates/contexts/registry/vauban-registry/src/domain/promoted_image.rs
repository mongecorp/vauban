use time::OffsetDateTime;
use vauban_policy_contract::Unevaluable;
use vauban_storage::contract::Digest;

/// How many indexes deep an index may nest, itself counted.
pub const DEEPEST_INDEX: usize = 4;

/// How many manifests an index may list, at every depth.
pub const MOST_LISTED_MANIFESTS: usize = 1000;

/// The largest attestation read through to tell that it is one, in bytes.
pub const LARGEST_ATTESTATION: u64 = 256 * 1024 * 1024;

/// The most read of the attestations an index lists, all together, in bytes.
pub const MOST_ATTESTATION_READ: u64 = 1024 * 1024 * 1024;

/// A manifest as an index lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedManifest {
    pub digest: Digest,
    pub platform: Option<Platform>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

impl Platform {
    /// Whether an image for `other` runs where one for this platform does: a variant left out
    /// matches any.
    pub fn is_the_same_as(&self, other: &Platform) -> bool {
        let variants_agree = match (&self.variant, &other.variant) {
            (Some(one), Some(other)) => one == other,
            _ => true,
        };
        self.os == other.os && self.architecture == other.architecture && variants_agree
    }
}

/// An image policy judges when an artefact is promoted: the artefact itself, or one its index
/// lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromotedImage {
    pub digest: Digest,
    /// When its age is counted from in the repository it is promoted from.
    pub aged_from: OffsetDateTime,
    /// How the index lists it; none for an artefact promoted by itself.
    pub listed: Option<ListedManifest>,
}

/// Why an artefact cannot be judged, and the manifest its index lists that is behind it, if one is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unjudgeable {
    pub reason: UnjudgeableReason,
    pub listed: Option<ListedManifest>,
    /// Every manifest it lists that its repository does not hold.
    pub missing: Vec<ListedManifest>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnjudgeableReason {
    Unevaluable(Unevaluable),
    ListsNoImage,
    ListsWhatIsNoImage,
    ListsWhatIsTooLarge,
    /// An attestation it lists is larger than [`LARGEST_ATTESTATION`].
    AttestationTooLarge,
    /// The attestations it lists are larger together than [`MOST_ATTESTATION_READ`].
    AttestationsTooLarge,
    ListsWhatIsNotHeld,
    /// What it lists and its repository does not hold is being fetched from the upstream.
    BeingFetched,
    /// Too much is waiting to be fetched for what it lists to be fetched too.
    TooManyFetchesWaiting,
    /// The upstream did not give it.
    CouldNotBeFetched,
    NestsTooDeep,
    ListsTooMany,
}

impl UnjudgeableReason {
    /// The most that is read of what is too large, in bytes.
    pub fn read_at_most(self) -> Option<u64> {
        match self {
            Self::AttestationTooLarge => Some(LARGEST_ATTESTATION),
            Self::AttestationsTooLarge => Some(MOST_ATTESTATION_READ),
            _ => None,
        }
    }
}

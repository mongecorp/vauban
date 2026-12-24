use serde::Serialize;
use utoipa::ToSchema;

use crate::domain::{SupplySigner, SupplyStanding};

/// The SBOM its publisher supplied and signed, standing in for a composition Vauban could not read:
/// who signed it, how many of the components it claims were compared with no advisory, and whether
/// the artefact was judged on it, which it is not where a licence rule is in force, since an SBOM
/// states no licence Vauban reads.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SuppliedCompositionView {
    is_judged_on: bool,
    #[schema(example = "sha256:7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730")]
    sbom: String,
    signed_by: SupplySignerView,
    #[schema(example = 214)]
    components: u64,
    #[schema(example = 3)]
    uncompared: u64,
}

/// A signer by the identity its issuer vouched for, or a key by its fingerprint.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SupplySignerView {
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
}

impl From<SupplyStanding> for SuppliedCompositionView {
    fn from(standing: SupplyStanding) -> Self {
        let is_judged_on = matches!(standing, SupplyStanding::JudgedOn(_));
        let supplied = standing.composition().clone();
        let signed_by = match supplied.signer {
            SupplySigner::Identity { identity, issuer } => SupplySignerView {
                identity: Some(identity),
                issuer: Some(issuer),
                fingerprint: None,
            },
            SupplySigner::Key { fingerprint } => SupplySignerView {
                identity: None,
                issuer: None,
                fingerprint: Some(fingerprint),
            },
        };
        Self {
            is_judged_on,
            sbom: supplied.sbom,
            signed_by,
            components: supplied.components,
            uncompared: supplied.uncompared,
        }
    }
}

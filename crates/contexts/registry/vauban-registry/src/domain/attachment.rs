use std::collections::BTreeSet;

/// What a manifest cosign 2 stores under an image's tag carries: each of its layers, as a
/// signature, an attestation or an SBOM, told apart by its digest and annotations together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment(BTreeSet<String>);

impl Attachment {
    /// What the manifest `document` carries; none when it is not a manifest of layers.
    pub fn of(document: &[u8]) -> Option<Self> {
        let manifest: serde_json::Value = serde_json::from_slice(document).ok()?;
        let layers = manifest.get("layers")?.as_array()?;
        Some(Self(layers.iter().map(carried).collect()))
    }

    pub fn holds_all_of(&self, other: &Self) -> bool {
        other.0.is_subset(&self.0)
    }
}

fn carried(layer: &serde_json::Value) -> String {
    serde_json::json!({ "digest": layer.get("digest"), "annotations": layer.get("annotations") })
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(signatures: &[&str]) -> Attachment {
        let layers: Vec<_> = signatures
            .iter()
            .map(|signature| {
                serde_json::json!({
                    "digest": "sha256:payload",
                    "annotations": { "dev.cosignproject.cosign/signature": signature },
                })
            })
            .collect();
        let document =
            serde_json::json!({ "config": { "digest": signatures.len() }, "layers": layers });
        Attachment::of(document.to_string().as_bytes()).expect("a manifest of layers")
    }

    #[test]
    fn holds_a_signature_another_holds_over_the_same_payload() {
        assert!(signed(&["first", "second"]).holds_all_of(&signed(&["first"])));
    }

    #[test]
    fn lacks_a_signature_another_holds_over_the_same_payload() {
        assert!(!signed(&["first"]).holds_all_of(&signed(&["first", "second"])));
    }

    #[test]
    fn is_none_for_a_document_without_layers() {
        assert_eq!(Attachment::of(br#"{"manifests":[]}"#), None);
    }
}

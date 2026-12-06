# Signature spike — SAD §10 V4

Can `sigstore-rs` verify a cosign signature's Sigstore bundle fully offline, inclusion proof
included (VFR-8, VAC-2)? #63 asks for the answer before 2.9 builds on it.

## Run it

```sh
just spike-signature           # fetches the crates, then runs every case with no network
```

The fixture is npm's provenance bundle for `sigstore@5.0.0` with Sigstore's pinned
`trusted_root.json`, both taken from sigstore-rs's own test data (Apache-2.0).

## What it proves

| # | Question | Where | Result |
| --- | --- | --- | --- |
| 1 | A real bundle verifies against a pinned trusted root, egress blocked | `an_untampered_bundle_verifies_offline_against_the_pinned_root` | **Pass** |
| 2 | Another digest, or another identity, fails with its reason | `a_bundle_over_another_digest_fails`, `a_bundle_signed_by_another_identity_fails` | **Pass** |
| 3 | The bundle verifier checks the inclusion proof | the three `gap_` cases | **No.** A forged Merkle path, root hash or signed entry timestamp still verifies |
| 4 | The gap can be closed offline with the crate's own primitives | the three `closing_the_gap_` cases | **Yes.** `rekor::models::InclusionProof::verify`, given the trusted root's Rekor key, checks the checkpoint signature, the checkpoint against root and size, and the Merkle path, and refuses both forgeries |

**Answer: V4 holds with a gap.** `sigstore` 0.15.1 verifies the certificate chain, the SCT, the
identity policy, the signature and the log entry's body offline. But `Verifier::verify_digest`
never verifies the inclusion proof or the signed entry timestamp: its Rekor configuration is
unused. 2.9 must close that gap itself with the crate's Rekor primitives, with a test for each
forgery, or the signature-required rule rests on an unproven log inclusion.

## Dependencies

With `default-features = false` and `verify`, `sigstore-trust-root`, `rustls-tls`:

- **Crypto:** no ring and no openssl. TLS goes through rustls on aws-lc-rs, which the workspace already uses.
- **Network clients:** `verify` still compiles in the Fulcio and Rekor clients, OAuth, `reqwest` and `webbrowser`. Offline verification never calls them, but they ship in the binary.
- **Trusted root:** `from_trusted_root_json_unchecked` loads a vendored `trusted_root.json` without verifying its TUF signatures. How the trusted root is pinned and rotated in an air-gapped install is an open question for 2.9.

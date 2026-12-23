-- What checking a signature made with a key against one declared public key came to, kept once per
-- signature and key, by the key's fingerprint. A check made without its document says the key did
-- not make it; a check made since with the document, saying it did, takes its place.
CREATE TABLE key_signature_fact (
    artefact_digest  text NOT NULL,
    signature_digest text NOT NULL,
    key_fingerprint  text NOT NULL,
    is_verified      boolean NOT NULL,
    PRIMARY KEY (artefact_digest, signature_digest, key_fingerprint),
    FOREIGN KEY (artefact_digest, signature_digest) REFERENCES signature_fact
);

GRANT SELECT, INSERT, UPDATE (is_verified) ON key_signature_fact TO vauban_app;

-- How far `maintain` has read again the bundles kept before a bundle made with a key was told
-- apart: when the first pass began, which pass is under way, the last signature it looked at, and
-- whether that pass is done.
CREATE TABLE key_bundle_reading (
    is_the_only_row  boolean     PRIMARY KEY DEFAULT true CHECK (is_the_only_row),
    began_at         timestamptz NOT NULL,
    is_second_pass   boolean     NOT NULL,
    artefact_digest  text,
    signature_digest text,
    is_done          boolean     NOT NULL
);

GRANT SELECT, INSERT, UPDATE ON key_bundle_reading TO vauban_app;

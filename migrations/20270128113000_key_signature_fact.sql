-- What checking a signature made with a key against one declared public key came to, kept once per
-- signature and key, by the key's fingerprint: never checked again, and never changed.
CREATE TABLE key_signature_fact (
    artefact_digest  text NOT NULL,
    signature_digest text NOT NULL,
    key_fingerprint  text NOT NULL,
    is_verified      boolean NOT NULL,
    PRIMARY KEY (artefact_digest, signature_digest, key_fingerprint),
    FOREIGN KEY (artefact_digest, signature_digest) REFERENCES signature_fact
);

GRANT SELECT, INSERT ON key_signature_fact TO vauban_app;

-- What a signature attached to an artefact comes to against a trusted root alone, kept once per
-- signature: who signed it and the log entry that vouched for it, or why it does not hold. Whom to
-- trust is policy's to decide.
CREATE TABLE signature_fact (
    artefact_digest  text NOT NULL,
    signature_digest text NOT NULL,
    bundle_digest    text NOT NULL,
    trusted_root     text NOT NULL,
    identity         text,
    issuer           text,
    log_id           text,
    integrated_at    timestamptz,
    refusal          text,
    detail           text,
    PRIMARY KEY (artefact_digest, signature_digest),
    CHECK ((refusal IS NULL) = (identity IS NOT NULL AND issuer IS NOT NULL
                                AND log_id IS NOT NULL AND integrated_at IS NOT NULL)),
    CHECK (refusal IS NULL OR (identity IS NULL AND issuer IS NULL
                               AND log_id IS NULL AND integrated_at IS NULL))
);

GRANT SELECT, INSERT ON signature_fact TO vauban_app;

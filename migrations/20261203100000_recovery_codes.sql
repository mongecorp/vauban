-- VFR-21 (V-S), SAD §4.6.7: a principal's single-use recovery codes, kept as hashes.
CREATE TABLE recovery_code (
    principal_id uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    code_hash    bytea       NOT NULL,
    issued_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (principal_id, code_hash)
);

GRANT SELECT, INSERT, DELETE ON recovery_code TO vauban_app;

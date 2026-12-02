-- VFR-21 (V-S), SAD §4.6.7: passkeys, kept as their public key and signature counter, and the
-- passkey ceremonies in flight, kept on the server for the session that began each.
CREATE TABLE passkey (
    id            uuid        PRIMARY KEY,
    principal_id  uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    credential_id bytea       NOT NULL UNIQUE,
    credential    jsonb       NOT NULL,
    counter       bigint      NOT NULL,
    enrolled_at   timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX passkey_principal ON passkey (principal_id);

CREATE TABLE passkey_ceremony (
    session_hash bytea       NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('registration', 'authentication')),
    principal_id uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    state        jsonb       NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (session_hash, kind)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON passkey TO vauban_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON passkey_ceremony TO vauban_app;

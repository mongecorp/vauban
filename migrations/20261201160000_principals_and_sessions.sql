-- VFR-21, SAD §4.6.4: local principals, their password credentials, and the web session.
CREATE TABLE principal (
    id         uuid        PRIMARY KEY,
    name       text        NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE password_credential (
    principal_id uuid PRIMARY KEY REFERENCES principal (id) ON DELETE CASCADE,
    hash         text NOT NULL
);

CREATE TABLE session (
    identifier_hash bytea       PRIMARY KEY,
    principal_id    uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    created_at      timestamptz NOT NULL DEFAULT now(),
    last_seen_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX session_principal ON session (principal_id);

GRANT SELECT, INSERT ON principal, password_credential TO vauban_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON session TO vauban_app;

-- SAD §4.6.5: sign-in attempts per name and per client address, keyed by a hash of either.
CREATE TABLE sign_in_throttle (
    key             bytea       PRIMARY KEY,
    attempts        integer     NOT NULL,
    last_attempt_at timestamptz NOT NULL DEFAULT now(),
    waits_until     timestamptz
);

GRANT SELECT, INSERT, UPDATE, DELETE ON sign_in_throttle TO vauban_app;

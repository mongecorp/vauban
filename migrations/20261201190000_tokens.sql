-- VFR-21, VFR-25, VADR-029: service principals, and the tokens registry clients sign in with.
ALTER TABLE principal ADD COLUMN kind text NOT NULL DEFAULT 'person'
    CHECK (kind IN ('person', 'service'));

CREATE TABLE token (
    id           uuid        PRIMARY KEY,
    owner_id     uuid        NOT NULL REFERENCES principal (id),
    name         text        NOT NULL,
    kind         text        NOT NULL CHECK (kind IN ('personal', 'service')),
    secret_hash  bytea       NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    -- Revoked tokens keep their row and their name, so the audit record still resolves them.
    UNIQUE (owner_id, name)
);

-- Empty when the token reaches everything its owner may do.
CREATE TABLE token_scope (
    token_id   uuid NOT NULL REFERENCES token (id),
    repository uuid NOT NULL,
    action     text NOT NULL
        CHECK (action IN ('read', 'write', 'promote', 'administer', 'waive', 'set_policy')),
    PRIMARY KEY (token_id, repository, action)
);

GRANT SELECT, INSERT ON token TO vauban_app;
-- Revocation is the only change a token ever sees.
GRANT UPDATE (revoked_at) ON token TO vauban_app;
GRANT SELECT, INSERT ON token_scope TO vauban_app;

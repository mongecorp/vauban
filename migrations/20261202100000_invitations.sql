-- VADR-025: a principal invited but not yet joined is pre-activated and cannot sign in; its
-- invitation is a single-use secret, kept as a hash.
ALTER TABLE principal ADD COLUMN state text NOT NULL DEFAULT 'active'
    CHECK (state IN ('pre_activated', 'active'));

CREATE TABLE invitation (
    principal_id uuid        PRIMARY KEY REFERENCES principal (id) ON DELETE CASCADE,
    secret_hash  bytea       NOT NULL UNIQUE,
    invited_by   uuid        NOT NULL REFERENCES principal (id),
    expires_at   timestamptz NOT NULL
);

GRANT SELECT, INSERT, DELETE ON invitation TO vauban_app;
GRANT UPDATE (state) ON principal TO vauban_app;
-- Withdrawing or expiring an invitation deletes its pre-activated principal.
GRANT DELETE ON principal TO vauban_app;

-- An install-wide event targets a principal, not a repository.
ALTER TABLE audit_record ALTER COLUMN repository DROP NOT NULL;
ALTER TABLE audit_record ADD COLUMN principal uuid;

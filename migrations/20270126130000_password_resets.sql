-- A link an install administrator issued to reset a person's forgotten password: one per person,
-- used once, until it expires; only its secret's hash is kept.
CREATE TABLE password_reset (
    principal_id uuid        PRIMARY KEY REFERENCES principal (id) ON DELETE CASCADE,
    secret_hash  bytea       NOT NULL UNIQUE,
    issued_by    uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    expires_at   timestamptz NOT NULL
);

GRANT SELECT, INSERT, UPDATE, DELETE ON password_reset TO vauban_app;
GRANT UPDATE (hash) ON password_credential TO vauban_app;

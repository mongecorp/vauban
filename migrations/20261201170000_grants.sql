-- VFR-22, VADR-017: who may do what, on which repository or on the install.
CREATE TABLE permission_grant (
    principal_id uuid        NOT NULL,
    action       text        NOT NULL
        CHECK (action IN ('read', 'write', 'promote', 'administer', 'waive', 'set_policy')),
    -- NULL is the install itself.
    repository   uuid,
    granted_at   timestamptz NOT NULL DEFAULT now()
);

-- One row per triple; PostgreSQL 14 has no NULLS NOT DISTINCT, and no repository id is nil.
CREATE UNIQUE INDEX permission_grant_triple ON permission_grant
    (principal_id, action, COALESCE(repository, '00000000-0000-0000-0000-000000000000'));

GRANT SELECT, INSERT, DELETE ON permission_grant TO vauban_app;

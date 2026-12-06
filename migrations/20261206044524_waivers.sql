-- VADR-003: every grant, revocation and lapse is a new waiver-set version, part of the verdict key.
CREATE TABLE waiver_set (
    version    bigint      PRIMARY KEY CHECK (version > 0),
    changed_at timestamptz NOT NULL DEFAULT now()
);

-- VFR-15: scoped, justified, expiring; revoked or lapsed rather than deleted, for the register.
CREATE TABLE waiver (
    id            uuid        PRIMARY KEY,
    advisory      text        NOT NULL,
    scope         text        NOT NULL CHECK (scope IN ('finding', 'artefact', 'repository', 'component')),
    artefact      text        NULL,
    repository    text        NULL,
    component     text        NULL,
    authority     uuid        NOT NULL,
    justification text        NOT NULL CHECK (length(btrim(justification)) > 0),
    granted_by    uuid        NOT NULL,
    granted_at    timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL CHECK (expires_at > granted_at),
    revoked_by    uuid        NULL,
    revoked_at    timestamptz NULL,
    lapsed_at     timestamptz NULL,
    CONSTRAINT waiver_scope_shape CHECK (
           (scope = 'finding'    AND artefact IS NOT NULL AND component IS NOT NULL AND repository IS NULL)
        OR (scope = 'artefact'   AND artefact IS NOT NULL AND component IS NULL AND repository IS NULL)
        OR (scope = 'repository' AND repository IS NOT NULL AND artefact IS NULL AND component IS NULL)
        OR (scope = 'component'  AND component IS NOT NULL AND artefact IS NULL AND repository IS NULL)
    )
);

CREATE INDEX waiver_in_force ON waiver (expires_at) WHERE revoked_at IS NULL AND lapsed_at IS NULL;

GRANT SELECT, INSERT, UPDATE ON waiver, waiver_set TO vauban_app;

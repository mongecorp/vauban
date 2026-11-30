CREATE TABLE repository (
    id                     uuid        PRIMARY KEY,
    name                   text        NOT NULL UNIQUE,
    kind                   text        NOT NULL CHECK (kind IN ('local')),
    ecosystem              text        NOT NULL CHECK (ecosystem IN ('oci')),
    is_enforcement_enabled boolean     NOT NULL DEFAULT false,
    created_at             timestamptz NOT NULL DEFAULT now()
);

-- G-9: every composition or provenance write bumps facts_version in the same transaction.
CREATE TABLE artefact (
    id            uuid        PRIMARY KEY,
    digest        text        NOT NULL UNIQUE,
    facts_version bigint      NOT NULL DEFAULT 0,
    created_at    timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON repository, artefact TO vauban_app;

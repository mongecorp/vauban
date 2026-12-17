-- A version of a package published as one tarball, held by a repository: npm's today. Its
-- artefact's digest is its tarball's, and the version counts one reference on that blob.
CREATE TABLE package_version (
    repository_id uuid        NOT NULL REFERENCES repository (id),
    package       text        NOT NULL,
    version       text        NOT NULL,
    artefact_id   uuid        NOT NULL REFERENCES artefact (id),
    integrity     text        NOT NULL,
    metadata      jsonb       NOT NULL,
    published_by  uuid        NOT NULL,
    published_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, package, version)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON package_version TO vauban_app;

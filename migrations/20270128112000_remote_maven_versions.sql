-- The versions a remote Maven repository read last from its upstream's artifact metadata, and
-- when it read them.
CREATE TABLE remote_maven_versions (
    repository_id uuid        NOT NULL REFERENCES repository (id),
    group_id      text        NOT NULL,
    artifact_id   text        NOT NULL,
    versions      text[]      NOT NULL,
    last_updated  timestamptz NULL,
    fetched_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, group_id, artifact_id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON remote_maven_versions TO vauban_app;

-- The index files a remote Cargo repository read from its upstream, and when it last asked for each.
CREATE TABLE upstream_index_file (
    repository_id uuid        NOT NULL REFERENCES repository (id),
    crate_name    text        NOT NULL,
    content       bytea       NOT NULL,
    entity_tag    text        NULL,
    asked_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, crate_name)
);

GRANT SELECT, INSERT, UPDATE ON upstream_index_file TO vauban_app;

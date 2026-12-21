-- The package documents a remote npm repository read from its upstream, and when it read each.
CREATE TABLE upstream_packument (
    repository_id uuid        NOT NULL REFERENCES repository (id),
    package       text        NOT NULL,
    document      jsonb       NOT NULL,
    fetched_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, package)
);

GRANT SELECT, INSERT, UPDATE ON upstream_packument TO vauban_app;

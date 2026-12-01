-- SAD T2: an upstream tag that moved from what a remote cached is recorded, never applied.
CREATE TABLE upstream_divergence (
    repository_id      uuid        NOT NULL REFERENCES repository (id),
    tag                text        NOT NULL,
    cached_artefact_id uuid        NOT NULL REFERENCES artefact (id),
    upstream_digest    text        NOT NULL,
    seen_at            timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, tag, upstream_digest)
);

GRANT SELECT, INSERT ON upstream_divergence TO vauban_app;

CREATE TABLE manifest (
    repository_id uuid        NOT NULL REFERENCES repository (id),
    artefact_id   uuid        NOT NULL REFERENCES artefact (id),
    media_type    text        NOT NULL,
    pushed_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, artefact_id)
);

CREATE TABLE tag (
    repository_id uuid        NOT NULL REFERENCES repository (id),
    name          text        NOT NULL,
    artefact_id   uuid        NOT NULL REFERENCES artefact (id),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, name)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON manifest, tag TO vauban_app;

CREATE TABLE tag_move (
    id            uuid        PRIMARY KEY,
    repository_id uuid        NOT NULL REFERENCES repository (id),
    tag           text        NOT NULL,
    artefact_id   uuid        NOT NULL REFERENCES artefact (id),
    moved_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX tag_move_by_tag ON tag_move (repository_id, tag, id);

GRANT SELECT, INSERT ON tag_move TO vauban_app;

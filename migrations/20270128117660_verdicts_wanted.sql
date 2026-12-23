-- The verdicts a page read as pending and asked to be judged, each asked once at a time.
CREATE TABLE verdict_wanted (
    repository      text        NOT NULL,
    artefact_digest text        NOT NULL,
    asked_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository, artefact_digest)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON verdict_wanted TO vauban_app;

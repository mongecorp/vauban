-- Who started each upload in progress, and in which repository: only they continue it there.
CREATE TABLE upload_session (
    upload_id     uuid        PRIMARY KEY,
    repository_id uuid        NOT NULL REFERENCES repository (id),
    principal_id  uuid        NOT NULL,
    started_at    timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, DELETE ON upload_session TO vauban_app;

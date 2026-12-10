-- Blobs a repository holds before or beyond any manifest: uploaded or mounted into it.
CREATE TABLE repository_blob (
    repository_id uuid NOT NULL REFERENCES repository (id),
    blob_digest   text NOT NULL,
    PRIMARY KEY (repository_id, blob_digest)
);

GRANT SELECT, INSERT ON repository_blob TO vauban_app;

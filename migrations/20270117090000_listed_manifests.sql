-- What each index lists, whether its repository holds it or not: a remote repository keeps an index
-- before the images nobody asked for. Deleting the index forgets it, by a release that does not know
-- this table too.
CREATE TABLE listed_manifest (
    repository_id uuid NOT NULL,
    artefact_id   uuid NOT NULL,
    digest        text NOT NULL,
    PRIMARY KEY (repository_id, artefact_id, digest),
    FOREIGN KEY (repository_id, artefact_id)
        REFERENCES manifest (repository_id, artefact_id) ON DELETE CASCADE
);

CREATE INDEX listed_manifest_by_digest ON listed_manifest (repository_id, digest);

GRANT SELECT, INSERT, UPDATE, DELETE ON listed_manifest TO vauban_app;

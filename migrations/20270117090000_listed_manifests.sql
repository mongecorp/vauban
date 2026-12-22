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

-- An index kept so far holds all it lists, and counts nothing else but itself.
INSERT INTO listed_manifest (repository_id, artefact_id, digest)
SELECT reference.repository_id, reference.artefact_id, reference.blob_digest
FROM manifest_reference reference
JOIN manifest USING (repository_id, artefact_id)
JOIN artefact ON artefact.id = reference.artefact_id
WHERE manifest.media_type IN (
        'application/vnd.oci.image.index.v1+json',
        'application/vnd.docker.distribution.manifest.list.v2+json')
  AND reference.blob_digest <> artefact.digest;

GRANT SELECT, INSERT, UPDATE, DELETE ON listed_manifest TO vauban_app;

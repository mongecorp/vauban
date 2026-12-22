-- An index kept so far holds all it lists, and counts nothing else but itself. Apart from the table's
-- creation, which holds off every push until it commits; an index deleted meanwhile is passed over.
INSERT INTO listed_manifest (repository_id, artefact_id, digest)
SELECT reference.repository_id, reference.artefact_id, reference.blob_digest
FROM manifest_reference reference
JOIN manifest USING (repository_id, artefact_id)
JOIN artefact ON artefact.id = reference.artefact_id
WHERE manifest.media_type IN (
        'application/vnd.oci.image.index.v1+json',
        'application/vnd.docker.distribution.manifest.list.v2+json')
  AND reference.blob_digest <> artefact.digest
FOR KEY SHARE OF manifest
ON CONFLICT DO NOTHING;

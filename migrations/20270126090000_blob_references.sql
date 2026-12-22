-- What references a blob, one row each: the one definition the counts are corrected by and collection
-- asks before it deletes. A new kind of reference is added here with the code that writes it.
CREATE VIEW blob_reference AS
SELECT manifest_reference.blob_digest AS digest, manifest_reference.repository_id
FROM manifest_reference
UNION ALL
SELECT artefact.digest, package_version.repository_id
FROM package_version
JOIN artefact ON artefact.id = package_version.artefact_id;

GRANT SELECT ON blob_reference TO vauban_app;

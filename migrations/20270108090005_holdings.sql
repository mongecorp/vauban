-- What each repository holds: its manifests and its package versions, each received at a time.
CREATE VIEW holding AS
SELECT repository_id, artefact_id, pushed_at FROM manifest
UNION ALL
SELECT repository_id, artefact_id, published_at FROM package_version;

GRANT SELECT ON holding TO vauban_app;

-- A holding's package versions read by artefact, and a repository's a page at a time.
CREATE INDEX package_version_artefact ON package_version (artefact_id);
CREATE INDEX package_version_repository_artefact ON package_version (repository_id, artefact_id);

-- What each repository holds: its manifests, its package versions and its Maven releases, each by
-- its main jar, received at a time.
CREATE OR REPLACE VIEW holding AS
SELECT repository_id, artefact_id, pushed_at FROM manifest
UNION ALL
SELECT repository_id, artefact_id, published_at FROM package_version
UNION ALL
SELECT repository_id, artefact_id, deployed_at FROM maven_file
WHERE classifier = '' AND extension = 'jar';

-- A repository's Maven releases read a page at a time. Built in the migration's transaction because
-- `maven_file` holds at most what was deployed since it was created, a few rows; an index on a
-- table that holds many is built concurrently, in a migration of its own.
CREATE INDEX maven_file_main_jar ON maven_file (repository_id, artefact_id)
    WHERE classifier = '' AND extension = 'jar';

-- The artefact a Maven file holds its release by: its own when it is the release's main jar,
-- none otherwise. Adding it rewrites `maven_file`, which holds at most what was deployed since it
-- was created, a few rows.
ALTER TABLE maven_file ADD COLUMN held_artefact_id uuid
    GENERATED ALWAYS AS (CASE WHEN classifier = '' AND extension = 'jar' THEN artefact_id END) STORED;

CREATE INDEX maven_file_held_artefact ON maven_file (held_artefact_id)
    WHERE held_artefact_id IS NOT NULL;
CREATE INDEX maven_file_held_in_repository ON maven_file (repository_id, held_artefact_id)
    WHERE held_artefact_id IS NOT NULL;

-- What each repository holds: its manifests, its package versions and its Maven releases, received
-- at a time. A Maven file that is no main jar holds nothing: its row's artefact is null.
CREATE OR REPLACE VIEW holding AS
SELECT repository_id, artefact_id, pushed_at FROM manifest
UNION ALL
SELECT repository_id, artefact_id, published_at FROM package_version
UNION ALL
SELECT repository_id, held_artefact_id, deployed_at FROM maven_file;

-- A release's main archive is its classifier-less jar, war, ear or aar. Redefining the generated
-- column drops it with the view and the indexes that read it; all three are made again here.
-- Rewriting `maven_file` holds a lock for as long as it takes; the table holds few rows.
DROP VIEW holding;
ALTER TABLE maven_file DROP COLUMN held_artefact_id;
ALTER TABLE maven_file ADD COLUMN held_artefact_id uuid
    GENERATED ALWAYS AS (
        CASE WHEN classifier = '' AND extension IN ('jar', 'war', 'ear', 'aar') THEN artefact_id END
    ) STORED;

-- When `maintain` announced a main archive held before composition read it, once.
ALTER TABLE maven_file ADD COLUMN ingested_again_at timestamptz;
GRANT UPDATE (ingested_again_at) ON maven_file TO vauban_app;

CREATE INDEX maven_file_held_artefact ON maven_file (held_artefact_id)
    WHERE held_artefact_id IS NOT NULL;
CREATE INDEX maven_file_held_in_repository ON maven_file (repository_id, held_artefact_id);

-- What each repository holds: its manifests, its package versions and its Maven releases, received
-- at a time. A Maven file that is no main archive holds nothing: its row's artefact is null.
CREATE VIEW holding AS
SELECT repository_id, artefact_id, pushed_at FROM manifest
UNION ALL
SELECT repository_id, artefact_id, published_at FROM package_version
UNION ALL
SELECT repository_id, held_artefact_id, deployed_at FROM maven_file;

GRANT SELECT ON holding TO vauban_app;

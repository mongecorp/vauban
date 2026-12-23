-- The images removed from a remote repository, and when it first fetched each: one it fetches again
-- keeps its age. `maintain` forgets each a year after its removal.
CREATE TABLE removed_fetch (
    repository_id    uuid        NOT NULL REFERENCES repository (id) ON DELETE CASCADE,
    digest           text        NOT NULL,
    first_fetched_at timestamptz NOT NULL,
    removed_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, digest)
);
GRANT SELECT, INSERT, UPDATE, DELETE ON removed_fetch TO vauban_app;

-- When a remote repository first fetched an image it fetched again; NULL for any other, whose age is
-- counted from `pushed_at`.
ALTER TABLE manifest ADD COLUMN first_fetched_at timestamptz NULL;

-- When each holding was received, and when its age is counted from.
CREATE OR REPLACE VIEW holding AS
SELECT repository_id, artefact_id, pushed_at, coalesce(first_fetched_at, pushed_at) AS aged_from
  FROM manifest
UNION ALL
SELECT repository_id, artefact_id, published_at, published_at FROM package_version
UNION ALL
SELECT repository_id, held_artefact_id, deployed_at, deployed_at FROM maven_file;

-- What a refusal for an artefact's age counted it from. NULL for another refusal, or one kept before.
ALTER TABLE denial ADD COLUMN age_counted_from timestamptz NULL;

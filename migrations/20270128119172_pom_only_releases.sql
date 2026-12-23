-- Whether a pom may stand for its release in the artefacts list: cleared once the release holds
-- code beside it, and for a pom pulled through alone. A hint that keeps the list from walking the
-- poms of every release; `pom_only_release` decides.
ALTER TABLE maven_file ADD COLUMN may_stand_for_release boolean NOT NULL DEFAULT true;
GRANT UPDATE (may_stand_for_release) ON maven_file TO vauban_app;

-- The releases deployed that hold only a pom, their module metadata and signatures aside: nothing
-- to judge. What an upstream holds beside a pom pulled through alone is not known.
CREATE VIEW pom_only_release AS
SELECT pom.repository_id, pom.group_id, pom.artifact_id, pom.version, pom.artefact_id,
       pom.deployed_at
  FROM maven_file pom
  JOIN repository ON repository.id = pom.repository_id
 WHERE pom.classifier = '' AND pom.extension = 'pom' AND pom.may_stand_for_release
   AND repository.upstream IS NULL
   AND NOT EXISTS (SELECT FROM maven_file beside
                    WHERE beside.repository_id = pom.repository_id
                      AND beside.group_id = pom.group_id
                      AND beside.artifact_id = pom.artifact_id
                      AND beside.version = pom.version
                      AND NOT (beside.classifier = '' AND beside.extension
                               IN ('pom', 'pom.asc', 'module', 'module.asc'))
                   -- asked of each pom read, never of every release at once
                   OFFSET 0);
GRANT SELECT ON pom_only_release TO vauban_app;

UPDATE maven_file pom SET may_stand_for_release = false
 WHERE pom.classifier = '' AND pom.extension = 'pom'
   AND NOT EXISTS (SELECT 1 FROM pom_only_release alone
                    WHERE alone.repository_id = pom.repository_id
                      AND alone.group_id = pom.group_id AND alone.artifact_id = pom.artifact_id
                      AND alone.version = pom.version);

CREATE INDEX maven_file_standing_pom ON maven_file (deployed_at DESC)
    WHERE classifier = '' AND extension = 'pom' AND may_stand_for_release;

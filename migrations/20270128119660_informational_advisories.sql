-- Whether an advisory reports no vulnerability, only that a package is no longer maintained or a notice
-- about it: it is shown and refuses nothing. One kept before is read from its record. The rebuild
-- requested here, answered by `vauban maintain`, has everything held judged again.
ALTER TABLE advisory ADD COLUMN is_informational boolean NOT NULL DEFAULT false;

UPDATE advisory SET is_informational = true
 WHERE feed = 'crates.io'
   AND jsonb_array_length(document->'affected') > 0
   AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(document->'affected') AS affected
                    WHERE coalesce(affected->'database_specific'->>'informational', '')
                          NOT IN ('unmaintained', 'notice'));

INSERT INTO findings_rebuild DEFAULT VALUES;

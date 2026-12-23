-- Whether a finding's component version and its advisory's bounds could be ordered: one that
-- could not is found without comparing. A finding kept before this was compared; the rebuild
-- requested here, answered by `vauban maintain`, finds what an uncompared version had spared.
ALTER TABLE finding ADD COLUMN is_version_compared boolean NOT NULL DEFAULT true;

INSERT INTO findings_rebuild DEFAULT VALUES;

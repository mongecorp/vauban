ALTER TABLE repository DROP CONSTRAINT repository_kind_check;
ALTER TABLE repository ADD CONSTRAINT repository_kind_check CHECK (kind IN ('local', 'remote'));
ALTER TABLE repository ADD COLUMN upstream text;
ALTER TABLE repository ADD CONSTRAINT repository_remote_has_upstream
    CHECK ((kind = 'remote') = (upstream IS NOT NULL));

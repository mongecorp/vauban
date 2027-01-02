ALTER TABLE repository DROP CONSTRAINT repository_ecosystem_check;
ALTER TABLE repository ADD CONSTRAINT repository_ecosystem_check CHECK (ecosystem IN ('oci', 'npm', 'maven', 'cargo'));

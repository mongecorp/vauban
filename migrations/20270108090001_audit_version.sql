-- An audit event about one version of a package names it, beside the package.
ALTER TABLE audit_record
    ADD COLUMN version text NULL CHECK (char_length(version) <= 256);

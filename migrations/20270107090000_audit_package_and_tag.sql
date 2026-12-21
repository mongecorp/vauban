-- An audit event about a package or a tag names it, as one about an artefact names its digest.
ALTER TABLE audit_record
    ADD COLUMN package text NULL CHECK (char_length(package) <= 214),
    ADD COLUMN tag     text NULL CHECK (char_length(tag) <= 128);

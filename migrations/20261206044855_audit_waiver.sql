-- D-22: an audit event about a waiver names it, as one about a principal names the principal.
ALTER TABLE audit_record ADD COLUMN waiver uuid NULL;

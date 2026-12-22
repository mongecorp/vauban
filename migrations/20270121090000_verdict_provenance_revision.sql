-- A verdict is keyed on its artefact's provenance revision, so an attestation kept after a verdict
-- makes it unreachable. Filling it in and keying on it follow apart, so no verdict waits for them.
ALTER TABLE verdict ADD COLUMN provenance_revision bigint NOT NULL DEFAULT 0;

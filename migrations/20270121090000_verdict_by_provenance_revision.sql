-- A verdict is keyed on its artefact's provenance revision, so an attestation kept after a verdict
-- makes it unreachable. One kept before stands: no rule could judge by provenance until now.
ALTER TABLE verdict ADD COLUMN provenance_revision bigint NOT NULL DEFAULT 0;
UPDATE verdict v SET provenance_revision = r.revision
  FROM provenance_recorded r WHERE r.artefact_digest = v.artefact_digest;
ALTER TABLE verdict DROP CONSTRAINT verdict_pkey;
ALTER TABLE verdict ADD PRIMARY KEY (repository, artefact_digest, artefact_facts_version,
                                     matched_facts_version, provenance_revision, policy_version,
                                     waiver_set_version);

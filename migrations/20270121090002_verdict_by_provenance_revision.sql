-- Verdicts are still read while the index is built; only then does it replace the key.
CREATE UNIQUE INDEX verdict_by_provenance_revision
    ON verdict (repository, artefact_digest, artefact_facts_version, matched_facts_version,
                provenance_revision, policy_version, waiver_set_version);
ALTER TABLE verdict
    DROP CONSTRAINT verdict_pkey,
    ADD CONSTRAINT verdict_pkey PRIMARY KEY USING INDEX verdict_by_provenance_revision;

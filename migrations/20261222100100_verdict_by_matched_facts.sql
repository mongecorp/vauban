-- A verdict is keyed on the facts its findings were matched against, so findings that land after
-- a verdict make it unreachable. A verdict kept before reads as judged before any matching.
ALTER TABLE verdict ADD COLUMN matched_facts_version bigint NOT NULL DEFAULT 0;
ALTER TABLE verdict DROP CONSTRAINT verdict_pkey;
ALTER TABLE verdict ADD PRIMARY KEY (repository, artefact_digest, artefact_facts_version,
                                     matched_facts_version, policy_version, advisory_set_version,
                                     waiver_set_version);

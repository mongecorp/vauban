-- D-25: a verdict judges an artefact against one repository's policy, so the repository is part of
-- its key, and the artefact is named by the digest every context already keys it by. A cached
-- verdict is safe to lose, since a miss computes; its denial is kept, since its reference is
-- permanent (V-M).
DELETE FROM verdict;
ALTER TABLE verdict DROP CONSTRAINT verdict_pkey;
ALTER TABLE verdict DROP COLUMN artefact_id;
ALTER TABLE verdict
    ADD COLUMN repository      text NOT NULL,
    ADD COLUMN artefact_digest text NOT NULL REFERENCES artefact (digest);
ALTER TABLE verdict ADD PRIMARY KEY (repository, artefact_digest, artefact_facts_version,
                                     policy_version, advisory_set_version, waiver_set_version);

-- VFR-18, SAD §8.6: a refusal names the finding behind it, where its rule judged one.
ALTER TABLE denial
    ADD COLUMN advisory  text NULL,
    ADD COLUMN component text NULL,
    ADD COLUMN path      text NULL;

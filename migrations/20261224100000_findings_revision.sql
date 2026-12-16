-- An artefact's findings revision moves on every matching that changes its findings, the delta
-- re-match after an advisory sync included. A verdict is keyed on it, and no longer on the
-- advisory set current when it was judged, which it keeps as what it was judged under.
CREATE SEQUENCE findings_revision;
SELECT setval('findings_revision', coalesce((SELECT max(facts_version) FROM findings_matched), 0) + 1,
              false);
GRANT USAGE ON SEQUENCE findings_revision TO vauban_app;

DELETE FROM verdict v
 USING verdict newer
 WHERE newer.repository = v.repository AND newer.artefact_digest = v.artefact_digest
   AND newer.artefact_facts_version = v.artefact_facts_version
   AND newer.matched_facts_version = v.matched_facts_version
   AND newer.policy_version = v.policy_version AND newer.waiver_set_version = v.waiver_set_version
   AND newer.advisory_set_version > v.advisory_set_version;
ALTER TABLE verdict DROP CONSTRAINT verdict_pkey;
ALTER TABLE verdict ADD PRIMARY KEY (repository, artefact_digest, artefact_facts_version,
                                     matched_facts_version, policy_version, waiver_set_version);

-- The judging the findings revision upgrade asked for could be taken by the release it replaced.
-- Each artefact judged or matched takes a fresh findings revision again, so no verdict kept so far
-- is found again, and only this release is asked to judge again what enforcing repositories hold.
INSERT INTO findings_matched (artefact_digest, facts_version)
SELECT artefact_digest, nextval('findings_revision')
  FROM (SELECT artefact_digest FROM findings_matched
        UNION SELECT artefact_digest FROM verdict) AS artefacts
ON CONFLICT (artefact_digest) DO UPDATE SET facts_version = EXCLUDED.facts_version;

INSERT INTO outbox (id, topic, payload)
VALUES (gen_random_uuid(), 'judging.upgraded',
        jsonb_build_object('input', 'policy',
                           'version', coalesce((SELECT max(version) FROM policy), 0)));

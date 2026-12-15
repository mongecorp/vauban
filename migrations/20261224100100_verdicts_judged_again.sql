-- A verdict kept so far may have been judged on findings that changed since without its key
-- moving. Each artefact judged or matched takes a fresh findings revision, so none is found again,
-- and what repositories that enforce policy hold is judged again.
INSERT INTO findings_matched (artefact_digest, facts_version)
SELECT artefact_digest, nextval('findings_revision')
  FROM (SELECT artefact_digest FROM findings_matched
        UNION SELECT artefact_digest FROM verdict) AS artefacts
ON CONFLICT (artefact_digest) DO UPDATE SET facts_version = EXCLUDED.facts_version;

INSERT INTO outbox (id, topic, payload)
VALUES (gen_random_uuid(), 'verdict_inputs.changed',
        jsonb_build_object('input', 'policy',
                           'version', coalesce((SELECT max(version) FROM policy), 0)));

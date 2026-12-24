-- The default policy refuses an artefact of a type nothing composes: a verdict that no rule refuses,
-- though its composition is unknown, is kept as `composition_unknown_allowed`, and one kept under
-- either earlier word is judged again.
ALTER TABLE verdict DROP CONSTRAINT verdict_reason_check;

ALTER TABLE verdict ADD CONSTRAINT verdict_reason_check
    CHECK (reason IN ('composition_unknown', 'composition_unknown_judged',
                      'composition_unknown_allowed', 'composition_not_recorded',
                      'composition_partial', 'provenance_unverifiable',
                      'policy_inputs_unavailable')) NOT VALID;

ALTER TABLE verdict VALIDATE CONSTRAINT verdict_reason_check;

-- What enforcing repositories hold is judged again before anybody pulls it, by this release alone: the
-- one it replaces subscribes to no such topic.
INSERT INTO outbox (id, topic, payload)
VALUES (gen_random_uuid(), 'judging.components_known',
        jsonb_build_object('input', 'policy',
                           'version', coalesce((SELECT max(version) FROM policy), 0)));

-- The signature, provenance and age rules judge every type of artefact: a verdict whose composition
-- is unknown is kept as `composition_unknown_judged`, and one kept as `composition_unknown` is judged
-- again on its next pull.
ALTER TABLE verdict DROP CONSTRAINT verdict_reason_check;

ALTER TABLE verdict ADD CONSTRAINT verdict_reason_check
    CHECK (reason IN ('composition_unknown', 'composition_unknown_judged', 'composition_not_recorded',
                      'composition_partial', 'provenance_unverifiable',
                      'policy_inputs_unavailable')) NOT VALID;

ALTER TABLE verdict VALIDATE CONSTRAINT verdict_reason_check;

-- Whether anything composes an artefact, as composing it or judging it first learnt: what is not
-- composed is then told apart without its manifest read again. With no row, it is read once more.
CREATE TABLE artefact_composability (
    artefact_digest text    PRIMARY KEY,
    is_composable   boolean NOT NULL
);

GRANT SELECT, INSERT, UPDATE ON artefact_composability TO vauban_app;

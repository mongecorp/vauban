-- V-M: a denial's reference is Vauban's, stable for the life of the record.
CREATE TABLE denial (
    ref              text        PRIMARY KEY,
    rule             text        NOT NULL,
    rule_author      text        NOT NULL,
    rule_modified_at timestamptz NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now()
);

-- V-K: the key is the version of every input, so a stale verdict is unreachable.
-- V-L: non-compliant only with a denial, unevaluable only with a reason.
CREATE TABLE verdict (
    artefact_id            uuid   NOT NULL REFERENCES artefact (id),
    artefact_facts_version bigint NOT NULL,
    policy_version         bigint NOT NULL,
    advisory_set_version   bigint NOT NULL,
    waiver_set_version     bigint NOT NULL,
    state      text NOT NULL CHECK (state IN ('compliant', 'non_compliant', 'unevaluable')),
    denial_ref text NULL REFERENCES denial (ref),
    reason     text NULL CHECK (reason IN ('composition_unknown', 'composition_partial',
                                           'provenance_unverifiable', 'policy_inputs_unavailable')),
    PRIMARY KEY (artefact_id, artefact_facts_version,
                 policy_version, advisory_set_version, waiver_set_version),
    CONSTRAINT verdict_state_shape CHECK (
           (state = 'non_compliant' AND denial_ref IS NOT NULL AND reason IS NULL)
        OR (state = 'unevaluable'   AND reason     IS NOT NULL AND denial_ref IS NULL)
        OR (state = 'compliant'     AND denial_ref IS NULL     AND reason     IS NULL)
    )
);

GRANT SELECT, INSERT ON denial, verdict TO vauban_app;

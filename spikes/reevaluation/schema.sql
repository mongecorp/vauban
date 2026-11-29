-- SAD §4.4.1's tables, plus the verdict and denial shapes GETTING-STARTED §2.1–§2.3 fixed.
-- Indexes are created after the bulk load, by `index.sql`.

CREATE TABLE artefact (
  id            uuid    NOT NULL,
  facts_version bigint  NOT NULL DEFAULT 0,
  is_released   boolean NOT NULL DEFAULT false
);

CREATE TABLE component (
  id        bigint NOT NULL,
  ecosystem text   NOT NULL,
  name      text   NOT NULL,
  version   text   NOT NULL
);

CREATE TABLE artefact_component (
  artefact_id  uuid   NOT NULL,
  component_id bigint NOT NULL,
  path         text   NOT NULL
);

CREATE TABLE advisory (
  id          bigint   NOT NULL,
  external_id text     NOT NULL,
  severity    smallint NOT NULL
);

CREATE TABLE advisory_range (
  advisory_id bigint NOT NULL,
  ecosystem   text   NOT NULL,
  name        text   NOT NULL,
  introduced  text   NOT NULL,
  fixed       text       NULL
);

CREATE TABLE finding (
  artefact_id  uuid   NOT NULL,
  component_id bigint NOT NULL,
  advisory_id  bigint NOT NULL
);

CREATE TABLE denial (
  ref              text        PRIMARY KEY,
  decision_ref     text            NULL,
  rule_id          text        NOT NULL,
  rule_author      text        NOT NULL,
  rule_modified_at timestamptz NOT NULL,
  waiver_grantable_by text[]   NOT NULL DEFAULT '{}',
  created_at       timestamptz NOT NULL
);

CREATE TABLE verdict (
  artefact_id            uuid   NOT NULL,
  artefact_facts_version bigint NOT NULL,
  policy_version         bigint NOT NULL,
  advisory_set_version   bigint NOT NULL,
  waiver_set_version     bigint NOT NULL,
  state      text NOT NULL CHECK (state IN ('compliant','non_compliant','unevaluable')),
  denial_ref text     NULL REFERENCES denial(ref),
  reason     text     NULL,
  CONSTRAINT verdict_state_shape CHECK (
       (state = 'non_compliant' AND denial_ref IS NOT NULL AND reason IS NULL)
    OR (state = 'unevaluable'   AND reason     IS NOT NULL AND denial_ref IS NULL)
    OR (state = 'compliant'     AND denial_ref IS NULL     AND reason     IS NULL)
  )
);

CREATE TABLE advisory_set (version bigint NOT NULL);
INSERT INTO advisory_set VALUES (1);

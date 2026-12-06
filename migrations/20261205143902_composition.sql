CREATE TABLE component (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    purl      text  NOT NULL UNIQUE,
    purl_type text  NOT NULL,
    namespace text,
    name      text  NOT NULL,
    version   text  NOT NULL,
    licence   jsonb NOT NULL
);

CREATE TABLE artefact_component (
    artefact_digest text   NOT NULL,
    component_id    bigint NOT NULL REFERENCES component (id),
    path            text   NOT NULL,
    layer_digest    text   NOT NULL,
    PRIMARY KEY (artefact_digest, component_id, path)
);

CREATE TABLE artefact_composition (
    artefact_digest text        PRIMARY KEY,
    quality         text        NOT NULL CHECK (quality IN ('complete', 'partial', 'unknown')),
    reasons         jsonb       NOT NULL,
    recorded_at     timestamptz NOT NULL DEFAULT now()
);

-- artefact_facts_version (G-9): bumped by every composition or provenance write.
CREATE TABLE artefact_facts (
    digest        text   PRIMARY KEY,
    facts_version bigint NOT NULL
);

GRANT SELECT, INSERT, UPDATE, DELETE
    ON component, artefact_component, artefact_composition, artefact_facts TO vauban_app;

-- D-21: SBOMs publishers push beside an artefact, attributed to who pushed them and reconciled
-- against the extracted composition, never merged into it (T10).
CREATE TABLE supplied_sbom (
    artefact_digest text        NOT NULL,
    sbom_digest     text        NOT NULL,
    supplier        text        NOT NULL,
    claimed         jsonb       NOT NULL,
    divergence      jsonb,
    recorded_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (artefact_digest, sbom_digest)
);

GRANT SELECT, INSERT, UPDATE ON supplied_sbom TO vauban_app;

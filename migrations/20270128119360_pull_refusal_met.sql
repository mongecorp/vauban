-- Each refusal a reader met, so that its first meeting alone reaches the audit record.
CREATE TABLE pull_refusal_met (
    reader  uuid        NOT NULL,
    refusal text        NOT NULL,
    met_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (reader, refusal)
);

GRANT SELECT, INSERT, DELETE ON pull_refusal_met TO vauban_app;

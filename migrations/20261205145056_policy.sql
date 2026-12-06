-- VFR-16: the install's policy as text, one row per version; no row is the default, version 0.
CREATE TABLE policy (
    version bigint      PRIMARY KEY CHECK (version > 0),
    text    text        NOT NULL,
    kept_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT ON policy TO vauban_app;

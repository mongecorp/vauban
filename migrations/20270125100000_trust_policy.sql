-- Whom each repository trusts to sign, one version after another: the highest is in force, and a
-- repository with none trusts nobody.
CREATE TABLE trust_policy (
    repository uuid   NOT NULL,
    version    bigint NOT NULL CHECK (version > 0),
    signers    jsonb  NOT NULL,
    keys       text[] NOT NULL,
    PRIMARY KEY (repository, version)
);

GRANT SELECT, INSERT ON trust_policy TO vauban_app;

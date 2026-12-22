-- The SLSA levels a verification summary attached to an artefact claims for it, and who issued
-- it, kept once per attestation as it states them; whether it is verified is kept apart.
CREATE TABLE levels_claim (
    artefact_digest    text   NOT NULL,
    attestation_digest text   NOT NULL,
    verifier           text   NOT NULL,
    levels             text[] NOT NULL,
    PRIMARY KEY (artefact_digest, attestation_digest)
);

GRANT SELECT, INSERT ON levels_claim TO vauban_app;

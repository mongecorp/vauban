-- What a SLSA provenance attached to an artefact claims about how it was built, kept once per
-- attestation as it states it; whether it is verified is kept apart.
CREATE TABLE provenance_claim (
    artefact_digest    text NOT NULL,
    attestation_digest text NOT NULL,
    builder            text NOT NULL,
    source             text NOT NULL,
    PRIMARY KEY (artefact_digest, attestation_digest)
);

-- An artefact's provenance revision moves each time a claim is kept for it: a verdict keyed on it
-- is not found again once the claims it was judged on have changed.
CREATE SEQUENCE provenance_revision;
CREATE TABLE provenance_recorded (
    artefact_digest text   PRIMARY KEY,
    revision        bigint NOT NULL
);

GRANT SELECT, INSERT ON provenance_claim TO vauban_app;
GRANT SELECT, INSERT, UPDATE ON provenance_recorded TO vauban_app;
GRANT USAGE ON SEQUENCE provenance_revision TO vauban_app;

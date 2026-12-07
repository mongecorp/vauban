-- The released artefacts each advisory set's eager pass found refused where an earlier
-- verdict was not, kept as a set to review.
CREATE TABLE became_non_compliant (
    advisory_set_version bigint NOT NULL,
    repository           text   NOT NULL,
    artefact_digest      text   NOT NULL,
    authority            uuid   NOT NULL,
    denial_ref           text   NOT NULL REFERENCES denial (ref),
    PRIMARY KEY (advisory_set_version, repository, artefact_digest)
);

GRANT SELECT, INSERT ON became_non_compliant TO vauban_app;

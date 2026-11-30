CREATE TABLE referrer (
    repository_id  uuid   NOT NULL REFERENCES repository (id),
    subject_digest text   NOT NULL,
    artefact_id    uuid   NOT NULL REFERENCES artefact (id),
    media_type     text   NOT NULL,
    size           bigint NOT NULL,
    artifact_type  text,
    annotations    jsonb  NOT NULL DEFAULT '{}',
    PRIMARY KEY (repository_id, subject_digest, artefact_id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON referrer TO vauban_app;

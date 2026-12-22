-- A file of a Maven release, held by the repository it was deployed to. Its artefact's digest is
-- the file's sha256; the other digests Maven checksums with are kept beside it.
CREATE TABLE maven_file (
    repository_id uuid        NOT NULL REFERENCES repository (id),
    group_id      text        NOT NULL,
    artifact_id   text        NOT NULL,
    version       text        NOT NULL,
    classifier    text        NOT NULL DEFAULT '',
    extension     text        NOT NULL,
    artefact_id   uuid        NOT NULL REFERENCES artefact (id),
    size          bigint      NOT NULL,
    sha1          text        NOT NULL,
    md5           text        NOT NULL,
    sha512        text        NOT NULL,
    deployed_by   uuid        NOT NULL,
    deployed_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, group_id, artifact_id, version, classifier, extension)
);

CREATE INDEX maven_file_artefact ON maven_file (artefact_id);

GRANT SELECT, INSERT, DELETE ON maven_file TO vauban_app;

-- A Maven file references its blob too.
CREATE OR REPLACE VIEW blob_reference AS
SELECT manifest_reference.blob_digest AS digest, manifest_reference.repository_id
FROM manifest_reference
UNION ALL
SELECT artefact.digest, package_version.repository_id
FROM package_version
JOIN artefact ON artefact.id = package_version.artefact_id
UNION ALL
SELECT artefact.digest, maven_file.repository_id
FROM maven_file
JOIN artefact ON artefact.id = maven_file.artefact_id;

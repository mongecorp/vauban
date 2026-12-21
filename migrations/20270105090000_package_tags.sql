-- The tags a package's versions carry in a repository, npm's dist-tags among them.
CREATE TABLE package_tag (
    repository_id uuid        NOT NULL,
    package       text        NOT NULL,
    tag           text        NOT NULL,
    version       text        NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (repository_id, package, tag),
    FOREIGN KEY (repository_id, package, version)
        REFERENCES package_version (repository_id, package, version)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON package_tag TO vauban_app;

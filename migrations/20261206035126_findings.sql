-- #69: the severity a feed states, where it states one.
ALTER TABLE advisory ADD COLUMN severity text NULL;

-- VADR-003: findings are a projection of components and advisories, safe to drop and rebuild,
-- so they hold no foreign key.
CREATE TABLE finding (
    artefact_digest text NOT NULL,
    component_purl  text NOT NULL,
    path            text NOT NULL,
    feed            text NOT NULL,
    advisory_id     text NOT NULL,
    severity        text NULL,
    fixed_version   text NULL,
    PRIMARY KEY (artefact_digest, component_purl, path, feed, advisory_id)
);

CREATE INDEX finding_advisory ON finding (feed, advisory_id);

GRANT SELECT, INSERT, DELETE ON finding TO vauban_app;

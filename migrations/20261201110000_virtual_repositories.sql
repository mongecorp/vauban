ALTER TABLE repository DROP CONSTRAINT repository_kind_check;
ALTER TABLE repository ADD CONSTRAINT repository_kind_check CHECK (kind IN ('local', 'remote', 'virtual'));
ALTER TABLE repository ADD COLUMN members text[];
ALTER TABLE repository ADD CONSTRAINT repository_virtual_has_members
    CHECK ((kind = 'virtual') = (members IS NOT NULL AND cardinality(members) > 0));

-- SAD T4: which member a virtual repository resolved each served artefact to.
CREATE TABLE virtual_resolution (
    requested       text        NOT NULL,
    digest          text        NOT NULL,
    source          text        NOT NULL,
    first_served_at timestamptz NOT NULL DEFAULT now(),
    last_served_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (requested, digest, source)
);

GRANT SELECT, INSERT, UPDATE ON virtual_resolution TO vauban_app;

-- DDD-3: one integer and three rules, shared by Distribution and Custody (VADR-007).
CREATE TABLE blob (
    digest             text        PRIMARY KEY,
    reference_count    bigint      NOT NULL DEFAULT 0 CHECK (reference_count >= 0),
    unreferenced_since timestamptz DEFAULT now(),
    is_deleting        boolean     NOT NULL DEFAULT false
);

CREATE INDEX blob_collectable ON blob (unreferenced_since) WHERE reference_count = 0;

-- What each manifest counts, so deleting it releases exactly those blobs.
CREATE TABLE manifest_reference (
    repository_id uuid NOT NULL REFERENCES repository (id),
    artefact_id   uuid NOT NULL REFERENCES artefact (id),
    blob_digest   text NOT NULL REFERENCES blob (digest),
    PRIMARY KEY (repository_id, artefact_id, blob_digest)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON blob, manifest_reference TO vauban_app;
